#![forbid(unsafe_code)]

//! Persistent, batched full-text search (BM25F) stored directly inside
//! the single-file storage backend (`PackedStorage` / `RedbStorage`).
//!
//! Layout per `FULLTEXT INDEX` table (`db:<db>:fts:<table>:<idx>`):
//! - For `i32` / `i64` primary keys (100% backward-compatible compact 8-byte suffix):
//!   Key: `[token_utf8_bytes][0x00][doc_id_ordered_u64_be]`
//! - For `uuid` / `uuid7` / `str` primary keys:
//!   Key: `[token_utf8_bytes][0x00][encoded_pk_bytes]`
//! - Value: `[weighted_tf_tenths: u16 LE][doc_len: u16 LE]` (4 bytes)
//!
//! Supports three tokenizers selectable via `FULLTEXT INDEX ... TOKENIZER <name>`:
//! - `code` (default): code-aware `camelCase` / `PascalCase` / `snake_case` + Unicode identifiers.
//! - `trigram`: case- and diacritic-folded 3-character sliding windows for fast substring search.
//! - `unicode_cjk`: CJK bigrams (Chinese/Japanese/Korean) combined with code/Latin tokenization.

use std::collections::{HashMap, HashSet};

use hpql_core::{ColumnType, FulltextIndexDef, FulltextTokenizer, HpqlError, Row, TableDef, Value};
use hpql_storage::BatchOp;

use super::row_codec::IndexedRowView;
use super::{
    Engine, Params, RowMap, decode_key_value_typed, decode_positional_for_table,
    decode_row_for_table, encode_key_value, encode_key_value_into, eval_expr, is_truthy,
};

/// Ranked hit returned by [`Engine::fts_search`] / [`Engine::fts_search_with_options`].
#[derive(Debug, Clone, PartialEq)]
pub struct FtsHit {
    /// Integer rowid when the table has an `i32` or `i64` primary key (`0` for `uuid`/`uuid7`/`str` PKs).
    pub rowid: i64,
    /// Typed primary key value of the matched document (`I32`, `I64`, `Uuid`, or `Str`).
    pub pk: Value,
    /// BM25F relevance score.
    pub score: f64,
}

/// Multi-term matching semantics for full-text search.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum FtsQueryMode {
    /// Every query term must match (default).
    #[default]
    And,
    /// At least `min_should_match` distinct query terms must match (clamped to `1..=terms`).
    Or { min_should_match: usize },
}

/// Options controlling full-text search ranking, matching mode, and posting scan budget.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FtsSearchOptions {
    pub limit: usize,
    pub mode: FtsQueryMode,
    /// Optional per-term posting scan cap. `None` (default) scans all postings so common terms
    /// never silently omit later-indexed documents.
    pub max_postings_per_term: Option<usize>,
}

impl FtsSearchOptions {
    /// Creates default search options (`FtsQueryMode::And`, uncapped postings scan).
    #[must_use]
    pub const fn new(limit: usize) -> Self {
        Self {
            limit,
            mode: FtsQueryMode::And,
            max_postings_per_term: None,
        }
    }

    /// Sets multi-term matching mode (`And` vs `Or { min_should_match }`).
    #[must_use]
    pub const fn mode(mut self, mode: FtsQueryMode) -> Self {
        self.mode = mode;
        self
    }

    /// Sets an optional per-term posting scan limit (`None` = uncapped).
    #[must_use]
    pub const fn max_postings_per_term(mut self, max: Option<usize>) -> Self {
        self.max_postings_per_term = max;
        self
    }
}

/// Supported primary-key encodings for persistent `FULLTEXT INDEX` posting suffixes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum FtsPkKind {
    I32,
    I64,
    Uuid,
    Str,
}

impl FtsPkKind {
    #[inline]
    pub(crate) const fn from_col_type(col_type: &ColumnType) -> Option<Self> {
        match col_type {
            ColumnType::I32 => Some(Self::I32),
            ColumnType::I64 => Some(Self::I64),
            ColumnType::Uuid | ColumnType::Uuid7 => Some(Self::Uuid),
            ColumnType::Str { .. } => Some(Self::Str),
            _ => None,
        }
    }

    #[inline]
    pub(crate) const fn is_int(self) -> bool {
        matches!(self, Self::I32 | Self::I64)
    }

    #[inline]
    pub(crate) fn encode_suffix_into(self, val: &Value, out: &mut Vec<u8>) -> bool {
        match self {
            Self::I32 | Self::I64 => {
                let Some(rowid) = rowid_from_value(val) else {
                    return false;
                };
                out.extend_from_slice(&encode_doc_id(rowid));
                true
            }
            Self::Uuid => {
                if !matches!(val, Value::Uuid(_)) {
                    return false;
                }
                encode_key_value_into(val, out);
                true
            }
            Self::Str => {
                if !matches!(val, Value::Str(_)) {
                    return false;
                }
                encode_key_value_into(val, out);
                true
            }
        }
    }

    #[inline]
    pub(crate) fn decode_suffix(self, suffix: &[u8]) -> Option<(i64, Value)> {
        match self {
            Self::I32 => {
                let rowid = decode_doc_id(suffix)?;
                let n = i32::try_from(rowid).ok()?;
                Some((rowid, Value::I32(n)))
            }
            Self::I64 => {
                let rowid = decode_doc_id(suffix)?;
                Some((rowid, Value::I64(rowid)))
            }
            Self::Uuid => {
                let val = decode_key_value_typed(suffix, &ColumnType::Uuid)?;
                Some((0, val))
            }
            Self::Str => {
                let val = decode_key_value_typed(suffix, &ColumnType::Str { max_len: None })?;
                Some((0, val))
            }
        }
    }
}

/// Pre-resolved column positions, weights, tokenizer, and PK kind for one [`FulltextIndexDef`].
pub(crate) struct ResolvedFulltextIndex {
    pub(crate) table: String,
    pub(crate) cols: Vec<(usize, u16)>,
    pub(crate) tokenizer: FulltextTokenizer,
    pub(crate) pk_kind: FtsPkKind,
}

const MAX_TOKENS_PER_DOC_CODE: usize = 256;
const MAX_TOKENS_PER_DOC_EXTENDED: usize = 4_096;
const MAX_TOKEN_LEN: usize = 64;
const BM25_K1: f64 = 1.2;
const BM25_B: f64 = 0.75;
const BM25_DEFAULT_AVGDL: f64 = 24.0;

#[inline]
const fn max_tokens_for_tokenizer(tokenizer: FulltextTokenizer) -> usize {
    match tokenizer {
        FulltextTokenizer::Trigram | FulltextTokenizer::UnicodeCjk => MAX_TOKENS_PER_DOC_EXTENDED,
        _ => MAX_TOKENS_PER_DOC_CODE,
    }
}

#[inline]
pub(crate) fn fts_table_name(db: &str, table: &str, idx: &str) -> String {
    format!("db:{db}:fts:{table}:{idx}")
}

#[inline]
fn encode_doc_id(rowid: i64) -> [u8; 8] {
    let bits = u64::from_be_bytes(rowid.to_be_bytes()) ^ 0x8000_0000_0000_0000;
    bits.to_be_bytes()
}

#[inline]
fn decode_doc_id(bytes: &[u8]) -> Option<i64> {
    let arr: [u8; 8] = bytes.try_into().ok()?;
    let bits = u64::from_be_bytes(arr) ^ 0x8000_0000_0000_0000;
    Some(i64::from_be_bytes(bits.to_be_bytes()))
}

#[inline]
pub(crate) fn rowid_from_value(val: &Value) -> Option<i64> {
    match val {
        Value::I64(n) => Some(*n),
        Value::I32(n) => Some(i64::from(*n)),
        _ => None,
    }
}

#[inline]
const fn is_combining_diacritic(c: char) -> bool {
    let cp = c as u32;
    matches!(
        cp,
        0x0300..=0x036F
            | 0x1AB0..=0x1AFF
            | 0x1DC0..=0x1DFF
            | 0x20D0..=0x20FF
            | 0xFE20..=0xFE2F
    )
}

#[inline]
const fn is_cjk_char(c: char) -> bool {
    let cp = c as u32;
    matches!(
        cp,
        0x3040..=0x309F // Hiragana
            | 0x30A0..=0x30FF // Katakana
            | 0x31F0..=0x31FF // Katakana Phonetic Extensions
            | 0xFF65..=0xFF9F // Halfwidth Katakana
            | 0x3400..=0x4DBF // CJK Unified Ideographs Extension A
            | 0x4E00..=0x9FFF // CJK Unified Ideographs
            | 0xF900..=0xFAFF // CJK Compatibility Ideographs
            | 0x20000..=0x2FA1F // CJK Unified Ideographs Extensions B-G + Compat Supp
            | 0x1100..=0x11FF // Hangul Jamo
            | 0x3130..=0x318F // Hangul Compatibility Jamo
            | 0xAC00..=0xD7AF // Hangul Syllables
    )
}

/// Maps a single character into case- and diacritic-folded output characters for trigram indexing.
fn fold_char_diacritic(c: char, out: &mut Vec<char>) {
    if c == '\0' || is_combining_diacritic(c) {
        return;
    }
    if c.is_ascii() {
        out.push(c.to_ascii_lowercase());
        return;
    }
    for lc in c.to_lowercase() {
        if is_combining_diacritic(lc) {
            continue;
        }
        match lc {
            'à' | 'á' | 'â' | 'ã' | 'ä' | 'å' | 'ā' | 'ă' | 'ą' => out.push('a'),
            'æ' => {
                out.push('a');
                out.push('e');
            }
            'ç' | 'ć' | 'ĉ' | 'ċ' | 'č' => out.push('c'),
            'ð' | 'ď' | 'đ' => out.push('d'),
            'è' | 'é' | 'ê' | 'ë' | 'ē' | 'ĕ' | 'ė' | 'ę' | 'ě' => out.push('e'),
            'ĝ' | 'ğ' | 'ġ' | 'ģ' => out.push('g'),
            'ĥ' | 'ħ' => out.push('h'),
            'ì' | 'í' | 'î' | 'ï' | 'ĩ' | 'ī' | 'ĭ' | 'į' | 'ı' => out.push('i'),
            'ĵ' => out.push('j'),
            'ķ' => out.push('k'),
            'ĺ' | 'ļ' | 'ľ' | 'ŀ' | 'ł' => out.push('l'),
            'ñ' | 'ń' | 'ņ' | 'ň' => out.push('n'),
            'ò' | 'ó' | 'ô' | 'õ' | 'ö' | 'ø' | 'ō' | 'ŏ' | 'ő' => out.push('o'),
            'œ' => {
                out.push('o');
                out.push('e');
            }
            'ŕ' | 'ŗ' | 'ř' => out.push('r'),
            'ś' | 'ŝ' | 'ş' | 'š' => out.push('s'),
            'ß' => {
                out.push('s');
                out.push('s');
            }
            'ţ' | 'ť' | 'ŧ' => out.push('t'),
            'ù' | 'ú' | 'û' | 'ü' | 'ũ' | 'ū' | 'ŭ' | 'ů' | 'ű' | 'ų' => out.push('u'),
            'ŵ' => out.push('w'),
            'ý' | 'ÿ' | 'ŷ' => out.push('y'),
            'ź' | 'ż' | 'ž' => out.push('z'),
            other => out.push(other),
        }
    }
}

/// Folds `text` into normalized characters for trigram extraction: lowercased, Latin diacritics
/// stripped, NUL removed, whitespace runs collapsed to a single space and trimmed.
fn fold_text_for_trigram(text: &str, out: &mut Vec<char>) {
    out.clear();
    let mut prev_ws = true;
    for ch in text.chars() {
        if ch == '\0' {
            continue;
        }
        if ch.is_whitespace() {
            if !prev_ws {
                out.push(' ');
                prev_ws = true;
            }
            continue;
        }
        let before = out.len();
        fold_char_diacritic(ch, out);
        if out.len() > before {
            prev_ws = false;
        }
    }
    while out.last() == Some(&' ') {
        out.pop();
    }
}

/// Code-aware tokenizer splitting ASCII/Unicode identifiers on punctuation, `snake_case`,
/// and `camelCase`/`PascalCase` boundaries while retaining whole lowercase identifiers
/// (including 1-character exact identifiers such as `x`, `T`, `E`, `λ`).
#[allow(clippy::too_many_lines)]
pub(crate) fn tokenize_code(text: &str, out: &mut Vec<String>) {
    if text.is_ascii() {
        let bytes = text.as_bytes();
        let mut i = 0usize;
        while i < bytes.len() {
            while i < bytes.len() && !(bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                i += 1;
            }
            let start = i;
            while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                i += 1;
            }
            if i <= start {
                break;
            }
            let raw = &text[start..i];
            let trimmed = raw.trim_matches('_');
            if trimmed.is_empty() {
                continue;
            }
            // Emit whole identifier (lowercased), including 1-character exact identifiers.
            if trimmed.len() <= MAX_TOKEN_LEN {
                out.push(trimmed.to_ascii_lowercase());
            }
            if trimmed.len() < 2 {
                continue;
            }
            // Split on '_' and camelCase boundaries to emit sub-tokens (>= 2 chars).
            for part in trimmed.split('_') {
                if part.len() < 2 {
                    continue;
                }
                let pb = part.as_bytes();
                let mut seg_start = 0usize;
                for j in 1..pb.len() {
                    let prev = pb[j - 1];
                    let cur = pb[j];
                    let next_is_lower = pb.get(j + 1).is_some_and(u8::is_ascii_lowercase);
                    let boundary = (prev.is_ascii_lowercase() && cur.is_ascii_uppercase())
                        || (prev.is_ascii_uppercase() && cur.is_ascii_uppercase() && next_is_lower)
                        || (prev.is_ascii_alphabetic() && cur.is_ascii_digit())
                        || (prev.is_ascii_digit() && cur.is_ascii_alphabetic());
                    if boundary {
                        let sub = &part[seg_start..j];
                        if sub.len() >= 2 && sub.len() <= MAX_TOKEN_LEN && sub.len() < trimmed.len()
                        {
                            out.push(sub.to_ascii_lowercase());
                        }
                        seg_start = j;
                    }
                }
                let tail = &part[seg_start..];
                if tail.len() >= 2 && tail.len() <= MAX_TOKEN_LEN && tail.len() < trimmed.len() {
                    out.push(tail.to_ascii_lowercase());
                }
            }
        }
        return;
    }

    // Unicode-aware path for non-ASCII identifiers (Greek, Cyrillic, CJK, accented Latin, etc.).
    let mut chars = text.char_indices().peekable();
    while let Some(&(start, c)) = chars.peek() {
        if !(c.is_alphanumeric() || c == '_') {
            chars.next();
            continue;
        }
        let mut end = start;
        while let Some(&(idx, ch)) = chars.peek() {
            if ch.is_alphanumeric() || ch == '_' {
                end = idx + ch.len_utf8();
                chars.next();
            } else {
                break;
            }
        }
        let raw = &text[start..end];
        let trimmed = raw.trim_matches('_');
        if trimmed.is_empty() {
            continue;
        }
        let lower_full = trimmed.to_lowercase();
        if lower_full.len() <= MAX_TOKEN_LEN {
            out.push(lower_full);
        }
        if trimmed.chars().count() < 2 {
            continue;
        }
        for part in trimmed.split('_') {
            if part.chars().count() < 2 {
                continue;
            }
            let cvec: Vec<(usize, char)> = part.char_indices().collect();
            let mut seg_start = 0usize;
            for j in 1..cvec.len() {
                let prev = cvec[j - 1].1;
                let cur = cvec[j].1;
                let next_is_lower = cvec.get(j + 1).is_some_and(|&(_, ch)| ch.is_lowercase());
                let boundary = (prev.is_lowercase() && cur.is_uppercase())
                    || (prev.is_uppercase() && cur.is_uppercase() && next_is_lower)
                    || (prev.is_alphabetic() && cur.is_numeric())
                    || (prev.is_numeric() && cur.is_alphabetic());
                if boundary {
                    let sub = &part[seg_start..cvec[j].0];
                    if sub.chars().count() >= 2 && sub.len() < trimmed.len() {
                        let ls = sub.to_lowercase();
                        if ls.len() <= MAX_TOKEN_LEN {
                            out.push(ls);
                        }
                    }
                    seg_start = cvec[j].0;
                }
            }
            let tail = &part[seg_start..];
            if tail.chars().count() >= 2 && tail.len() < trimmed.len() {
                let lt = tail.to_lowercase();
                if lt.len() <= MAX_TOKEN_LEN {
                    out.push(lt);
                }
            }
        }
    }
}

fn tokenize_trigram(text: &str, out: &mut Vec<String>) {
    let mut folded = Vec::with_capacity(text.len());
    fold_text_for_trigram(text, &mut folded);
    if folded.is_empty() {
        return;
    }
    if folded.len() < 3 {
        let s: String = folded.iter().collect();
        if !s.is_empty() && s.len() <= MAX_TOKEN_LEN {
            out.push(s);
        }
        return;
    }
    for win in folded.windows(3) {
        let mut s = String::with_capacity(12);
        s.push(win[0]);
        s.push(win[1]);
        s.push(win[2]);
        if s.len() <= MAX_TOKEN_LEN {
            out.push(s);
        }
    }
}

fn tokenize_unicode_cjk(text: &str, out: &mut Vec<String>) {
    let mut non_cjk_start: Option<usize> = None;
    let mut cjk_run: Vec<char> = Vec::new();

    let flush_cjk = |run: &mut Vec<char>, out: &mut Vec<String>| {
        if run.is_empty() {
            return;
        }
        if run.len() == 1 {
            out.push(run[0].to_string());
        } else {
            for win in run.windows(2) {
                let mut bg = String::with_capacity(8);
                bg.push(win[0]);
                bg.push(win[1]);
                out.push(bg);
            }
            // Emit trailing unigram so single-character CJK queries also match the final char.
            if let Some(&last) = run.last() {
                out.push(last.to_string());
            }
        }
        run.clear();
    };

    for (idx, ch) in text.char_indices() {
        if is_cjk_char(ch) {
            if let Some(start) = non_cjk_start.take() {
                tokenize_code(&text[start..idx], out);
            }
            cjk_run.push(ch);
        } else {
            if !cjk_run.is_empty() {
                flush_cjk(&mut cjk_run, out);
            }
            if non_cjk_start.is_none() {
                non_cjk_start = Some(idx);
            }
        }
    }
    if let Some(start) = non_cjk_start {
        tokenize_code(&text[start..], out);
    }
    flush_cjk(&mut cjk_run, out);
}

pub(crate) fn tokenize_with_mode(tokenizer: FulltextTokenizer, text: &str, out: &mut Vec<String>) {
    match tokenizer {
        FulltextTokenizer::Trigram => tokenize_trigram(text, out),
        FulltextTokenizer::UnicodeCjk => tokenize_unicode_cjk(text, out),
        _ => tokenize_code(text, out),
    }
}

/// Computes `(token -> (weighted_tf_tenths, doc_len))` for one `RowMap` row.
pub(crate) fn extract_doc_postings_map(
    idx: &FulltextIndexDef,
    row: &RowMap,
) -> (Vec<(String, u16)>, u16) {
    let mut tf_map: HashMap<String, u16> = HashMap::new();
    let mut scratch = Vec::with_capacity(32);
    let mut total_tokens = 0u32;
    let max_tokens = max_tokens_for_tokenizer(idx.tokenizer);

    for (col_name, weight_tenths) in &idx.columns {
        let Some(Value::Str(text)) = row.get(col_name) else {
            continue;
        };
        if text.is_empty() {
            continue;
        }
        scratch.clear();
        tokenize_with_mode(idx.tokenizer, text, &mut scratch);
        total_tokens =
            total_tokens.saturating_add(u32::try_from(scratch.len()).unwrap_or(u32::MAX));
        let mut field_seen: HashMap<&str, u16> = HashMap::with_capacity(scratch.len().min(64));
        for tok in &scratch {
            let entry = field_seen.entry(tok.as_str()).or_insert(0);
            if *entry < 15 {
                *entry += 1;
            }
        }
        for (tok, tf) in field_seen {
            if tf_map.len() >= max_tokens && !tf_map.contains_key(tok) {
                continue;
            }
            let add = weight_tenths.saturating_mul(tf);
            if let Some(existing) = tf_map.get_mut(tok) {
                *existing = existing.saturating_add(add);
            } else {
                tf_map.insert(tok.to_owned(), add);
            }
        }
    }
    let doc_len = u16::try_from(total_tokens.min(u32::from(u16::MAX))).unwrap_or(u16::MAX);
    (tf_map.into_iter().collect(), doc_len)
}

/// Reusable zero-allocation scratch buffers for high-throughput bulk FTS tokenization.
#[derive(Default)]
pub(crate) struct FtsDocScratch {
    tok_bytes: Vec<u8>,
    /// `(start_off, len, field_idx, weight_tenths)`
    spans: Vec<(u32, u16, u16, u16)>,
    key_buf: Vec<u8>,
    pk_suffix_buf: Vec<u8>,
    char_buf: Vec<char>,
}

impl FtsDocScratch {
    fn push_raw_token(&mut self, bytes: &[u8], field_idx: u16, weight_tenths: u16) {
        let len = bytes.len();
        if !(1..=MAX_TOKEN_LEN).contains(&len) || bytes.contains(&0x00) {
            return;
        }
        let Ok(start) = u32::try_from(self.tok_bytes.len()) else {
            return;
        };
        let Ok(len_u16) = u16::try_from(len) else {
            return;
        };
        self.tok_bytes.extend_from_slice(bytes);
        self.spans.push((start, len_u16, field_idx, weight_tenths));
    }

    fn push_lower_token_ascii(&mut self, s: &str, field_idx: u16, weight_tenths: u16) {
        let len = s.len();
        if !(1..=MAX_TOKEN_LEN).contains(&len) {
            return;
        }
        let Ok(start) = u32::try_from(self.tok_bytes.len()) else {
            return;
        };
        let Ok(len_u16) = u16::try_from(len) else {
            return;
        };
        for &b in s.as_bytes() {
            if b == 0 {
                return;
            }
            self.tok_bytes.push(b.to_ascii_lowercase());
        }
        self.spans.push((start, len_u16, field_idx, weight_tenths));
    }

    fn push_lower_token_unicode(&mut self, s: &str, field_idx: u16, weight_tenths: u16) {
        let lower = s.to_lowercase();
        self.push_raw_token(lower.as_bytes(), field_idx, weight_tenths);
    }

    #[allow(clippy::too_many_lines)]
    fn tokenize_field_code(&mut self, text: &str, field_idx: u16, weight_tenths: u16) -> u32 {
        let before = self.spans.len();
        if text.is_ascii() {
            let bytes = text.as_bytes();
            let mut i = 0usize;
            while i < bytes.len() {
                while i < bytes.len() && !(bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                    i += 1;
                }
                let start = i;
                while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                    i += 1;
                }
                if i <= start {
                    break;
                }
                let raw = &text[start..i];
                let trimmed = raw.trim_matches('_');
                if trimmed.is_empty() {
                    continue;
                }
                if trimmed.len() <= MAX_TOKEN_LEN {
                    self.push_lower_token_ascii(trimmed, field_idx, weight_tenths);
                }
                if trimmed.len() < 2 {
                    continue;
                }
                for part in trimmed.split('_') {
                    if part.len() < 2 {
                        continue;
                    }
                    let pb = part.as_bytes();
                    let mut seg_start = 0usize;
                    for j in 1..pb.len() {
                        let prev = pb[j - 1];
                        let cur = pb[j];
                        let next_is_lower = pb.get(j + 1).is_some_and(u8::is_ascii_lowercase);
                        let boundary = (prev.is_ascii_lowercase() && cur.is_ascii_uppercase())
                            || (prev.is_ascii_uppercase()
                                && cur.is_ascii_uppercase()
                                && next_is_lower)
                            || (prev.is_ascii_alphabetic() && cur.is_ascii_digit())
                            || (prev.is_ascii_digit() && cur.is_ascii_alphabetic());
                        if boundary {
                            let sub = &part[seg_start..j];
                            if sub.len() >= 2 && sub.len() < trimmed.len() {
                                self.push_lower_token_ascii(sub, field_idx, weight_tenths);
                            }
                            seg_start = j;
                        }
                    }
                    let tail = &part[seg_start..];
                    if tail.len() >= 2 && tail.len() < trimmed.len() {
                        self.push_lower_token_ascii(tail, field_idx, weight_tenths);
                    }
                }
            }
            return u32::try_from(self.spans.len().saturating_sub(before)).unwrap_or(u32::MAX);
        }

        let mut chars = text.char_indices().peekable();
        while let Some(&(start, c)) = chars.peek() {
            if !(c.is_alphanumeric() || c == '_') {
                chars.next();
                continue;
            }
            let mut end = start;
            while let Some(&(idx, ch)) = chars.peek() {
                if ch.is_alphanumeric() || ch == '_' {
                    end = idx + ch.len_utf8();
                    chars.next();
                } else {
                    break;
                }
            }
            let raw = &text[start..end];
            let trimmed = raw.trim_matches('_');
            if trimmed.is_empty() {
                continue;
            }
            self.push_lower_token_unicode(trimmed, field_idx, weight_tenths);
            if trimmed.chars().count() < 2 {
                continue;
            }
            for part in trimmed.split('_') {
                if part.chars().count() < 2 {
                    continue;
                }
                let cvec: Vec<(usize, char)> = part.char_indices().collect();
                let mut seg_start = 0usize;
                for j in 1..cvec.len() {
                    let prev = cvec[j - 1].1;
                    let cur = cvec[j].1;
                    let next_is_lower = cvec.get(j + 1).is_some_and(|&(_, ch)| ch.is_lowercase());
                    let boundary = (prev.is_lowercase() && cur.is_uppercase())
                        || (prev.is_uppercase() && cur.is_uppercase() && next_is_lower)
                        || (prev.is_alphabetic() && cur.is_numeric())
                        || (prev.is_numeric() && cur.is_alphabetic());
                    if boundary {
                        let sub = &part[seg_start..cvec[j].0];
                        if sub.chars().count() >= 2 && sub.len() < trimmed.len() {
                            self.push_lower_token_unicode(sub, field_idx, weight_tenths);
                        }
                        seg_start = cvec[j].0;
                    }
                }
                let tail = &part[seg_start..];
                if tail.chars().count() >= 2 && tail.len() < trimmed.len() {
                    self.push_lower_token_unicode(tail, field_idx, weight_tenths);
                }
            }
        }
        u32::try_from(self.spans.len().saturating_sub(before)).unwrap_or(u32::MAX)
    }

    fn tokenize_field_trigram(&mut self, text: &str, field_idx: u16, weight_tenths: u16) -> u32 {
        let before = self.spans.len();
        let mut folded = std::mem::take(&mut self.char_buf);
        fold_text_for_trigram(text, &mut folded);
        let mut enc = [0u8; 16];
        if folded.len() < 3 {
            let mut len = 0usize;
            for &ch in &folded {
                let n = ch.encode_utf8(&mut enc[len..]).len();
                len += n;
            }
            if len > 0 {
                self.push_raw_token(&enc[..len], field_idx, weight_tenths);
            }
        } else {
            for win in folded.windows(3) {
                let mut len = 0usize;
                for &ch in win {
                    let n = ch.encode_utf8(&mut enc[len..]).len();
                    len += n;
                }
                self.push_raw_token(&enc[..len], field_idx, weight_tenths);
            }
        }
        self.char_buf = folded;
        u32::try_from(self.spans.len().saturating_sub(before)).unwrap_or(u32::MAX)
    }

    fn tokenize_field_cjk(&mut self, text: &str, field_idx: u16, weight_tenths: u16) -> u32 {
        let before = self.spans.len();
        let mut non_cjk_start: Option<usize> = None;
        let mut cjk_run = std::mem::take(&mut self.char_buf);
        cjk_run.clear();
        let mut enc = [0u8; 8];

        for (idx, ch) in text.char_indices() {
            if is_cjk_char(ch) {
                if let Some(start) = non_cjk_start.take() {
                    let _ = self.tokenize_field_code(&text[start..idx], field_idx, weight_tenths);
                }
                cjk_run.push(ch);
            } else {
                if !cjk_run.is_empty() {
                    self.emit_cjk_run(&cjk_run, &mut enc, field_idx, weight_tenths);
                    cjk_run.clear();
                }
                if non_cjk_start.is_none() {
                    non_cjk_start = Some(idx);
                }
            }
        }
        if let Some(start) = non_cjk_start {
            let _ = self.tokenize_field_code(&text[start..], field_idx, weight_tenths);
        }
        if !cjk_run.is_empty() {
            self.emit_cjk_run(&cjk_run, &mut enc, field_idx, weight_tenths);
            cjk_run.clear();
        }
        self.char_buf = cjk_run;
        u32::try_from(self.spans.len().saturating_sub(before)).unwrap_or(u32::MAX)
    }

    fn emit_cjk_run(
        &mut self,
        run: &[char],
        enc: &mut [u8; 8],
        field_idx: u16,
        weight_tenths: u16,
    ) {
        if run.len() == 1 {
            let n = run[0].encode_utf8(enc).len();
            self.push_raw_token(&enc[..n], field_idx, weight_tenths);
            return;
        }
        for win in run.windows(2) {
            let n0 = win[0].encode_utf8(enc).len();
            let n1 = win[1].encode_utf8(&mut enc[n0..]).len();
            self.push_raw_token(&enc[..n0 + n1], field_idx, weight_tenths);
        }
        if let Some(&last) = run.last() {
            let n = last.encode_utf8(enc).len();
            self.push_raw_token(&enc[..n], field_idx, weight_tenths);
        }
    }

    fn tokenize_field(
        &mut self,
        tokenizer: FulltextTokenizer,
        text: &str,
        field_idx: u16,
        weight_tenths: u16,
    ) -> u32 {
        match tokenizer {
            FulltextTokenizer::Trigram => {
                self.tokenize_field_trigram(text, field_idx, weight_tenths)
            }
            FulltextTokenizer::UnicodeCjk => {
                self.tokenize_field_cjk(text, field_idx, weight_tenths)
            }
            _ => self.tokenize_field_code(text, field_idx, weight_tenths),
        }
    }

    /// Extracts weighted postings for one positional row and appends them directly into `out`
    /// with zero heap allocations per token or document.
    pub(crate) fn extract_into_flat(
        &mut self,
        fidx: &ResolvedFulltextIndex,
        vals: &[Value],
        pk_val: &Value,
        out: &mut hpql_storage::FlatKvTable,
    ) -> Result<(), HpqlError> {
        self.pk_suffix_buf.clear();
        if !fidx
            .pk_kind
            .encode_suffix_into(pk_val, &mut self.pk_suffix_buf)
        {
            return Ok(());
        }
        self.tok_bytes.clear();
        self.spans.clear();
        let mut total_tokens = 0u32;

        for (field_i, &(col_idx, weight_tenths)) in fidx.cols.iter().enumerate() {
            let Some(Value::Str(text)) = vals.get(col_idx) else {
                continue;
            };
            if text.is_empty() {
                continue;
            }
            let field_num = u16::try_from(field_i).unwrap_or(u16::MAX);
            total_tokens = total_tokens.saturating_add(self.tokenize_field(
                fidx.tokenizer,
                text,
                field_num,
                weight_tenths,
            ));
        }
        if self.spans.is_empty() {
            return Ok(());
        }
        let doc_len = u16::try_from(total_tokens.min(u32::from(u16::MAX))).unwrap_or(u16::MAX);
        let max_tokens = max_tokens_for_tokenizer(fidx.tokenizer);
        let tok_bytes = self.tok_bytes.as_slice();
        self.spans.sort_unstable_by(|a, b| {
            let ta = &tok_bytes[a.0 as usize..a.0 as usize + a.1 as usize];
            let tb = &tok_bytes[b.0 as usize..b.0 as usize + b.1 as usize];
            ta.cmp(tb).then_with(|| a.2.cmp(&b.2))
        });

        let mut emitted = 0usize;
        let mut idx = 0usize;
        let n = self.spans.len();
        while idx < n && emitted < max_tokens {
            let (s0, l0, _, _) = self.spans[idx];
            let tok = &self.tok_bytes[s0 as usize..s0 as usize + l0 as usize];
            let mut wtf: u16 = 0;
            while idx < n {
                let (si, li, field_num, w) = self.spans[idx];
                if &self.tok_bytes[si as usize..si as usize + li as usize] != tok {
                    break;
                }
                let mut field_tf: u16 = 0;
                while idx < n {
                    let (sj, lj, fj, _) = self.spans[idx];
                    if fj != field_num
                        || &self.tok_bytes[sj as usize..sj as usize + lj as usize] != tok
                    {
                        break;
                    }
                    if field_tf < 15 {
                        field_tf += 1;
                    }
                    idx += 1;
                }
                wtf = wtf.saturating_add(w.saturating_mul(field_tf));
            }
            self.key_buf.clear();
            self.key_buf.extend_from_slice(tok);
            self.key_buf.push(0x00);
            self.key_buf.extend_from_slice(&self.pk_suffix_buf);
            let mut val_arr = [0u8; 4];
            val_arr[0..2].copy_from_slice(&wtf.to_le_bytes());
            val_arr[2..4].copy_from_slice(&doc_len.to_le_bytes());
            out.push(&self.key_buf, &val_arr)?;
            emitted += 1;
        }
        Ok(())
    }

    /// Extracts weighted postings for one positional row directly into incremental stage ops
    /// with zero `HashMap`/`String` allocations per token.
    pub(crate) fn extract_into_ops(
        &mut self,
        fidx: &ResolvedFulltextIndex,
        vals: &[Value],
        pk_val: &Value,
        out: &mut Vec<(Vec<u8>, Option<Vec<u8>>)>,
    ) {
        self.pk_suffix_buf.clear();
        if !fidx
            .pk_kind
            .encode_suffix_into(pk_val, &mut self.pk_suffix_buf)
        {
            return;
        }
        self.tok_bytes.clear();
        self.spans.clear();
        let mut total_tokens = 0u32;

        for (field_i, &(col_idx, weight_tenths)) in fidx.cols.iter().enumerate() {
            let Some(Value::Str(text)) = vals.get(col_idx) else {
                continue;
            };
            if text.is_empty() {
                continue;
            }
            let field_num = u16::try_from(field_i).unwrap_or(u16::MAX);
            total_tokens = total_tokens.saturating_add(self.tokenize_field(
                fidx.tokenizer,
                text,
                field_num,
                weight_tenths,
            ));
        }
        if self.spans.is_empty() {
            return;
        }
        let doc_len = u16::try_from(total_tokens.min(u32::from(u16::MAX))).unwrap_or(u16::MAX);
        let max_tokens = max_tokens_for_tokenizer(fidx.tokenizer);
        let tok_bytes = self.tok_bytes.as_slice();
        self.spans.sort_unstable_by(|a, b| {
            let ta = &tok_bytes[a.0 as usize..a.0 as usize + a.1 as usize];
            let tb = &tok_bytes[b.0 as usize..b.0 as usize + b.1 as usize];
            ta.cmp(tb).then_with(|| a.2.cmp(&b.2))
        });

        let mut emitted = 0usize;
        let mut idx = 0usize;
        let n = self.spans.len();
        while idx < n && emitted < max_tokens {
            let (s0, l0, _, _) = self.spans[idx];
            let tok = &self.tok_bytes[s0 as usize..s0 as usize + l0 as usize];
            let mut wtf: u16 = 0;
            while idx < n {
                let (si, li, field_num, w) = self.spans[idx];
                if &self.tok_bytes[si as usize..si as usize + li as usize] != tok {
                    break;
                }
                let mut field_tf: u16 = 0;
                while idx < n {
                    let (sj, lj, fj, _) = self.spans[idx];
                    if fj != field_num
                        || &self.tok_bytes[sj as usize..sj as usize + lj as usize] != tok
                    {
                        break;
                    }
                    if field_tf < 15 {
                        field_tf += 1;
                    }
                    idx += 1;
                }
                wtf = wtf.saturating_add(w.saturating_mul(field_tf));
            }
            let mut key = Vec::with_capacity(tok.len() + 1 + self.pk_suffix_buf.len());
            key.extend_from_slice(tok);
            key.push(0x00);
            key.extend_from_slice(&self.pk_suffix_buf);
            let mut val = Vec::with_capacity(4);
            val.extend_from_slice(&wtf.to_le_bytes());
            val.extend_from_slice(&doc_len.to_le_bytes());
            out.push((key, Some(val)));
            emitted += 1;
        }
    }

    /// Extracts unique token tombstone ops directly from string slices with zero `HashSet`/`String` allocs.
    pub(crate) fn extract_delete_ops_texts(
        &mut self,
        fidx: &ResolvedFulltextIndex,
        texts: &[&str],
        pk_val: &Value,
        out: &mut Vec<(Vec<u8>, Option<Vec<u8>>)>,
    ) {
        self.pk_suffix_buf.clear();
        if !fidx
            .pk_kind
            .encode_suffix_into(pk_val, &mut self.pk_suffix_buf)
        {
            return;
        }
        self.tok_bytes.clear();
        self.spans.clear();
        for &text in texts {
            if !text.is_empty() {
                let _ = self.tokenize_field(fidx.tokenizer, text, 0, 1);
            }
        }
        if self.spans.is_empty() {
            return;
        }
        let max_tokens = max_tokens_for_tokenizer(fidx.tokenizer);
        let tok_bytes = self.tok_bytes.as_slice();
        self.spans.sort_unstable_by(|a, b| {
            let ta = &tok_bytes[a.0 as usize..a.0 as usize + a.1 as usize];
            let tb = &tok_bytes[b.0 as usize..b.0 as usize + b.1 as usize];
            ta.cmp(tb)
        });
        let mut emitted = 0usize;
        let mut idx = 0usize;
        let n = self.spans.len();
        while idx < n && emitted < max_tokens {
            let (s0, l0, _, _) = self.spans[idx];
            let tok = &self.tok_bytes[s0 as usize..s0 as usize + l0 as usize];
            let mut key = Vec::with_capacity(tok.len() + 1 + self.pk_suffix_buf.len());
            key.extend_from_slice(tok);
            key.push(0x00);
            key.extend_from_slice(&self.pk_suffix_buf);
            out.push((key, None));
            emitted += 1;
            idx += 1;
            while idx < n {
                let (si, li, _, _) = self.spans[idx];
                if &self.tok_bytes[si as usize..si as usize + li as usize] != tok {
                    break;
                }
                idx += 1;
            }
        }
    }
}

#[inline]
pub(crate) fn encode_posting_key(token: &str, pk_suffix: &[u8]) -> Vec<u8> {
    let mut key = Vec::with_capacity(token.len() + 1 + pk_suffix.len());
    key.extend_from_slice(token.as_bytes());
    key.push(0x00);
    key.extend_from_slice(pk_suffix);
    key
}

#[inline]
pub(crate) fn encode_posting_val(weighted_tf_tenths: u16, doc_len: u16) -> Vec<u8> {
    let mut val = Vec::with_capacity(4);
    val.extend_from_slice(&weighted_tf_tenths.to_le_bytes());
    val.extend_from_slice(&doc_len.to_le_bytes());
    val
}

pub(crate) fn resolve_fulltext_indexes(
    db: &str,
    tbl: &TableDef,
) -> Result<Vec<ResolvedFulltextIndex>, HpqlError> {
    if tbl.fulltext_indexes.is_empty() {
        return Ok(Vec::new());
    }
    let pk_col = Engine::pk_col(tbl)?;
    let pk_kind = FtsPkKind::from_col_type(&pk_col.col_type).ok_or_else(|| {
        HpqlError::Storage(format!(
            "FULLTEXT INDEX on `{}` requires an i32, i64, uuid, uuid7, or str primary key",
            tbl.name
        ))
    })?;
    let mut out = Vec::with_capacity(tbl.fulltext_indexes.len());
    for fidx in &tbl.fulltext_indexes {
        let mut cols = Vec::with_capacity(fidx.columns.len());
        for (cname, weight) in &fidx.columns {
            let pos = tbl
                .columns
                .iter()
                .position(|c| &c.name == cname)
                .ok_or_else(|| {
                    HpqlError::Storage(format!(
                        "fulltext index `{}` references unknown column `{cname}` on `{}`",
                        fidx.name, tbl.name
                    ))
                })?;
            cols.push((pos, *weight));
        }
        out.push(ResolvedFulltextIndex {
            table: fts_table_name(db, &tbl.name, &fidx.name),
            cols,
            tokenizer: fidx.tokenizer,
            pk_kind,
        });
    }
    Ok(out)
}

pub(crate) fn emit_fts_put_ops_map(
    db: &str,
    tbl: &TableDef,
    pk_val: &Value,
    new_row: &RowMap,
    old_row: Option<&RowMap>,
    ops: &mut Vec<BatchOp>,
) {
    if tbl.fulltext_indexes.is_empty() {
        return;
    }
    let Ok(pk_col) = Engine::pk_col(tbl) else {
        return;
    };
    let Some(pk_kind) = FtsPkKind::from_col_type(&pk_col.col_type) else {
        return;
    };
    let mut pk_suffix = Vec::with_capacity(24);
    if !pk_kind.encode_suffix_into(pk_val, &mut pk_suffix) {
        return;
    }
    for fidx in &tbl.fulltext_indexes {
        let fts_tbl = fts_table_name(db, &tbl.name, &fidx.name);
        let (new_postings, new_len) = extract_doc_postings_map(fidx, new_row);
        if let Some(old) = old_row {
            let (old_postings, _) = extract_doc_postings_map(fidx, old);
            let new_set: HashSet<&str> = new_postings.iter().map(|(t, _)| t.as_str()).collect();
            for (tok, _) in old_postings {
                if !new_set.contains(tok.as_str()) {
                    ops.push(BatchOp::Delete {
                        table: fts_tbl.clone(),
                        key: encode_posting_key(&tok, &pk_suffix),
                    });
                }
            }
        }
        for (tok, wtf) in new_postings {
            ops.push(BatchOp::Put {
                table: fts_tbl.clone(),
                key: encode_posting_key(&tok, &pk_suffix),
                value: encode_posting_val(wtf, new_len),
            });
        }
    }
}

pub(crate) fn emit_fts_delete_ops_map(
    db: &str,
    tbl: &TableDef,
    pk_val: &Value,
    row: &RowMap,
    ops: &mut Vec<BatchOp>,
) {
    if tbl.fulltext_indexes.is_empty() {
        return;
    }
    let Ok(pk_col) = Engine::pk_col(tbl) else {
        return;
    };
    let Some(pk_kind) = FtsPkKind::from_col_type(&pk_col.col_type) else {
        return;
    };
    let mut pk_suffix = Vec::with_capacity(24);
    if !pk_kind.encode_suffix_into(pk_val, &mut pk_suffix) {
        return;
    }
    for fidx in &tbl.fulltext_indexes {
        let fts_tbl = fts_table_name(db, &tbl.name, &fidx.name);
        let (postings, _) = extract_doc_postings_map(fidx, row);
        for (tok, _) in postings {
            ops.push(BatchOp::Delete {
                table: fts_tbl.clone(),
                key: encode_posting_key(&tok, &pk_suffix),
            });
        }
    }
}

/// Parses a user FTS query string into `(lowercased_token, is_prefix)` terms for `Code` mode.
fn parse_query_terms_code(query: &str) -> Vec<(String, bool)> {
    let mut terms = Vec::new();
    let mut seen = HashSet::new();
    for raw in query.split(|c: char| !c.is_alphanumeric() && c != '_' && c != '*') {
        let is_prefix = raw.ends_with('*');
        let cleaned = raw.trim_matches('*').trim_matches('_');
        if cleaned.is_empty() {
            continue;
        }
        if is_prefix {
            let lower = cleaned.to_lowercase();
            if seen.insert((lower.clone(), true)) {
                terms.push((lower, true));
            }
        } else {
            let mut toks = Vec::new();
            tokenize_code(cleaned, &mut toks);
            // Prefer exact identifier term; fall back to sub-tokens if none.
            if let Some(first) = toks.into_iter().next()
                && seen.insert((first.clone(), false))
            {
                terms.push((first, false));
            }
        }
    }
    terms
}

/// Parses a user FTS query string for `Trigram` substring mode.
///
/// Quoted segments (`"hello world"`) preserve internal spaces as trigrams; unquoted text splits
/// on whitespace into independent substring segments. Segments of length 1–2 become prefix scans.
fn parse_query_terms_trigram(query: &str) -> Vec<(String, bool)> {
    let mut segments: Vec<String> = Vec::new();
    let mut cur = String::new();
    let mut in_quotes = false;
    for ch in query.chars() {
        if ch == '"' {
            if in_quotes {
                if !cur.is_empty() {
                    segments.push(std::mem::take(&mut cur));
                }
                in_quotes = false;
            } else {
                if !cur.is_empty() {
                    segments.push(std::mem::take(&mut cur));
                }
                in_quotes = true;
            }
        } else if !in_quotes && ch.is_whitespace() {
            if !cur.is_empty() {
                segments.push(std::mem::take(&mut cur));
            }
        } else {
            cur.push(ch);
        }
    }
    if !cur.is_empty() {
        segments.push(cur);
    }

    let mut terms = Vec::new();
    let mut seen = HashSet::new();
    let mut folded = Vec::new();
    for seg in segments {
        let stripped = seg.trim_end_matches('*');
        fold_text_for_trigram(stripped, &mut folded);
        if folded.is_empty() {
            continue;
        }
        if folded.len() < 3 {
            let s: String = folded.iter().collect();
            if !s.is_empty() && seen.insert((s.clone(), true)) {
                terms.push((s, true));
            }
        } else {
            for win in folded.windows(3) {
                let mut tri = String::with_capacity(12);
                tri.push(win[0]);
                tri.push(win[1]);
                tri.push(win[2]);
                if seen.insert((tri.clone(), false)) {
                    terms.push((tri, false));
                }
            }
        }
    }
    terms
}

/// Parses a user FTS query string for `UnicodeCjk` mode (CJK bigrams + Latin/code terms).
fn parse_query_terms_cjk(query: &str) -> Vec<(String, bool)> {
    let mut terms = Vec::new();
    let mut seen = HashSet::new();
    let mut non_cjk_start: Option<usize> = None;
    let mut cjk_run: Vec<char> = Vec::new();

    let flush_cjk = |run: &mut Vec<char>,
                     terms: &mut Vec<(String, bool)>,
                     seen: &mut HashSet<(String, bool)>| {
        if run.is_empty() {
            return;
        }
        if run.len() == 1 {
            let s = run[0].to_string();
            if seen.insert((s.clone(), true)) {
                terms.push((s, true));
            }
        } else {
            for win in run.windows(2) {
                let mut bg = String::with_capacity(8);
                bg.push(win[0]);
                bg.push(win[1]);
                if seen.insert((bg.clone(), false)) {
                    terms.push((bg, false));
                }
            }
        }
        run.clear();
    };

    let flush_non_cjk =
        |slice: &str, terms: &mut Vec<(String, bool)>, seen: &mut HashSet<(String, bool)>| {
            for term in parse_query_terms_code(slice) {
                if seen.insert(term.clone()) {
                    terms.push(term);
                }
            }
        };

    for (idx, ch) in query.char_indices() {
        if is_cjk_char(ch) {
            if let Some(start) = non_cjk_start.take() {
                flush_non_cjk(&query[start..idx], &mut terms, &mut seen);
            }
            cjk_run.push(ch);
        } else {
            if !cjk_run.is_empty() {
                flush_cjk(&mut cjk_run, &mut terms, &mut seen);
            }
            if non_cjk_start.is_none() {
                non_cjk_start = Some(idx);
            }
        }
    }
    if let Some(start) = non_cjk_start {
        flush_non_cjk(&query[start..], &mut terms, &mut seen);
    }
    flush_cjk(&mut cjk_run, &mut terms, &mut seen);
    terms
}

fn parse_query_terms(tokenizer: FulltextTokenizer, query: &str) -> Vec<(String, bool)> {
    match tokenizer {
        FulltextTokenizer::Trigram => parse_query_terms_trigram(query),
        FulltextTokenizer::UnicodeCjk => parse_query_terms_cjk(query),
        _ => parse_query_terms_code(query),
    }
}

impl Engine {
    /// Executes a fast persistent BM25F full-text search against a `FULLTEXT INDEX`.
    ///
    /// Supports multi-term AND queries and trailing `*` prefix queries (e.g., `"parse* json"`),
    /// scoring directly from compressed posting lists with zero data-table reads.
    pub fn fts_search(
        &self,
        db: &str,
        table: &str,
        index_name: &str,
        query: &str,
        limit: usize,
    ) -> Result<Vec<FtsHit>, HpqlError> {
        self.fts_search_with_options(db, table, index_name, query, FtsSearchOptions::new(limit))
    }

    /// Executes a configurable persistent BM25F full-text search supporting `AND` and
    /// `OR { min_should_match }` query modes, real corpus statistics (`N` and `avgdl`), and
    /// uncapped (or explicitly bounded) posting list scans.
    pub fn fts_search_with_options(
        &self,
        db: &str,
        table: &str,
        index_name: &str,
        query: &str,
        options: FtsSearchOptions,
    ) -> Result<Vec<FtsHit>, HpqlError> {
        if options.limit == 0 {
            return Ok(Vec::new());
        }
        let mut scored = self.score_fts_candidates(db, table, index_name, query, options)?;
        scored.truncate(options.limit);
        Ok(scored)
    }

    /// Executes BM25F full-text search, evaluates an optional `filter_sql` predicate in rank order
    /// via `IndexedRowView`, and returns up to `options.limit` matching `(FtsHit, Row)` pairs
    /// projected to `select_cols` (or all table columns when `select_cols` is empty).
    #[allow(
        clippy::too_many_arguments,
        clippy::too_many_lines,
        clippy::type_complexity
    )]
    pub fn fts_search_rows(
        &self,
        db: &str,
        table: &str,
        index_name: &str,
        query: &str,
        options: FtsSearchOptions,
        filter_sql: Option<&str>,
        params: &Params,
        select_cols: &[&str],
    ) -> Result<(Vec<String>, Vec<(FtsHit, Row)>), HpqlError> {
        let tbl = self.get_table(db, table)?;
        let _pk_col = Self::pk_col(&tbl)?;
        let (out_cols, proj_indices): (Vec<String>, Vec<usize>) = if select_cols.is_empty() {
            (
                tbl.columns.iter().map(|c| c.name.clone()).collect(),
                (0..tbl.columns.len()).collect(),
            )
        } else {
            let mut cols = Vec::with_capacity(select_cols.len());
            let mut idxs = Vec::with_capacity(select_cols.len());
            for &name in select_cols {
                let idx = tbl
                    .columns
                    .iter()
                    .position(|c| c.name == name)
                    .ok_or_else(|| HpqlError::Storage(format!("unknown column `{name}`")))?;
                cols.push(name.to_owned());
                idxs.push(idx);
            }
            (cols, idxs)
        };
        if options.limit == 0 {
            return Ok((out_cols, Vec::new()));
        }

        let filter_expr = filter_sql.map(hpql_lang::parse_expr).transpose()?;
        let mut fast_preds = Vec::new();
        let use_fast_preds = match &filter_expr {
            None => true,
            Some(expr) => {
                super::fast_read::compile_delete_filter(&tbl, expr, params, &mut fast_preds)?
            }
        };

        let candidates = self.score_fts_candidates(db, table, index_name, query, options)?;
        if candidates.is_empty() {
            return Ok((out_cols, Vec::new()));
        }

        let data_table = Self::data_table_name(db, &tbl.name);
        let view = self.storage.as_ref();
        let mut out = Vec::with_capacity(options.limit.min(candidates.len()));

        for hit in candidates {
            if out.len() >= options.limit {
                break;
            }
            let pk_bytes = encode_key_value(&hit.pk);
            let mut matched_row: Option<Row> = None;
            let _ = view.get_with(&data_table, &pk_bytes, &mut |raw| {
                if use_fast_preds {
                    if let Some(iv) = IndexedRowView::parse(raw) {
                        if !fast_preds.is_empty()
                            && !super::fast_read::eval_delete_preds_indexed(&fast_preds, &iv)?
                        {
                            return Ok(());
                        }
                        let values = iv.decode_selected(&proj_indices)?;
                        matched_row = Some(Row { values });
                    } else {
                        let vals = decode_positional_for_table(&tbl, raw)?;
                        if !fast_preds.is_empty()
                            && !super::fast_read::eval_delete_preds_slice(&fast_preds, &vals)?
                        {
                            return Ok(());
                        }
                        let values = proj_indices
                            .iter()
                            .map(|&i| vals.get(i).cloned().unwrap_or(Value::Null))
                            .collect();
                        matched_row = Some(Row { values });
                    }
                } else if let Some(expr) = &filter_expr {
                    let row_map = decode_row_for_table(&tbl, raw)?;
                    if !is_truthy(&eval_expr(expr, Some(&row_map), params)?) {
                        return Ok(());
                    }
                    let values = out_cols
                        .iter()
                        .map(|c| row_map.get(c).cloned().unwrap_or(Value::Null))
                        .collect();
                    matched_row = Some(Row { values });
                }
                Ok(())
            })?;
            if let Some(row) = matched_row {
                out.push((hit, row));
            }
        }
        Ok((out_cols, out))
    }

    #[allow(clippy::too_many_lines)]
    fn score_fts_candidates(
        &self,
        db: &str,
        table: &str,
        index_name: &str,
        query: &str,
        options: FtsSearchOptions,
    ) -> Result<Vec<FtsHit>, HpqlError> {
        let tbl = self.get_table(db, table)?;
        let pk_col = Self::pk_col(&tbl)?;
        let pk_kind = FtsPkKind::from_col_type(&pk_col.col_type).ok_or_else(|| {
            HpqlError::Storage(format!(
                "FULLTEXT INDEX on `{}` requires an i32, i64, uuid, uuid7, or str primary key",
                tbl.name
            ))
        })?;
        let fidx = tbl
            .fulltext_indexes
            .iter()
            .find(|f| f.name == index_name)
            .ok_or_else(|| {
                HpqlError::Storage(format!(
                    "fulltext index `{index_name}` not found on table `{table}`"
                ))
            })?;
        let terms = parse_query_terms(fidx.tokenizer, query);
        if terms.is_empty() {
            return Ok(Vec::new());
        }

        let fts_tbl = fts_table_name(db, table, index_name);
        let data_tbl = Self::data_table_name(db, &tbl.name);
        let view = self.storage.as_ref();

        #[allow(clippy::cast_precision_loss)]
        let corpus_n = (view.row_count(&data_tbl)?.max(1)) as f64;
        let is_and = matches!(options.mode, FtsQueryMode::And);
        let min_should = match options.mode {
            FtsQueryMode::And => terms.len(),
            FtsQueryMode::Or { min_should_match } => min_should_match.clamp(1, terms.len()),
        };

        if pk_kind.is_int() {
            return Self::score_fts_int_pk(
                view, &fts_tbl, &terms, options, pk_kind, corpus_n, is_and, min_should,
            );
        }

        Self::score_fts_bytes_pk(
            view, &fts_tbl, &terms, options, pk_kind, corpus_n, is_and, min_should,
        )
    }

    #[allow(clippy::too_many_arguments, clippy::too_many_lines)]
    fn score_fts_int_pk(
        view: &dyn hpql_storage::StorageEngine,
        fts_tbl: &str,
        terms: &[(String, bool)],
        options: FtsSearchOptions,
        pk_kind: FtsPkKind,
        corpus_n: f64,
        is_and: bool,
        min_should: usize,
    ) -> Result<Vec<FtsHit>, HpqlError> {
        let pk_val_for = |rowid: i64| -> Value {
            if pk_kind == FtsPkKind::I32 {
                i32::try_from(rowid).map_or(Value::I64(rowid), Value::I32)
            } else {
                Value::I64(rowid)
            }
        };

        let mut term_postings: Vec<Vec<(i64, u16, u16)>> = Vec::with_capacity(terms.len());
        let mut dlen_sum: u64 = 0;
        let mut dlen_cnt: u64 = 0;
        for (term, is_prefix) in terms {
            let mut prefix = Vec::with_capacity(term.len() + 1);
            prefix.extend_from_slice(term.as_bytes());
            if !*is_prefix {
                prefix.push(0x00);
            }
            let mut hits: Vec<(i64, u16, u16)> = Vec::new();
            view.walk_prefix_raw(fts_tbl, &prefix, false, &mut |k, v| {
                if let Some(cap) = options.max_postings_per_term
                    && hits.len() >= cap
                {
                    return Ok(false);
                }
                if k.len() >= 9 && v.len() >= 4 {
                    let doc_bytes = &k[k.len() - 8..];
                    if let Some(rowid) = decode_doc_id(doc_bytes) {
                        let wtf = u16::from_le_bytes([v[0], v[1]]);
                        let dlen = u16::from_le_bytes([v[2], v[3]]);
                        hits.push((rowid, wtf, dlen));
                    }
                }
                Ok(true)
            })?;
            if hits.is_empty() {
                if is_and {
                    return Ok(Vec::new());
                }
                continue;
            }
            if *is_prefix {
                hits.sort_unstable_by_key(|&(id, _, _)| id);
                let mut dedup: Vec<(i64, u16, u16)> = Vec::with_capacity(hits.len());
                for (id, wtf, dlen) in hits {
                    if let Some(last) = dedup.last_mut()
                        && last.0 == id
                    {
                        last.1 = last.1.saturating_add(wtf);
                    } else {
                        dedup.push((id, wtf, dlen));
                    }
                }
                for &(_, _, dl) in &dedup {
                    dlen_sum = dlen_sum.saturating_add(u64::from(dl.max(1)));
                    dlen_cnt = dlen_cnt.saturating_add(1);
                }
                term_postings.push(dedup);
            } else {
                for &(_, _, dl) in &hits {
                    dlen_sum = dlen_sum.saturating_add(u64::from(dl.max(1)));
                    dlen_cnt = dlen_cnt.saturating_add(1);
                }
                term_postings.push(hits);
            }
        }

        if term_postings.len() < min_should {
            return Ok(Vec::new());
        }

        term_postings.sort_unstable_by_key(Vec::len);

        #[allow(clippy::cast_precision_loss)]
        let avgdl = if dlen_cnt > 0 {
            (dlen_sum as f64 / dlen_cnt as f64).max(1.0)
        } else {
            BM25_DEFAULT_AVGDL
        };

        let bm25_term = |df: usize, wtf_tenths: u16, dlen: u16| -> f64 {
            #[allow(clippy::cast_precision_loss)]
            let df_f = df as f64;
            let n_eff = corpus_n.max(df_f);
            let idf = ((n_eff - df_f + 0.5).max(0.5) / (df_f + 0.5) + 1.0).ln();
            let tf = f64::from(wtf_tenths) / 10.0;
            let dl = f64::from(dlen.max(1));
            idf * (tf * (BM25_K1 + 1.0)) / (tf + BM25_K1 * (1.0 - BM25_B + BM25_B * (dl / avgdl)))
        };

        let mut scored: Vec<FtsHit> = if term_postings.len() == 1 {
            let list = &term_postings[0];
            let df = list.len();
            list.iter()
                .map(|&(rowid, wtf, dlen)| FtsHit {
                    rowid,
                    pk: pk_val_for(rowid),
                    score: bm25_term(df, wtf, dlen),
                })
                .collect()
        } else if is_and {
            let first = &term_postings[0];
            let mut acc: HashMap<i64, (f64, usize)> = HashMap::with_capacity(first.len());
            let df0 = first.len();
            for &(rowid, wtf, dlen) in first {
                acc.insert(rowid, (bm25_term(df0, wtf, dlen), 1));
            }
            for (term_idx, list) in term_postings.iter().enumerate().skip(1) {
                let df = list.len();
                let need = term_idx;
                for &(rowid, wtf, dlen) in list {
                    if let Some((score, count)) = acc.get_mut(&rowid)
                        && *count == need
                    {
                        *score += bm25_term(df, wtf, dlen);
                        *count += 1;
                    }
                }
            }
            let total_terms = term_postings.len();
            acc.into_iter()
                .filter(|&(_, (_, count))| count == total_terms)
                .map(|(rowid, (score, _))| FtsHit {
                    rowid,
                    pk: pk_val_for(rowid),
                    score,
                })
                .collect()
        } else {
            let est: usize = term_postings.iter().map(Vec::len).max().unwrap_or(0);
            let mut acc: HashMap<i64, (f64, usize)> = HashMap::with_capacity(est);
            for list in &term_postings {
                let df = list.len();
                for &(rowid, wtf, dlen) in list {
                    let s = bm25_term(df, wtf, dlen);
                    acc.entry(rowid)
                        .and_modify(|(score, cnt)| {
                            *score += s;
                            *cnt += 1;
                        })
                        .or_insert((s, 1));
                }
            }
            acc.into_iter()
                .filter(|&(_, (_, count))| count >= min_should)
                .map(|(rowid, (score, _))| FtsHit {
                    rowid,
                    pk: pk_val_for(rowid),
                    score,
                })
                .collect()
        };

        scored.sort_unstable_by(|a, b| {
            b.score
                .partial_cmp(&a.score)
                .unwrap_or(std::cmp::Ordering::Equal)
                .then_with(|| a.rowid.cmp(&b.rowid))
        });
        Ok(scored)
    }

    #[allow(clippy::too_many_arguments, clippy::too_many_lines)]
    fn score_fts_bytes_pk(
        view: &dyn hpql_storage::StorageEngine,
        fts_tbl: &str,
        terms: &[(String, bool)],
        options: FtsSearchOptions,
        pk_kind: FtsPkKind,
        corpus_n: f64,
        is_and: bool,
        min_should: usize,
    ) -> Result<Vec<FtsHit>, HpqlError> {
        let mut term_postings: Vec<Vec<(Vec<u8>, u16, u16)>> = Vec::with_capacity(terms.len());
        let mut dlen_sum: u64 = 0;
        let mut dlen_cnt: u64 = 0;
        for (term, is_prefix) in terms {
            let mut prefix = Vec::with_capacity(term.len() + 1);
            prefix.extend_from_slice(term.as_bytes());
            if !*is_prefix {
                prefix.push(0x00);
            }
            let mut hits: Vec<(Vec<u8>, u16, u16)> = Vec::new();
            view.walk_prefix_raw(fts_tbl, &prefix, false, &mut |k, v| {
                if let Some(cap) = options.max_postings_per_term
                    && hits.len() >= cap
                {
                    return Ok(false);
                }
                if v.len() >= 4 {
                    let suffix = if *is_prefix {
                        k.iter().position(|&b| b == 0x00).map(|nul| &k[nul + 1..])
                    } else if k.len() > prefix.len() {
                        Some(&k[prefix.len()..])
                    } else {
                        None
                    };
                    if let Some(pk_suffix) = suffix
                        && !pk_suffix.is_empty()
                    {
                        let wtf = u16::from_le_bytes([v[0], v[1]]);
                        let dlen = u16::from_le_bytes([v[2], v[3]]);
                        hits.push((pk_suffix.to_vec(), wtf, dlen));
                    }
                }
                Ok(true)
            })?;
            if hits.is_empty() {
                if is_and {
                    return Ok(Vec::new());
                }
                continue;
            }
            if *is_prefix {
                hits.sort_unstable_by(|a, b| a.0.cmp(&b.0));
                let mut dedup: Vec<(Vec<u8>, u16, u16)> = Vec::with_capacity(hits.len());
                for (pk_bytes, wtf, dlen) in hits {
                    if let Some(last) = dedup.last_mut()
                        && last.0 == pk_bytes
                    {
                        last.1 = last.1.saturating_add(wtf);
                    } else {
                        dedup.push((pk_bytes, wtf, dlen));
                    }
                }
                for &(_, _, dl) in &dedup {
                    dlen_sum = dlen_sum.saturating_add(u64::from(dl.max(1)));
                    dlen_cnt = dlen_cnt.saturating_add(1);
                }
                term_postings.push(dedup);
            } else {
                for &(_, _, dl) in &hits {
                    dlen_sum = dlen_sum.saturating_add(u64::from(dl.max(1)));
                    dlen_cnt = dlen_cnt.saturating_add(1);
                }
                term_postings.push(hits);
            }
        }

        if term_postings.len() < min_should {
            return Ok(Vec::new());
        }

        term_postings.sort_unstable_by_key(Vec::len);

        #[allow(clippy::cast_precision_loss)]
        let avgdl = if dlen_cnt > 0 {
            (dlen_sum as f64 / dlen_cnt as f64).max(1.0)
        } else {
            BM25_DEFAULT_AVGDL
        };

        let bm25_term = |df: usize, wtf_tenths: u16, dlen: u16| -> f64 {
            #[allow(clippy::cast_precision_loss)]
            let df_f = df as f64;
            let n_eff = corpus_n.max(df_f);
            let idf = ((n_eff - df_f + 0.5).max(0.5) / (df_f + 0.5) + 1.0).ln();
            let tf = f64::from(wtf_tenths) / 10.0;
            let dl = f64::from(dlen.max(1));
            idf * (tf * (BM25_K1 + 1.0)) / (tf + BM25_K1 * (1.0 - BM25_B + BM25_B * (dl / avgdl)))
        };

        let mut raw_scored: Vec<(Vec<u8>, f64)> = if term_postings.len() == 1 {
            let list = term_postings.pop().unwrap_or_default();
            let df = list.len();
            list.into_iter()
                .map(|(pk_bytes, wtf, dlen)| (pk_bytes, bm25_term(df, wtf, dlen)))
                .collect()
        } else if is_and {
            let mut iter = term_postings.into_iter();
            let first = iter.next().unwrap_or_default();
            let mut acc: HashMap<Vec<u8>, (f64, usize)> = HashMap::with_capacity(first.len());
            let df0 = first.len();
            for (pk_bytes, wtf, dlen) in first {
                acc.insert(pk_bytes, (bm25_term(df0, wtf, dlen), 1));
            }
            let mut total_terms = 1usize;
            for list in iter {
                let df = list.len();
                let need = total_terms;
                for (pk_bytes, wtf, dlen) in list {
                    if let Some((score, count)) = acc.get_mut(&pk_bytes)
                        && *count == need
                    {
                        *score += bm25_term(df, wtf, dlen);
                        *count += 1;
                    }
                }
                total_terms += 1;
            }
            acc.into_iter()
                .filter_map(|(pk_bytes, (score, count))| {
                    (count == total_terms).then_some((pk_bytes, score))
                })
                .collect()
        } else {
            let est: usize = term_postings.iter().map(Vec::len).max().unwrap_or(0);
            let mut acc: HashMap<Vec<u8>, (f64, usize)> = HashMap::with_capacity(est);
            for list in term_postings {
                let df = list.len();
                for (pk_bytes, wtf, dlen) in list {
                    let s = bm25_term(df, wtf, dlen);
                    acc.entry(pk_bytes)
                        .and_modify(|(score, cnt)| {
                            *score += s;
                            *cnt += 1;
                        })
                        .or_insert((s, 1));
                }
            }
            acc.into_iter()
                .filter_map(|(pk_bytes, (score, count))| {
                    (count >= min_should).then_some((pk_bytes, score))
                })
                .collect()
        };

        raw_scored.sort_unstable_by(|a, b| {
            b.1.partial_cmp(&a.1)
                .unwrap_or(std::cmp::Ordering::Equal)
                .then_with(|| a.0.cmp(&b.0))
        });

        let mut scored = Vec::with_capacity(raw_scored.len());
        for (pk_bytes, score) in raw_scored {
            if let Some((rowid, pk)) = pk_kind.decode_suffix(&pk_bytes) {
                scored.push(FtsHit { rowid, pk, score });
            }
        }
        Ok(scored)
    }
}
