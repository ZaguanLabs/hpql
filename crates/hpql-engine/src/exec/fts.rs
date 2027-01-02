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
    decode_row_for_table, encode_key_value_into, eval_expr, is_truthy,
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
    /// When `true` in `AND` mode, streams candidates in posting-key order and stops as soon as
    /// `limit` matching documents are verified (skipping full-corpus BM25F sorting).
    pub early_stop: bool,
}

impl FtsSearchOptions {
    /// Creates default search options (`FtsQueryMode::And`, uncapped postings scan).
    #[must_use]
    pub const fn new(limit: usize) -> Self {
        Self {
            limit,
            mode: FtsQueryMode::And,
            max_postings_per_term: None,
            early_stop: false,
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

    /// Enables or disables sorted-order early-stop once `limit` matching documents are found.
    #[must_use]
    pub const fn early_stop(mut self, enabled: bool) -> Self {
        self.early_stop = enabled;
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
#[derive(Clone)]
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
///
/// Covers Latin-1, Latin Extended-A/B, Latin Extended Additional (including Vietnamese `U+1EA0`–`U+1EF9`),
/// Greek (tonos, dialytika, final sigma `ς` → `σ`, and polytonic Greek Extended `U+1F00`–`U+1FFF`),
/// Cyrillic precomposed diacritics, and NFD combining-mark stripping.
#[allow(clippy::too_many_lines)]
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
            // Latin-1 + Latin Extended-A + Latin Extended-B + Latin Extended Additional (incl. Vietnamese)
            'à' | 'á' | 'â' | 'ã' | 'ä' | 'å' | 'ā' | 'ă' | 'ą' | 'ǎ' | 'ǟ' | 'ǡ' | 'ǻ' | 'ȁ'
            | 'ȃ' | 'ȧ' | 'ḁ' | 'ạ' | 'ả' | 'ấ' | 'ầ' | 'ẩ' | 'ẫ' | 'ậ' | 'ắ' | 'ằ' | 'ẳ' | 'ẵ'
            | 'ặ' => out.push('a'),
            'æ' | 'ǣ' | 'ǽ' => {
                out.push('a');
                out.push('e');
            }
            'ḃ' | 'ḅ' | 'ḇ' => out.push('b'),
            'ç' | 'ć' | 'ĉ' | 'ċ' | 'č' | 'ḉ' => out.push('c'),
            'ð' | 'ď' | 'đ' | 'ḋ' | 'ḍ' | 'ḏ' | 'ḑ' | 'ḓ' => out.push('d'),
            'è' | 'é' | 'ê' | 'ë' | 'ē' | 'ĕ' | 'ė' | 'ę' | 'ě' | 'ȅ' | 'ȇ' | 'ȩ' | 'ḕ' | 'ḗ'
            | 'ḙ' | 'ḛ' | 'ḝ' | 'ẹ' | 'ẻ' | 'ẽ' | 'ế' | 'ề' | 'ể' | 'ễ' | 'ệ' =>
            {
                out.push('e');
            }
            'ḟ' => out.push('f'),
            'ĝ' | 'ğ' | 'ġ' | 'ģ' | 'ǧ' | 'ǵ' | 'ḡ' => out.push('g'),
            'ĥ' | 'ħ' | 'ȟ' | 'ḣ' | 'ḥ' | 'ḧ' | 'ḩ' | 'ḫ' | 'ẖ' => out.push('h'),
            'ì' | 'í' | 'î' | 'ï' | 'ĩ' | 'ī' | 'ĭ' | 'į' | 'ı' | 'ǐ' | 'ȉ' | 'ȋ' | 'ḭ' | 'ḯ'
            | 'ỉ' | 'ị' => out.push('i'),
            'ĵ' | 'ǰ' => out.push('j'),
            'ķ' | 'ǩ' | 'ḱ' | 'ḳ' | 'ḵ' => out.push('k'),
            'ĺ' | 'ļ' | 'ľ' | 'ŀ' | 'ł' | 'ḷ' | 'ḹ' | 'ḻ' | 'ḽ' => out.push('l'),
            'ḿ' | 'ṁ' | 'ṃ' => out.push('m'),
            'ñ' | 'ń' | 'ņ' | 'ň' | 'ǹ' | 'ṅ' | 'ṇ' | 'ṉ' | 'ṋ' => out.push('n'),
            'ò' | 'ó' | 'ô' | 'õ' | 'ö' | 'ø' | 'ō' | 'ŏ' | 'ő' | 'ơ' | 'ǒ' | 'ǫ' | 'ǭ' | 'ǿ'
            | 'ȍ' | 'ȏ' | 'ȫ' | 'ȭ' | 'ȯ' | 'ȱ' | 'ṍ' | 'ṏ' | 'ṑ' | 'ṓ' | 'ọ' | 'ỏ' | 'ố' | 'ồ'
            | 'ổ' | 'ỗ' | 'ộ' | 'ớ' | 'ờ' | 'ở' | 'ỡ' | 'ợ' => out.push('o'),
            'œ' => {
                out.push('o');
                out.push('e');
            }
            'ṕ' | 'ṗ' => out.push('p'),
            'ŕ' | 'ŗ' | 'ř' | 'ȑ' | 'ȓ' | 'ṙ' | 'ṛ' | 'ṝ' | 'ṟ' => out.push('r'),
            'ś' | 'ŝ' | 'ş' | 'š' | 'ș' | 'ſ' | 'ṡ' | 'ṣ' | 'ṥ' | 'ṧ' | 'ṩ' | 'ẛ' =>
            {
                out.push('s');
            }
            'ß' => {
                out.push('s');
                out.push('s');
            }
            'ţ' | 'ť' | 'ŧ' | 'ț' | 'ṫ' | 'ṭ' | 'ṯ' | 'ṱ' | 'ẗ' => out.push('t'),
            'ù' | 'ú' | 'û' | 'ü' | 'ũ' | 'ū' | 'ŭ' | 'ů' | 'ű' | 'ų' | 'ư' | 'ǔ' | 'ǖ' | 'ǘ'
            | 'ǚ' | 'ǜ' | 'ȕ' | 'ȗ' | 'ṳ' | 'ṵ' | 'ṷ' | 'ṹ' | 'ṻ' | 'ụ' | 'ủ' | 'ứ' | 'ừ' | 'ử'
            | 'ữ' | 'ự' => out.push('u'),
            'ṽ' | 'ṿ' => out.push('v'),
            'ŵ' | 'ẁ' | 'ẃ' | 'ẅ' | 'ẇ' | 'ẉ' | 'ẘ' => out.push('w'),
            'ẋ' | 'ẍ' => out.push('x'),
            'ý' | 'ÿ' | 'ŷ' | 'ȳ' | 'ẏ' | 'ẙ' | 'ỳ' | 'ỵ' | 'ỷ' | 'ỹ' => {
                out.push('y');
            }
            'ź' | 'ż' | 'ž' | 'ẑ' | 'ẓ' | 'ẕ' => out.push('z'),
            // Greek tonos, dialytika, final sigma, and polytonic Greek Extended (U+1F00..=U+1FFF)
            'ς' => out.push('σ'),
            'ά' | 'ἀ' | 'ἁ' | 'ἂ' | 'ἃ' | 'ἄ' | 'ἅ' | 'ἆ' | 'ἇ' | 'ὰ' | 'ά' | 'ᾀ' | 'ᾁ' | 'ᾂ'
            | 'ᾃ' | 'ᾄ' | 'ᾅ' | 'ᾆ' | 'ᾇ' | 'ᾰ' | 'ᾱ' | 'ᾲ' | 'ᾳ' | 'ᾴ' | 'ᾶ' | 'ᾷ' =>
            {
                out.push('α');
            }
            'έ' | 'ἐ' | 'ἑ' | 'ἒ' | 'ἓ' | 'ἔ' | 'ἕ' | 'ὲ' | 'έ' => out.push('ε'),
            'ή' | 'ἠ' | 'ἡ' | 'ἢ' | 'ἣ' | 'ἤ' | 'ἥ' | 'ἦ' | 'ἧ' | 'ὴ' | 'ή' | 'ᾐ' | 'ᾑ' | 'ᾒ'
            | 'ᾓ' | 'ᾔ' | 'ᾕ' | 'ᾖ' | 'ᾗ' | 'ῂ' | 'ῃ' | 'ῄ' | 'ῆ' | 'ῇ' => {
                out.push('η');
            }
            'ΐ' | 'ί' | 'ϊ' | 'ἰ' | 'ἱ' | 'ἲ' | 'ἳ' | 'ἴ' | 'ἵ' | 'ἶ' | 'ἷ' | 'ὶ' | 'ί' | 'ι'
            | 'ῐ' | 'ῑ' | 'ῒ' | 'ΐ' | 'ῖ' | 'ῗ' => out.push('ι'),
            'ό' | 'ὀ' | 'ὁ' | 'ὂ' | 'ὃ' | 'ὄ' | 'ὅ' | 'ὸ' | 'ό' => out.push('ο'),
            'ῤ' | 'ῥ' => out.push('ρ'),
            'ΰ' | 'ϋ' | 'ύ' | 'ὐ' | 'ὑ' | 'ὒ' | 'ὓ' | 'ὔ' | 'ὕ' | 'ὖ' | 'ὗ' | 'ὺ' | 'ύ' | 'ῠ'
            | 'ῡ' | 'ῢ' | 'ΰ' | 'ῦ' | 'ῧ' => out.push('υ'),
            'ώ' | 'ὠ' | 'ὡ' | 'ὢ' | 'ὣ' | 'ὤ' | 'ὥ' | 'ὦ' | 'ὧ' | 'ὼ' | 'ώ' | 'ᾠ' | 'ᾡ' | 'ᾢ'
            | 'ᾣ' | 'ᾤ' | 'ᾥ' | 'ᾦ' | 'ᾧ' | 'ῲ' | 'ῳ' | 'ῴ' | 'ῶ' | 'ῷ' => {
                out.push('ω');
            }
            // Cyrillic precomposed diacritics
            'ӑ' | 'ӓ' => out.push('а'),
            'ѓ' => out.push('г'),
            'ѐ' | 'ё' | 'ӗ' => out.push('е'),
            'ӂ' | 'ӝ' => out.push('ж'),
            'ӟ' => out.push('з'),
            'й' | 'ѝ' | 'ӣ' | 'ӥ' => out.push('и'),
            'ќ' => out.push('к'),
            'ӧ' => out.push('о'),
            'ў' | 'ӯ' | 'ӱ' | 'ӳ' => out.push('у'),
            'ӵ' => out.push('ч'),
            'ӹ' => out.push('ы'),
            'ӭ' => out.push('э'),
            'ї' => out.push('і'),
            'ѷ' => out.push('ѵ'),
            'ӛ' => out.push('ә'),
            'ӫ' => out.push('ө'),
            other => out.push(other),
        }
    }
}

/// Folds `text` into normalized characters for trigram extraction: lowercased, Latin diacritics
/// stripped, NUL removed, whitespace runs collapsed to a single space and trimmed.
fn fold_text_for_trigram(text: &str, out: &mut Vec<char>) {
    fold_text_for_trigram_capped(text, out, usize::MAX);
}

fn fold_text_for_trigram_capped(text: &str, out: &mut Vec<char>, max_chars: usize) {
    out.clear();
    let mut prev_ws = true;
    for ch in text.chars() {
        if out.len() >= max_chars {
            break;
        }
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
    if out.len() > max_chars {
        out.truncate(max_chars);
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

const MAX_RAW_SPANS_PER_DOC: usize = 65_536;
const SCRATCH_SHRINK_THRESHOLD: usize = 256 * 1024;
const SCRATCH_SHRINK_TARGET: usize = 16 * 1024;

impl FtsDocScratch {
    fn maybe_shrink(&mut self) {
        if self.tok_bytes.capacity() > SCRATCH_SHRINK_THRESHOLD {
            self.tok_bytes.clear();
            self.tok_bytes.shrink_to(SCRATCH_SHRINK_TARGET);
        }
        if self.spans.capacity() > 16_384 {
            self.spans.clear();
            self.spans.shrink_to(4_096);
        }
        if self.char_buf.capacity() > 65_536 {
            self.char_buf.clear();
            self.char_buf.shrink_to(4_096);
        }
    }

    fn push_raw_token(&mut self, bytes: &[u8], field_idx: u16, weight_tenths: u16) {
        if self.spans.len() >= MAX_RAW_SPANS_PER_DOC {
            return;
        }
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
        if self.spans.len() >= MAX_RAW_SPANS_PER_DOC {
            return;
        }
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
        if self.spans.len() >= MAX_RAW_SPANS_PER_DOC || s.len() > MAX_TOKEN_LEN.saturating_mul(4) {
            return;
        }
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
        if before >= MAX_RAW_SPANS_PER_DOC {
            return 0;
        }
        let budget_chars = (MAX_RAW_SPANS_PER_DOC - before).saturating_add(2);
        // Cap folded buffer length so multi-MiB docs never allocate tens of MiBs of Vec<char>.
        let mut folded = std::mem::take(&mut self.char_buf);
        fold_text_for_trigram_capped(text, &mut folded, budget_chars);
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
                if self.spans.len() >= MAX_RAW_SPANS_PER_DOC {
                    break;
                }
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
        hpql_core::budget::check_interrupt()?;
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
            hpql_core::budget::check_interrupt()?;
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
        self.maybe_shrink();
        Ok(())
    }

    /// Extracts weighted postings for one positional row directly into a compact
    /// [`hpql_storage::FlatChangeBatch`] with zero per-token heap allocations.
    pub(crate) fn extract_into_flat_changes(
        &mut self,
        fidx: &ResolvedFulltextIndex,
        vals: &[Value],
        pk_val: &Value,
        out: &mut hpql_storage::FlatChangeBatch,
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
        hpql_core::budget::check_interrupt()?;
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
            hpql_core::budget::check_interrupt()?;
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
            out.push_put(&self.key_buf, &val_arr)?;
            emitted += 1;
        }
        Ok(())
    }

    /// Extracts unique token tombstones directly into a [`hpql_storage::FlatChangeBatch`].
    pub(crate) fn extract_delete_into_flat_changes(
        &mut self,
        fidx: &ResolvedFulltextIndex,
        texts: &[&str],
        pk_val: &Value,
        out: &mut hpql_storage::FlatChangeBatch,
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
        for &text in texts {
            if !text.is_empty() {
                let _ = self.tokenize_field(fidx.tokenizer, text, 0, 1);
            }
        }
        if self.spans.is_empty() {
            return Ok(());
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
            hpql_core::budget::check_interrupt()?;
            let (s0, l0, _, _) = self.spans[idx];
            let tok = &self.tok_bytes[s0 as usize..s0 as usize + l0 as usize];
            self.key_buf.clear();
            self.key_buf.extend_from_slice(tok);
            self.key_buf.push(0x00);
            self.key_buf.extend_from_slice(&self.pk_suffix_buf);
            out.push_delete(&self.key_buf)?;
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
        Ok(())
    }

    /// Extracts weighted postings for one positional row directly into incremental stage ops
    /// with zero `HashMap`/`String` allocations per token.
    #[allow(dead_code)]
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
        self.maybe_shrink();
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

pub(crate) fn emit_fts_put_ops_for_index(
    db: &str,
    tbl: &TableDef,
    fidx: &FulltextIndexDef,
    pk_val: &Value,
    row: &RowMap,
    ops: &mut Vec<BatchOp>,
) -> Result<(), HpqlError> {
    let pk_col = Engine::pk_col(tbl)?;
    let pk_kind = FtsPkKind::from_col_type(&pk_col.col_type).ok_or_else(|| {
        HpqlError::Storage(format!(
            "FULLTEXT INDEX on `{}` requires an i32, i64, uuid, uuid7, or str primary key",
            tbl.name
        ))
    })?;
    let mut pk_suffix = Vec::with_capacity(24);
    if !pk_kind.encode_suffix_into(pk_val, &mut pk_suffix) {
        return Ok(());
    }
    let fts_tbl = fts_table_name(db, &tbl.name, &fidx.name);
    let (new_postings, new_len) = extract_doc_postings_map(fidx, row);
    for (tok, wtf) in new_postings {
        let key = encode_posting_key(&tok, &pk_suffix);
        let value = encode_posting_val(wtf, new_len);
        hpql_core::budget::charge(96 + fts_tbl.len() + key.len() + value.len(), 1)?;
        ops.push(BatchOp::Put {
            table: fts_tbl.clone(),
            key,
            value,
        });
    }
    Ok(())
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

/// Heuristic commonness score for ordering `AND` terms rarest-first.
/// Lower score = rarer token (non-ASCII, punctuation/underscore, digits, rare consonants).
fn term_commonness(term: &str, is_prefix: bool) -> u32 {
    if is_prefix {
        return u32::MAX;
    }
    let mut score = 0u32;
    for ch in term.chars() {
        let w = match ch {
            'e' | 't' | 'a' | 'o' | 'i' | 'n' | 's' | 'r' | 'h' | 'l' | ' ' => 30,
            'd' | 'c' | 'u' | 'm' | 'f' | 'p' | 'g' | 'w' | 'y' | 'b' => 18,
            'v' | 'k' | 'x' | 'j' | 'q' | 'z' => 6,
            '0'..='9' => 5,
            c if c.is_ascii() => 2, // '_', '/', '-', '.', ':', etc.
            _ => 1,                 // Non-ASCII / CJK / accented
        };
        score += w;
    }
    score
}

/// Parsed FTS query plan: primary intersection terms, optional secondary verification terms
/// (for stride-3 trigram queries), and folded substring segments for exact row verification.
struct ParsedFtsQuery {
    terms: Vec<(String, bool)>,
    verify_terms: Vec<String>,
    trigram_segments: Vec<String>,
}

/// Parses a user FTS query string for `Trigram` substring mode using minimum-cover stride-3
/// selection (`0, 3, 6, ...` plus `L - 3`) for segments of length `>= 6`, ordered rarest-first.
///
/// Quoted segments (`"hello world"`) preserve internal spaces as trigrams; unquoted text splits
/// on whitespace into independent substring segments. Segments of length 1–2 become prefix scans.
#[allow(clippy::too_many_lines)]
fn parse_query_terms_trigram_plan(query: &str, is_and: bool) -> ParsedFtsQuery {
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
    let mut verify_terms = Vec::new();
    let mut trigram_segments = Vec::new();
    let mut seen = HashSet::new();
    let mut seen_verify = HashSet::new();
    let mut folded = Vec::new();

    for seg in segments {
        let stripped = seg.trim_end_matches('*');
        fold_text_for_trigram(stripped, &mut folded);
        if folded.is_empty() {
            continue;
        }
        let seg_str: String = folded.iter().collect();
        if !seg_str.is_empty() {
            trigram_segments.push(seg_str);
        }
        let flen = folded.len();
        if flen < 3 {
            let s: String = folded.iter().collect();
            if !s.is_empty() && seen.insert((s.clone(), true)) {
                terms.push((s, true));
            }
        } else if is_and && flen >= 6 {
            // Minimum-cover non-overlapping stride-3 trigrams plus the final trigram cover every
            // character of the substring with ~3x fewer posting scans.
            let mut chosen = vec![false; flen - 2];
            let mut pos = 0usize;
            while pos + 3 <= flen {
                chosen[pos] = true;
                let mut tri = String::with_capacity(12);
                tri.push(folded[pos]);
                tri.push(folded[pos + 1]);
                tri.push(folded[pos + 2]);
                if seen.insert((tri.clone(), false)) {
                    terms.push((tri, false));
                }
                pos += 3;
            }
            let last = flen - 3;
            if !chosen[last] {
                chosen[last] = true;
                let mut tri = String::with_capacity(12);
                tri.push(folded[last]);
                tri.push(folded[last + 1]);
                tri.push(folded[last + 2]);
                if seen.insert((tri.clone(), false)) {
                    terms.push((tri, false));
                }
            }
            // Remaining overlapping trigrams are cheaply verified via zero-alloc point lookups on
            // the small surviving candidate set (ordered rarest-first so mismatches reject early).
            for (vpos, &was_chosen) in chosen.iter().enumerate() {
                if !was_chosen {
                    let mut tri = String::with_capacity(12);
                    tri.push(folded[vpos]);
                    tri.push(folded[vpos + 1]);
                    tri.push(folded[vpos + 2]);
                    if !seen.contains(&(tri.clone(), false)) && seen_verify.insert(tri.clone()) {
                        verify_terms.push(tri);
                    }
                }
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

    if is_and && terms.len() > 1 {
        terms.sort_unstable_by(|a, b| {
            term_commonness(&a.0, a.1)
                .cmp(&term_commonness(&b.0, b.1))
                .then_with(|| a.0.cmp(&b.0))
        });
    }
    if verify_terms.len() > 1 {
        verify_terms.sort_unstable_by(|a, b| {
            term_commonness(a, false)
                .cmp(&term_commonness(b, false))
                .then_with(|| a.cmp(b))
        });
    }

    ParsedFtsQuery {
        terms,
        verify_terms,
        trigram_segments,
    }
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

fn parse_query_plan(tokenizer: FulltextTokenizer, query: &str, is_and: bool) -> ParsedFtsQuery {
    match tokenizer {
        FulltextTokenizer::Trigram => parse_query_terms_trigram_plan(query, is_and),
        FulltextTokenizer::UnicodeCjk => {
            let mut terms = parse_query_terms_cjk(query);
            if is_and && terms.len() > 1 {
                terms.sort_unstable_by(|a, b| {
                    term_commonness(&a.0, a.1)
                        .cmp(&term_commonness(&b.0, b.1))
                        .then_with(|| a.0.cmp(&b.0))
                });
            }
            ParsedFtsQuery {
                terms,
                verify_terms: Vec::new(),
                trigram_segments: Vec::new(),
            }
        }
        _ => {
            let mut terms = parse_query_terms_code(query);
            if is_and && terms.len() > 1 {
                terms.sort_unstable_by(|a, b| {
                    term_commonness(&a.0, a.1)
                        .cmp(&term_commonness(&b.0, b.1))
                        .then_with(|| a.0.cmp(&b.0))
                });
            }
            ParsedFtsQuery {
                terms,
                verify_terms: Vec::new(),
                trigram_segments: Vec::new(),
            }
        }
    }
}

#[inline]
fn bm25_score(corpus_n: f64, avgdl: f64, df: usize, wtf_tenths: u16, dlen: u16) -> f64 {
    #[allow(clippy::cast_precision_loss)]
    let df_f = df.max(1) as f64;
    let n_eff = corpus_n.max(df_f);
    let idf = ((n_eff - df_f + 0.5).max(0.5) / (df_f + 0.5) + 1.0).ln();
    let tf = f64::from(wtf_tenths) / 10.0;
    let dl = f64::from(dlen.max(1));
    idf * (tf * (BM25_K1 + 1.0)) / (tf + BM25_K1 * (1.0 - BM25_B + BM25_B * (dl / avgdl)))
}

#[derive(Debug, Clone)]
struct NearGroup {
    phrases: Vec<String>,
    max_distance: usize,
}

struct ExtractedNearQuery {
    base_query: String,
    groups: Vec<NearGroup>,
}

/// Extracts `SQLite` FTS5 `NEAR(phrase1 phrase2 ... [, max_distance])` proximity groups from `query`.
///
/// Each `NEAR(...)` group is replaced in `base_query` by its constituent phrases so the inverted
/// index retrieves candidate documents using BM25F postings, and the extracted [`NearGroup`] list
/// is verified against token positions in each surviving document.
fn extract_near_groups(query: &str) -> ExtractedNearQuery {
    if !query.contains("NEAR") {
        return ExtractedNearQuery {
            base_query: String::new(),
            groups: Vec::new(),
        };
    }
    let bytes = query.as_bytes();
    let mut out = String::with_capacity(query.len());
    let mut groups = Vec::new();
    let mut i = 0usize;
    let mut in_quotes = false;

    while i < bytes.len() {
        if bytes[i] == b'"' {
            in_quotes = !in_quotes;
            out.push('"');
            i += 1;
            continue;
        }
        if !in_quotes
            && i + 4 <= bytes.len()
            && &bytes[i..i + 4] == b"NEAR"
            && (i == 0 || !(bytes[i - 1].is_ascii_alphanumeric() || bytes[i - 1] == b'_'))
        {
            let mut j = i + 4;
            while j < bytes.len() && bytes[j].is_ascii_whitespace() {
                j += 1;
            }
            if bytes.get(j) == Some(&b'(') {
                // Find matching `)` outside double quotes.
                let mut k = j + 1;
                let mut inner_quotes = false;
                let mut close_pos = None;
                while k < bytes.len() {
                    if bytes[k] == b'"' {
                        if inner_quotes && bytes.get(k + 1) == Some(&b'"') {
                            k += 2;
                            continue;
                        }
                        inner_quotes = !inner_quotes;
                        k += 1;
                    } else if !inner_quotes && bytes[k] == b')' {
                        close_pos = Some(k);
                        break;
                    } else {
                        k += 1;
                    }
                }
                if let Some(close) = close_pos {
                    let inner = query[j + 1..close].trim();
                    let (phrases_part, max_distance) = split_near_distance(inner);
                    let phrases = parse_near_phrases(phrases_part);
                    if !phrases.is_empty() {
                        if !out.is_empty() && !out.ends_with(' ') {
                            out.push(' ');
                        }
                        for (idx, p) in phrases.iter().enumerate() {
                            if idx > 0 {
                                out.push(' ');
                            }
                            out.push('"');
                            out.push_str(&p.replace('"', "\"\""));
                            out.push('"');
                        }
                        if phrases.len() >= 2 {
                            groups.push(NearGroup {
                                phrases,
                                max_distance,
                            });
                        }
                        i = close + 1;
                        continue;
                    }
                }
            }
        }
        let ch = query[i..].chars().next().unwrap_or(' ');
        out.push(ch);
        i += ch.len_utf8();
    }

    ExtractedNearQuery {
        base_query: out,
        groups,
    }
}

fn split_near_distance(inner: &str) -> (&str, usize) {
    let bytes = inner.as_bytes();
    let mut in_quotes = false;
    let mut last_comma = None;
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'"' {
            if in_quotes && bytes.get(i + 1) == Some(&b'"') {
                i += 2;
                continue;
            }
            in_quotes = !in_quotes;
        } else if !in_quotes && bytes[i] == b',' {
            last_comma = Some(i);
        }
        i += 1;
    }
    if let Some(cpos) = last_comma {
        let dist_str = inner[cpos + 1..].trim();
        if let Ok(dist) = dist_str.parse::<usize>() {
            return (inner[..cpos].trim(), dist);
        }
    }
    (inner, 10)
}

fn parse_near_phrases(s: &str) -> Vec<String> {
    let bytes = s.as_bytes();
    let mut phrases = Vec::new();
    let mut i = 0usize;
    while i < bytes.len() {
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= bytes.len() {
            break;
        }
        if bytes[i] == b'"' {
            i += 1;
            let mut phrase = String::new();
            while i < bytes.len() {
                if bytes[i] == b'"' {
                    if bytes.get(i + 1) == Some(&b'"') {
                        phrase.push('"');
                        i += 2;
                    } else {
                        i += 1;
                        break;
                    }
                } else {
                    let ch = s[i..].chars().next().unwrap_or(' ');
                    phrase.push(ch);
                    i += ch.len_utf8();
                }
            }
            if !phrase.is_empty() {
                phrases.push(phrase);
            }
        } else {
            let start = i;
            while i < bytes.len() && !bytes[i].is_ascii_whitespace() && bytes[i] != b'"' {
                i += 1;
            }
            let tok = &s[start..i];
            if !tok.is_empty() && tok != "+" {
                phrases.push(tok.to_owned());
            }
        }
    }
    phrases
}

fn tokenize_positional_for_near(tokenizer: FulltextTokenizer, text: &str) -> Vec<String> {
    let mut toks = Vec::new();
    let mut cur = String::new();
    let flush = |cur: &mut String, toks: &mut Vec<String>| {
        if !cur.is_empty() {
            toks.push(std::mem::take(cur));
        }
    };
    for ch in text.chars() {
        if tokenizer == FulltextTokenizer::UnicodeCjk && is_cjk_char(ch) {
            flush(&mut cur, &mut toks);
            toks.push(ch.to_string());
        } else if ch.is_alphanumeric() {
            for lc in ch.to_lowercase() {
                cur.push(lc);
            }
        } else {
            flush(&mut cur, &mut toks);
        }
    }
    flush(&mut cur, &mut toks);
    toks
}

fn find_phrase_spans_trigram(field_chars: &[char], phrase: &str) -> Vec<(usize, usize)> {
    let stripped = phrase.trim_end_matches('*');
    let mut p_chars = Vec::new();
    fold_text_for_trigram(stripped, &mut p_chars);
    if p_chars.is_empty() || p_chars.len() > field_chars.len() {
        return Vec::new();
    }
    let tok_len = p_chars.len().saturating_sub(2).max(1);
    let mut spans = Vec::new();
    for i in 0..=(field_chars.len() - p_chars.len()) {
        if field_chars[i..i + p_chars.len()] == p_chars[..] {
            spans.push((i, i + tok_len));
        }
    }
    spans
}

fn find_phrase_spans_tokens(
    tokenizer: FulltextTokenizer,
    doc_toks: &[String],
    phrase: &str,
) -> Vec<(usize, usize)> {
    let is_prefix = phrase.ends_with('*');
    let cleaned = phrase.trim_end_matches('*');
    let p_toks = tokenize_positional_for_near(tokenizer, cleaned);
    if p_toks.is_empty() || p_toks.len() > doc_toks.len() {
        return Vec::new();
    }
    let mut spans = Vec::new();
    let last_idx = p_toks.len() - 1;
    for i in 0..=(doc_toks.len() - p_toks.len()) {
        let mut ok = true;
        for (k, pt) in p_toks.iter().enumerate() {
            let dt = &doc_toks[i + k];
            let matched = if is_prefix && k == last_idx {
                dt.starts_with(pt.as_str())
            } else {
                dt == pt
            };
            if !matched {
                ok = false;
                break;
            }
        }
        if ok {
            spans.push((i, i + p_toks.len()));
        }
    }
    spans
}

/// Returns `true` iff there exists one occurrence `(start_j, end_j)` from each phrase list `j`
/// such that `max_j(start_j) - end_of_earliest_start <= max_distance`.
fn spans_within_distance(occ_lists: &[Vec<(usize, usize)>], max_distance: usize) -> bool {
    let k = occ_lists.len();
    if k <= 1 {
        return occ_lists.first().is_none_or(|v| !v.is_empty());
    }
    let mut total = 0usize;
    for list in occ_lists {
        if list.is_empty() {
            return false;
        }
        total += list.len();
    }
    let mut events: Vec<(usize, usize, usize)> = Vec::with_capacity(total);
    for (p_idx, list) in occ_lists.iter().enumerate() {
        for &(s, e) in list {
            events.push((s, e, p_idx));
        }
    }
    events.sort_unstable();

    let mut latest: Vec<Option<(usize, usize)>> = vec![None; k];
    let mut covered = 0usize;
    for (s_cur, e_cur, p_idx) in events {
        if latest[p_idx].is_none() {
            covered += 1;
        }
        latest[p_idx] = Some((s_cur, e_cur));
        if covered == k {
            // Find the earliest-starting span in the current tightest window ending at `s_cur`
            // (breaking start ties by largest end to minimize intervening tokens).
            let mut min_start = usize::MAX;
            let mut min_start_end = 0usize;
            for entry in latest.iter().flatten() {
                if entry.0 < min_start || (entry.0 == min_start && entry.1 > min_start_end) {
                    min_start = entry.0;
                    min_start_end = entry.1;
                }
            }
            if s_cur.saturating_sub(min_start_end) <= max_distance {
                return true;
            }
        }
    }
    false
}

fn field_matches_near_group(
    tokenizer: FulltextTokenizer,
    field_text: &str,
    group: &NearGroup,
    fold_buf: &mut Vec<char>,
) -> bool {
    if tokenizer == FulltextTokenizer::Trigram {
        fold_text_for_trigram(field_text, fold_buf);
        let occ_lists: Vec<Vec<(usize, usize)>> = group
            .phrases
            .iter()
            .map(|p| find_phrase_spans_trigram(fold_buf, p))
            .collect();
        spans_within_distance(&occ_lists, group.max_distance)
    } else {
        let doc_toks = tokenize_positional_for_near(tokenizer, field_text);
        let occ_lists: Vec<Vec<(usize, usize)>> = group
            .phrases
            .iter()
            .map(|p| find_phrase_spans_tokens(tokenizer, &doc_toks, p))
            .collect();
        spans_within_distance(&occ_lists, group.max_distance)
    }
}

fn row_matches_near_groups(
    tokenizer: FulltextTokenizer,
    texts: &[Option<&str>],
    groups: &[NearGroup],
    fold_buf: &mut Vec<char>,
) -> bool {
    for group in groups {
        let matched = texts.iter().flatten().any(|text| {
            !text.is_empty() && field_matches_near_group(tokenizer, text, group, fold_buf)
        });
        if !matched {
            return false;
        }
    }
    true
}

fn row_matches_trigram_segments(
    texts: &[Option<&str>],
    segments: &[String],
    fold_buf: &mut Vec<char>,
    folded_str: &mut String,
) -> bool {
    if segments.is_empty() {
        return true;
    }
    let mut matched = vec![false; segments.len()];
    let mut remaining = segments.len();
    for text in texts.iter().flatten() {
        if text.is_empty() {
            continue;
        }
        fold_text_for_trigram(text, fold_buf);
        folded_str.clear();
        folded_str.extend(fold_buf.iter());
        for (i, seg) in segments.iter().enumerate() {
            if !matched[i] && folded_str.contains(seg.as_str()) {
                matched[i] = true;
                remaining -= 1;
                if remaining == 0 {
                    return true;
                }
            }
        }
    }
    remaining == 0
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
        if !extract_near_groups(query).groups.is_empty() {
            let (_, rows) = self.fts_search_rows(
                db,
                table,
                index_name,
                query,
                options,
                None,
                &Params::new(),
                &[],
            )?;
            return Ok(rows.into_iter().map(|(hit, _)| hit).collect());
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
        Self::fts_search_rows_in_view(
            self.storage.as_ref(),
            db,
            &tbl,
            index_name,
            query,
            options,
            filter_sql,
            params,
            select_cols,
        )
    }

    /// Executes an FTS5/fulltext search against `session`'s active snapshot/transaction view,
    /// returning all table columns plus the matched [`FtsHit`] scores.
    #[allow(clippy::type_complexity)]
    pub(super) fn fts_search_rows_in_session(
        &self,
        session: &super::Session,
        table: &str,
        options_query: &str,
        options: FtsSearchOptions,
        params: &Params,
    ) -> Result<(Vec<String>, Vec<(FtsHit, Row)>), HpqlError> {
        self.authorize_session_table_privilege(
            session,
            &session.database,
            table,
            super::Privilege::Read,
        )?;
        let tbl = self.session_table(session, &session.database, table)?;
        let fidx = tbl.fulltext_indexes.first().ok_or_else(|| {
            HpqlError::Storage(format!(
                "table `{}` has no FULLTEXT INDEX for fts_match",
                tbl.name
            ))
        })?;
        Self::fts_search_rows_in_view(
            session.view(self),
            &session.database,
            &tbl,
            &fidx.name,
            options_query,
            options,
            None,
            params,
            &[],
        )
    }

    /// Executes BM25F full-text search against `session`'s active snapshot/transaction view
    /// (seeing uncommitted writes, deletes, savepoint rollbacks, and pending DDL), with
    /// optional `filter_sql` and column projection.
    #[allow(clippy::too_many_arguments, clippy::type_complexity)]
    pub fn fts_search_rows_in_session_filtered(
        &self,
        session: &super::Session,
        table: &str,
        index_name: &str,
        query: &str,
        options: FtsSearchOptions,
        filter_sql: Option<&str>,
        params: &Params,
        select_cols: &[&str],
    ) -> Result<(Vec<String>, Vec<(FtsHit, Row)>), HpqlError> {
        self.authorize_session_table_privilege(
            session,
            &session.database,
            table,
            super::Privilege::Read,
        )?;
        let tbl = self.session_table(session, &session.database, table)?;
        Self::fts_search_rows_in_view(
            session.view(self),
            &session.database,
            &tbl,
            index_name,
            query,
            options,
            filter_sql,
            params,
            select_cols,
        )
    }

    #[allow(
        clippy::too_many_arguments,
        clippy::too_many_lines,
        clippy::type_complexity
    )]
    pub(super) fn fts_search_rows_in_view(
        view: &dyn hpql_storage::ReadView,
        db: &str,
        tbl: &TableDef,
        index_name: &str,
        query: &str,
        options: FtsSearchOptions,
        filter_sql: Option<&str>,
        params: &Params,
        select_cols: &[&str],
    ) -> Result<(Vec<String>, Vec<(FtsHit, Row)>), HpqlError> {
        let pk_col = Self::pk_col(tbl)?;
        let pk_idx = tbl
            .columns
            .iter()
            .position(|c| c.name == pk_col.name)
            .ok_or_else(|| HpqlError::Storage(format!("missing primary key on `{}`", tbl.name)))?;
        let fidx = tbl
            .fulltext_indexes
            .iter()
            .find(|f| f.name == index_name)
            .ok_or_else(|| {
                HpqlError::Storage(format!(
                    "fulltext index `{index_name}` not found on table `{}`",
                    tbl.name
                ))
            })?;
        let fts_col_indices: Vec<usize> = fidx
            .columns
            .iter()
            .filter_map(|(name, _)| tbl.columns.iter().position(|c| &c.name == name))
            .collect();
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
                super::fast_read::compile_delete_filter(tbl, expr, params, &mut fast_preds)?
            }
        };

        let is_and = matches!(options.mode, FtsQueryMode::And);
        let near = extract_near_groups(query);
        let effective_query = if near.groups.is_empty() {
            query
        } else {
            near.base_query.as_str()
        };
        let need_near_verify = !near.groups.is_empty();
        let trigram_segments = if is_and && fidx.tokenizer == FulltextTokenizer::Trigram {
            parse_query_terms_trigram_plan(effective_query, true).trigram_segments
        } else {
            Vec::new()
        };
        let need_exact_trigram_verify =
            !trigram_segments.is_empty() && trigram_segments.iter().any(|s| s.chars().count() >= 4);
        let need_row_text_verify = need_exact_trigram_verify || need_near_verify;

        // Fast zero-table-read path when only the PK column is projected and no filter/text-verify is needed.
        if filter_expr.is_none()
            && !need_row_text_verify
            && proj_indices.len() == 1
            && proj_indices[0] == pk_idx
        {
            let mut candidates = Self::score_fts_candidates_in_view(
                view,
                db,
                tbl,
                index_name,
                effective_query,
                options,
                false,
            )?;
            candidates.truncate(options.limit);
            let out = candidates
                .into_iter()
                .map(|hit| {
                    let v = hit.pk.clone();
                    (hit, Row { values: vec![v] })
                })
                .collect();
            return Ok((out_cols, out));
        }

        // Check if a narrow covering secondary index on `(pk_col, ...)` + `INCLUDE (...)` covers
        // every projected column (when no filter and no row-text verification require unindexed cols).
        #[allow(clippy::items_after_statements)]
        #[derive(Clone)]
        enum CovSource {
            Pk,
            KeySlot(usize),
            IncludeSlot(usize),
        }
        #[allow(clippy::items_after_statements)]
        struct CoveringLookup {
            idx_table: String,
            pk_order: hpql_core::SortOrder,
            key_cols: Vec<(hpql_core::ColumnType, hpql_core::SortOrder)>,
            proj_sources: Vec<CovSource>,
        }
        let covering_lookup: Option<CoveringLookup> = if filter_expr.is_none()
            && !need_row_text_verify
            && !tbl.is_composite_pk()
            && !proj_indices.is_empty()
        {
            let mut found: Option<(usize, CoveringLookup)> = None;
            for idx in Self::all_indexes(tbl) {
                if idx.where_sql.is_some() || idx.has_expr_keys() {
                    continue;
                }
                let Some((first_col, first_ord)) = idx.columns.first() else {
                    continue;
                };
                if first_col != &pk_col.name {
                    continue;
                }
                let mut key_cols = Vec::with_capacity(idx.columns.len());
                let mut key_col_indices = Vec::with_capacity(idx.columns.len());
                let mut valid_keys = true;
                for (cname, ord) in &idx.columns {
                    if let Some(ci) = tbl.columns.iter().position(|c| &c.name == cname) {
                        key_cols.push((tbl.columns[ci].col_type.clone(), *ord));
                        key_col_indices.push(ci);
                    } else {
                        valid_keys = false;
                        break;
                    }
                }
                if !valid_keys {
                    continue;
                }
                let inc_col_indices: Vec<usize> = idx
                    .include
                    .iter()
                    .filter_map(|n| tbl.columns.iter().position(|c| &c.name == n))
                    .collect();
                if inc_col_indices.len() != idx.include.len() {
                    continue;
                }
                let mut proj_sources = Vec::with_capacity(proj_indices.len());
                let mut all_covered = true;
                for &ci in &proj_indices {
                    if ci == pk_idx {
                        proj_sources.push(CovSource::Pk);
                    } else if let Some(ks) = key_col_indices.iter().position(|&k| k == ci) {
                        proj_sources.push(CovSource::KeySlot(ks));
                    } else if let Some(inc_s) = inc_col_indices.iter().position(|&k| k == ci) {
                        proj_sources.push(CovSource::IncludeSlot(inc_s));
                    } else {
                        all_covered = false;
                        break;
                    }
                }
                if all_covered {
                    let width = idx.columns.len() + idx.include.len();
                    if found.as_ref().is_none_or(|(bw, _)| width < *bw) {
                        found = Some((
                            width,
                            CoveringLookup {
                                idx_table: Self::idx_table_name(db, &tbl.name, &idx.name),
                                pk_order: *first_ord,
                                key_cols,
                                proj_sources,
                            },
                        ));
                    }
                }
            }
            found.map(|(_, cov)| cov)
        } else {
            None
        };

        // Two-pass early-stop: keep `early_stop` enabled on pass 1 with a small headroom so
        // 4+ char trigram queries and filtered queries avoid scoring thousands of excess postings;
        // only fall back to uncapped scoring in the rare case pass 1 hits its cap before filling `limit`.
        let use_two_pass = options.early_stop
            && options.limit < usize::MAX
            && (filter_expr.is_some() || need_row_text_verify);
        let pass1_limit = if use_two_pass {
            options
                .limit
                .saturating_mul(2)
                .max(options.limit.saturating_add(16))
        } else {
            options.limit
        };

        let mut pass = 0u8;
        loop {
            let cand_opts = if pass == 0 {
                if use_two_pass {
                    FtsSearchOptions {
                        limit: pass1_limit,
                        early_stop: true,
                        ..options
                    }
                } else {
                    options
                }
            } else {
                options.early_stop(false)
            };

            let candidates = Self::score_fts_candidates_in_view(
                view,
                db,
                tbl,
                index_name,
                effective_query,
                cand_opts,
                false,
            )?;
            if candidates.is_empty() {
                return Ok((out_cols, Vec::new()));
            }
            let cand_count = candidates.len();

            if let Some(ref cov) = covering_lookup {
                let mut idx_prefix = Vec::with_capacity(32);
                let mut out = Vec::with_capacity(options.limit.min(cand_count));
                for hit in candidates {
                    hpql_core::budget::check_interrupt()?;
                    if out.len() >= options.limit {
                        break;
                    }
                    idx_prefix.clear();
                    crate::eval::encode_index_component(&hit.pk, cov.pk_order, &mut idx_prefix);
                    let mut matched_row: Option<Row> = None;
                    view.walk_prefix_raw(&cov.idx_table, &idx_prefix, false, &mut |k, v| {
                        let mut key_vals: Vec<Option<Value>> = vec![None; cov.key_cols.len()];
                        let need_key_decode = cov
                            .proj_sources
                            .iter()
                            .any(|s| matches!(s, CovSource::KeySlot(_)));
                        if need_key_decode {
                            let mut rem = k;
                            for (slot, (ct, ord)) in cov.key_cols.iter().enumerate() {
                                if let Some((val, next)) =
                                    crate::eval::decode_index_component(rem, ct, *ord)
                                {
                                    key_vals[slot] = Some(val);
                                    rem = next;
                                } else {
                                    break;
                                }
                            }
                        }
                        let inc_view = if v.first() == Some(&hpql_storage::COVERING_INDEX_MAGIC)
                            && v.len() >= 3
                        {
                            let pk_len = usize::from(u16::from_le_bytes([v[1], v[2]]));
                            v.get(3 + pk_len..).and_then(IndexedRowView::parse)
                        } else {
                            None
                        };
                        let mut values = Vec::with_capacity(cov.proj_sources.len());
                        for src in &cov.proj_sources {
                            match src {
                                CovSource::Pk => values.push(hit.pk.clone()),
                                CovSource::KeySlot(s) => {
                                    values.push(key_vals[*s].clone().unwrap_or(Value::Null));
                                }
                                CovSource::IncludeSlot(s) => {
                                    let val = match inc_view {
                                        Some(iv) => iv.decode_col(*s)?,
                                        None => Value::Null,
                                    };
                                    values.push(val);
                                }
                            }
                        }
                        matched_row = Some(Row { values });
                        Ok(false)
                    })?;
                    if let Some(row) = matched_row {
                        out.push((hit, row));
                    }
                }
                return Ok((out_cols, out));
            }

            let data_table = Self::data_table_name(db, &tbl.name);
            let mut data_cursor = hpql_storage::open_point_cursor(view, &data_table)?;
            let mut pk_buf = Vec::with_capacity(32);
            let mut fold_buf = Vec::new();
            let mut folded_str = String::new();
            let mut out = Vec::with_capacity(options.limit.min(cand_count));

            for hit in candidates {
                hpql_core::budget::check_interrupt()?;
                if out.len() >= options.limit {
                    break;
                }
                pk_buf.clear();
                encode_key_value_into(&hit.pk, &mut pk_buf);
                let mut matched_row: Option<Row> = None;
                let _ = data_cursor.get_with(&pk_buf, &mut |raw| {
                    if use_fast_preds {
                        if let Some(iv) = IndexedRowView::parse(raw) {
                            if !fast_preds.is_empty()
                                && !super::fast_read::eval_delete_preds_indexed(&fast_preds, &iv)?
                            {
                                return Ok(());
                            }
                            if need_row_text_verify {
                                let fts_vals = iv.decode_selected(&fts_col_indices)?;
                                let texts: Vec<Option<&str>> = fts_vals
                                    .iter()
                                    .map(|v| match v {
                                        Value::Str(s) => Some(s.as_str()),
                                        _ => None,
                                    })
                                    .collect();
                                if need_exact_trigram_verify
                                    && !row_matches_trigram_segments(
                                        &texts,
                                        &trigram_segments,
                                        &mut fold_buf,
                                        &mut folded_str,
                                    )
                                {
                                    return Ok(());
                                }
                                if need_near_verify
                                    && !row_matches_near_groups(
                                        fidx.tokenizer,
                                        &texts,
                                        &near.groups,
                                        &mut fold_buf,
                                    )
                                {
                                    return Ok(());
                                }
                            }
                            let values = iv.decode_selected(&proj_indices)?;
                            matched_row = Some(Row { values });
                        } else {
                            let vals = decode_positional_for_table(tbl, raw)?;
                            if !fast_preds.is_empty()
                                && !super::fast_read::eval_delete_preds_slice(&fast_preds, &vals)?
                            {
                                return Ok(());
                            }
                            if need_row_text_verify {
                                let texts: Vec<Option<&str>> = fts_col_indices
                                    .iter()
                                    .map(|&ci| match vals.get(ci) {
                                        Some(Value::Str(s)) => Some(s.as_str()),
                                        _ => None,
                                    })
                                    .collect();
                                if need_exact_trigram_verify
                                    && !row_matches_trigram_segments(
                                        &texts,
                                        &trigram_segments,
                                        &mut fold_buf,
                                        &mut folded_str,
                                    )
                                {
                                    return Ok(());
                                }
                                if need_near_verify
                                    && !row_matches_near_groups(
                                        fidx.tokenizer,
                                        &texts,
                                        &near.groups,
                                        &mut fold_buf,
                                    )
                                {
                                    return Ok(());
                                }
                            }
                            let values = proj_indices
                                .iter()
                                .map(|&i| vals.get(i).cloned().unwrap_or(Value::Null))
                                .collect();
                            matched_row = Some(Row { values });
                        }
                    } else if let Some(expr) = &filter_expr {
                        let row_map = decode_row_for_table(tbl, raw)?;
                        if !is_truthy(&eval_expr(expr, Some(&row_map), params)?) {
                            return Ok(());
                        }
                        if need_row_text_verify {
                            let texts: Vec<Option<&str>> = fidx
                                .columns
                                .iter()
                                .map(|(cname, _)| match row_map.get(cname) {
                                    Some(Value::Str(s)) => Some(s.as_str()),
                                    _ => None,
                                })
                                .collect();
                            if need_exact_trigram_verify
                                && !row_matches_trigram_segments(
                                    &texts,
                                    &trigram_segments,
                                    &mut fold_buf,
                                    &mut folded_str,
                                )
                            {
                                return Ok(());
                            }
                            if need_near_verify
                                && !row_matches_near_groups(
                                    fidx.tokenizer,
                                    &texts,
                                    &near.groups,
                                    &mut fold_buf,
                                )
                            {
                                return Ok(());
                            }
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
            if pass == 0 && use_two_pass && out.len() < options.limit && cand_count >= pass1_limit {
                pass = 1;
                continue;
            }
            return Ok((out_cols, out));
        }
    }

    fn score_fts_candidates(
        &self,
        db: &str,
        table: &str,
        index_name: &str,
        query: &str,
        options: FtsSearchOptions,
    ) -> Result<Vec<FtsHit>, HpqlError> {
        self.score_fts_candidates_inner(db, table, index_name, query, options, false)
    }

    fn score_fts_candidates_inner(
        &self,
        db: &str,
        table: &str,
        index_name: &str,
        query: &str,
        options: FtsSearchOptions,
        skip_verify_terms: bool,
    ) -> Result<Vec<FtsHit>, HpqlError> {
        let tbl = self.get_table(db, table)?;
        Self::score_fts_candidates_in_view(
            self.storage.as_ref(),
            db,
            &tbl,
            index_name,
            query,
            options,
            skip_verify_terms,
        )
    }

    #[allow(clippy::too_many_lines)]
    fn score_fts_candidates_in_view(
        view: &dyn hpql_storage::ReadView,
        db: &str,
        tbl: &TableDef,
        index_name: &str,
        query: &str,
        options: FtsSearchOptions,
        skip_verify_terms: bool,
    ) -> Result<Vec<FtsHit>, HpqlError> {
        let pk_col = Self::pk_col(tbl)?;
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
                    "fulltext index `{index_name}` not found on table `{}`",
                    tbl.name
                ))
            })?;
        let is_and = matches!(options.mode, FtsQueryMode::And);
        let plan = parse_query_plan(fidx.tokenizer, query, is_and);
        if plan.terms.is_empty() {
            return Ok(Vec::new());
        }

        let fts_tbl = fts_table_name(db, &tbl.name, index_name);
        let data_tbl = Self::data_table_name(db, &tbl.name);

        #[allow(clippy::cast_precision_loss)]
        let corpus_n = (view.row_count(&data_tbl)?.max(1)) as f64;
        let min_should = match options.mode {
            FtsQueryMode::And => plan.terms.len(),
            FtsQueryMode::Or { min_should_match } => min_should_match.clamp(1, plan.terms.len()),
        };
        let verify_slice: &[String] = if skip_verify_terms || !is_and {
            &[]
        } else {
            &plan.verify_terms
        };

        if pk_kind.is_int() {
            return Self::score_fts_int_pk(
                view,
                &fts_tbl,
                &plan.terms,
                verify_slice,
                options,
                pk_kind,
                corpus_n,
                is_and,
                min_should,
            );
        }

        Self::score_fts_bytes_pk(
            view,
            &fts_tbl,
            &plan.terms,
            verify_slice,
            options,
            pk_kind,
            corpus_n,
            is_and,
            min_should,
        )
    }

    #[allow(clippy::too_many_arguments, clippy::too_many_lines)]
    fn score_fts_int_pk(
        view: &dyn hpql_storage::ReadView,
        fts_tbl: &str,
        terms: &[(String, bool)],
        verify_terms: &[String],
        options: FtsSearchOptions,
        pk_kind: FtsPkKind,
        corpus_n: f64,
        is_and: bool,
        min_should: usize,
    ) -> Result<Vec<FtsHit>, HpqlError> {
        const POINT_PROBE_THRESHOLD: usize = 256;

        let pk_val_for = |rowid: i64| -> Value {
            if pk_kind == FtsPkKind::I32 {
                i32::try_from(rowid).map_or(Value::I64(rowid), Value::I32)
            } else {
                Value::I64(rowid)
            }
        };

        // Fast streaming early-stop path for `AND` queries when callers want first `limit`
        // matching documents without scanning/sorting full posting lists.
        if is_and
            && options.early_stop
            && options.max_postings_per_term.is_none()
            && !terms[0].1
            && terms[1..].iter().all(|&(_, is_p)| !is_p)
        {
            let mut prefix0 = Vec::with_capacity(terms[0].0.len() + 1);
            prefix0.extend_from_slice(terms[0].0.as_bytes());
            prefix0.push(0x00);

            let check_terms: Vec<&str> = terms[1..]
                .iter()
                .map(|(t, _)| t.as_str())
                .chain(verify_terms.iter().map(String::as_str))
                .collect();
            let mut cursors: Vec<hpql_storage::PointCursor<'_>> =
                Vec::with_capacity(check_terms.len());
            for _ in 0..check_terms.len() {
                cursors.push(hpql_storage::open_point_cursor(view, fts_tbl)?);
            }
            let mut probe_key = Vec::with_capacity(72);
            let mut hits = Vec::with_capacity(options.limit.min(1024));

            view.walk_prefix_raw(fts_tbl, &prefix0, false, &mut |k, v| {
                hpql_core::budget::check_interrupt()?;
                if k.len() < 9 || v.len() < 4 {
                    return Ok(true);
                }
                let doc_bytes = &k[k.len() - 8..];
                let Some(rowid) = decode_doc_id(doc_bytes) else {
                    return Ok(true);
                };
                let wtf0 = u16::from_le_bytes([v[0], v[1]]);
                let dlen = u16::from_le_bytes([v[2], v[3]]);
                let mut score = bm25_score(corpus_n, BM25_DEFAULT_AVGDL, 1, wtf0, dlen);
                let mut all_ok = true;
                for (ci, &tok) in check_terms.iter().enumerate() {
                    probe_key.clear();
                    probe_key.extend_from_slice(tok.as_bytes());
                    probe_key.push(0x00);
                    probe_key.extend_from_slice(doc_bytes);
                    let mut wtf_i = 0u16;
                    let found = cursors[ci].get_with(&probe_key, &mut |pv| {
                        if pv.len() >= 2 {
                            wtf_i = u16::from_le_bytes([pv[0], pv[1]]);
                        }
                        Ok(())
                    })?;
                    if !found {
                        all_ok = false;
                        break;
                    }
                    if ci + 1 < terms.len() {
                        score += bm25_score(corpus_n, BM25_DEFAULT_AVGDL, 1, wtf_i, dlen);
                    }
                }
                if all_ok {
                    hits.push(FtsHit {
                        rowid,
                        pk: pk_val_for(rowid),
                        score,
                    });
                    if hits.len() >= options.limit {
                        return Ok(false);
                    }
                }
                Ok(true)
            })?;
            return Ok(hits);
        }

        // Streaming zero-intermediate-Vec AND intersection.
        if is_and {
            struct IntCand {
                rowid: i64,
                dlen: u16,
                score: f64,
                term_wtf: u16,
            }

            let (first_term, first_is_prefix) = &terms[0];
            let mut prefix0 = Vec::with_capacity(first_term.len() + 1);
            prefix0.extend_from_slice(first_term.as_bytes());
            if !*first_is_prefix {
                prefix0.push(0x00);
            }
            let mut cands: Vec<IntCand> = Vec::new();
            let mut dlen_sum: u64 = 0;
            view.walk_prefix_raw(fts_tbl, &prefix0, false, &mut |k, v| {
                if let Some(cap) = options.max_postings_per_term
                    && cands.len() >= cap
                {
                    return Ok(false);
                }
                if k.len() >= 9 && v.len() >= 4 {
                    let doc_bytes = &k[k.len() - 8..];
                    if let Some(rowid) = decode_doc_id(doc_bytes) {
                        let wtf = u16::from_le_bytes([v[0], v[1]]);
                        let dlen = u16::from_le_bytes([v[2], v[3]]);
                        cands.push(IntCand {
                            rowid,
                            dlen,
                            score: 0.0,
                            term_wtf: wtf,
                        });
                    }
                }
                Ok(true)
            })?;
            if cands.is_empty() {
                return Ok(Vec::new());
            }
            if *first_is_prefix {
                cands.sort_unstable_by_key(|c| c.rowid);
                let mut write = 0usize;
                for read in 0..cands.len() {
                    if write > 0 && cands[write - 1].rowid == cands[read].rowid {
                        cands[write - 1].term_wtf = cands[write - 1]
                            .term_wtf
                            .saturating_add(cands[read].term_wtf);
                    } else {
                        cands.swap(write, read);
                        write += 1;
                    }
                }
                cands.truncate(write);
            }
            for c in &cands {
                dlen_sum = dlen_sum.saturating_add(u64::from(c.dlen.max(1)));
            }
            #[allow(clippy::cast_precision_loss)]
            let avgdl = (dlen_sum as f64 / cands.len().max(1) as f64).max(1.0);
            let df0 = cands.len();
            for c in &mut cands {
                c.score = bm25_score(corpus_n, avgdl, df0, c.term_wtf, c.dlen);
                c.term_wtf = 0;
            }

            let mut probe_key = Vec::with_capacity(72);
            let mut cursor_opt: Option<hpql_storage::PointCursor<'_>> = None;

            for (term, is_prefix, score_term) in terms
                .iter()
                .skip(1)
                .map(|(t, p)| (t.as_str(), *p, true))
                .chain(verify_terms.iter().map(|t| (t.as_str(), false, false)))
            {
                if !is_prefix
                    && options.max_postings_per_term.is_none()
                    && cands.len() <= POINT_PROBE_THRESHOLD
                {
                    let cursor = match cursor_opt.as_mut() {
                        Some(c) => c,
                        None => cursor_opt.insert(hpql_storage::open_point_cursor(view, fts_tbl)?),
                    };
                    let mut matched = 0usize;
                    for c in &mut cands {
                        hpql_core::budget::check_interrupt()?;
                        probe_key.clear();
                        probe_key.extend_from_slice(term.as_bytes());
                        probe_key.push(0x00);
                        probe_key.extend_from_slice(&encode_doc_id(c.rowid));
                        let mut wtf_i = 0u16;
                        let found = cursor.get_with(&probe_key, &mut |pv| {
                            if pv.len() >= 2 {
                                wtf_i = u16::from_le_bytes([pv[0], pv[1]]);
                            }
                            Ok(())
                        })?;
                        if found {
                            c.term_wtf = wtf_i.max(1);
                            matched += 1;
                        }
                    }
                    if matched == 0 {
                        return Ok(Vec::new());
                    }
                    let df = matched;
                    cands.retain_mut(|c| {
                        if c.term_wtf == 0 {
                            return false;
                        }
                        if score_term {
                            c.score += bm25_score(corpus_n, avgdl, df, c.term_wtf, c.dlen);
                        }
                        c.term_wtf = 0;
                        true
                    });
                } else {
                    let mut prefix = Vec::with_capacity(term.len() + 1);
                    prefix.extend_from_slice(term.as_bytes());
                    if !is_prefix {
                        prefix.push(0x00);
                    }
                    let mut df = 0usize;
                    let mut pos = 0usize;
                    let mut scanned = 0usize;
                    let cap_opt = options.max_postings_per_term;
                    view.walk_prefix_raw(fts_tbl, &prefix, false, &mut |k, v| {
                        if let Some(cap) = cap_opt
                            && scanned >= cap
                        {
                            return Ok(false);
                        }
                        scanned += 1;
                        if k.len() >= 9 && v.len() >= 4 {
                            let doc_bytes = &k[k.len() - 8..];
                            if let Some(rowid) = decode_doc_id(doc_bytes) {
                                df += 1;
                                let wtf = u16::from_le_bytes([v[0], v[1]]);
                                if is_prefix {
                                    if let Ok(idx) = cands.binary_search_by_key(&rowid, |c| c.rowid)
                                    {
                                        cands[idx].term_wtf =
                                            cands[idx].term_wtf.saturating_add(wtf.max(1));
                                    }
                                } else {
                                    while pos < cands.len() && cands[pos].rowid < rowid {
                                        pos += 1;
                                    }
                                    if pos >= cands.len() {
                                        if cap_opt.is_none() {
                                            return Ok(false);
                                        }
                                        return Ok(true);
                                    }
                                    if cands[pos].rowid == rowid {
                                        cands[pos].term_wtf = wtf.max(1);
                                        pos += 1;
                                    }
                                }
                            }
                        }
                        Ok(true)
                    })?;
                    let df_eff = df.max(1);
                    cands.retain_mut(|c| {
                        if c.term_wtf == 0 {
                            return false;
                        }
                        if score_term {
                            c.score += bm25_score(corpus_n, avgdl, df_eff, c.term_wtf, c.dlen);
                        }
                        c.term_wtf = 0;
                        true
                    });
                    if cands.is_empty() {
                        return Ok(Vec::new());
                    }
                }
            }

            let mut scored: Vec<FtsHit> = cands
                .into_iter()
                .map(|c| FtsHit {
                    rowid: c.rowid,
                    pk: pk_val_for(c.rowid),
                    score: c.score,
                })
                .collect();
            scored.sort_unstable_by(|a, b| {
                b.score
                    .partial_cmp(&a.score)
                    .unwrap_or(std::cmp::Ordering::Equal)
                    .then_with(|| a.rowid.cmp(&b.rowid))
            });
            return Ok(scored);
        }

        // OR mode (multi-term union with `min_should_match`).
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
        #[allow(clippy::cast_precision_loss)]
        let avgdl = if dlen_cnt > 0 {
            (dlen_sum as f64 / dlen_cnt as f64).max(1.0)
        } else {
            BM25_DEFAULT_AVGDL
        };
        let est: usize = term_postings.iter().map(Vec::len).max().unwrap_or(0);
        let mut acc: HashMap<i64, (f64, usize)> = HashMap::with_capacity(est);
        for list in &term_postings {
            let df = list.len();
            for &(rowid, wtf, dlen) in list {
                hpql_core::budget::check_interrupt()?;
                let s = bm25_score(corpus_n, avgdl, df, wtf, dlen);
                acc.entry(rowid)
                    .and_modify(|(score, cnt)| {
                        *score += s;
                        *cnt += 1;
                    })
                    .or_insert((s, 1));
            }
        }
        let mut scored: Vec<FtsHit> = acc
            .into_iter()
            .filter(|&(_, (_, count))| count >= min_should)
            .map(|(rowid, (score, _))| FtsHit {
                rowid,
                pk: pk_val_for(rowid),
                score,
            })
            .collect();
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
        view: &dyn hpql_storage::ReadView,
        fts_tbl: &str,
        terms: &[(String, bool)],
        verify_terms: &[String],
        options: FtsSearchOptions,
        pk_kind: FtsPkKind,
        corpus_n: f64,
        is_and: bool,
        min_should: usize,
    ) -> Result<Vec<FtsHit>, HpqlError> {
        const POINT_PROBE_THRESHOLD: usize = 256;

        // Fast streaming early-stop path for `AND` queries: zero intermediate `Vec<u8>`
        // allocations, probing remaining terms via per-term `PointCursor`s until `limit` hits.
        if is_and
            && options.early_stop
            && options.max_postings_per_term.is_none()
            && !terms[0].1
            && terms[1..].iter().all(|&(_, is_p)| !is_p)
        {
            let mut prefix0 = Vec::with_capacity(terms[0].0.len() + 1);
            prefix0.extend_from_slice(terms[0].0.as_bytes());
            prefix0.push(0x00);

            let check_terms: Vec<&str> = terms[1..]
                .iter()
                .map(|(t, _)| t.as_str())
                .chain(verify_terms.iter().map(String::as_str))
                .collect();
            let mut cursors: Vec<hpql_storage::PointCursor<'_>> =
                Vec::with_capacity(check_terms.len());
            for _ in 0..check_terms.len() {
                cursors.push(hpql_storage::open_point_cursor(view, fts_tbl)?);
            }
            let mut probe_key = Vec::with_capacity(96);
            let mut hits = Vec::with_capacity(options.limit.min(1024));

            view.walk_prefix_raw(fts_tbl, &prefix0, false, &mut |k, v| {
                hpql_core::budget::check_interrupt()?;
                if v.len() < 4 || k.len() <= prefix0.len() {
                    return Ok(true);
                }
                let pk_suffix = &k[prefix0.len()..];
                let wtf0 = u16::from_le_bytes([v[0], v[1]]);
                let dlen = u16::from_le_bytes([v[2], v[3]]);
                let mut score = bm25_score(corpus_n, BM25_DEFAULT_AVGDL, 1, wtf0, dlen);
                let mut all_ok = true;
                for (ci, &tok) in check_terms.iter().enumerate() {
                    probe_key.clear();
                    probe_key.extend_from_slice(tok.as_bytes());
                    probe_key.push(0x00);
                    probe_key.extend_from_slice(pk_suffix);
                    let mut wtf_i = 0u16;
                    let found = cursors[ci].get_with(&probe_key, &mut |pv| {
                        if pv.len() >= 2 {
                            wtf_i = u16::from_le_bytes([pv[0], pv[1]]);
                        }
                        Ok(())
                    })?;
                    if !found {
                        all_ok = false;
                        break;
                    }
                    if ci + 1 < terms.len() {
                        score += bm25_score(corpus_n, BM25_DEFAULT_AVGDL, 1, wtf_i, dlen);
                    }
                }
                if all_ok && let Some((rowid, pk)) = pk_kind.decode_suffix(pk_suffix) {
                    hits.push(FtsHit { rowid, pk, score });
                    if hits.len() >= options.limit {
                        return Ok(false);
                    }
                }
                Ok(true)
            })?;
            return Ok(hits);
        }

        // Zero-per-posting-allocation streaming AND intersection using a flat PK byte arena
        // for term 0 and zero-allocation point-probe / two-pointer sorted merge for terms 1..N.
        if is_and {
            struct BytesCand {
                off: u32,
                len: u16,
                dlen: u16,
                score: f64,
                term_wtf: u16,
            }

            let (first_term, first_is_prefix) = &terms[0];
            let mut prefix0 = Vec::with_capacity(first_term.len() + 1);
            prefix0.extend_from_slice(first_term.as_bytes());
            if !*first_is_prefix {
                prefix0.push(0x00);
            }
            let mut pk_arena: Vec<u8> = Vec::new();
            let mut cands: Vec<BytesCand> = Vec::new();
            let mut dlen_sum: u64 = 0;

            view.walk_prefix_raw(fts_tbl, &prefix0, false, &mut |k, v| {
                if let Some(cap) = options.max_postings_per_term
                    && cands.len() >= cap
                {
                    return Ok(false);
                }
                if v.len() >= 4 {
                    let suffix = if *first_is_prefix {
                        k.iter().position(|&b| b == 0x00).map(|nul| &k[nul + 1..])
                    } else if k.len() > prefix0.len() {
                        Some(&k[prefix0.len()..])
                    } else {
                        None
                    };
                    if let Some(pk_suffix) = suffix
                        && !pk_suffix.is_empty()
                        && let (Ok(off), Ok(len)) = (
                            u32::try_from(pk_arena.len()),
                            u16::try_from(pk_suffix.len()),
                        )
                    {
                        pk_arena.extend_from_slice(pk_suffix);
                        let wtf = u16::from_le_bytes([v[0], v[1]]);
                        let dlen = u16::from_le_bytes([v[2], v[3]]);
                        cands.push(BytesCand {
                            off,
                            len,
                            dlen,
                            score: 0.0,
                            term_wtf: wtf,
                        });
                    }
                }
                Ok(true)
            })?;
            if cands.is_empty() {
                return Ok(Vec::new());
            }
            if *first_is_prefix {
                let arena = pk_arena.as_slice();
                cands.sort_unstable_by(|a, b| {
                    let pa = &arena[a.off as usize..a.off as usize + a.len as usize];
                    let pb = &arena[b.off as usize..b.off as usize + b.len as usize];
                    pa.cmp(pb)
                });
                let mut write = 0usize;
                for read in 0..cands.len() {
                    if write > 0 {
                        let prev = &cands[write - 1];
                        let cur = &cands[read];
                        let pa =
                            &pk_arena[prev.off as usize..prev.off as usize + prev.len as usize];
                        let pb = &pk_arena[cur.off as usize..cur.off as usize + cur.len as usize];
                        if pa == pb {
                            cands[write - 1].term_wtf =
                                cands[write - 1].term_wtf.saturating_add(cur.term_wtf);
                            continue;
                        }
                    }
                    cands.swap(write, read);
                    write += 1;
                }
                cands.truncate(write);
            }
            for c in &cands {
                dlen_sum = dlen_sum.saturating_add(u64::from(c.dlen.max(1)));
            }
            #[allow(clippy::cast_precision_loss)]
            let avgdl = (dlen_sum as f64 / cands.len().max(1) as f64).max(1.0);
            let df0 = cands.len();
            for c in &mut cands {
                c.score = bm25_score(corpus_n, avgdl, df0, c.term_wtf, c.dlen);
                c.term_wtf = 0;
            }

            let mut probe_key = Vec::with_capacity(96);
            let mut cursor_opt: Option<hpql_storage::PointCursor<'_>> = None;

            for (step_idx, (term, is_prefix)) in terms
                .iter()
                .skip(1)
                .map(|(t, p)| (t.as_str(), *p))
                .chain(verify_terms.iter().map(|t| (t.as_str(), false)))
                .enumerate()
            {
                let score_term = step_idx + 1 < terms.len();
                if !is_prefix
                    && options.max_postings_per_term.is_none()
                    && cands.len() <= POINT_PROBE_THRESHOLD
                {
                    let cursor = match cursor_opt.as_mut() {
                        Some(c) => c,
                        None => cursor_opt.insert(hpql_storage::open_point_cursor(view, fts_tbl)?),
                    };
                    let mut matched = 0usize;
                    for c in &mut cands {
                        hpql_core::budget::check_interrupt()?;
                        let pk_slice = &pk_arena[c.off as usize..c.off as usize + c.len as usize];
                        probe_key.clear();
                        probe_key.extend_from_slice(term.as_bytes());
                        probe_key.push(0x00);
                        probe_key.extend_from_slice(pk_slice);
                        let mut wtf_i = 0u16;
                        let found = cursor.get_with(&probe_key, &mut |pv| {
                            if pv.len() >= 2 {
                                wtf_i = u16::from_le_bytes([pv[0], pv[1]]);
                            }
                            Ok(())
                        })?;
                        if found {
                            c.term_wtf = wtf_i.max(1);
                            matched += 1;
                        }
                    }
                    if matched == 0 {
                        return Ok(Vec::new());
                    }
                    let df = matched;
                    cands.retain_mut(|c| {
                        if c.term_wtf == 0 {
                            return false;
                        }
                        if score_term {
                            c.score += bm25_score(corpus_n, avgdl, df, c.term_wtf, c.dlen);
                        }
                        c.term_wtf = 0;
                        true
                    });
                } else {
                    let mut prefix = Vec::with_capacity(term.len() + 1);
                    prefix.extend_from_slice(term.as_bytes());
                    if !is_prefix {
                        prefix.push(0x00);
                    }
                    let arena = pk_arena.as_slice();
                    let mut df = 0usize;
                    let mut pos = 0usize;
                    let mut scanned = 0usize;
                    let cap_opt = options.max_postings_per_term;
                    view.walk_prefix_raw(fts_tbl, &prefix, false, &mut |k, v| {
                        if let Some(cap) = cap_opt
                            && scanned >= cap
                        {
                            return Ok(false);
                        }
                        scanned += 1;
                        if v.len() >= 4 {
                            let suffix = if is_prefix {
                                k.iter().position(|&b| b == 0x00).map(|nul| &k[nul + 1..])
                            } else if k.len() > prefix.len() {
                                Some(&k[prefix.len()..])
                            } else {
                                None
                            };
                            if let Some(pk_suffix) = suffix
                                && !pk_suffix.is_empty()
                            {
                                df += 1;
                                let wtf = u16::from_le_bytes([v[0], v[1]]);
                                if is_prefix {
                                    if let Ok(idx) = cands.binary_search_by(|c| {
                                        let slice =
                                            &arena[c.off as usize..c.off as usize + c.len as usize];
                                        slice.cmp(pk_suffix)
                                    }) {
                                        cands[idx].term_wtf =
                                            cands[idx].term_wtf.saturating_add(wtf.max(1));
                                    }
                                } else {
                                    while pos < cands.len() {
                                        let c = &cands[pos];
                                        let slice =
                                            &arena[c.off as usize..c.off as usize + c.len as usize];
                                        match slice.cmp(pk_suffix) {
                                            std::cmp::Ordering::Less => pos += 1,
                                            std::cmp::Ordering::Equal => {
                                                cands[pos].term_wtf = wtf.max(1);
                                                pos += 1;
                                                break;
                                            }
                                            std::cmp::Ordering::Greater => break,
                                        }
                                    }
                                    if pos >= cands.len() && cap_opt.is_none() {
                                        return Ok(false);
                                    }
                                }
                            }
                        }
                        Ok(true)
                    })?;
                    let df_eff = df.max(1);
                    cands.retain_mut(|c| {
                        if c.term_wtf == 0 {
                            return false;
                        }
                        if score_term {
                            c.score += bm25_score(corpus_n, avgdl, df_eff, c.term_wtf, c.dlen);
                        }
                        c.term_wtf = 0;
                        true
                    });
                    if cands.is_empty() {
                        return Ok(Vec::new());
                    }
                }
            }

            let arena = pk_arena.as_slice();
            cands.sort_unstable_by(|a, b| {
                b.score
                    .partial_cmp(&a.score)
                    .unwrap_or(std::cmp::Ordering::Equal)
                    .then_with(|| {
                        let pa = &arena[a.off as usize..a.off as usize + a.len as usize];
                        let pb = &arena[b.off as usize..b.off as usize + b.len as usize];
                        pa.cmp(pb)
                    })
            });

            let mut scored = Vec::with_capacity(cands.len());
            for c in cands {
                let pk_slice = &pk_arena[c.off as usize..c.off as usize + c.len as usize];
                if let Some((rowid, pk)) = pk_kind.decode_suffix(pk_slice) {
                    scored.push(FtsHit {
                        rowid,
                        pk,
                        score: c.score,
                    });
                }
            }
            return Ok(scored);
        }

        // OR mode (multi-term union with `min_should_match`).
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

        #[allow(clippy::cast_precision_loss)]
        let avgdl = if dlen_cnt > 0 {
            (dlen_sum as f64 / dlen_cnt as f64).max(1.0)
        } else {
            BM25_DEFAULT_AVGDL
        };

        let est: usize = term_postings.iter().map(Vec::len).max().unwrap_or(0);
        let mut acc: HashMap<Vec<u8>, (f64, usize)> = HashMap::with_capacity(est);
        for list in term_postings {
            let df = list.len();
            for (pk_bytes, wtf, dlen) in list {
                hpql_core::budget::check_interrupt()?;
                let s = bm25_score(corpus_n, avgdl, df, wtf, dlen);
                acc.entry(pk_bytes)
                    .and_modify(|(score, cnt)| {
                        *score += s;
                        *cnt += 1;
                    })
                    .or_insert((s, 1));
            }
        }
        let mut raw_scored: Vec<(Vec<u8>, f64)> = acc
            .into_iter()
            .filter_map(|(pk_bytes, (score, count))| {
                (count >= min_should).then_some((pk_bytes, score))
            })
            .collect();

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
