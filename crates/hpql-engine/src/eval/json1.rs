//! `SQLite` JSON1-compatible scalar functions and `json_each` table-valued function.

use std::cell::RefCell;

use hpql_core::budget::charge;
use hpql_core::{HpqlError, Row, Value};
use serde_json::{Map, Number, Value as JsonValue};

/// Pre-parsed JSON path segments for zero-reparse expression-index evaluation.
#[derive(Debug, Clone)]
pub(crate) struct CompiledJsonPath(Vec<PathSeg>);

/// Compiles a JSON path string (`$.a.b[0]`) once at index-resolution time.
pub(crate) fn compile_json_path(path: &str) -> Result<CompiledJsonPath, HpqlError> {
    parse_path(path).map(CompiledJsonPath)
}

/// Evaluates a pre-compiled JSON path directly against a parsed [`JsonValue`].
pub(crate) fn extract_from_parsed(
    doc: &JsonValue,
    path: &CompiledJsonPath,
) -> Result<Value, HpqlError> {
    match lookup_path(doc, &path.0) {
        Some(found) => json_to_hpql_value(found),
        None => Ok(Value::Null),
    }
}

/// Per-row parsed JSON cache shared across multiple `json_extract` expression indexes
/// evaluated on the same positional row (eliminating repeated `serde_json::from_str`
/// parses and `String` clones of large JSON blobs).
#[derive(Default)]
pub(crate) struct RowJsonCache {
    entries: Vec<(usize, Option<JsonValue>)>,
}

impl RowJsonCache {
    #[inline]
    pub(crate) fn clear(&mut self) {
        self.entries.clear();
    }

    pub(crate) fn get_or_parse(
        &mut self,
        col_idx: usize,
        val: &Value,
    ) -> Result<Option<&JsonValue>, HpqlError> {
        if let Some(pos) = self.entries.iter().position(|(c, _)| *c == col_idx) {
            return Ok(self.entries[pos].1.as_ref());
        }
        let parsed = parse_json_input_uncached(val)?;
        self.entries.push((col_idx, parsed));
        Ok(self.entries.last().and_then(|(_, v)| v.as_ref()))
    }
}

thread_local! {
    static SCOPED_JSON_CACHE: RefCell<Option<Vec<(u64, String, JsonValue)>>> =
        const { RefCell::new(None) };
}

/// RAII guard enabling a short-lived thread-local parsed JSON cache for the duration of
/// evaluating multiple partial/expression index predicates on a single row.
pub(crate) struct ScopedJsonCacheGuard {
    prev: Option<Vec<(u64, String, JsonValue)>>,
}

impl ScopedJsonCacheGuard {
    pub(crate) fn enter() -> Self {
        let prev = SCOPED_JSON_CACHE.with(|c| c.borrow_mut().replace(Vec::with_capacity(2)));
        Self { prev }
    }
}

impl Drop for ScopedJsonCacheGuard {
    fn drop(&mut self) {
        SCOPED_JSON_CACHE.with(|c| {
            *c.borrow_mut() = self.prev.take();
        });
    }
}

fn quick_str_hash(s: &str) -> u64 {
    let bytes = s.as_bytes();
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325 ^ (bytes.len() as u64);
    let head = &bytes[..bytes.len().min(64)];
    for &b in head {
        hash ^= u64::from(b);
        hash = hash.wrapping_mul(0x0100_0000_01b3);
    }
    if bytes.len() > 64 {
        for &b in &bytes[bytes.len() - 64..] {
            hash ^= u64::from(b);
            hash = hash.wrapping_mul(0x0100_0000_01b3);
        }
    }
    hash
}

/// Column names returned by the `json_each` table-valued function.
pub const JSON_EACH_COLUMNS: [&str; 8] = [
    "key", "value", "type", "atom", "id", "parent", "fullkey", "path",
];

#[derive(Debug, Clone, PartialEq, Eq)]
enum PathSeg {
    Field(String),
    Index(usize),
    FromEnd(usize),
    Append,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum MutMode {
    Set,
    Insert,
    Replace,
}

/// Evaluates a JSON1 scalar function (`json`, `json_valid`, `json_extract`, `json_type`,
/// `json_array_length`, `json_object`, `json_array`, `json_set`, `json_insert`,
/// `json_replace`, `json_remove`, `json_patch`, `json_quote`).
pub(super) fn evaluate(op: &str, args: &[Value]) -> Result<Value, HpqlError> {
    match op {
        "json" => eval_json(args),
        "json_valid" => eval_json_valid(args),
        "json_extract" => eval_json_extract(args),
        "json_type" => eval_json_type(args),
        "json_array_length" => eval_json_array_length(args),
        "json_object" => eval_json_object(args),
        "json_array" => eval_json_array(args),
        "json_set" => eval_json_mutate(args, MutMode::Set),
        "json_insert" => eval_json_mutate(args, MutMode::Insert),
        "json_replace" => eval_json_mutate(args, MutMode::Replace),
        "json_remove" => eval_json_remove(args),
        "json_patch" => eval_json_patch(args),
        "json_quote" => eval_json_quote(args),
        _ => Err(HpqlError::Syntax {
            offset: 0,
            message: format!("unknown JSON function `{op}`"),
        }),
    }
}

/// Evaluates the `json_each(doc[, path])` table-valued function.
pub fn eval_json_each(args: &[Value]) -> Result<Vec<Row>, HpqlError> {
    if args.is_empty() || args.len() > 2 {
        return Err(HpqlError::Syntax {
            offset: 0,
            message: "json_each() expects 1 or 2 arguments".to_owned(),
        });
    }
    let Some(doc) = parse_json_input(&args[0])? else {
        return Ok(Vec::new());
    };
    let (base_path, target) = if let Some(path_arg) = args.get(1) {
        let Some(raw_path) = expect_path_str(path_arg)? else {
            return Ok(Vec::new());
        };
        let segs = parse_path(raw_path)?;
        let Some(found) = lookup_path(&doc, &segs) else {
            return Ok(Vec::new());
        };
        (raw_path.to_owned(), found)
    } else {
        ("$".to_owned(), &doc)
    };

    let mut rows = Vec::new();
    match target {
        JsonValue::Array(items) => {
            rows.reserve(items.len());
            for (idx, elem) in items.iter().enumerate() {
                let val = json_to_hpql_value(elem)?;
                let atom = if elem.is_array() || elem.is_object() {
                    Value::Null
                } else {
                    val.clone()
                };
                let fullkey = format!("{base_path}[{idx}]");
                charge(160 + fullkey.len() + base_path.len(), 1)?;
                rows.push(Row {
                    values: vec![
                        Value::I64(i64::try_from(idx).unwrap_or(i64::MAX)),
                        val,
                        Value::Str(json_type_name(elem).to_owned()),
                        atom,
                        Value::I64(i64::try_from(idx + 1).unwrap_or(i64::MAX)),
                        Value::Null,
                        Value::Str(fullkey),
                        Value::Str(base_path.clone()),
                    ],
                });
            }
        }
        JsonValue::Object(map) => {
            rows.reserve(map.len());
            for (idx, (k, elem)) in map.iter().enumerate() {
                let val = json_to_hpql_value(elem)?;
                let atom = if elem.is_array() || elem.is_object() {
                    Value::Null
                } else {
                    val.clone()
                };
                let fullkey = format_object_fullkey(&base_path, k);
                charge(160 + k.len() + fullkey.len() + base_path.len(), 1)?;
                rows.push(Row {
                    values: vec![
                        Value::Str(k.clone()),
                        val,
                        Value::Str(json_type_name(elem).to_owned()),
                        atom,
                        Value::I64(i64::try_from(idx + 1).unwrap_or(i64::MAX)),
                        Value::Null,
                        Value::Str(fullkey),
                        Value::Str(base_path.clone()),
                    ],
                });
            }
        }
        scalar => {
            let val = json_to_hpql_value(scalar)?;
            charge(160 + base_path.len() * 2, 1)?;
            rows.push(Row {
                values: vec![
                    Value::Null,
                    val.clone(),
                    Value::Str(json_type_name(scalar).to_owned()),
                    val,
                    Value::I64(1),
                    Value::Null,
                    Value::Str(base_path.clone()),
                    Value::Str(base_path),
                ],
            });
        }
    }
    Ok(rows)
}

fn format_object_fullkey(base: &str, key: &str) -> String {
    let needs_quotes = key.is_empty()
        || key
            .bytes()
            .any(|b| b.is_ascii_whitespace() || matches!(b, b'.' | b'[' | b']' | b'"' | b'\\'));
    if needs_quotes {
        let escaped = key.replace('\\', "\\\\").replace('"', "\\\"");
        format!("{base}.\"{escaped}\"")
    } else {
        format!("{base}.{key}")
    }
}

fn eval_json(args: &[Value]) -> Result<Value, HpqlError> {
    let [arg] = args else {
        return Err(HpqlError::Syntax {
            offset: 0,
            message: "json() expects 1 argument".to_owned(),
        });
    };
    let Some(doc) = parse_json_input(arg)? else {
        return Ok(Value::Null);
    };
    serialize_json_value(&doc)
}

fn eval_json_valid(args: &[Value]) -> Result<Value, HpqlError> {
    let [arg] = args else {
        return Err(HpqlError::Syntax {
            offset: 0,
            message: "json_valid() expects 1 argument".to_owned(),
        });
    };
    match arg {
        Value::Null => Ok(Value::Null),
        Value::Json(s) | Value::Str(s) => {
            charge(s.len(), 1 + s.len() / 64)?;
            let valid = serde_json::from_str::<JsonValue>(s).is_ok();
            Ok(Value::I64(i64::from(valid)))
        }
        _ => Ok(Value::I64(0)),
    }
}

fn eval_json_extract(args: &[Value]) -> Result<Value, HpqlError> {
    if args.len() < 2 {
        return Err(HpqlError::Syntax {
            offset: 0,
            message: "json_extract() expects at least 2 arguments".to_owned(),
        });
    }
    let Some(doc) = parse_json_input(&args[0])? else {
        return Ok(Value::Null);
    };
    if args.len() == 2 {
        let Some(raw_path) = expect_path_str(&args[1])? else {
            return Ok(Value::Null);
        };
        let segs = parse_path(raw_path)?;
        return match lookup_path(&doc, &segs) {
            Some(found) => json_to_hpql_value(found),
            None => Ok(Value::Null),
        };
    }

    let mut out = Vec::with_capacity(args.len() - 1);
    for path_arg in &args[1..] {
        let Some(raw_path) = expect_path_str(path_arg)? else {
            out.push(JsonValue::Null);
            continue;
        };
        let segs = parse_path(raw_path)?;
        match lookup_path(&doc, &segs) {
            Some(found) => out.push(found.clone()),
            None => out.push(JsonValue::Null),
        }
    }
    serialize_json_value(&JsonValue::Array(out))
}

fn eval_json_type(args: &[Value]) -> Result<Value, HpqlError> {
    if args.is_empty() || args.len() > 2 {
        return Err(HpqlError::Syntax {
            offset: 0,
            message: "json_type() expects 1 or 2 arguments".to_owned(),
        });
    }
    let Some(doc) = parse_json_input(&args[0])? else {
        return Ok(Value::Null);
    };
    let target = if let Some(path_arg) = args.get(1) {
        let Some(raw_path) = expect_path_str(path_arg)? else {
            return Ok(Value::Null);
        };
        let segs = parse_path(raw_path)?;
        let Some(found) = lookup_path(&doc, &segs) else {
            return Ok(Value::Null);
        };
        found
    } else {
        &doc
    };
    Ok(Value::Str(json_type_name(target).to_owned()))
}

fn eval_json_array_length(args: &[Value]) -> Result<Value, HpqlError> {
    if args.is_empty() || args.len() > 2 {
        return Err(HpqlError::Syntax {
            offset: 0,
            message: "json_array_length() expects 1 or 2 arguments".to_owned(),
        });
    }
    let Some(doc) = parse_json_input(&args[0])? else {
        return Ok(Value::Null);
    };
    let target = if let Some(path_arg) = args.get(1) {
        let Some(raw_path) = expect_path_str(path_arg)? else {
            return Ok(Value::Null);
        };
        let segs = parse_path(raw_path)?;
        let Some(found) = lookup_path(&doc, &segs) else {
            return Ok(Value::Null);
        };
        found
    } else {
        &doc
    };
    match target {
        JsonValue::Array(arr) => Ok(Value::I64(i64::try_from(arr.len()).unwrap_or(i64::MAX))),
        _ => Ok(Value::I64(0)),
    }
}

fn eval_json_object(args: &[Value]) -> Result<Value, HpqlError> {
    if !args.len().is_multiple_of(2) {
        return Err(HpqlError::Syntax {
            offset: 0,
            message: "json_object() expects an even number of arguments".to_owned(),
        });
    }
    let mut map = Map::with_capacity(args.len() / 2);
    for pair in args.chunks_exact(2) {
        let key = match &pair[0] {
            Value::Str(s) => s.clone(),
            other => {
                return Err(HpqlError::TypeMismatch {
                    expected: "non-null text key for json_object()".to_owned(),
                    actual: format!("{other:?}"),
                });
            }
        };
        let val = hpql_to_json_value(&pair[1])?;
        charge(key.len() + 32, 1)?;
        map.insert(key, val);
    }
    serialize_json_value(&JsonValue::Object(map))
}

fn eval_json_array(args: &[Value]) -> Result<Value, HpqlError> {
    let mut arr = Vec::with_capacity(args.len());
    for arg in args {
        charge(32, 1)?;
        arr.push(hpql_to_json_value(arg)?);
    }
    serialize_json_value(&JsonValue::Array(arr))
}

fn eval_json_mutate(args: &[Value], mode: MutMode) -> Result<Value, HpqlError> {
    let name = match mode {
        MutMode::Set => "json_set",
        MutMode::Insert => "json_insert",
        MutMode::Replace => "json_replace",
    };
    if args.is_empty() || !(args.len() - 1).is_multiple_of(2) {
        return Err(HpqlError::Syntax {
            offset: 0,
            message: format!("{name}() expects a JSON document followed by (path, value) pairs"),
        });
    }
    let Some(mut doc) = parse_json_input(&args[0])? else {
        return Ok(Value::Null);
    };
    for pair in args[1..].chunks_exact(2) {
        let Some(raw_path) = expect_path_str(&pair[0])? else {
            continue;
        };
        let segs = parse_path(raw_path)?;
        let new_val = hpql_to_json_value(&pair[1])?;
        apply_mutation(&mut doc, &segs, new_val, mode);
    }
    serialize_json_value(&doc)
}

fn eval_json_remove(args: &[Value]) -> Result<Value, HpqlError> {
    if args.is_empty() {
        return Err(HpqlError::Syntax {
            offset: 0,
            message: "json_remove() expects at least 1 argument".to_owned(),
        });
    }
    let Some(mut doc) = parse_json_input(&args[0])? else {
        return Ok(Value::Null);
    };
    for path_arg in &args[1..] {
        let Some(raw_path) = expect_path_str(path_arg)? else {
            return Ok(Value::Null);
        };
        let segs = parse_path(raw_path)?;
        if segs.is_empty() {
            return Ok(Value::Null);
        }
        apply_remove(&mut doc, &segs);
    }
    serialize_json_value(&doc)
}

fn eval_json_patch(args: &[Value]) -> Result<Value, HpqlError> {
    let [target_arg, patch_arg] = args else {
        return Err(HpqlError::Syntax {
            offset: 0,
            message: "json_patch() expects 2 arguments".to_owned(),
        });
    };
    let (Some(target), Some(patch)) = (parse_json_input(target_arg)?, parse_json_input(patch_arg)?)
    else {
        return Ok(Value::Null);
    };
    let merged = apply_merge_patch(target, patch)?;
    serialize_json_value(&merged)
}

fn apply_merge_patch(target: JsonValue, patch: JsonValue) -> Result<JsonValue, HpqlError> {
    charge(32, 1)?;
    let JsonValue::Object(patch_map) = patch else {
        return Ok(patch);
    };
    let mut target_map = match target {
        JsonValue::Object(map) => map,
        _ => Map::new(),
    };
    for (k, v) in patch_map {
        if v.is_null() {
            target_map.remove(&k);
        } else {
            let existing = target_map.remove(&k).unwrap_or(JsonValue::Null);
            let merged = apply_merge_patch(existing, v)?;
            target_map.insert(k, merged);
        }
    }
    Ok(JsonValue::Object(target_map))
}

fn eval_json_quote(args: &[Value]) -> Result<Value, HpqlError> {
    let [arg] = args else {
        return Err(HpqlError::Syntax {
            offset: 0,
            message: "json_quote() expects 1 argument".to_owned(),
        });
    };
    let jv = hpql_to_json_value(arg)?;
    serialize_json_value(&jv)
}

fn parse_json_input_uncached(v: &Value) -> Result<Option<JsonValue>, HpqlError> {
    match v {
        Value::Null => Ok(None),
        Value::Json(s) | Value::Str(s) => {
            charge(s.len().saturating_mul(2), 1 + s.len() / 64)?;
            let parsed =
                serde_json::from_str::<JsonValue>(s).map_err(|e| HpqlError::TypeMismatch {
                    expected: "valid JSON".to_owned(),
                    actual: format!("malformed JSON: {e}"),
                })?;
            Ok(Some(parsed))
        }
        other => Err(HpqlError::TypeMismatch {
            expected: "json or str".to_owned(),
            actual: format!("{other:?}"),
        }),
    }
}

fn parse_json_input(v: &Value) -> Result<Option<JsonValue>, HpqlError> {
    if let Value::Json(s) | Value::Str(s) = v {
        let cached = SCOPED_JSON_CACHE.with(|cell| {
            let borrow = cell.borrow();
            let entries = borrow.as_ref()?;
            let h = quick_str_hash(s);
            entries
                .iter()
                .find(|(eh, es, _)| *eh == h && es == s)
                .map(|(_, _, doc)| doc.clone())
        });
        if let Some(doc) = cached {
            return Ok(Some(doc));
        }
        let parsed = parse_json_input_uncached(v)?;
        if let Some(ref doc) = parsed {
            SCOPED_JSON_CACHE.with(|cell| {
                let mut borrow = cell.borrow_mut();
                if let Some(entries) = borrow.as_mut()
                    && entries.len() < 4
                {
                    entries.push((quick_str_hash(s), s.clone(), doc.clone()));
                }
            });
        }
        return Ok(parsed);
    }
    parse_json_input_uncached(v)
}

fn expect_path_str(v: &Value) -> Result<Option<&str>, HpqlError> {
    match v {
        Value::Null => Ok(None),
        Value::Str(s) => Ok(Some(s.as_str())),
        other => Err(HpqlError::TypeMismatch {
            expected: "JSON path string".to_owned(),
            actual: format!("{other:?}"),
        }),
    }
}

#[allow(clippy::too_many_lines)]
fn parse_path(path: &str) -> Result<Vec<PathSeg>, HpqlError> {
    let bytes = path.as_bytes();
    if bytes.first() != Some(&b'$') {
        return Err(HpqlError::Syntax {
            offset: 0,
            message: format!("JSON path must start with `$`: `{path}`"),
        });
    }
    let mut segs = Vec::new();
    let mut i = 1usize;
    while i < bytes.len() {
        charge(32, 1)?;
        match bytes[i] {
            b'.' => {
                i += 1;
                if i >= bytes.len() {
                    return Err(HpqlError::Syntax {
                        offset: i,
                        message: format!("empty member name in JSON path `{path}`"),
                    });
                }
                if bytes[i] == b'"' {
                    i += 1;
                    let mut field = String::new();
                    let mut closed = false;
                    while i < bytes.len() {
                        if bytes[i] == b'\\' && i + 1 < bytes.len() {
                            i += 1;
                            match bytes[i] {
                                b'"' => field.push('"'),
                                b'\\' => field.push('\\'),
                                b'n' => field.push('\n'),
                                b'r' => field.push('\r'),
                                b't' => field.push('\t'),
                                other => {
                                    field.push('\\');
                                    field.push(char::from(other));
                                }
                            }
                            i += 1;
                        } else if bytes[i] == b'"' {
                            i += 1;
                            closed = true;
                            break;
                        } else {
                            let ch = path[i..].chars().next().ok_or_else(|| HpqlError::Syntax {
                                offset: i,
                                message: format!("invalid UTF-8 in JSON path `{path}`"),
                            })?;
                            field.push(ch);
                            i += ch.len_utf8();
                        }
                    }
                    if !closed {
                        return Err(HpqlError::Syntax {
                            offset: i,
                            message: format!("unterminated quoted key in JSON path `{path}`"),
                        });
                    }
                    segs.push(PathSeg::Field(field));
                } else {
                    let start = i;
                    while i < bytes.len() && bytes[i] != b'.' && bytes[i] != b'[' {
                        i += 1;
                    }
                    if i == start {
                        return Err(HpqlError::Syntax {
                            offset: i,
                            message: format!("empty member name in JSON path `{path}`"),
                        });
                    }
                    segs.push(PathSeg::Field(path[start..i].to_owned()));
                }
            }
            b'[' => {
                i += 1;
                let start = i;
                while i < bytes.len() && bytes[i] != b']' {
                    i += 1;
                }
                if i >= bytes.len() || i == start {
                    return Err(HpqlError::Syntax {
                        offset: start,
                        message: format!("invalid array subscript in JSON path `{path}`"),
                    });
                }
                let inner = &path[start..i];
                i += 1; // consume ']'
                if inner == "#" {
                    segs.push(PathSeg::Append);
                } else if let Some(rest) = inner.strip_prefix("#-") {
                    let n: usize = rest.parse().map_err(|_| HpqlError::Syntax {
                        offset: start,
                        message: format!("invalid relative array index `{inner}` in `{path}`"),
                    })?;
                    if n == 0 {
                        return Err(HpqlError::Syntax {
                            offset: start,
                            message: format!("relative index `#-0` is out of range in `{path}`"),
                        });
                    }
                    segs.push(PathSeg::FromEnd(n));
                } else {
                    let idx: usize = inner.parse().map_err(|_| HpqlError::Syntax {
                        offset: start,
                        message: format!("invalid array index `{inner}` in `{path}`"),
                    })?;
                    segs.push(PathSeg::Index(idx));
                }
            }
            _ => {
                return Err(HpqlError::Syntax {
                    offset: i,
                    message: format!("unexpected character in JSON path `{path}`"),
                });
            }
        }
    }
    Ok(segs)
}

fn lookup_path<'a>(mut cur: &'a JsonValue, segs: &[PathSeg]) -> Option<&'a JsonValue> {
    for seg in segs {
        match (cur, seg) {
            (JsonValue::Object(map), PathSeg::Field(k)) => {
                cur = map.get(k)?;
            }
            (JsonValue::Array(arr), PathSeg::Index(idx)) => {
                cur = arr.get(*idx)?;
            }
            (JsonValue::Array(arr), PathSeg::FromEnd(n)) => {
                let idx = arr.len().checked_sub(*n)?;
                cur = arr.get(idx)?;
            }
            _ => return None,
        }
    }
    Some(cur)
}

fn can_create_suffix(tail: &[PathSeg]) -> bool {
    tail.iter()
        .all(|s| matches!(s, PathSeg::Field(_) | PathSeg::Index(0) | PathSeg::Append))
}

fn apply_mutation(doc: &mut JsonValue, segs: &[PathSeg], val: JsonValue, mode: MutMode) {
    if segs.is_empty() {
        if matches!(mode, MutMode::Set | MutMode::Replace) {
            *doc = val;
        }
        return;
    }
    let create_missing = matches!(mode, MutMode::Set | MutMode::Insert);
    let mut cur = doc;
    for pos in 0..segs.len() - 1 {
        let seg = &segs[pos];
        let next_seg = &segs[pos + 1];
        match (cur, seg) {
            (JsonValue::Object(map), PathSeg::Field(k)) => {
                if !map.contains_key(k) {
                    if !create_missing || !can_create_suffix(&segs[pos + 1..]) {
                        return;
                    }
                    let container = match next_seg {
                        PathSeg::Field(_) => JsonValue::Object(Map::new()),
                        PathSeg::Index(0) | PathSeg::Append => JsonValue::Array(Vec::new()),
                        _ => return,
                    };
                    map.insert(k.clone(), container);
                }
                let Some(next) = map.get_mut(k) else {
                    return;
                };
                cur = next;
            }
            (JsonValue::Array(arr), PathSeg::Index(idx)) => {
                if *idx == arr.len() && create_missing && can_create_suffix(&segs[pos + 1..]) {
                    let container = match next_seg {
                        PathSeg::Field(_) => JsonValue::Object(Map::new()),
                        PathSeg::Index(0) | PathSeg::Append => JsonValue::Array(Vec::new()),
                        _ => return,
                    };
                    arr.push(container);
                }
                let Some(next) = arr.get_mut(*idx) else {
                    return;
                };
                cur = next;
            }
            (JsonValue::Array(arr), PathSeg::FromEnd(n)) => {
                let Some(idx) = arr.len().checked_sub(*n) else {
                    return;
                };
                let Some(next) = arr.get_mut(idx) else {
                    return;
                };
                cur = next;
            }
            _ => return,
        }
    }
    match (cur, &segs[segs.len() - 1]) {
        (JsonValue::Object(map), PathSeg::Field(k)) => {
            let exists = map.contains_key(k);
            match mode {
                MutMode::Set => {
                    map.insert(k.clone(), val);
                }
                MutMode::Insert if !exists => {
                    map.insert(k.clone(), val);
                }
                MutMode::Replace if exists => {
                    map.insert(k.clone(), val);
                }
                MutMode::Insert | MutMode::Replace => {}
            }
        }
        (JsonValue::Array(arr), PathSeg::Index(idx)) => {
            if *idx < arr.len() {
                if matches!(mode, MutMode::Set | MutMode::Replace) {
                    arr[*idx] = val;
                }
            } else if *idx == arr.len() && matches!(mode, MutMode::Set | MutMode::Insert) {
                arr.push(val);
            }
        }
        (JsonValue::Array(arr), PathSeg::FromEnd(n)) => {
            if let Some(idx) = arr.len().checked_sub(*n)
                && matches!(mode, MutMode::Set | MutMode::Replace)
            {
                arr[idx] = val;
            }
        }
        (JsonValue::Array(arr), PathSeg::Append) => {
            if matches!(mode, MutMode::Set | MutMode::Insert) {
                arr.push(val);
            }
        }
        _ => {}
    }
}

fn apply_remove(doc: &mut JsonValue, segs: &[PathSeg]) {
    if segs.is_empty() {
        return;
    }
    let mut cur = doc;
    for seg in &segs[..segs.len() - 1] {
        match (cur, seg) {
            (JsonValue::Object(map), PathSeg::Field(k)) => {
                let Some(next) = map.get_mut(k) else {
                    return;
                };
                cur = next;
            }
            (JsonValue::Array(arr), PathSeg::Index(idx)) => {
                let Some(next) = arr.get_mut(*idx) else {
                    return;
                };
                cur = next;
            }
            (JsonValue::Array(arr), PathSeg::FromEnd(n)) => {
                let Some(idx) = arr.len().checked_sub(*n) else {
                    return;
                };
                let Some(next) = arr.get_mut(idx) else {
                    return;
                };
                cur = next;
            }
            _ => return,
        }
    }
    match (cur, &segs[segs.len() - 1]) {
        (JsonValue::Object(map), PathSeg::Field(k)) => {
            map.remove(k);
        }
        (JsonValue::Array(arr), PathSeg::Index(idx)) if *idx < arr.len() => {
            arr.remove(*idx);
        }
        (JsonValue::Array(arr), PathSeg::FromEnd(n)) => {
            if let Some(idx) = arr.len().checked_sub(*n) {
                arr.remove(idx);
            }
        }
        _ => {}
    }
}

fn json_type_name(v: &JsonValue) -> &'static str {
    match v {
        JsonValue::Null => "null",
        JsonValue::Bool(true) => "true",
        JsonValue::Bool(false) => "false",
        JsonValue::Number(n) => {
            if n.is_i64() || n.is_u64() {
                "integer"
            } else {
                "real"
            }
        }
        JsonValue::String(_) => "text",
        JsonValue::Array(_) => "array",
        JsonValue::Object(_) => "object",
    }
}

fn json_to_hpql_value(v: &JsonValue) -> Result<Value, HpqlError> {
    match v {
        JsonValue::Null => Ok(Value::Null),
        JsonValue::Bool(b) => Ok(Value::Bool(*b)),
        JsonValue::Number(n) => {
            if let Some(i) = n.as_i64() {
                Ok(Value::I64(i))
            } else if let Some(u) = n.as_u64() {
                if let Ok(i) = i64::try_from(u) {
                    Ok(Value::I64(i))
                } else {
                    Ok(Value::F64(n.as_f64().unwrap_or(0.0)))
                }
            } else {
                Ok(Value::F64(n.as_f64().unwrap_or(0.0)))
            }
        }
        JsonValue::String(s) => {
            charge(s.len(), 0)?;
            Ok(Value::Str(s.clone()))
        }
        JsonValue::Array(_) | JsonValue::Object(_) => serialize_json_value(v),
    }
}

pub(crate) fn hpql_to_json_value(v: &Value) -> Result<JsonValue, HpqlError> {
    match v {
        Value::Null => Ok(JsonValue::Null),
        Value::Bool(b) => Ok(JsonValue::Bool(*b)),
        Value::I32(n) => Ok(JsonValue::Number((*n).into())),
        Value::I64(n) => Ok(JsonValue::Number((*n).into())),
        Value::F64(f) => Ok(Number::from_f64(*f).map_or(JsonValue::Null, JsonValue::Number)),
        Value::Decimal { mantissa, scale } => {
            if *scale == 0
                && let Ok(i) = i64::try_from(*mantissa)
            {
                return Ok(JsonValue::Number(i.into()));
            }
            let s = super::strings::value_to_text(v)?;
            if let Ok(f) = s.parse::<f64>()
                && let Some(num) = Number::from_f64(f)
            {
                return Ok(JsonValue::Number(num));
            }
            Ok(JsonValue::String(s))
        }
        Value::Str(s) => {
            charge(s.len(), 0)?;
            Ok(JsonValue::String(s.clone()))
        }
        Value::Json(s) => {
            charge(s.len(), 1)?;
            serde_json::from_str::<JsonValue>(s).map_err(|e| HpqlError::TypeMismatch {
                expected: "valid JSON".to_owned(),
                actual: format!("malformed JSON: {e}"),
            })
        }
        Value::Uuid(u) => Ok(JsonValue::String(u.to_string())),
        Value::Date(_) => Ok(JsonValue::String(super::strings::value_to_text(v)?)),
        Value::Timestamp(t) => Ok(JsonValue::Number((*t).into())),
        Value::VecF32(vec) => {
            charge(vec.len().saturating_mul(16), 1)?;
            let arr = vec
                .iter()
                .map(|f| Number::from_f64(f64::from(*f)).map_or(JsonValue::Null, JsonValue::Number))
                .collect();
            Ok(JsonValue::Array(arr))
        }
        Value::Bytes(_) => Err(HpqlError::TypeMismatch {
            expected: "JSON-compatible value".to_owned(),
            actual: "bytes (JSON cannot hold raw BLOB values)".to_owned(),
        }),
        other => Err(HpqlError::TypeMismatch {
            expected: "JSON-compatible value".to_owned(),
            actual: format!("{other:?}"),
        }),
    }
}

pub(crate) fn serialize_json_value(v: &JsonValue) -> Result<Value, HpqlError> {
    let serialized = serde_json::to_string(v)
        .map_err(|e| HpqlError::Storage(format!("JSON serialization failed: {e}")))?;
    charge(serialized.len(), 1)?;
    Ok(Value::Json(serialized))
}
