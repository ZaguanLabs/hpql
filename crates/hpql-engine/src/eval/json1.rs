//! `SQLite` JSON1-compatible scalar functions and `json_each` table-valued function.

use std::cell::RefCell;
use std::rc::Rc;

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

type ScopedJsonCache = Vec<(u64, String, Rc<JsonValue>)>;

thread_local! {
    static SCOPED_JSON_CACHE: RefCell<Option<ScopedJsonCache>> =
        const { RefCell::new(None) };
}

/// RAII guard enabling a short-lived thread-local parsed JSON cache for the duration of
/// evaluating multiple partial/expression index predicates on a single row.
pub(crate) struct ScopedJsonCacheGuard {
    prev: Option<ScopedJsonCache>,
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
pub(super) enum PathSeg {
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
        "json_arrow" => eval_json_arrow(args, true),
        "json_arrow_text" => eval_json_arrow(args, false),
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
        let Some(found) = lookup_path(doc.as_ref(), &segs) else {
            return Ok(Vec::new());
        };
        (raw_path.to_owned(), found)
    } else {
        ("$".to_owned(), doc.as_ref())
    };

    let mut rows = Vec::new();
    match target {
        JsonValue::Array(items) => {
            rows.reserve(items.len().min(1024));
            for (idx, elem) in items.iter().enumerate() {
                let val = json_to_hpql_value(elem)?;
                let atom = if elem.is_array() || elem.is_object() {
                    Value::Null
                } else {
                    if let Value::Str(s) | Value::Json(s) = &val {
                        charge(s.len(), 0)?;
                    }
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
            rows.reserve(map.len().min(1024));
            for (idx, (k, elem)) in map.iter().enumerate() {
                let val = json_to_hpql_value(elem)?;
                let atom = if elem.is_array() || elem.is_object() {
                    Value::Null
                } else {
                    if let Value::Str(s) | Value::Json(s) = &val {
                        charge(s.len(), 0)?;
                    }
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

fn format_path_from_segs(segs: &[PathSeg]) -> String {
    let mut out = String::from("$");
    for seg in segs {
        match seg {
            PathSeg::Field(k) => {
                out = format_object_fullkey(&out, k);
            }
            PathSeg::Index(idx) => {
                use std::fmt::Write;
                let _ = write!(out, "[{idx}]");
            }
            PathSeg::FromEnd(n) => {
                use std::fmt::Write;
                let _ = write!(out, "[#-{n}]");
            }
            PathSeg::Append => {
                out.push_str("[#]");
            }
        }
    }
    out
}

/// Evaluates the `json_tree(doc[, path])` table-valued function, recursively traversing
/// nested JSON objects and arrays in depth-first pre-order (`SQLite` JSON1 semantics).
#[allow(clippy::too_many_lines)]
pub fn eval_json_tree(args: &[Value]) -> Result<Vec<Row>, HpqlError> {
    struct Frame<'a> {
        key: Value,
        fullkey: String,
        path: String,
        parent: Value,
        node: &'a JsonValue,
    }

    if args.is_empty() || args.len() > 2 {
        return Err(HpqlError::Syntax {
            offset: 0,
            message: "json_tree() expects 1 or 2 arguments".to_owned(),
        });
    }
    let Some(doc) = parse_json_input(&args[0])? else {
        return Ok(Vec::new());
    };
    let (root_key, root_fullkey, root_path, target) = if let Some(path_arg) = args.get(1) {
        let Some(raw_path) = expect_path_str(path_arg)? else {
            return Ok(Vec::new());
        };
        let segs = parse_path(raw_path)?;
        let Some(found) = lookup_path(doc.as_ref(), &segs) else {
            return Ok(Vec::new());
        };
        let (rkey, parent_path) = match segs.split_last() {
            Some((PathSeg::Field(k), prefix)) => {
                (Value::Str(k.clone()), format_path_from_segs(prefix))
            }
            Some((PathSeg::Index(i), prefix)) => (
                Value::I64(i64::try_from(*i).unwrap_or(i64::MAX)),
                format_path_from_segs(prefix),
            ),
            _ => (Value::Null, "$".to_owned()),
        };
        (rkey, raw_path.to_owned(), parent_path, found)
    } else {
        (Value::Null, "$".to_owned(), "$".to_owned(), doc.as_ref())
    };

    let mut rows = Vec::new();
    let mut stack = vec![Frame {
        key: root_key,
        fullkey: root_fullkey,
        path: root_path,
        parent: Value::Null,
        node: target,
    }];
    let mut next_id: i64 = 0;

    while let Some(frame) = stack.pop() {
        hpql_core::budget::check_interrupt()?;
        let id = next_id;
        next_id = next_id.saturating_add(1);
        let val = json_to_hpql_value(frame.node)?;
        let is_container = frame.node.is_array() || frame.node.is_object();
        let atom = if is_container {
            Value::Null
        } else {
            if let Value::Str(s) | Value::Json(s) = &val {
                charge(s.len(), 0)?;
            }
            val.clone()
        };
        let child_base = frame.fullkey.clone();
        charge(160 + frame.fullkey.len() + frame.path.len(), 1)?;
        rows.push(Row {
            values: vec![
                frame.key,
                val,
                Value::Str(json_type_name(frame.node).to_owned()),
                atom,
                Value::I64(id),
                frame.parent,
                Value::Str(frame.fullkey),
                Value::Str(frame.path),
            ],
        });

        match frame.node {
            JsonValue::Array(items) => {
                stack.reserve(items.len().min(1024));
                for (idx, elem) in items.iter().enumerate().rev() {
                    let fullkey = format!("{child_base}[{idx}]");
                    stack.push(Frame {
                        key: Value::I64(i64::try_from(idx).unwrap_or(i64::MAX)),
                        fullkey,
                        path: child_base.clone(),
                        parent: Value::I64(id),
                        node: elem,
                    });
                }
            }
            JsonValue::Object(map) => {
                stack.reserve(map.len().min(1024));
                for (k, elem) in map.iter().rev() {
                    let fullkey = format_object_fullkey(&child_base, k);
                    stack.push(Frame {
                        key: Value::Str(k.clone()),
                        fullkey,
                        path: child_base.clone(),
                        parent: Value::I64(id),
                        node: elem,
                    });
                }
            }
            _ => {}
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

/// Zero-allocation `serde` visitor that walks nested arrays and objects through
/// `serde_json::Deserializer` so `json_valid()` enforces the exact same 128-level
/// recursion limit as `serde_json::from_str::<JsonValue>()` used by `json_extract()`.
struct DepthCheckedIgnored;

impl<'de> serde::Deserialize<'de> for DepthCheckedIgnored {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        struct V;

        impl<'de> serde::de::Visitor<'de> for V {
            type Value = DepthCheckedIgnored;

            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("any valid JSON value")
            }

            fn visit_bool<E>(self, _: bool) -> Result<Self::Value, E> {
                Ok(DepthCheckedIgnored)
            }
            fn visit_i64<E>(self, _: i64) -> Result<Self::Value, E> {
                Ok(DepthCheckedIgnored)
            }
            fn visit_u64<E>(self, _: u64) -> Result<Self::Value, E> {
                Ok(DepthCheckedIgnored)
            }
            fn visit_f64<E>(self, _: f64) -> Result<Self::Value, E> {
                Ok(DepthCheckedIgnored)
            }
            fn visit_str<E>(self, _: &str) -> Result<Self::Value, E> {
                Ok(DepthCheckedIgnored)
            }
            fn visit_unit<E>(self) -> Result<Self::Value, E> {
                Ok(DepthCheckedIgnored)
            }
            fn visit_none<E>(self) -> Result<Self::Value, E> {
                Ok(DepthCheckedIgnored)
            }
            fn visit_some<D2>(self, d: D2) -> Result<Self::Value, D2::Error>
            where
                D2: serde::Deserializer<'de>,
            {
                <DepthCheckedIgnored as serde::Deserialize>::deserialize(d)
            }
            fn visit_seq<A>(self, mut seq: A) -> Result<Self::Value, A::Error>
            where
                A: serde::de::SeqAccess<'de>,
            {
                while seq.next_element::<DepthCheckedIgnored>()?.is_some() {}
                Ok(DepthCheckedIgnored)
            }
            fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
            where
                A: serde::de::MapAccess<'de>,
            {
                while map
                    .next_entry::<serde::de::IgnoredAny, DepthCheckedIgnored>()?
                    .is_some()
                {}
                Ok(DepthCheckedIgnored)
            }
        }

        deserializer.deserialize_any(V)
    }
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
            if crate::opt::plan_opt_enabled()
                && matches!(stream_scan_json(s, &[]), StreamScan::Matched(_))
            {
                return Ok(Value::I64(1));
            }
            let valid = serde_json::from_str::<DepthCheckedIgnored>(s).is_ok();
            Ok(Value::I64(i64::from(valid)))
        }
        Value::I32(_) | Value::I64(_) | Value::Bool(_) if super::is_sqlite_mode() => {
            Ok(Value::I64(1))
        }
        Value::F64(f) if super::is_sqlite_mode() => Ok(Value::I64(i64::from(f.is_finite()))),
        Value::Bytes(b) if super::is_sqlite_mode() => {
            charge(b.len(), 1 + b.len() / 64)?;
            let valid = std::str::from_utf8(b)
                .is_ok_and(|s| serde_json::from_str::<DepthCheckedIgnored>(s).is_ok());
            Ok(Value::I64(i64::from(valid)))
        }
        _ => Ok(Value::I64(0)),
    }
}

fn eval_json_arrow(args: &[Value], return_json: bool) -> Result<Value, HpqlError> {
    let [doc_val, path_val] = args else {
        return Err(HpqlError::Syntax {
            offset: 0,
            message: "JSON arrow operator expects 2 arguments".to_owned(),
        });
    };
    if matches!(doc_val, Value::Null) || matches!(path_val, Value::Null) {
        if matches!(doc_val, Value::Null) {
            return Ok(Value::Null);
        }
        // Validate JSON before returning NULL on NULL path.
        let _ = parse_json_input(doc_val)?;
        return Ok(Value::Null);
    }
    let segs = match path_val {
        Value::Null => return Ok(Value::Null),
        Value::I64(i) => {
            if *i >= 0 {
                vec![PathSeg::Index(usize::try_from(*i).unwrap_or(usize::MAX))]
            } else if let Some(abs) = i.checked_neg().and_then(|n| usize::try_from(n).ok()) {
                vec![PathSeg::FromEnd(abs)]
            } else {
                let _ = parse_json_input(doc_val)?;
                return Ok(Value::Null);
            }
        }
        Value::I32(i) => {
            let n = i64::from(*i);
            if n >= 0 {
                vec![PathSeg::Index(usize::try_from(n).unwrap_or(usize::MAX))]
            } else {
                vec![PathSeg::FromEnd(usize::try_from(-n).unwrap_or(usize::MAX))]
            }
        }
        Value::Bool(b) if super::is_sqlite_mode() => {
            vec![PathSeg::Index(usize::from(*b))]
        }
        Value::Str(s) | Value::Json(s) => {
            if s.starts_with('$') {
                parse_path(s)?
            } else {
                vec![PathSeg::Field(s.clone())]
            }
        }
        other => {
            let text = super::strings::value_to_text(other)?;
            if text.starts_with('$') {
                parse_path(&text)?
            } else {
                vec![PathSeg::Field(text)]
            }
        }
    };
    // Zero-DOM streaming fast path for `->` / `->>` on raw JSON text!
    if crate::opt::plan_opt_enabled()
        && let Value::Json(raw) | Value::Str(raw) = doc_val
        && !scoped_json_cache_active()
        && segs
            .iter()
            .all(|s| matches!(s, PathSeg::Field(_) | PathSeg::Index(_)))
    {
        charge(raw.len(), 1 + raw.len() / 64)?;
        match stream_scan_json(raw, &segs) {
            StreamScan::Matched(span) => {
                if !return_json {
                    return decode_json_slice(&raw[span.start..span.end]);
                }
            }
            StreamScan::NotFound => return Ok(Value::Null),
            StreamScan::Fallback => {}
        }
    }
    let Some(doc) = parse_json_input(doc_val)? else {
        return Ok(Value::Null);
    };
    match lookup_path(doc.as_ref(), &segs) {
        Some(found) => {
            if return_json {
                serialize_json_value(found)
            } else {
                json_to_hpql_value(found)
            }
        }
        None => Ok(Value::Null),
    }
}

fn eval_json_extract(args: &[Value]) -> Result<Value, HpqlError> {
    if args.len() < 2 {
        return Err(HpqlError::Syntax {
            offset: 0,
            message: "json_extract() expects at least 2 arguments".to_owned(),
        });
    }
    if args.len() == 2
        && crate::opt::plan_opt_enabled()
        && let Value::Json(raw) | Value::Str(raw) = &args[0]
        && !scoped_json_cache_active()
    {
        let Some(raw_path) = expect_path_str(&args[1])? else {
            // Still validate JSON input on NULL path? SQLite returns NULL directly once
            // JSON is validated; check validity via streaming scanner first.
            charge(raw.len(), 1 + raw.len() / 64)?;
            if matches!(stream_scan_json(raw, &[]), StreamScan::Matched(_)) {
                return Ok(Value::Null);
            }
            let _ = parse_json_input(&args[0])?;
            return Ok(Value::Null);
        };
        let segs = parse_path(raw_path)?;
        if segs
            .iter()
            .all(|s| matches!(s, PathSeg::Field(_) | PathSeg::Index(_)))
        {
            charge(raw.len(), 1 + raw.len() / 64)?;
            match stream_scan_json(raw, &segs) {
                StreamScan::Matched(span) => return decode_json_slice(&raw[span.start..span.end]),
                StreamScan::NotFound => return Ok(Value::Null),
                StreamScan::Fallback => {}
            }
        }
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
            charge(32, 1)?;
            out.push(JsonValue::Null);
            continue;
        };
        let segs = parse_path(raw_path)?;
        if let Some(found) = lookup_path(&doc, &segs) {
            charge_json_dom_clone(found)?;
            out.push(found.clone());
        } else {
            charge(32, 1)?;
            out.push(JsonValue::Null);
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
    if crate::opt::plan_opt_enabled()
        && let Value::Json(raw) | Value::Str(raw) = &args[0]
        && !scoped_json_cache_active()
    {
        let segs = if let Some(path_arg) = args.get(1) {
            let Some(raw_path) = expect_path_str(path_arg)? else {
                charge(raw.len(), 1 + raw.len() / 64)?;
                if matches!(stream_scan_json(raw, &[]), StreamScan::Matched(_)) {
                    return Ok(Value::Null);
                }
                let _ = parse_json_input(&args[0])?;
                return Ok(Value::Null);
            };
            parse_path(raw_path)?
        } else {
            Vec::new()
        };
        if segs
            .iter()
            .all(|s| matches!(s, PathSeg::Field(_) | PathSeg::Index(_)))
        {
            charge(raw.len(), 1 + raw.len() / 64)?;
            match stream_scan_json(raw, &segs) {
                StreamScan::Matched(span) => {
                    if let Some(name) = json_slice_type_name(&raw[span.start..span.end]) {
                        return Ok(Value::Str(name.to_owned()));
                    }
                }
                StreamScan::NotFound => return Ok(Value::Null),
                StreamScan::Fallback => {}
            }
        }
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
    if crate::opt::plan_opt_enabled()
        && let Value::Json(raw) | Value::Str(raw) = &args[0]
        && !scoped_json_cache_active()
    {
        let segs = if let Some(path_arg) = args.get(1) {
            let Some(raw_path) = expect_path_str(path_arg)? else {
                charge(raw.len(), 1 + raw.len() / 64)?;
                if matches!(stream_scan_json(raw, &[]), StreamScan::Matched(_)) {
                    return Ok(Value::Null);
                }
                let _ = parse_json_input(&args[0])?;
                return Ok(Value::Null);
            };
            parse_path(raw_path)?
        } else {
            Vec::new()
        };
        if segs
            .iter()
            .all(|s| matches!(s, PathSeg::Field(_) | PathSeg::Index(_)))
        {
            charge(raw.len(), 1 + raw.len() / 64)?;
            match stream_scan_json(raw, &segs) {
                StreamScan::Matched(span) => {
                    if let Some(len) = json_slice_array_len(&raw[span.start..span.end]) {
                        return Ok(Value::I64(i64::try_from(len).unwrap_or(i64::MAX)));
                    }
                }
                StreamScan::NotFound => return Ok(Value::Null),
                StreamScan::Fallback => {}
            }
        }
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
    let Some(doc) = parse_json_input(&args[0])? else {
        return Ok(Value::Null);
    };
    if Rc::strong_count(&doc) > 1 {
        charge_json_dom_clone(&doc)?;
    }
    let mut doc = Rc::unwrap_or_clone(doc);
    for pair in args[1..].chunks_exact(2) {
        let Some(raw_path) = expect_path_str(&pair[0])? else {
            continue;
        };
        let segs = parse_path(raw_path)?;
        let new_val = hpql_to_json_value(&pair[1])?;
        apply_mutation(&mut doc, &segs, new_val, mode)?;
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
    let Some(doc) = parse_json_input(&args[0])? else {
        return Ok(Value::Null);
    };
    if Rc::strong_count(&doc) > 1 {
        charge_json_dom_clone(&doc)?;
    }
    let mut doc = Rc::unwrap_or_clone(doc);
    for path_arg in &args[1..] {
        let Some(raw_path) = expect_path_str(path_arg)? else {
            return Ok(Value::Null);
        };
        let segs = parse_path(raw_path)?;
        if segs.is_empty() {
            return Ok(Value::Null);
        }
        apply_remove(&mut doc, &segs)?;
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
    if Rc::strong_count(&target) > 1 {
        charge_json_dom_clone(&target)?;
    }
    if Rc::strong_count(&patch) > 1 {
        charge_json_dom_clone(&patch)?;
    }
    let merged = apply_merge_patch(Rc::unwrap_or_clone(target), Rc::unwrap_or_clone(patch))?;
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
            charge(s.len().saturating_mul(4), 1 + s.len() / 64)?;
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

fn parse_json_input(v: &Value) -> Result<Option<Rc<JsonValue>>, HpqlError> {
    if let Value::Json(s) | Value::Str(s) = v {
        let cached = SCOPED_JSON_CACHE.with(|cell| {
            let borrow = cell.borrow();
            let entries = borrow.as_ref()?;
            let h = quick_str_hash(s);
            entries
                .iter()
                .find(|(eh, es, _)| *eh == h && es == s)
                .map(|(_, _, doc)| Rc::clone(doc))
        });
        if let Some(doc) = cached {
            return Ok(Some(doc));
        }
        let parsed = parse_json_input_uncached(v)?.map(Rc::new);
        if let Some(ref doc) = parsed {
            SCOPED_JSON_CACHE.with(|cell| {
                let mut borrow = cell.borrow_mut();
                if let Some(entries) = borrow.as_mut()
                    && entries.len() < 4
                {
                    entries.push((quick_str_hash(s), s.clone(), Rc::clone(doc)));
                }
            });
        }
        return Ok(parsed);
    }
    Ok(parse_json_input_uncached(v)?.map(Rc::new))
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

const MAX_JSON_DEPTH: usize = 128;

fn json_value_depth(root: &JsonValue) -> usize {
    let mut stack = vec![(root, 0usize)];
    let mut max_depth = 0usize;
    while let Some((node, d)) = stack.pop() {
        if d > max_depth {
            max_depth = d;
        }
        if max_depth > MAX_JSON_DEPTH {
            return max_depth;
        }
        match node {
            JsonValue::Array(items) => {
                for item in items {
                    stack.push((item, d + 1));
                }
            }
            JsonValue::Object(map) => {
                for val in map.values() {
                    stack.push((val, d + 1));
                }
            }
            _ => {}
        }
    }
    max_depth
}

fn charge_json_dom_clone(root: &JsonValue) -> Result<(), HpqlError> {
    let mut stack = vec![root];
    while let Some(node) = stack.pop() {
        match node {
            JsonValue::String(s) => charge(32 + s.len(), 1)?,
            JsonValue::Array(items) => {
                charge(32 + items.len().saturating_mul(32), 1)?;
                for item in items {
                    stack.push(item);
                }
            }
            JsonValue::Object(map) => {
                charge(32 + map.len().saturating_mul(48), 1)?;
                for (k, val) in map {
                    charge(k.len(), 0)?;
                    stack.push(val);
                }
            }
            _ => charge(32, 1)?,
        }
    }
    Ok(())
}

#[allow(clippy::too_many_lines)]
pub(super) fn parse_path(path: &str) -> Result<Vec<PathSeg>, HpqlError> {
    charge(16, 1)?;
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
        if segs.len() >= MAX_JSON_DEPTH {
            return Err(HpqlError::ResourceLimit(
                "JSON path nesting depth limit exceeded".into(),
            ));
        }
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
                        hpql_core::budget::check_interrupt()?;
                        if bytes[i] == b'\\' && i + 1 < bytes.len() {
                            i += 1;
                            let ch = path[i..].chars().next().ok_or_else(|| HpqlError::Syntax {
                                offset: i,
                                message: format!("invalid UTF-8 in JSON path `{path}`"),
                            })?;
                            match ch {
                                '"' => field.push('"'),
                                '\\' => field.push('\\'),
                                'n' => field.push('\n'),
                                'r' => field.push('\r'),
                                't' => field.push('\t'),
                                other => {
                                    field.push('\\');
                                    field.push(other);
                                }
                            }
                            i += ch.len_utf8();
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
                    charge(field.len(), 0)?;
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
                    let name = &path[start..i];
                    charge(name.len(), 0)?;
                    segs.push(PathSeg::Field(name.to_owned()));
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

#[allow(clippy::too_many_lines)]
fn apply_mutation(
    doc: &mut JsonValue,
    segs: &[PathSeg],
    val: JsonValue,
    mode: MutMode,
) -> Result<(), HpqlError> {
    if segs.len().saturating_add(json_value_depth(&val)) > MAX_JSON_DEPTH {
        return Err(HpqlError::ResourceLimit(
            "JSON nesting depth limit exceeded".into(),
        ));
    }
    if segs.is_empty() {
        if matches!(mode, MutMode::Set | MutMode::Replace) {
            *doc = val;
        }
        return Ok(());
    }
    let create_missing = matches!(mode, MutMode::Set | MutMode::Insert);
    // Precompute in O(D) the first index from which all trailing segments are creatable,
    // replacing O(D^2) repeated suffix scans.
    let first_creatable_tail = segs
        .iter()
        .rposition(|s| !matches!(s, PathSeg::Field(_) | PathSeg::Index(0) | PathSeg::Append))
        .map_or(0, |idx| idx + 1);
    let mut cur = doc;
    for pos in 0..segs.len() - 1 {
        charge(32, 1)?;
        let seg = &segs[pos];
        let next_seg = &segs[pos + 1];
        let suffix_creatable = pos + 1 >= first_creatable_tail;
        match (cur, seg) {
            (JsonValue::Object(map), PathSeg::Field(k)) => {
                if !map.contains_key(k) {
                    if !create_missing || !suffix_creatable {
                        return Ok(());
                    }
                    let container = match next_seg {
                        PathSeg::Field(_) => JsonValue::Object(Map::new()),
                        PathSeg::Index(0) | PathSeg::Append => JsonValue::Array(Vec::new()),
                        _ => return Ok(()),
                    };
                    charge(k.len() + 48, 1)?;
                    map.insert(k.clone(), container);
                }
                let Some(next) = map.get_mut(k) else {
                    return Ok(());
                };
                cur = next;
            }
            (JsonValue::Array(arr), PathSeg::Index(idx)) => {
                if *idx == arr.len() && create_missing && suffix_creatable {
                    let container = match next_seg {
                        PathSeg::Field(_) => JsonValue::Object(Map::new()),
                        PathSeg::Index(0) | PathSeg::Append => JsonValue::Array(Vec::new()),
                        _ => return Ok(()),
                    };
                    charge(48, 1)?;
                    arr.push(container);
                }
                let Some(next) = arr.get_mut(*idx) else {
                    return Ok(());
                };
                cur = next;
            }
            (JsonValue::Array(arr), PathSeg::FromEnd(n)) => {
                let Some(idx) = arr.len().checked_sub(*n) else {
                    return Ok(());
                };
                let Some(next) = arr.get_mut(idx) else {
                    return Ok(());
                };
                cur = next;
            }
            _ => return Ok(()),
        }
    }
    match (cur, &segs[segs.len() - 1]) {
        (JsonValue::Object(map), PathSeg::Field(k)) => {
            let exists = map.contains_key(k);
            match mode {
                MutMode::Set => {
                    charge(k.len() + 32, 1)?;
                    map.insert(k.clone(), val);
                }
                MutMode::Insert if !exists => {
                    charge(k.len() + 32, 1)?;
                    map.insert(k.clone(), val);
                }
                MutMode::Replace if exists => {
                    charge(k.len() + 32, 1)?;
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
    Ok(())
}

fn apply_remove(doc: &mut JsonValue, segs: &[PathSeg]) -> Result<(), HpqlError> {
    if segs.is_empty() {
        return Ok(());
    }
    let mut cur = doc;
    for seg in &segs[..segs.len() - 1] {
        charge(0, 1)?;
        match (cur, seg) {
            (JsonValue::Object(map), PathSeg::Field(k)) => {
                let Some(next) = map.get_mut(k) else {
                    return Ok(());
                };
                cur = next;
            }
            (JsonValue::Array(arr), PathSeg::Index(idx)) => {
                let Some(next) = arr.get_mut(*idx) else {
                    return Ok(());
                };
                cur = next;
            }
            (JsonValue::Array(arr), PathSeg::FromEnd(n)) => {
                let Some(idx) = arr.len().checked_sub(*n) else {
                    return Ok(());
                };
                let Some(next) = arr.get_mut(idx) else {
                    return Ok(());
                };
                cur = next;
            }
            _ => return Ok(()),
        }
    }
    match (cur, &segs[segs.len() - 1]) {
        (JsonValue::Object(map), PathSeg::Field(k)) => {
            charge(0, 1)?;
            map.remove(k);
        }
        (JsonValue::Array(arr), PathSeg::Index(idx)) if *idx < arr.len() => {
            charge(0, (arr.len() - *idx).max(1))?;
            arr.remove(*idx);
        }
        (JsonValue::Array(arr), PathSeg::FromEnd(n)) => {
            if let Some(idx) = arr.len().checked_sub(*n) {
                charge(0, (arr.len() - idx).max(1))?;
                arr.remove(idx);
            }
        }
        _ => {}
    }
    Ok(())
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
        JsonValue::Bool(b) => Ok(if super::is_sqlite_mode() {
            Value::I64(i64::from(*b))
        } else {
            Value::Bool(*b)
        }),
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
        Value::Bool(b) => Ok(if super::is_sqlite_mode() {
            JsonValue::Number(u8::from(*b).into())
        } else {
            JsonValue::Bool(*b)
        }),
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
            charge(s.len().saturating_mul(4), 1 + s.len() / 64)?;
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

struct BudgetedJsonWriter {
    buf: Vec<u8>,
    limit_err: Option<HpqlError>,
}

impl std::io::Write for BudgetedJsonWriter {
    fn write(&mut self, data: &[u8]) -> std::io::Result<usize> {
        if let Err(err) = charge(data.len(), 1) {
            self.limit_err = Some(err);
            return Err(std::io::Error::other("query budget exceeded"));
        }
        self.buf.extend_from_slice(data);
        Ok(data.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

pub(crate) fn serialize_json_value(v: &JsonValue) -> Result<Value, HpqlError> {
    let mut writer = BudgetedJsonWriter {
        buf: Vec::new(),
        limit_err: None,
    };
    if let Err(e) = serde_json::to_writer(&mut writer, v) {
        if let Some(err) = writer.limit_err {
            return Err(err);
        }
        return Err(HpqlError::Storage(format!(
            "JSON serialization failed: {e}"
        )));
    }
    let serialized = String::from_utf8(writer.buf)
        .map_err(|e| HpqlError::Storage(format!("JSON UTF-8 serialization failed: {e}")))?;
    Ok(Value::Json(serialized))
}

// ---------------------------------------------------------------------------
// Zero-DOM single-pass validating streaming JSON scanner
// ---------------------------------------------------------------------------

const MAX_STREAM_JSON_DEPTH: usize = 96;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct ByteSpan {
    start: usize,
    end: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum StreamScan {
    Matched(ByteSpan),
    NotFound,
    /// Encountered malformed JSON, `\uXXXX` escapes, deep nesting, or extreme
    /// exponents; caller falls back to `serde_json` for identical semantics.
    Fallback,
}

#[inline]
fn scoped_json_cache_active() -> bool {
    SCOPED_JSON_CACHE.with(|c| c.borrow().is_some())
}

struct JsonStreamScanner<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> JsonStreamScanner<'a> {
    #[inline]
    const fn new(raw: &'a str) -> Self {
        Self {
            bytes: raw.as_bytes(),
            pos: 0,
        }
    }

    #[inline]
    fn skip_ws(&mut self) {
        while self.pos < self.bytes.len()
            && matches!(self.bytes[self.pos], b' ' | b'\t' | b'\r' | b'\n')
        {
            self.pos += 1;
        }
    }

    /// Scans and validates a JSON string literal `"..."`. Returns `Some((inner_start, inner_end, has_escape))`.
    /// Falls back on `\uXXXX` escapes so `serde_json` performs strict UTF-16 surrogate checks.
    #[inline]
    fn scan_string(&mut self) -> Option<(usize, usize, bool)> {
        if self.bytes.get(self.pos) != Some(&b'"') {
            return None;
        }
        self.pos += 1;
        let inner_start = self.pos;
        let mut has_escape = false;
        while self.pos < self.bytes.len() {
            let b = self.bytes[self.pos];
            if b == b'"' {
                let inner_end = self.pos;
                self.pos += 1;
                return Some((inner_start, inner_end, has_escape));
            }
            if b == b'\\' {
                has_escape = true;
                self.pos += 1;
                let esc = *self.bytes.get(self.pos)?;
                match esc {
                    b'"' | b'\\' | b'/' | b'b' | b'f' | b'n' | b'r' | b't' => self.pos += 1,
                    // Delegate `\uXXXX` (including surrogate pair validation) to serde_json.
                    _ => return None,
                }
                continue;
            }
            if b < 0x20 {
                return None;
            }
            self.pos += 1;
        }
        None
    }

    /// Scans and validates an RFC 8259 JSON number. Falls back on extreme exponents
    /// (`> 3` exponent digits) or oversized integer literals so `serde_json` handles range errors.
    fn scan_number(&mut self) -> Option<()> {
        let len = self.bytes.len();
        if self.pos < len && self.bytes[self.pos] == b'-' {
            self.pos += 1;
        }
        let first = *self.bytes.get(self.pos)?;
        if first == b'0' {
            self.pos += 1;
        } else if first.is_ascii_digit() {
            self.pos += 1;
            let int_start = self.pos;
            while self.pos < len && self.bytes[self.pos].is_ascii_digit() {
                self.pos += 1;
            }
            if self.pos - int_start > 17 {
                // Near/beyond i64::MAX: delegate exact overflow semantics to serde_json.
                return None;
            }
        } else {
            return None;
        }
        if self.pos < len && self.bytes[self.pos] == b'.' {
            self.pos += 1;
            let frac_start = self.pos;
            while self.pos < len && self.bytes[self.pos].is_ascii_digit() {
                self.pos += 1;
            }
            if self.pos == frac_start {
                return None;
            }
        }
        if self.pos < len && matches!(self.bytes[self.pos], b'e' | b'E') {
            self.pos += 1;
            if self.pos < len && matches!(self.bytes[self.pos], b'+' | b'-') {
                self.pos += 1;
            }
            let exp_start = self.pos;
            while self.pos < len && self.bytes[self.pos].is_ascii_digit() {
                self.pos += 1;
            }
            let exp_digits = self.pos - exp_start;
            if exp_digits == 0 || exp_digits > 2 {
                // Delegate large exponents (e.g. 1e400 overflow) to serde_json.
                return None;
            }
        }
        Some(())
    }

    /// Validates a single JSON value while descending along `segs` (if `active`).
    /// Returns `Some(found_span)` if the value is valid RFC 8259 JSON, or `None` to fall back.
    #[allow(clippy::too_many_lines, clippy::option_option)]
    fn scan_value(
        &mut self,
        segs: &[PathSeg],
        active: bool,
        depth: usize,
    ) -> Option<Option<ByteSpan>> {
        if depth > MAX_STREAM_JSON_DEPTH {
            return None;
        }
        self.skip_ws();
        let start = self.pos;
        let first = *self.bytes.get(self.pos)?;
        let record_self = active && segs.is_empty();
        let mut found: Option<ByteSpan> = None;

        match first {
            b'{' => {
                self.pos += 1;
                self.skip_ws();
                let target_field = if active {
                    match segs.first() {
                        Some(PathSeg::Field(name)) => Some(name.as_bytes()),
                        _ => None,
                    }
                } else {
                    None
                };
                if self.bytes.get(self.pos) == Some(&b'}') {
                    self.pos += 1;
                } else {
                    loop {
                        self.skip_ws();
                        let (kstart, kend, has_esc) = self.scan_string()?;
                        let key_matches = if let Some(target) = target_field {
                            if has_esc {
                                return None;
                            }
                            &self.bytes[kstart..kend] == target
                        } else {
                            false
                        };
                        self.skip_ws();
                        if self.bytes.get(self.pos) != Some(&b':') {
                            return None;
                        }
                        self.pos += 1;
                        let child_res = if key_matches {
                            self.scan_value(&segs[1..], true, depth + 1)?
                        } else {
                            self.scan_value(&[], false, depth + 1)?
                        };
                        if key_matches {
                            // Keep last matching key's result to match `serde_json::Map` semantics.
                            found = child_res;
                        }
                        self.skip_ws();
                        match self.bytes.get(self.pos) {
                            Some(&b',') => self.pos += 1,
                            Some(&b'}') => {
                                self.pos += 1;
                                break;
                            }
                            _ => return None,
                        }
                    }
                }
            }
            b'[' => {
                self.pos += 1;
                self.skip_ws();
                let target_idx = if active {
                    match segs.first() {
                        Some(PathSeg::Index(idx)) => Some(*idx),
                        _ => None,
                    }
                } else {
                    None
                };
                if self.bytes.get(self.pos) == Some(&b']') {
                    self.pos += 1;
                } else {
                    let mut idx = 0usize;
                    loop {
                        let elem_matches = target_idx == Some(idx);
                        let child_res = if elem_matches {
                            self.scan_value(&segs[1..], true, depth + 1)?
                        } else {
                            self.scan_value(&[], false, depth + 1)?
                        };
                        if elem_matches {
                            found = child_res;
                        }
                        idx += 1;
                        self.skip_ws();
                        match self.bytes.get(self.pos) {
                            Some(&b',') => self.pos += 1,
                            Some(&b']') => {
                                self.pos += 1;
                                break;
                            }
                            _ => return None,
                        }
                    }
                }
            }
            b'"' => {
                self.scan_string()?;
            }
            b't' => {
                if self.bytes.get(self.pos..self.pos + 4) != Some(b"true") {
                    return None;
                }
                self.pos += 4;
            }
            b'f' => {
                if self.bytes.get(self.pos..self.pos + 5) != Some(b"false") {
                    return None;
                }
                self.pos += 5;
            }
            b'n' => {
                if self.bytes.get(self.pos..self.pos + 4) != Some(b"null") {
                    return None;
                }
                self.pos += 4;
            }
            b'-' | b'0'..=b'9' => {
                self.scan_number()?;
            }
            _ => return None,
        }

        if record_self {
            found = Some(ByteSpan {
                start,
                end: self.pos,
            });
        }
        Some(found)
    }
}

fn stream_scan_json(raw: &str, segs: &[PathSeg]) -> StreamScan {
    let mut scanner = JsonStreamScanner::new(raw);
    let Some(found) = scanner.scan_value(segs, true, 0) else {
        return StreamScan::Fallback;
    };
    scanner.skip_ws();
    if scanner.pos != scanner.bytes.len() {
        return StreamScan::Fallback;
    }
    match found {
        Some(span) => StreamScan::Matched(span),
        None => StreamScan::NotFound,
    }
}

fn decode_json_slice(slice: &str) -> Result<Value, HpqlError> {
    let bytes = slice.as_bytes();
    match bytes.first().copied() {
        Some(b'n') => Ok(Value::Null),
        Some(b't') => Ok(Value::Bool(true)),
        Some(b'f') => Ok(Value::Bool(false)),
        Some(b'"') => {
            let inner = &slice[1..slice.len() - 1];
            if !inner.as_bytes().contains(&b'\\') {
                charge(inner.len(), 0)?;
                return Ok(Value::Str(inner.to_owned()));
            }
            let parsed: String =
                serde_json::from_str(slice).map_err(|e| HpqlError::TypeMismatch {
                    expected: "valid JSON".to_owned(),
                    actual: format!("malformed JSON: {e}"),
                })?;
            charge(parsed.len(), 0)?;
            Ok(Value::Str(parsed))
        }
        Some(b'-' | b'0'..=b'9') => {
            if !bytes.iter().any(|&b| matches!(b, b'.' | b'e' | b'E'))
                && let Ok(i) = slice.parse::<i64>()
            {
                return Ok(Value::I64(i));
            }
            if let Ok(f) = slice.parse::<f64>()
                && f.is_finite()
            {
                return Ok(Value::F64(f));
            }
            let jv: JsonValue =
                serde_json::from_str(slice).map_err(|e| HpqlError::TypeMismatch {
                    expected: "valid JSON".to_owned(),
                    actual: format!("malformed JSON: {e}"),
                })?;
            json_to_hpql_value(&jv)
        }
        Some(b'{' | b'[') => {
            charge(slice.len().saturating_mul(4), 1 + slice.len() / 64)?;
            let jv: JsonValue =
                serde_json::from_str(slice).map_err(|e| HpqlError::TypeMismatch {
                    expected: "valid JSON".to_owned(),
                    actual: format!("malformed JSON: {e}"),
                })?;
            json_to_hpql_value(&jv)
        }
        _ => Err(HpqlError::TypeMismatch {
            expected: "valid JSON".to_owned(),
            actual: "malformed JSON".to_owned(),
        }),
    }
}

fn json_slice_type_name(slice: &str) -> Option<&'static str> {
    let bytes = slice.as_bytes();
    match bytes.first().copied()? {
        b'n' => Some("null"),
        b't' => Some("true"),
        b'f' => Some("false"),
        b'"' => Some("text"),
        b'[' => Some("array"),
        b'{' => Some("object"),
        b'-' | b'0'..=b'9' => {
            if !bytes.iter().any(|&b| matches!(b, b'.' | b'e' | b'E'))
                && slice.parse::<i64>().is_ok()
            {
                Some("integer")
            } else {
                Some("real")
            }
        }
        _ => None,
    }
}

fn json_slice_array_len(slice: &str) -> Option<usize> {
    let mut scanner = JsonStreamScanner::new(slice);
    scanner.skip_ws();
    if scanner.bytes.get(scanner.pos) != Some(&b'[') {
        return Some(0);
    }
    scanner.pos += 1;
    scanner.skip_ws();
    if scanner.bytes.get(scanner.pos) == Some(&b']') {
        return Some(0);
    }
    let mut count = 0usize;
    loop {
        scanner.scan_value(&[], false, 0)?;
        count += 1;
        scanner.skip_ws();
        match scanner.bytes.get(scanner.pos) {
            Some(&b',') => scanner.pos += 1,
            Some(&b']') => return Some(count),
            _ => return None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::opt::{VerifyFlags, VerifyScope};

    #[test]
    fn zero_dom_streaming_matches_serde_dom_across_edge_cases() -> Result<(), HpqlError> {
        let docs = [
            r#"{"a":1,"b":"hello","c":{"d":[10,20,30],"flag":true,"nil":null,"pi":3.5}}"#,
            r#"{"dup":1,"dup":2,"nested":{"dup":"first","dup":"second"}}"#,
            r#"{"esc":"line1\nline2\"q\"\\","arr":[[1,2],{},[]],"neg":-42,"sci":1.25e2}"#,
            r#"{"unicode":"こんにちは","space key":"ok"}"#,
            r#"{"escaped_key\n":7,"u":"\u0041"}"#,
        ];
        let paths = [
            "$",
            "$.a",
            "$.b",
            "$.c",
            "$.c.d",
            "$.c.d[1]",
            "$.c.d[9]",
            "$.c.flag",
            "$.c.nil",
            "$.c.pi",
            "$.dup",
            "$.nested.dup",
            "$.esc",
            "$.arr[0][1]",
            "$.arr[1]",
            "$.neg",
            "$.sci",
            "$.unicode",
            "$.\"space key\"",
            "$.u",
            "$.missing",
        ];

        for doc in docs {
            let v_doc = Value::Str(doc.to_owned());
            let fast_valid = evaluate("json_valid", std::slice::from_ref(&v_doc))?;
            let dom_valid = {
                let _s = VerifyScope::enter(VerifyFlags::DISABLE_PLAN_OPT);
                evaluate("json_valid", std::slice::from_ref(&v_doc))?
            };
            assert_eq!(fast_valid, dom_valid);
            assert_eq!(fast_valid, Value::I64(1));

            for path in paths {
                let v_path = Value::Str(path.to_owned());
                for func in ["json_extract", "json_type", "json_array_length"] {
                    let fast = evaluate(func, &[v_doc.clone(), v_path.clone()])?;
                    let dom = {
                        let _s = VerifyScope::enter(VerifyFlags::DISABLE_PLAN_OPT);
                        evaluate(func, &[v_doc.clone(), v_path.clone()])?
                    };
                    assert_eq!(fast, dom, "mismatch on {func}({doc}, {path})");
                }
            }
        }

        // Malformed JSON must still fail identically even when target key appears early!
        let bad_doc = Value::Str(r#"{"a": 1, BAD}"#.to_owned());
        let p = Value::Str("$.a".to_owned());
        assert!(evaluate("json_extract", &[bad_doc.clone(), p]).is_err());
        assert_eq!(evaluate("json_valid", &[bad_doc])?, Value::I64(0));
        Ok(())
    }
}
