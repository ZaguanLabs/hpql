//! Official Node.js / TypeScript N-API bindings for `hpql-embedded` (`@hpql/embedded`).
//!
//! Exposes both synchronous methods (for worker threads / scripts) and non-blocking async
//! methods executing on libuv's worker pool via `napi::Task` / `AsyncTask`.

use std::ops::ControlFlow;
use std::sync::{Arc, Mutex, Weak};

use hpql_core::{HpqlError, Row, Value};
use hpql_crypto::MasterKey;
use hpql_embedded::{
    Database, ExecOutcome, FtsQueryMode, FtsSearchOptions, FulltextHit, OpenOptions,
    OwnedBulkLoader, OwnedEmbeddedTx, PreparedSql, PreparedStatement, QueryParams, Rows,
    SqliteImportOptions, SqliteImportStats, StorageDurability, TraversePlan,
};
use napi::bindgen_prelude::*;
use napi::{Env, Task, ValueType, sys};
use napi_derive::napi;

const MAX_SAFE_INT: i64 = 9_007_199_254_740_991;
const MIN_SAFE_INT: i64 = -9_007_199_254_740_991;

fn classify_error_code(err: &HpqlError) -> &'static str {
    match err {
        HpqlError::Corrupt(_) => "CORRUPT",
        HpqlError::TransactionConflict => "CONFLICT",
        HpqlError::CommitOutcomeUnknown(_) => "COMMIT_OUTCOME_UNKNOWN",
        HpqlError::Syntax { .. } | HpqlError::InvalidIdentifier(_) => "SYNTAX",
        HpqlError::UnindexedQuery { .. } => "UNINDEXED",
        HpqlError::TypeMismatch { .. } => "TYPE_MISMATCH",
        HpqlError::TransactionState(_) => "TX_STATE",
        HpqlError::Crypto(_) => "CRYPTO",
        HpqlError::ResourceLimit(_) => "RESOURCE_LIMIT",
        HpqlError::AuthFailed => "AUTH",
        HpqlError::PermissionDenied(_) => "PERMISSION",
        HpqlError::Resnapshot => "RESNAPSHOT",
        HpqlError::Wire(_) => "WIRE",
        HpqlError::Storage(msg) => {
            let lower = msg.to_ascii_lowercase();
            if lower.contains("unique")
                || lower.contains("duplicate")
                || lower.contains("foreign key")
                || lower.contains("not null")
                || lower.contains("cannot be null")
                || lower.contains("constraint")
                || lower.contains("primary key violation")
                || lower.contains("already exists")
            {
                "CONSTRAINT"
            } else {
                "STORAGE"
            }
        }
        _ => "STORAGE",
    }
}

fn to_napi_err(err: HpqlError) -> Error {
    let code = classify_error_code(&err);
    Error::new(Status::GenericFailure, format!("[HPQL_{code}] {err}"))
}

fn state_err(code: &str, msg: &str) -> Error {
    Error::new(Status::GenericFailure, format!("[HPQL_{code}] {msg}"))
}

fn parse_durability(s: &str) -> Result<StorageDurability> {
    match s.to_ascii_lowercase().as_str() {
        "full" => Ok(StorageDurability::Full),
        "normal" => Ok(StorageDurability::Normal),
        "none" => Ok(StorageDurability::None),
        other => Err(state_err(
            "SYNTAX",
            &format!("invalid durability `{other}` (expected `full`, `normal`, or `none`)"),
        )),
    }
}

fn format_durability(d: StorageDurability) -> String {
    match d {
        StorageDurability::Full => "full".to_owned(),
        StorageDurability::Normal => "normal".to_owned(),
        StorageDurability::None => "none".to_owned(),
    }
}

fn format_decimal(mantissa: i128, scale: u8) -> String {
    if scale == 0 {
        return mantissa.to_string();
    }
    let sign = if mantissa < 0 { "-" } else { "" };
    let digits = mantissa.unsigned_abs().to_string();
    let scale_usize = usize::from(scale);
    if digits.len() <= scale_usize {
        let zeros = "0".repeat(scale_usize - digits.len());
        format!("{sign}0.{zeros}{digits}")
    } else {
        let split = digits.len() - scale_usize;
        format!("{sign}{}.{}", &digits[..split], &digits[split..])
    }
}

fn js_to_value<'env>(env: &'env Env, unknown: Unknown<'env>) -> Result<Value> {
    match unknown.get_type()? {
        ValueType::Undefined | ValueType::Null => Ok(Value::Null),
        ValueType::Boolean => Ok(Value::Bool(bool::from_unknown(unknown)?)),
        ValueType::Number => {
            let f = f64::from_unknown(unknown)?;
            if f.is_finite()
                && f.fract() == 0.0
                && (MIN_SAFE_INT as f64..=MAX_SAFE_INT as f64).contains(&f)
            {
                #[allow(clippy::cast_possible_truncation)]
                Ok(Value::I64(f as i64))
            } else {
                Ok(Value::F64(f))
            }
        }
        ValueType::BigInt => {
            let bi = BigInt::from_unknown(unknown)?;
            let (val, _lossless) = bi.get_i64();
            Ok(Value::I64(val))
        }
        ValueType::String => Ok(Value::Str(String::from_unknown(unknown)?)),
        ValueType::Object => {
            if unknown.is_typedarray()? {
                let mut ta_type = 0 as sys::napi_typedarray_type;
                let mut len = 0usize;
                let mut data_ptr = std::ptr::null_mut();
                let mut ab = std::ptr::null_mut();
                let mut byte_off = 0usize;
                // SAFETY: `unknown.is_typedarray()` verified this value is a valid JS TypedArray.
                let status = unsafe {
                    sys::napi_get_typedarray_info(
                        env.raw(),
                        unknown.raw(),
                        &mut ta_type,
                        &mut len,
                        &mut data_ptr,
                        &mut ab,
                        &mut byte_off,
                    )
                };
                if status == sys::Status::napi_ok && ta_type == sys::TypedarrayType::float32_array {
                    let f32s = Float32Array::from_unknown(unknown)?;
                    return Ok(Value::VecF32(f32s.to_vec()));
                }
                let u8s = Uint8Array::from_unknown(unknown)?;
                return Ok(Value::Bytes(u8s.to_vec()));
            }
            if unknown.is_buffer()? {
                let buf = Buffer::from_unknown(unknown)?;
                return Ok(Value::Bytes(buf.to_vec()));
            }
            // Fallback: convert plain JS object/array via serde_json::Value -> Value::Json.
            let jv: serde_json::Value = env.from_js_value(unknown)?;
            Ok(Value::Json(jv.to_string()))
        }
        other => Err(state_err(
            "TYPE_MISMATCH",
            &format!("unsupported JS parameter type `{other:?}`"),
        )),
    }
}

const POS_PARAM_NAMES: [&str; 32] = [
    "1", "2", "3", "4", "5", "6", "7", "8", "9", "10", "11", "12", "13", "14", "15", "16", "17",
    "18", "19", "20", "21", "22", "23", "24", "25", "26", "27", "28", "29", "30", "31", "32",
];

#[inline]
fn pos_param_key(idx: usize) -> String {
    POS_PARAM_NAMES
        .get(idx)
        .map_or_else(|| (idx + 1).to_string(), |s| (*s).to_owned())
}

fn value_to_js<'env>(env: &'env Env, value: Value, safe_integers: bool) -> Result<Unknown<'env>> {
    match value {
        Value::Null => Null.into_unknown(env),
        Value::Bool(b) => b.into_unknown(env),
        Value::I32(n) | Value::Date(n) => n.into_unknown(env),
        Value::I64(n) | Value::Timestamp(n) => {
            if safe_integers || !(MIN_SAFE_INT..=MAX_SAFE_INT).contains(&n) {
                BigInt::from(n).into_unknown(env)
            } else {
                #[allow(clippy::cast_precision_loss)]
                (n as f64).into_unknown(env)
            }
        }
        Value::F64(f) => f.into_unknown(env),
        Value::Decimal { mantissa, scale } => format_decimal(mantissa, scale).into_unknown(env),
        Value::Str(s) => s.into_unknown(env),
        Value::Uuid(u) => u.to_string().into_unknown(env),
        Value::Bytes(b) => Uint8Array::new(b).into_unknown(env),
        Value::VecF32(v) => Float32Array::new(v).into_unknown(env),
        Value::Json(raw) => {
            if let Ok(jv) = serde_json::from_str::<serde_json::Value>(&raw) {
                env.to_js_value(&jv)
            } else {
                raw.into_unknown(env)
            }
        }
        Value::NestedRows(rows) => {
            let mut arr = env.create_array(u32::try_from(rows.len()).unwrap_or(0))?;
            for (i, row) in rows.into_iter().enumerate() {
                let mut inner = env.create_array(u32::try_from(row.values.len()).unwrap_or(0))?;
                for (j, v) in row.values.into_iter().enumerate() {
                    inner.set(
                        u32::try_from(j).unwrap_or(0),
                        value_to_js(env, v, safe_integers)?,
                    )?;
                }
                arr.set(u32::try_from(i).unwrap_or(0), inner)?;
            }
            arr.into_unknown(env)
        }
        _ => Null.into_unknown(env),
    }
}

/// Parses either a named parameter object (`{ k: v }`) OR a positional parameter array (`[v1, v2, ...]`)
/// binding 1-based parameter names (`"1"`, `"2"`, ...) matching `$1`, `$2`, ...
fn parse_params<'env>(env: &'env Env, params: Option<Unknown<'env>>) -> Result<QueryParams> {
    let mut out = QueryParams::new();
    let Some(unknown) = params else {
        return Ok(out);
    };
    match unknown.get_type()? {
        ValueType::Undefined | ValueType::Null => Ok(out),
        ValueType::Object => {
            if unknown.is_array()? {
                let arr = Array::from_unknown(unknown)?;
                let len = arr.len() as usize;
                out.reserve(len);
                for i in 0..arr.len() {
                    let val: Unknown<'env> = arr
                        .get(i)?
                        .ok_or_else(|| state_err("TYPE_MISMATCH", "missing array parameter"))?;
                    out.insert(pos_param_key(i as usize), js_to_value(env, val)?);
                }
                return Ok(out);
            }
            let obj = Object::from_unknown(unknown)?;
            let keys = Object::keys(&obj)?;
            out.reserve(keys.len());
            for key in keys {
                let val: Unknown<'env> = obj.get_named_property(&key)?;
                out.insert(key, js_to_value(env, val)?);
            }
            Ok(out)
        }
        other => Err(state_err(
            "TYPE_MISMATCH",
            &format!("expected params object or array, got `{other:?}`"),
        )),
    }
}

/// Fast zero-`HashMap` positional parameter parser for hot sync prepared queries.
/// Returns `Ok(Some(values))` when `params` is `None`/null/undefined or a short JS array (`<= 32`),
/// otherwise `Ok(None)` so callers fall back to `parse_params`.
fn try_parse_fast_positional<'env>(
    env: &'env Env,
    params: Option<&Unknown<'env>>,
) -> Result<Option<Vec<Value>>> {
    let Some(unknown) = params else {
        return Ok(Some(Vec::new()));
    };
    match unknown.get_type()? {
        ValueType::Undefined | ValueType::Null => Ok(Some(Vec::new())),
        ValueType::Object if unknown.is_array()? => {
            let arr = Array::from_unknown(*unknown)?;
            let len = arr.len() as usize;
            if len > POS_PARAM_NAMES.len() {
                return Ok(None);
            }
            let mut out = Vec::with_capacity(len);
            for i in 0..arr.len() {
                let val: Unknown<'env> = arr
                    .get(i)?
                    .ok_or_else(|| state_err("TYPE_MISMATCH", "missing array parameter"))?;
                out.push(js_to_value(env, val)?);
            }
            Ok(Some(out))
        }
        _ => Ok(None),
    }
}

fn parse_value_array<'env>(env: &'env Env, arr: Array<'env>) -> Result<Vec<Value>> {
    let len = arr.len() as usize;
    let mut out = Vec::with_capacity(len);
    for i in 0..arr.len() {
        let item: Unknown<'env> = arr
            .get(i)?
            .ok_or_else(|| state_err("TYPE_MISMATCH", "missing array element"))?;
        out.push(js_to_value(env, item)?);
    }
    Ok(out)
}

fn rows_to_js_objects<'env>(
    env: &'env Env,
    columns: &[String],
    rows: Vec<Row>,
    safe_integers: bool,
) -> Result<Array<'env>> {
    let mut arr = env.create_array(u32::try_from(rows.len()).unwrap_or(0))?;
    for (i, row) in rows.into_iter().enumerate() {
        let mut obj = Object::new(env)?;
        for (col, val) in columns.iter().zip(row.values) {
            obj.set_named_property(col, value_to_js(env, val, safe_integers)?)?;
        }
        arr.set(u32::try_from(i).unwrap_or(0), obj)?;
    }
    Ok(arr)
}

fn rows_to_js_arrays<'env>(
    env: &'env Env,
    rows: Vec<Row>,
    safe_integers: bool,
) -> Result<Array<'env>> {
    let mut arr = env.create_array(u32::try_from(rows.len()).unwrap_or(0))?;
    for (i, row) in rows.into_iter().enumerate() {
        let mut inner = env.create_array(u32::try_from(row.values.len()).unwrap_or(0))?;
        for (j, val) in row.values.into_iter().enumerate() {
            inner.set(
                u32::try_from(j).unwrap_or(0),
                value_to_js(env, val, safe_integers)?,
            )?;
        }
        arr.set(u32::try_from(i).unwrap_or(0), inner)?;
    }
    Ok(arr)
}

fn rows_to_js<'env>(
    env: &'env Env,
    columns: &[String],
    rows: Vec<Row>,
    return_arrays: bool,
    safe_integers: bool,
) -> Result<Array<'env>> {
    if return_arrays {
        rows_to_js_arrays(env, rows, safe_integers)
    } else {
        rows_to_js_objects(env, columns, rows, safe_integers)
    }
}

#[napi(object)]
#[derive(Clone, Copy, Default)]
pub struct JsQueryOptions {
    pub return_arrays: Option<bool>,
    pub safe_integers: Option<bool>,
}

#[napi(object)]
#[derive(Clone, Copy, Default)]
pub struct JsExecuteManyOptions {
    pub atomic: Option<bool>,
    pub return_arrays: Option<bool>,
    pub safe_integers: Option<bool>,
}

fn resolve_query_flags(opts: Option<JsQueryOptions>, default_safe_integers: bool) -> (bool, bool) {
    let return_arrays = opts.and_then(|o| o.return_arrays).unwrap_or(false);
    let safe_integers = opts
        .and_then(|o| o.safe_integers)
        .unwrap_or(default_safe_integers);
    (return_arrays, safe_integers)
}

pub struct OwnedRowsData {
    columns: Vec<String>,
    rows: Vec<Row>,
    next_cursor: Option<String>,
    affected: u64,
    last_insert_id: Option<i64>,
    return_arrays: bool,
    safe_integers: bool,
}

impl TypeName for OwnedRowsData {
    fn type_name() -> &'static str {
        "Array"
    }
    fn value_type() -> ValueType {
        ValueType::Object
    }
}

impl ToNapiValue for OwnedRowsData {
    // SAFETY: `raw_env` is a valid `napi_env` provided by Node-API for the duration of this call.
    unsafe fn to_napi_value(raw_env: sys::napi_env, val: Self) -> Result<sys::napi_value> {
        let env = Env::from_raw(raw_env);
        let arr = rows_to_js(
            &env,
            &val.columns,
            val.rows,
            val.return_arrays,
            val.safe_integers,
        )?;
        unsafe { Array::to_napi_value(raw_env, arr) }
    }
}

pub enum OwnedExecResult {
    Message(String),
    Explain(String),
    Rows(OwnedRowsData),
}

impl TypeName for OwnedExecResult {
    fn type_name() -> &'static str {
        "Object"
    }
    fn value_type() -> ValueType {
        ValueType::Object
    }
}

impl ToNapiValue for OwnedExecResult {
    // SAFETY: `raw_env` is a valid `napi_env` provided by Node-API for the duration of this call.
    unsafe fn to_napi_value(raw_env: sys::napi_env, val: Self) -> Result<sys::napi_value> {
        let env = Env::from_raw(raw_env);
        let obj = exec_result_to_js(&env, val)?;
        unsafe { Object::to_napi_value(raw_env, obj) }
    }
}

pub struct OwnedExecResults(Vec<OwnedExecResult>);

impl TypeName for OwnedExecResults {
    fn type_name() -> &'static str {
        "Array"
    }
    fn value_type() -> ValueType {
        ValueType::Object
    }
}

impl ToNapiValue for OwnedExecResults {
    // SAFETY: `raw_env` is a valid `napi_env` provided by Node-API for the duration of this call.
    unsafe fn to_napi_value(raw_env: sys::napi_env, val: Self) -> Result<sys::napi_value> {
        let env = Env::from_raw(raw_env);
        let mut arr = env.create_array(u32::try_from(val.0.len()).unwrap_or(0))?;
        for (i, item) in val.0.into_iter().enumerate() {
            arr.set(
                u32::try_from(i).unwrap_or(0),
                exec_result_to_js(&env, item)?,
            )?;
        }
        unsafe { Array::to_napi_value(raw_env, arr) }
    }
}

pub struct OwnedHits {
    hits: Vec<FulltextHit>,
    safe_integers: bool,
}

impl TypeName for OwnedHits {
    fn type_name() -> &'static str {
        "Array"
    }
    fn value_type() -> ValueType {
        ValueType::Object
    }
}

impl ToNapiValue for OwnedHits {
    // SAFETY: `raw_env` is a valid `napi_env` provided by Node-API for the duration of this call.
    unsafe fn to_napi_value(raw_env: sys::napi_env, val: Self) -> Result<sys::napi_value> {
        let env = Env::from_raw(raw_env);
        let arr = hits_to_js(&env, val.hits, val.safe_integers)?;
        unsafe { Array::to_napi_value(raw_env, arr) }
    }
}

pub struct OwnedFtsRows {
    hits: Vec<FulltextHit>,
    rows: OwnedRowsData,
}

impl TypeName for OwnedFtsRows {
    fn type_name() -> &'static str {
        "Object"
    }
    fn value_type() -> ValueType {
        ValueType::Object
    }
}

impl ToNapiValue for OwnedFtsRows {
    // SAFETY: `raw_env` is a valid `napi_env` provided by Node-API for the duration of this call.
    unsafe fn to_napi_value(raw_env: sys::napi_env, val: Self) -> Result<sys::napi_value> {
        let env = Env::from_raw(raw_env);
        let mut obj = Object::new(&env)?;
        obj.set_named_property("hits", hits_to_js(&env, val.hits, val.rows.safe_integers)?)?;
        let js_rows = rows_to_js(
            &env,
            &val.rows.columns,
            val.rows.rows,
            val.rows.return_arrays,
            val.rows.safe_integers,
        )?;
        obj.set_named_property("columns", val.rows.columns)?;
        obj.set_named_property("rows", js_rows)?;
        unsafe { Object::to_napi_value(raw_env, obj) }
    }
}

pub struct OwnedTraverseHits {
    hits: Vec<(i64, usize)>,
    safe_integers: bool,
}

impl TypeName for OwnedTraverseHits {
    fn type_name() -> &'static str {
        "Array"
    }
    fn value_type() -> ValueType {
        ValueType::Object
    }
}

impl ToNapiValue for OwnedTraverseHits {
    // SAFETY: `raw_env` is a valid `napi_env` provided by Node-API for the duration of this call.
    unsafe fn to_napi_value(raw_env: sys::napi_env, val: Self) -> Result<sys::napi_value> {
        let env = Env::from_raw(raw_env);
        let mut arr = env.create_array(u32::try_from(val.hits.len()).unwrap_or(0))?;
        for (i, (node, hop)) in val.hits.into_iter().enumerate() {
            let mut item = Object::new(&env)?;
            item.set_named_property(
                "node",
                value_to_js(&env, Value::I64(node), val.safe_integers)?,
            )?;
            item.set_named_property("hop", u32::try_from(hop).unwrap_or(u32::MAX))?;
            arr.set(u32::try_from(i).unwrap_or(0), item)?;
        }
        unsafe { Array::to_napi_value(raw_env, arr) }
    }
}

fn extract_rows_data(rows: Rows, return_arrays: bool, safe_integers: bool) -> OwnedRowsData {
    let columns = rows.columns().to_vec();
    let next_cursor = rows.next_cursor().map(str::to_owned);
    let affected = rows.affected();
    let last_insert_id = rows.last_insert_id();
    let raw_rows: Vec<Row> = rows
        .iter()
        .map(|r| Row {
            values: r.values().to_vec(),
        })
        .collect();
    OwnedRowsData {
        columns,
        rows: raw_rows,
        next_cursor,
        affected,
        last_insert_id,
        return_arrays,
        safe_integers,
    }
}

fn extract_outcome(
    outcome: ExecOutcome,
    return_arrays: bool,
    safe_integers: bool,
) -> OwnedExecResult {
    match outcome {
        ExecOutcome::Message(m) => OwnedExecResult::Message(m),
        ExecOutcome::Explain(e) => OwnedExecResult::Explain(e),
        ExecOutcome::Rows(r) => {
            OwnedExecResult::Rows(extract_rows_data(r, return_arrays, safe_integers))
        }
    }
}

fn exec_result_to_js<'env>(env: &'env Env, res: OwnedExecResult) -> Result<Object<'env>> {
    let mut obj = Object::new(env)?;
    match res {
        OwnedExecResult::Message(msg) => {
            obj.set_named_property("kind", "message")?;
            obj.set_named_property("message", msg)?;
        }
        OwnedExecResult::Explain(plan) => {
            obj.set_named_property("kind", "explain")?;
            obj.set_named_property("plan", plan)?;
        }
        OwnedExecResult::Rows(data) => {
            obj.set_named_property("kind", "rows")?;
            let safe_integers = data.safe_integers;
            let js_rows = rows_to_js(
                env,
                &data.columns,
                data.rows,
                data.return_arrays,
                safe_integers,
            )?;
            obj.set_named_property("columns", data.columns)?;
            obj.set_named_property("rows", js_rows)?;
            match data.next_cursor {
                Some(c) => obj.set_named_property("nextCursor", c)?,
                None => obj.set_named_property("nextCursor", Null)?,
            }
            #[allow(clippy::cast_precision_loss)]
            obj.set_named_property("affected", data.affected as f64)?;
            match data.last_insert_id {
                Some(id) => obj.set_named_property(
                    "lastInsertId",
                    value_to_js(env, Value::I64(id), safe_integers)?,
                )?,
                None => obj.set_named_property("lastInsertId", Null)?,
            }
        }
    }
    Ok(obj)
}

fn hits_to_js<'env>(
    env: &'env Env,
    hits: Vec<FulltextHit>,
    safe_integers: bool,
) -> Result<Array<'env>> {
    let mut arr = env.create_array(u32::try_from(hits.len()).unwrap_or(0))?;
    for (i, hit) in hits.into_iter().enumerate() {
        let mut obj = Object::new(env)?;
        obj.set_named_property(
            "rowid",
            value_to_js(env, Value::I64(hit.rowid), safe_integers)?,
        )?;
        obj.set_named_property("pk", value_to_js(env, hit.pk, safe_integers)?)?;
        obj.set_named_property("score", hit.score)?;
        arr.set(u32::try_from(i).unwrap_or(0), obj)?;
    }
    Ok(arr)
}

#[napi(object)]
pub struct JsOpenOptions {
    pub encryption_mode: Option<String>,
    pub encryption_key: Option<Uint8Array>,
    pub encryption_key_file: Option<String>,
    pub encryption_passphrase: Option<String>,
    pub cache_bytes: Option<f64>,
    pub search_cache_bytes: Option<f64>,
    pub durability: Option<String>,
    pub strict_indexes: Option<bool>,
    pub database: Option<String>,
    pub create_if_missing: Option<bool>,
    pub read_only: Option<bool>,
    pub auto_compact_segments: Option<u32>,
    pub safe_integers: Option<bool>,
}

#[napi(object)]
pub struct JsFtsOptions {
    pub limit: u32,
    pub mode: Option<String>,
    pub min_should_match: Option<u32>,
    pub max_postings_per_term: Option<u32>,
    pub early_stop: Option<bool>,
}

impl JsFtsOptions {
    fn to_rust(&self) -> Result<FtsSearchOptions> {
        let mut opts = FtsSearchOptions::new(self.limit as usize);
        if let Some(m) = &self.mode {
            match m.to_ascii_lowercase().as_str() {
                "and" => opts = opts.mode(FtsQueryMode::And),
                "or" => {
                    let min_m = self.min_should_match.unwrap_or(1).max(1) as usize;
                    opts = opts.mode(FtsQueryMode::Or {
                        min_should_match: min_m,
                    });
                }
                other => {
                    return Err(state_err(
                        "SYNTAX",
                        &format!("invalid FTS mode `{other}` (expected `and` or `or`)"),
                    ));
                }
            }
        }
        if let Some(cap) = self.max_postings_per_term {
            opts = opts.max_postings_per_term(Some(cap as usize));
        }
        if let Some(es) = self.early_stop {
            opts = opts.early_stop(es);
        }
        Ok(opts)
    }
}

enum BatchItem {
    Prepared(Arc<PreparedStatement>, QueryParams),
    PreparedSql(Arc<PreparedSql>, QueryParams),
    Sql(String, QueryParams),
}

fn parse_batch_items<'env>(
    env: &'env Env,
    stmts: Vec<Either3<String, &NativePreparedStatement, &NativePreparedSql>>,
    params_list: Array<'env>,
) -> Result<Vec<BatchItem>> {
    if stmts.len() != params_list.len() as usize {
        return Err(state_err(
            "TYPE_MISMATCH",
            "batch statements and params arrays must have identical lengths",
        ));
    }
    let mut out = Vec::with_capacity(stmts.len());
    for (i, stmt) in stmts.into_iter().enumerate() {
        let params_val: Option<Unknown<'env>> = params_list.get(u32::try_from(i).unwrap_or(0))?;
        let params = parse_params(env, params_val)?;
        match stmt {
            Either3::A(sql) => out.push(BatchItem::Sql(sql, params)),
            Either3::B(prep) => out.push(BatchItem::Prepared(Arc::clone(&prep.stmt), params)),
            Either3::C(prep_sql) => {
                out.push(BatchItem::PreparedSql(Arc::clone(&prep_sql.stmt), params));
            }
        }
    }
    Ok(out)
}

fn build_open_options(opts: Option<JsOpenOptions>) -> Result<OpenOptions> {
    let mut builder = OpenOptions::new();
    let Some(opts) = opts else {
        return Ok(builder);
    };
    if let Some(mode) = opts.encryption_mode {
        match mode.to_ascii_lowercase().as_str() {
            "none" | "unencrypted" => builder = builder.unencrypted(),
            "key" => {
                let raw = opts.encryption_key.ok_or_else(|| {
                    state_err(
                        "CRYPTO",
                        "encryptionMode `key` requires `encryptionKey` (32 bytes)",
                    )
                })?;
                let bytes: [u8; 32] = raw
                    .as_ref()
                    .try_into()
                    .map_err(|_| state_err("CRYPTO", "encryptionKey must be exactly 32 bytes"))?;
                builder = builder.encrypted_key(MasterKey::from_bytes(bytes));
            }
            "keyfile" | "key_file" => {
                let path = opts.encryption_key_file.ok_or_else(|| {
                    state_err(
                        "CRYPTO",
                        "encryptionMode `keyFile` requires `encryptionKeyFile`",
                    )
                })?;
                builder = builder.encrypted_key_file(path);
            }
            "passphrase" => {
                let pass = opts.encryption_passphrase.ok_or_else(|| {
                    state_err(
                        "CRYPTO",
                        "encryptionMode `passphrase` requires `encryptionPassphrase`",
                    )
                })?;
                builder = builder.encrypted_passphrase(pass);
            }
            other => {
                return Err(state_err(
                    "CRYPTO",
                    &format!("unknown encryptionMode `{other}`"),
                ));
            }
        }
    }
    if let Some(cb) = opts.cache_bytes {
        #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
        {
            builder = builder.cache_bytes(cb.max(0.0) as usize);
        }
    }
    if let Some(scb) = opts.search_cache_bytes {
        #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
        {
            builder = builder.search_cache_bytes(scb.max(0.0) as usize);
        }
    }
    if let Some(d) = opts.durability {
        builder = builder.durability(parse_durability(&d)?);
    }
    if let Some(strict) = opts.strict_indexes {
        builder = builder.strict_indexes(strict);
    }
    if let Some(db) = opts.database {
        builder = builder.database(db);
    }
    if let Some(create) = opts.create_if_missing {
        builder = builder.create_if_missing(create);
    }
    if let Some(ro) = opts.read_only {
        builder = builder.read_only(ro);
    }
    if let Some(n) = opts.auto_compact_segments {
        builder = builder.auto_compact_segments((n > 0).then_some(n as usize));
    }
    Ok(builder)
}

#[napi]
pub fn generate_encryption_key() -> Result<Uint8Array> {
    let key = MasterKey::generate();
    let mut raw = Vec::with_capacity(32);
    key.write_to(&mut raw)
        .map_err(|e| state_err("CRYPTO", &format!("failed to export key: {e}")))?;
    Ok(Uint8Array::new(raw))
}

// ---------- AsyncTask workers (run on libuv worker thread pool) ----------

pub struct ExecTask {
    db: Arc<Database>,
    sql: String,
    params: QueryParams,
    return_arrays: bool,
    safe_integers: bool,
}

#[napi]
impl Task for ExecTask {
    type Output = OwnedExecResult;
    type JsValue = OwnedExecResult;

    fn compute(&mut self) -> Result<Self::Output> {
        let outcome = self
            .db
            .execute(&self.sql, &self.params)
            .map_err(to_napi_err)?;
        Ok(extract_outcome(
            outcome,
            self.return_arrays,
            self.safe_integers,
        ))
    }

    fn resolve(&mut self, _env: Env, output: Self::Output) -> Result<Self::JsValue> {
        Ok(output)
    }
}

pub struct ExecManyTask {
    db: Arc<Database>,
    items: Vec<BatchItem>,
    atomic: bool,
    return_arrays: bool,
    safe_integers: bool,
}

fn run_batch_items_on_db(
    db: &Arc<Database>,
    items: &[BatchItem],
    atomic: bool,
    return_arrays: bool,
    safe_integers: bool,
) -> Result<Vec<OwnedExecResult>> {
    let mut results = Vec::with_capacity(items.len());
    if atomic {
        let mut tx = db.begin_transaction_owned().map_err(to_napi_err)?;
        for item in items {
            let res = match item {
                BatchItem::Prepared(stmt, params) => tx.execute_prepared(stmt, params),
                BatchItem::PreparedSql(stmt, params) => tx.execute_prepared_sql(stmt, params),
                BatchItem::Sql(sql, params) => tx.execute(sql, params),
            };
            match res {
                Ok(out) => results.push(extract_outcome(out, return_arrays, safe_integers)),
                Err(e) => {
                    let _ = tx.rollback();
                    return Err(to_napi_err(e));
                }
            }
        }
        tx.commit().map_err(to_napi_err)?;
    } else {
        for item in items {
            let out = match item {
                BatchItem::Prepared(stmt, params) => db.execute_prepared(stmt, params),
                BatchItem::PreparedSql(stmt, params) => db.execute_prepared_sql(stmt, params),
                BatchItem::Sql(sql, params) => db.execute(sql, params),
            }
            .map_err(to_napi_err)?;
            results.push(extract_outcome(out, return_arrays, safe_integers));
        }
    }
    Ok(results)
}

#[napi]
impl Task for ExecManyTask {
    type Output = OwnedExecResults;
    type JsValue = OwnedExecResults;

    fn compute(&mut self) -> Result<Self::Output> {
        let out = run_batch_items_on_db(
            &self.db,
            &self.items,
            self.atomic,
            self.return_arrays,
            self.safe_integers,
        )?;
        Ok(OwnedExecResults(out))
    }

    fn resolve(&mut self, _env: Env, output: Self::Output) -> Result<Self::JsValue> {
        Ok(output)
    }
}

pub struct ExecBatchTask {
    db: Arc<Database>,
    script: String,
}

#[napi]
impl Task for ExecBatchTask {
    type Output = u32;
    type JsValue = u32;

    fn compute(&mut self) -> Result<Self::Output> {
        let n = self.db.execute_batch(&self.script).map_err(to_napi_err)?;
        Ok(u32::try_from(n).unwrap_or(u32::MAX))
    }

    fn resolve(&mut self, _env: Env, output: Self::Output) -> Result<Self::JsValue> {
        Ok(output)
    }
}

pub struct QueryTask {
    db: Arc<Database>,
    sql: String,
    params: QueryParams,
    return_arrays: bool,
    safe_integers: bool,
}

#[napi]
impl Task for QueryTask {
    type Output = OwnedRowsData;
    type JsValue = OwnedRowsData;

    fn compute(&mut self) -> Result<Self::Output> {
        let rows = self
            .db
            .query(&self.sql, &self.params)
            .map_err(to_napi_err)?;
        Ok(extract_rows_data(
            rows,
            self.return_arrays,
            self.safe_integers,
        ))
    }

    fn resolve(&mut self, _env: Env, output: Self::Output) -> Result<Self::JsValue> {
        Ok(output)
    }
}

pub struct PreparedQueryTask {
    db: Arc<Database>,
    stmt: Arc<PreparedStatement>,
    params: QueryParams,
    return_arrays: bool,
    safe_integers: bool,
}

#[napi]
impl Task for PreparedQueryTask {
    type Output = OwnedRowsData;
    type JsValue = OwnedRowsData;

    fn compute(&mut self) -> Result<Self::Output> {
        let rows = self
            .db
            .query_prepared(&self.stmt, &self.params)
            .map_err(to_napi_err)?;
        Ok(extract_rows_data(
            rows,
            self.return_arrays,
            self.safe_integers,
        ))
    }

    fn resolve(&mut self, _env: Env, output: Self::Output) -> Result<Self::JsValue> {
        Ok(output)
    }
}

pub struct PreparedExecTask {
    db: Arc<Database>,
    stmt: Arc<PreparedStatement>,
    params: QueryParams,
    return_arrays: bool,
    safe_integers: bool,
}

#[napi]
impl Task for PreparedExecTask {
    type Output = OwnedExecResult;
    type JsValue = OwnedExecResult;

    fn compute(&mut self) -> Result<Self::Output> {
        let res = self
            .db
            .execute_prepared(&self.stmt, &self.params)
            .map_err(to_napi_err)?;
        Ok(extract_outcome(res, self.return_arrays, self.safe_integers))
    }

    fn resolve(&mut self, _env: Env, output: Self::Output) -> Result<Self::JsValue> {
        Ok(output)
    }
}

enum MaintOp {
    Flush,
    Checkpoint,
    Compact,
    CompactMinor,
    RefreshSnapshot,
}

pub struct MaintTask {
    db: Arc<Database>,
    op: MaintOp,
}

#[napi]
impl Task for MaintTask {
    type Output = bool;
    type JsValue = bool;

    fn compute(&mut self) -> Result<Self::Output> {
        match self.op {
            MaintOp::Flush => {
                self.db.flush().map_err(to_napi_err)?;
                Ok(true)
            }
            MaintOp::Checkpoint => {
                self.db.checkpoint().map_err(to_napi_err)?;
                Ok(true)
            }
            MaintOp::Compact => self.db.compact().map_err(to_napi_err),
            MaintOp::CompactMinor => self.db.compact_minor().map_err(to_napi_err),
            MaintOp::RefreshSnapshot => self.db.refresh_snapshot().map_err(to_napi_err),
        }
    }

    fn resolve(&mut self, _env: Env, output: Self::Output) -> Result<Self::JsValue> {
        Ok(output)
    }
}

pub struct FtsSearchTask {
    db: Arc<Database>,
    table: String,
    index_name: String,
    query: String,
    options: FtsSearchOptions,
    safe_integers: bool,
}

#[napi]
impl Task for FtsSearchTask {
    type Output = OwnedHits;
    type JsValue = OwnedHits;

    fn compute(&mut self) -> Result<Self::Output> {
        let hits = self
            .db
            .fts_search_with_options(&self.table, &self.index_name, &self.query, self.options)
            .map_err(to_napi_err)?;
        Ok(OwnedHits {
            hits,
            safe_integers: self.safe_integers,
        })
    }

    fn resolve(&mut self, _env: Env, output: Self::Output) -> Result<Self::JsValue> {
        Ok(output)
    }
}

pub struct FtsSearchRowsTask {
    db: Arc<Database>,
    table: String,
    index_name: String,
    query: String,
    options: FtsSearchOptions,
    filter_sql: Option<String>,
    params: QueryParams,
    select_cols: Vec<String>,
    return_arrays: bool,
    safe_integers: bool,
}

#[napi]
impl Task for FtsSearchRowsTask {
    type Output = OwnedFtsRows;
    type JsValue = OwnedFtsRows;

    fn compute(&mut self) -> Result<Self::Output> {
        let cols_ref: Vec<&str> = self.select_cols.iter().map(String::as_str).collect();
        let (hits, rows) = self
            .db
            .fts_search_rows(
                &self.table,
                &self.index_name,
                &self.query,
                self.options,
                self.filter_sql.as_deref(),
                &self.params,
                &cols_ref,
            )
            .map_err(to_napi_err)?;
        Ok(OwnedFtsRows {
            hits,
            rows: extract_rows_data(rows, self.return_arrays, self.safe_integers),
        })
    }

    fn resolve(&mut self, _env: Env, output: Self::Output) -> Result<Self::JsValue> {
        Ok(output)
    }
}

pub struct TraverseTask {
    db: Arc<Database>,
    plan: Arc<TraversePlan>,
    start: i64,
    allowed_kind: Option<String>,
    max_hops: usize,
    fan_out: usize,
    max_visited: usize,
    safe_integers: bool,
}

#[napi]
impl Task for TraverseTask {
    type Output = OwnedTraverseHits;
    type JsValue = OwnedTraverseHits;

    fn compute(&mut self) -> Result<Self::Output> {
        let hits = self
            .db
            .execute_traverse_i64(
                &self.plan,
                self.start,
                self.allowed_kind.as_deref(),
                self.max_hops,
                self.fan_out,
                self.max_visited,
            )
            .map_err(to_napi_err)?;
        Ok(OwnedTraverseHits {
            hits,
            safe_integers: self.safe_integers,
        })
    }

    fn resolve(&mut self, _env: Env, output: Self::Output) -> Result<Self::JsValue> {
        Ok(output)
    }
}

pub struct BulkFlushTask {
    loader: Arc<Mutex<Option<OwnedBulkLoader>>>,
    finish: bool,
}

#[napi]
impl Task for BulkFlushTask {
    type Output = u32;
    type JsValue = u32;

    fn compute(&mut self) -> Result<Self::Output> {
        let mut guard = self
            .loader
            .lock()
            .map_err(|_| state_err("STORAGE", "bulk loader lock poisoned"))?;
        let n = if self.finish {
            let loader = guard
                .take()
                .ok_or_else(|| state_err("TX_STATE", "bulk loader already finished"))?;
            loader.finish().map_err(to_napi_err)?
        } else {
            let loader = guard
                .as_mut()
                .ok_or_else(|| state_err("TX_STATE", "bulk loader already finished"))?;
            loader.flush_chunk().map_err(to_napi_err)?
        };
        Ok(u32::try_from(n).unwrap_or(u32::MAX))
    }

    fn resolve(&mut self, _env: Env, output: Self::Output) -> Result<Self::JsValue> {
        Ok(output)
    }
}

pub struct TxExecTask {
    tx: Arc<Mutex<Option<OwnedEmbeddedTx>>>,
    sql: String,
    params: QueryParams,
    return_arrays: bool,
    safe_integers: bool,
}

#[napi]
impl Task for TxExecTask {
    type Output = OwnedExecResult;
    type JsValue = OwnedExecResult;

    fn compute(&mut self) -> Result<Self::Output> {
        let mut guard = self
            .tx
            .lock()
            .map_err(|_| state_err("STORAGE", "transaction lock poisoned"))?;
        let tx = guard
            .as_mut()
            .ok_or_else(|| state_err("TX_STATE", "transaction already finished"))?;
        let res = tx.execute(&self.sql, &self.params).map_err(to_napi_err)?;
        Ok(extract_outcome(res, self.return_arrays, self.safe_integers))
    }

    fn resolve(&mut self, _env: Env, output: Self::Output) -> Result<Self::JsValue> {
        Ok(output)
    }
}

pub struct TxPreparedExecTask {
    tx: Arc<Mutex<Option<OwnedEmbeddedTx>>>,
    stmt: Arc<PreparedStatement>,
    params: QueryParams,
    return_arrays: bool,
    safe_integers: bool,
}

#[napi]
impl Task for TxPreparedExecTask {
    type Output = OwnedExecResult;
    type JsValue = OwnedExecResult;

    fn compute(&mut self) -> Result<Self::Output> {
        let mut guard = self
            .tx
            .lock()
            .map_err(|_| state_err("STORAGE", "transaction lock poisoned"))?;
        let tx = guard
            .as_mut()
            .ok_or_else(|| state_err("TX_STATE", "transaction already finished"))?;
        let res = tx
            .execute_prepared(&self.stmt, &self.params)
            .map_err(to_napi_err)?;
        Ok(extract_outcome(res, self.return_arrays, self.safe_integers))
    }

    fn resolve(&mut self, _env: Env, output: Self::Output) -> Result<Self::JsValue> {
        Ok(output)
    }
}

pub struct TxQueryTask {
    tx: Arc<Mutex<Option<OwnedEmbeddedTx>>>,
    sql: String,
    params: QueryParams,
    return_arrays: bool,
    safe_integers: bool,
}

#[napi]
impl Task for TxQueryTask {
    type Output = OwnedRowsData;
    type JsValue = OwnedRowsData;

    fn compute(&mut self) -> Result<Self::Output> {
        let mut guard = self
            .tx
            .lock()
            .map_err(|_| state_err("STORAGE", "transaction lock poisoned"))?;
        let tx = guard
            .as_mut()
            .ok_or_else(|| state_err("TX_STATE", "transaction already finished"))?;
        let rows = tx.query(&self.sql, &self.params).map_err(to_napi_err)?;
        Ok(extract_rows_data(
            rows,
            self.return_arrays,
            self.safe_integers,
        ))
    }

    fn resolve(&mut self, _env: Env, output: Self::Output) -> Result<Self::JsValue> {
        Ok(output)
    }
}

pub struct TxPreparedQueryTask {
    tx: Arc<Mutex<Option<OwnedEmbeddedTx>>>,
    stmt: Arc<PreparedStatement>,
    params: QueryParams,
    return_arrays: bool,
    safe_integers: bool,
}

#[napi]
impl Task for TxPreparedQueryTask {
    type Output = OwnedRowsData;
    type JsValue = OwnedRowsData;

    fn compute(&mut self) -> Result<Self::Output> {
        let mut guard = self
            .tx
            .lock()
            .map_err(|_| state_err("STORAGE", "transaction lock poisoned"))?;
        let tx = guard
            .as_mut()
            .ok_or_else(|| state_err("TX_STATE", "transaction already finished"))?;
        let rows = tx
            .query_prepared(&self.stmt, &self.params)
            .map_err(to_napi_err)?;
        Ok(extract_rows_data(
            rows,
            self.return_arrays,
            self.safe_integers,
        ))
    }

    fn resolve(&mut self, _env: Env, output: Self::Output) -> Result<Self::JsValue> {
        Ok(output)
    }
}

pub struct TxExecManyTask {
    tx: Arc<Mutex<Option<OwnedEmbeddedTx>>>,
    items: Vec<BatchItem>,
    return_arrays: bool,
    safe_integers: bool,
}

#[napi]
impl Task for TxExecManyTask {
    type Output = OwnedExecResults;
    type JsValue = OwnedExecResults;

    fn compute(&mut self) -> Result<Self::Output> {
        let mut guard = self
            .tx
            .lock()
            .map_err(|_| state_err("STORAGE", "transaction lock poisoned"))?;
        let tx = guard
            .as_mut()
            .ok_or_else(|| state_err("TX_STATE", "transaction already finished"))?;
        let mut results = Vec::with_capacity(self.items.len());
        for item in &self.items {
            let out = match item {
                BatchItem::Prepared(stmt, params) => tx.execute_prepared(stmt, params),
                BatchItem::PreparedSql(stmt, params) => tx.execute_prepared_sql(stmt, params),
                BatchItem::Sql(sql, params) => tx.execute(sql, params),
            }
            .map_err(to_napi_err)?;
            results.push(extract_outcome(out, self.return_arrays, self.safe_integers));
        }
        Ok(OwnedExecResults(results))
    }

    fn resolve(&mut self, _env: Env, output: Self::Output) -> Result<Self::JsValue> {
        Ok(output)
    }
}

pub struct TxEndTask {
    tx: Arc<Mutex<Option<OwnedEmbeddedTx>>>,
    commit: bool,
}

#[napi]
impl Task for TxEndTask {
    type Output = ();
    type JsValue = ();

    fn compute(&mut self) -> Result<Self::Output> {
        let mut guard = self
            .tx
            .lock()
            .map_err(|_| state_err("STORAGE", "transaction lock poisoned"))?;
        let Some(mut tx) = guard.take() else {
            return if self.commit {
                Err(state_err("TX_STATE", "transaction already finished"))
            } else {
                Ok(())
            };
        };
        if self.commit {
            tx.commit().map_err(to_napi_err)
        } else {
            tx.rollback().map_err(to_napi_err)
        }
    }

    fn resolve(&mut self, _env: Env, _output: Self::Output) -> Result<Self::JsValue> {
        Ok(())
    }
}

pub struct SqlExecTask {
    db: Arc<Database>,
    sql: String,
    params: QueryParams,
    return_arrays: bool,
    safe_integers: bool,
}

#[napi]
impl Task for SqlExecTask {
    type Output = OwnedExecResult;
    type JsValue = OwnedExecResult;

    fn compute(&mut self) -> Result<Self::Output> {
        let outcome = self
            .db
            .execute_sql(&self.sql, &self.params)
            .map_err(to_napi_err)?;
        Ok(extract_outcome(
            outcome,
            self.return_arrays,
            self.safe_integers,
        ))
    }

    fn resolve(&mut self, _env: Env, output: Self::Output) -> Result<Self::JsValue> {
        Ok(output)
    }
}

pub struct SqlExecBatchTask {
    db: Arc<Database>,
    script: String,
}

#[napi]
impl Task for SqlExecBatchTask {
    type Output = u32;
    type JsValue = u32;

    fn compute(&mut self) -> Result<Self::Output> {
        let n = self
            .db
            .execute_sql_batch(&self.script)
            .map_err(to_napi_err)?;
        Ok(u32::try_from(n).unwrap_or(u32::MAX))
    }

    fn resolve(&mut self, _env: Env, output: Self::Output) -> Result<Self::JsValue> {
        Ok(output)
    }
}

pub struct SqlQueryTask {
    db: Arc<Database>,
    sql: String,
    params: QueryParams,
    return_arrays: bool,
    safe_integers: bool,
}

#[napi]
impl Task for SqlQueryTask {
    type Output = OwnedRowsData;
    type JsValue = OwnedRowsData;

    fn compute(&mut self) -> Result<Self::Output> {
        let rows = self
            .db
            .query_sql(&self.sql, &self.params)
            .map_err(to_napi_err)?;
        Ok(extract_rows_data(
            rows,
            self.return_arrays,
            self.safe_integers,
        ))
    }

    fn resolve(&mut self, _env: Env, output: Self::Output) -> Result<Self::JsValue> {
        Ok(output)
    }
}

pub struct PreparedSqlExecTask {
    db: Arc<Database>,
    stmt: Arc<PreparedSql>,
    params: QueryParams,
    return_arrays: bool,
    safe_integers: bool,
}

#[napi]
impl Task for PreparedSqlExecTask {
    type Output = OwnedExecResult;
    type JsValue = OwnedExecResult;

    fn compute(&mut self) -> Result<Self::Output> {
        let res = self
            .db
            .execute_prepared_sql(&self.stmt, &self.params)
            .map_err(to_napi_err)?;
        Ok(extract_outcome(res, self.return_arrays, self.safe_integers))
    }

    fn resolve(&mut self, _env: Env, output: Self::Output) -> Result<Self::JsValue> {
        Ok(output)
    }
}

pub struct PreparedSqlQueryTask {
    db: Arc<Database>,
    stmt: Arc<PreparedSql>,
    params: QueryParams,
    return_arrays: bool,
    safe_integers: bool,
}

#[napi]
impl Task for PreparedSqlQueryTask {
    type Output = OwnedRowsData;
    type JsValue = OwnedRowsData;

    fn compute(&mut self) -> Result<Self::Output> {
        let rows = self
            .db
            .query_prepared_sql(&self.stmt, &self.params)
            .map_err(to_napi_err)?;
        Ok(extract_rows_data(
            rows,
            self.return_arrays,
            self.safe_integers,
        ))
    }

    fn resolve(&mut self, _env: Env, output: Self::Output) -> Result<Self::JsValue> {
        Ok(output)
    }
}

pub struct TxSqlExecTask {
    tx: Arc<Mutex<Option<OwnedEmbeddedTx>>>,
    sql: String,
    params: QueryParams,
    return_arrays: bool,
    safe_integers: bool,
}

#[napi]
impl Task for TxSqlExecTask {
    type Output = OwnedExecResult;
    type JsValue = OwnedExecResult;

    fn compute(&mut self) -> Result<Self::Output> {
        let mut guard = self
            .tx
            .lock()
            .map_err(|_| state_err("STORAGE", "transaction lock poisoned"))?;
        let tx = guard
            .as_mut()
            .ok_or_else(|| state_err("TX_STATE", "transaction already finished"))?;
        let res = tx
            .execute_sql(&self.sql, &self.params)
            .map_err(to_napi_err)?;
        Ok(extract_outcome(res, self.return_arrays, self.safe_integers))
    }

    fn resolve(&mut self, _env: Env, output: Self::Output) -> Result<Self::JsValue> {
        Ok(output)
    }
}

pub struct TxSqlQueryTask {
    tx: Arc<Mutex<Option<OwnedEmbeddedTx>>>,
    sql: String,
    params: QueryParams,
    return_arrays: bool,
    safe_integers: bool,
}

#[napi]
impl Task for TxSqlQueryTask {
    type Output = OwnedRowsData;
    type JsValue = OwnedRowsData;

    fn compute(&mut self) -> Result<Self::Output> {
        let mut guard = self
            .tx
            .lock()
            .map_err(|_| state_err("STORAGE", "transaction lock poisoned"))?;
        let tx = guard
            .as_mut()
            .ok_or_else(|| state_err("TX_STATE", "transaction already finished"))?;
        let rows = tx.query_sql(&self.sql, &self.params).map_err(to_napi_err)?;
        Ok(extract_rows_data(
            rows,
            self.return_arrays,
            self.safe_integers,
        ))
    }

    fn resolve(&mut self, _env: Env, output: Self::Output) -> Result<Self::JsValue> {
        Ok(output)
    }
}

pub struct TxPreparedSqlExecTask {
    tx: Arc<Mutex<Option<OwnedEmbeddedTx>>>,
    stmt: Arc<PreparedSql>,
    params: QueryParams,
    return_arrays: bool,
    safe_integers: bool,
}

#[napi]
impl Task for TxPreparedSqlExecTask {
    type Output = OwnedExecResult;
    type JsValue = OwnedExecResult;

    fn compute(&mut self) -> Result<Self::Output> {
        let mut guard = self
            .tx
            .lock()
            .map_err(|_| state_err("STORAGE", "transaction lock poisoned"))?;
        let tx = guard
            .as_mut()
            .ok_or_else(|| state_err("TX_STATE", "transaction already finished"))?;
        let res = tx
            .execute_prepared_sql(&self.stmt, &self.params)
            .map_err(to_napi_err)?;
        Ok(extract_outcome(res, self.return_arrays, self.safe_integers))
    }

    fn resolve(&mut self, _env: Env, output: Self::Output) -> Result<Self::JsValue> {
        Ok(output)
    }
}

pub struct TxPreparedSqlQueryTask {
    tx: Arc<Mutex<Option<OwnedEmbeddedTx>>>,
    stmt: Arc<PreparedSql>,
    params: QueryParams,
    return_arrays: bool,
    safe_integers: bool,
}

#[napi]
impl Task for TxPreparedSqlQueryTask {
    type Output = OwnedRowsData;
    type JsValue = OwnedRowsData;

    fn compute(&mut self) -> Result<Self::Output> {
        let mut guard = self
            .tx
            .lock()
            .map_err(|_| state_err("STORAGE", "transaction lock poisoned"))?;
        let tx = guard
            .as_mut()
            .ok_or_else(|| state_err("TX_STATE", "transaction already finished"))?;
        let rows = tx
            .query_prepared_sql(&self.stmt, &self.params)
            .map_err(to_napi_err)?;
        Ok(extract_rows_data(
            rows,
            self.return_arrays,
            self.safe_integers,
        ))
    }

    fn resolve(&mut self, _env: Env, output: Self::Output) -> Result<Self::JsValue> {
        Ok(output)
    }
}

// ---------- Native Classes ----------

#[napi]
pub struct NativeDatabase {
    inner: Mutex<Option<Arc<Database>>>,
    default_safe_integers: bool,
}

impl NativeDatabase {
    fn db(&self) -> Result<Arc<Database>> {
        let guard = self
            .inner
            .lock()
            .map_err(|_| state_err("STORAGE", "database handle lock poisoned"))?;
        guard
            .as_ref()
            .cloned()
            .ok_or_else(|| state_err("STORAGE", "embedded database is closed"))
    }
}

#[napi]
impl NativeDatabase {
    #[napi(factory)]
    pub fn open(path: String, options: Option<JsOpenOptions>) -> Result<Self> {
        let default_safe_integers = options
            .as_ref()
            .and_then(|o| o.safe_integers)
            .unwrap_or(false);
        let builder = build_open_options(options)?;
        let db = builder.open(path).map_err(to_napi_err)?;
        Ok(Self {
            inner: Mutex::new(Some(Arc::new(db))),
            default_safe_integers,
        })
    }

    #[napi(factory)]
    pub fn in_memory(options: Option<JsOpenOptions>) -> Result<Self> {
        let default_safe_integers = options
            .as_ref()
            .and_then(|o| o.safe_integers)
            .unwrap_or(false);
        let builder = build_open_options(options)?;
        let db = builder.open_in_memory().map_err(to_napi_err)?;
        Ok(Self {
            inner: Mutex::new(Some(Arc::new(db))),
            default_safe_integers,
        })
    }

    #[napi]
    pub fn close(&self) -> Result<()> {
        // Release `self.inner` BEFORE dropping `Arc<Database>` so clean-close WAL flush
        // and sync_all never run while holding the handle mutex.
        let prev = {
            let mut guard = self
                .inner
                .lock()
                .map_err(|_| state_err("STORAGE", "database handle lock poisoned"))?;
            guard.take()
        };
        drop(prev);
        Ok(())
    }

    #[napi(getter)]
    pub fn is_closed(&self) -> bool {
        self.inner.lock().map_or(true, |g| g.is_none())
    }

    #[napi(getter)]
    pub fn is_read_only(&self) -> Result<bool> {
        Ok(self.db()?.is_read_only())
    }

    #[napi(getter)]
    pub fn database_name(&self) -> Result<String> {
        Ok(self.db()?.database_name().to_owned())
    }

    #[napi(getter)]
    pub fn strict_indexes(&self) -> Result<bool> {
        Ok(self.db()?.strict_indexes())
    }

    #[napi(getter)]
    #[allow(clippy::cast_precision_loss)]
    pub fn last_changes(&self) -> Result<f64> {
        Ok(self.db()?.last_changes() as f64)
    }

    #[napi(getter)]
    #[allow(clippy::cast_precision_loss)]
    pub fn total_changes(&self) -> Result<f64> {
        Ok(self.db()?.total_changes() as f64)
    }

    #[napi]
    pub fn get_last_insert_rowid<'env>(&self, env: &'env Env) -> Result<Unknown<'env>> {
        value_to_js(
            env,
            Value::I64(self.db()?.last_insert_rowid()),
            self.default_safe_integers,
        )
    }

    #[napi]
    pub fn get_durability(&self) -> Result<String> {
        Ok(format_durability(
            self.db()?.durability().map_err(to_napi_err)?,
        ))
    }

    #[napi]
    pub fn set_durability(&self, durability: String) -> Result<()> {
        let dur = parse_durability(&durability)?;
        self.db()?.set_durability(dur).map_err(to_napi_err)
    }

    #[napi]
    pub fn segment_count(&self) -> Result<u32> {
        let n = self.db()?.segment_count().map_err(to_napi_err)?;
        Ok(u32::try_from(n).unwrap_or(u32::MAX))
    }

    #[napi]
    pub fn get_auto_compact_segments(&self) -> Result<Option<u32>> {
        let v = self.db()?.auto_compact_segments().map_err(to_napi_err)?;
        Ok(v.map(|n| u32::try_from(n).unwrap_or(u32::MAX)))
    }

    #[napi]
    pub fn set_auto_compact_segments(&self, max_segments: Option<u32>) -> Result<()> {
        self.db()?
            .set_auto_compact_segments(max_segments.and_then(|n| (n > 0).then_some(n as usize)))
            .map_err(to_napi_err)
    }

    #[napi]
    pub fn execute<'env>(
        &self,
        env: &'env Env,
        statement: String,
        params: Option<Unknown<'env>>,
        options: Option<JsQueryOptions>,
    ) -> Result<Object<'env>> {
        let db = self.db()?;
        let p = parse_params(env, params)?;
        let (return_arrays, safe_integers) =
            resolve_query_flags(options, self.default_safe_integers);
        let out = db.execute(&statement, &p).map_err(to_napi_err)?;
        exec_result_to_js(env, extract_outcome(out, return_arrays, safe_integers))
    }

    #[napi]
    pub fn execute_async<'env>(
        &self,
        env: &'env Env,
        statement: String,
        params: Option<Unknown<'env>>,
        options: Option<JsQueryOptions>,
    ) -> Result<AsyncTask<ExecTask>> {
        let db = self.db()?;
        let p = parse_params(env, params)?;
        let (return_arrays, safe_integers) =
            resolve_query_flags(options, self.default_safe_integers);
        Ok(AsyncTask::new(ExecTask {
            db,
            sql: statement,
            params: p,
            return_arrays,
            safe_integers,
        }))
    }

    #[napi]
    pub fn execute_many<'env>(
        &self,
        env: &'env Env,
        stmts: Vec<Either3<String, &NativePreparedStatement, &NativePreparedSql>>,
        params_list: Array<'env>,
        options: Option<JsExecuteManyOptions>,
    ) -> Result<Array<'env>> {
        let db = self.db()?;
        let parsed = parse_batch_items(env, stmts, params_list)?;
        let atomic = options.and_then(|o| o.atomic).unwrap_or(true);
        let return_arrays = options.and_then(|o| o.return_arrays).unwrap_or(false);
        let safe_integers = options
            .and_then(|o| o.safe_integers)
            .unwrap_or(self.default_safe_integers);
        let results = run_batch_items_on_db(&db, &parsed, atomic, return_arrays, safe_integers)?;
        let mut arr = env.create_array(u32::try_from(results.len()).unwrap_or(0))?;
        for (i, res) in results.into_iter().enumerate() {
            arr.set(u32::try_from(i).unwrap_or(0), exec_result_to_js(env, res)?)?;
        }
        Ok(arr)
    }

    #[napi]
    pub fn execute_many_async<'env>(
        &self,
        env: &'env Env,
        stmts: Vec<Either3<String, &NativePreparedStatement, &NativePreparedSql>>,
        params_list: Array<'env>,
        options: Option<JsExecuteManyOptions>,
    ) -> Result<AsyncTask<ExecManyTask>> {
        let db = self.db()?;
        let parsed = parse_batch_items(env, stmts, params_list)?;
        let atomic = options.and_then(|o| o.atomic).unwrap_or(true);
        let return_arrays = options.and_then(|o| o.return_arrays).unwrap_or(false);
        let safe_integers = options
            .and_then(|o| o.safe_integers)
            .unwrap_or(self.default_safe_integers);
        Ok(AsyncTask::new(ExecManyTask {
            db,
            items: parsed,
            atomic,
            return_arrays,
            safe_integers,
        }))
    }

    #[napi]
    pub fn execute_batch(&self, script: String) -> Result<u32> {
        let n = self.db()?.execute_batch(&script).map_err(to_napi_err)?;
        Ok(u32::try_from(n).unwrap_or(u32::MAX))
    }

    #[napi]
    pub fn execute_batch_async(&self, script: String) -> Result<AsyncTask<ExecBatchTask>> {
        Ok(AsyncTask::new(ExecBatchTask {
            db: self.db()?,
            script,
        }))
    }

    #[napi]
    pub fn query<'env>(
        &self,
        env: &'env Env,
        statement: String,
        params: Option<Unknown<'env>>,
        options: Option<JsQueryOptions>,
    ) -> Result<Array<'env>> {
        let db = self.db()?;
        let p = parse_params(env, params)?;
        let (return_arrays, safe_integers) =
            resolve_query_flags(options, self.default_safe_integers);
        let rows = db.query(&statement, &p).map_err(to_napi_err)?;
        let data = extract_rows_data(rows, return_arrays, safe_integers);
        rows_to_js(env, &data.columns, data.rows, return_arrays, safe_integers)
    }

    #[napi]
    pub fn query_async<'env>(
        &self,
        env: &'env Env,
        statement: String,
        params: Option<Unknown<'env>>,
        options: Option<JsQueryOptions>,
    ) -> Result<AsyncTask<QueryTask>> {
        let db = self.db()?;
        let p = parse_params(env, params)?;
        let (return_arrays, safe_integers) =
            resolve_query_flags(options, self.default_safe_integers);
        Ok(AsyncTask::new(QueryTask {
            db,
            sql: statement,
            params: p,
            return_arrays,
            safe_integers,
        }))
    }

    #[napi]
    pub fn explain<'env>(
        &self,
        env: &'env Env,
        statement: String,
        params: Option<Unknown<'env>>,
    ) -> Result<String> {
        let db = self.db()?;
        let p = parse_params(env, params)?;
        db.explain(&statement, &p).map_err(to_napi_err)
    }

    #[napi]
    pub fn prepare(&self, statement: String) -> Result<NativePreparedStatement> {
        let db = self.db()?;
        let stmt = db.prepare(&statement).map_err(to_napi_err)?;
        Ok(NativePreparedStatement {
            db: Arc::downgrade(&db),
            stmt: Arc::new(stmt),
            default_safe_integers: self.default_safe_integers,
        })
    }

    #[napi]
    pub fn prepare_sql(&self, sql: String) -> Result<NativePreparedSql> {
        let db = self.db()?;
        let stmt = db.prepare_sql(&sql).map_err(to_napi_err)?;
        Ok(NativePreparedSql {
            db: Arc::downgrade(&db),
            stmt: Arc::new(stmt),
            default_safe_integers: self.default_safe_integers,
        })
    }

    #[napi]
    pub fn execute_sql<'env>(
        &self,
        env: &'env Env,
        sql: String,
        params: Option<Unknown<'env>>,
        options: Option<JsQueryOptions>,
    ) -> Result<Object<'env>> {
        let db = self.db()?;
        let p = parse_params(env, params)?;
        let (return_arrays, safe_integers) =
            resolve_query_flags(options, self.default_safe_integers);
        let out = db.execute_sql(&sql, &p).map_err(to_napi_err)?;
        exec_result_to_js(env, extract_outcome(out, return_arrays, safe_integers))
    }

    #[napi]
    pub fn execute_sql_async<'env>(
        &self,
        env: &'env Env,
        sql: String,
        params: Option<Unknown<'env>>,
        options: Option<JsQueryOptions>,
    ) -> Result<AsyncTask<SqlExecTask>> {
        let db = self.db()?;
        let p = parse_params(env, params)?;
        let (return_arrays, safe_integers) =
            resolve_query_flags(options, self.default_safe_integers);
        Ok(AsyncTask::new(SqlExecTask {
            db,
            sql,
            params: p,
            return_arrays,
            safe_integers,
        }))
    }

    #[napi]
    pub fn execute_sql_batch(&self, script: String) -> Result<u32> {
        let n = self.db()?.execute_sql_batch(&script).map_err(to_napi_err)?;
        Ok(u32::try_from(n).unwrap_or(u32::MAX))
    }

    #[napi]
    pub fn execute_sql_batch_async(&self, script: String) -> Result<AsyncTask<SqlExecBatchTask>> {
        Ok(AsyncTask::new(SqlExecBatchTask {
            db: self.db()?,
            script,
        }))
    }

    #[napi]
    pub fn query_sql<'env>(
        &self,
        env: &'env Env,
        sql: String,
        params: Option<Unknown<'env>>,
        options: Option<JsQueryOptions>,
    ) -> Result<Array<'env>> {
        let db = self.db()?;
        let p = parse_params(env, params)?;
        let (return_arrays, safe_integers) =
            resolve_query_flags(options, self.default_safe_integers);
        let rows = db.query_sql(&sql, &p).map_err(to_napi_err)?;
        let data = extract_rows_data(rows, return_arrays, safe_integers);
        rows_to_js(env, &data.columns, data.rows, return_arrays, safe_integers)
    }

    #[napi]
    pub fn query_sql_async<'env>(
        &self,
        env: &'env Env,
        sql: String,
        params: Option<Unknown<'env>>,
        options: Option<JsQueryOptions>,
    ) -> Result<AsyncTask<SqlQueryTask>> {
        let db = self.db()?;
        let p = parse_params(env, params)?;
        let (return_arrays, safe_integers) =
            resolve_query_flags(options, self.default_safe_integers);
        Ok(AsyncTask::new(SqlQueryTask {
            db,
            sql,
            params: p,
            return_arrays,
            safe_integers,
        }))
    }

    #[napi]
    pub fn begin_transaction(&self, write_only: Option<bool>) -> Result<NativeTx> {
        let db = self.db()?;
        let tx = if write_only.unwrap_or(false) {
            db.begin_write_transaction_owned().map_err(to_napi_err)?
        } else {
            db.begin_transaction_owned().map_err(to_napi_err)?
        };
        Ok(NativeTx {
            tx: Arc::new(Mutex::new(Some(tx))),
            default_safe_integers: self.default_safe_integers,
        })
    }

    #[napi]
    pub fn bulk_loader(&self) -> Result<NativeBulkLoader> {
        let db = self.db()?;
        let loader = db.bulk_loader_owned();
        Ok(NativeBulkLoader {
            loader: Arc::new(Mutex::new(Some(loader))),
        })
    }

    #[napi]
    pub fn bulk_insert_positional<'env>(
        &self,
        env: &'env Env,
        table: String,
        rows: Array<'env>,
    ) -> Result<u32> {
        let db = self.db()?;
        let mut parsed = Vec::with_capacity(rows.len() as usize);
        for i in 0..rows.len() {
            let row_arr: Array<'env> = rows
                .get(i)?
                .ok_or_else(|| state_err("TYPE_MISMATCH", "expected array row"))?;
            parsed.push(parse_value_array(env, row_arr)?);
        }
        let n = db
            .bulk_insert_positional(&table, parsed)
            .map_err(to_napi_err)?;
        Ok(u32::try_from(n).unwrap_or(u32::MAX))
    }

    #[napi]
    pub fn fts_search<'env>(
        &self,
        env: &'env Env,
        table: String,
        index_name: String,
        query: String,
        options: JsFtsOptions,
    ) -> Result<Array<'env>> {
        let db = self.db()?;
        let opts = options.to_rust()?;
        let hits = db
            .fts_search_with_options(&table, &index_name, &query, opts)
            .map_err(to_napi_err)?;
        hits_to_js(env, hits, self.default_safe_integers)
    }

    #[napi]
    pub fn fts_search_async(
        &self,
        table: String,
        index_name: String,
        query: String,
        options: JsFtsOptions,
    ) -> Result<AsyncTask<FtsSearchTask>> {
        let db = self.db()?;
        let opts = options.to_rust()?;
        Ok(AsyncTask::new(FtsSearchTask {
            db,
            table,
            index_name,
            query,
            options: opts,
            safe_integers: self.default_safe_integers,
        }))
    }

    #[napi]
    #[allow(clippy::too_many_arguments)]
    pub fn fts_search_rows<'env>(
        &self,
        env: &'env Env,
        table: String,
        index_name: String,
        query: String,
        options: JsFtsOptions,
        filter_sql: Option<String>,
        params: Option<Unknown<'env>>,
        select_cols: Option<Vec<String>>,
        query_opts: Option<JsQueryOptions>,
    ) -> Result<Object<'env>> {
        let db = self.db()?;
        let opts = options.to_rust()?;
        let p = parse_params(env, params)?;
        let (return_arrays, safe_integers) =
            resolve_query_flags(query_opts, self.default_safe_integers);
        let cols_owned = select_cols.unwrap_or_default();
        let cols_ref: Vec<&str> = cols_owned.iter().map(String::as_str).collect();
        let (hits, rows) = db
            .fts_search_rows(
                &table,
                &index_name,
                &query,
                opts,
                filter_sql.as_deref(),
                &p,
                &cols_ref,
            )
            .map_err(to_napi_err)?;
        let data = extract_rows_data(rows, return_arrays, safe_integers);
        let mut obj = Object::new(env)?;
        obj.set_named_property("hits", hits_to_js(env, hits, safe_integers)?)?;
        let js_rows = rows_to_js(env, &data.columns, data.rows, return_arrays, safe_integers)?;
        obj.set_named_property("columns", data.columns)?;
        obj.set_named_property("rows", js_rows)?;
        Ok(obj)
    }

    #[napi]
    #[allow(clippy::too_many_arguments)]
    pub fn fts_search_rows_async<'env>(
        &self,
        env: &'env Env,
        table: String,
        index_name: String,
        query: String,
        options: JsFtsOptions,
        filter_sql: Option<String>,
        params: Option<Unknown<'env>>,
        select_cols: Option<Vec<String>>,
        query_opts: Option<JsQueryOptions>,
    ) -> Result<AsyncTask<FtsSearchRowsTask>> {
        let db = self.db()?;
        let opts = options.to_rust()?;
        let p = parse_params(env, params)?;
        let (return_arrays, safe_integers) =
            resolve_query_flags(query_opts, self.default_safe_integers);
        Ok(AsyncTask::new(FtsSearchRowsTask {
            db,
            table,
            index_name,
            query,
            options: opts,
            filter_sql,
            params: p,
            select_cols: select_cols.unwrap_or_default(),
            return_arrays,
            safe_integers,
        }))
    }

    #[napi]
    pub fn prepare_traverse_i64(
        &self,
        table: String,
        source_col: String,
        target_col: String,
        kind_col: Option<String>,
    ) -> Result<NativeTraversePlan> {
        let db = self.db()?;
        let plan = db
            .prepare_traverse_i64(&table, &source_col, &target_col, kind_col.as_deref())
            .map_err(to_napi_err)?;
        Ok(NativeTraversePlan {
            db: Arc::downgrade(&db),
            plan: Arc::new(plan),
            default_safe_integers: self.default_safe_integers,
        })
    }

    #[napi]
    pub fn search_json(&self, table: String, request_json: String) -> Result<String> {
        let req: serde_json::Value = serde_json::from_str(&request_json)
            .map_err(|e| state_err("SYNTAX", &format!("invalid search JSON: {e}")))?;
        let res = self.db()?.search(&table, &req).map_err(to_napi_err)?;
        serde_json::to_string(&res).map_err(|e| state_err("WIRE", &e.to_string()))
    }

    #[napi]
    pub fn flush(&self) -> Result<()> {
        self.db()?.flush().map_err(to_napi_err)
    }

    #[napi]
    pub fn flush_async(&self) -> Result<AsyncTask<MaintTask>> {
        Ok(AsyncTask::new(MaintTask {
            db: self.db()?,
            op: MaintOp::Flush,
        }))
    }

    #[napi]
    pub fn checkpoint(&self) -> Result<()> {
        self.db()?.checkpoint().map_err(to_napi_err)
    }

    #[napi]
    pub fn checkpoint_async(&self) -> Result<AsyncTask<MaintTask>> {
        Ok(AsyncTask::new(MaintTask {
            db: self.db()?,
            op: MaintOp::Checkpoint,
        }))
    }

    #[napi]
    pub fn compact(&self) -> Result<bool> {
        self.db()?.compact().map_err(to_napi_err)
    }

    #[napi]
    pub fn compact_async(&self) -> Result<AsyncTask<MaintTask>> {
        Ok(AsyncTask::new(MaintTask {
            db: self.db()?,
            op: MaintOp::Compact,
        }))
    }

    #[napi]
    pub fn compact_minor(&self) -> Result<bool> {
        self.db()?.compact_minor().map_err(to_napi_err)
    }

    #[napi]
    pub fn compact_minor_async(&self) -> Result<AsyncTask<MaintTask>> {
        Ok(AsyncTask::new(MaintTask {
            db: self.db()?,
            op: MaintOp::CompactMinor,
        }))
    }

    #[napi]
    pub fn refresh_snapshot(&self) -> Result<bool> {
        self.db()?.refresh_snapshot().map_err(to_napi_err)
    }

    #[napi]
    pub fn refresh_snapshot_async(&self) -> Result<AsyncTask<MaintTask>> {
        Ok(AsyncTask::new(MaintTask {
            db: self.db()?,
            op: MaintOp::RefreshSnapshot,
        }))
    }

    #[napi]
    pub fn import_sqlite_native(
        &self,
        sqlite_path: String,
        options: Option<JsSqliteImportOptions>,
    ) -> Result<JsSqliteImportStats> {
        let opts = parse_sqlite_import_options(options);
        let stats = self
            .db()?
            .import_sqlite_native(&sqlite_path, &opts)
            .map_err(to_napi_err)?;
        Ok(JsSqliteImportStats::from(stats))
    }

    #[napi]
    pub fn import_sqlite_native_async(
        &self,
        sqlite_path: String,
        options: Option<JsSqliteImportOptions>,
    ) -> Result<AsyncTask<SqliteImportTask>> {
        let opts = parse_sqlite_import_options(options);
        Ok(AsyncTask::new(SqliteImportTask {
            db: self.db()?,
            sqlite_path,
            opts,
        }))
    }
}

#[napi]
pub struct NativePreparedStatement {
    db: Weak<Database>,
    stmt: Arc<PreparedStatement>,
    default_safe_integers: bool,
}

impl NativePreparedStatement {
    fn db(&self) -> Result<Arc<Database>> {
        self.db
            .upgrade()
            .ok_or_else(|| state_err("STORAGE", "embedded database is closed"))
    }
}

#[napi]
impl NativePreparedStatement {
    #[napi(getter)]
    pub fn uses_covering_index(&self) -> bool {
        self.stmt.uses_covering_index()
    }

    #[napi(getter)]
    pub fn uses_index_count(&self) -> bool {
        self.stmt.uses_index_count()
    }

    #[napi]
    pub fn execute<'env>(
        &self,
        env: &'env Env,
        params: Option<Unknown<'env>>,
        options: Option<JsQueryOptions>,
    ) -> Result<Object<'env>> {
        let db = self.db()?;
        let p = parse_params(env, params)?;
        let (return_arrays, safe_integers) =
            resolve_query_flags(options, self.default_safe_integers);
        let out = db.execute_prepared(&self.stmt, &p).map_err(to_napi_err)?;
        exec_result_to_js(env, extract_outcome(out, return_arrays, safe_integers))
    }

    #[napi]
    pub fn execute_async<'env>(
        &self,
        env: &'env Env,
        params: Option<Unknown<'env>>,
        options: Option<JsQueryOptions>,
    ) -> Result<AsyncTask<PreparedExecTask>> {
        let db = self.db()?;
        let p = parse_params(env, params)?;
        let (return_arrays, safe_integers) =
            resolve_query_flags(options, self.default_safe_integers);
        Ok(AsyncTask::new(PreparedExecTask {
            db,
            stmt: Arc::clone(&self.stmt),
            params: p,
            return_arrays,
            safe_integers,
        }))
    }

    #[napi]
    pub fn query<'env>(
        &self,
        env: &'env Env,
        params: Option<Unknown<'env>>,
        options: Option<JsQueryOptions>,
    ) -> Result<Array<'env>> {
        let db = self.db()?;
        let (return_arrays, safe_integers) =
            resolve_query_flags(options, self.default_safe_integers);
        let rows = if let Some(pos_vals) = try_parse_fast_positional(env, params.as_ref())? {
            if pos_vals.len() == 1 {
                db.query_prepared_1(&self.stmt, "1", &pos_vals[0])
                    .map_err(to_napi_err)?
            } else {
                let slice: Vec<(&str, Value)> = pos_vals
                    .into_iter()
                    .enumerate()
                    .map(|(i, v)| (POS_PARAM_NAMES[i], v))
                    .collect();
                db.query_prepared_args(&self.stmt, &slice)
                    .map_err(to_napi_err)?
            }
        } else {
            let p = parse_params(env, params)?;
            db.query_prepared(&self.stmt, &p).map_err(to_napi_err)?
        };
        let data = extract_rows_data(rows, return_arrays, safe_integers);
        rows_to_js(env, &data.columns, data.rows, return_arrays, safe_integers)
    }

    #[napi]
    pub fn query_async<'env>(
        &self,
        env: &'env Env,
        params: Option<Unknown<'env>>,
        options: Option<JsQueryOptions>,
    ) -> Result<AsyncTask<PreparedQueryTask>> {
        let db = self.db()?;
        let p = parse_params(env, params)?;
        let (return_arrays, safe_integers) =
            resolve_query_flags(options, self.default_safe_integers);
        Ok(AsyncTask::new(PreparedQueryTask {
            db,
            stmt: Arc::clone(&self.stmt),
            params: p,
            return_arrays,
            safe_integers,
        }))
    }

    #[napi]
    pub fn query_each<'env>(
        &self,
        env: &'env Env,
        params: Option<Unknown<'env>>,
        callback: Function<'env, Unknown<'env>, Unknown<'env>>,
        options: Option<JsQueryOptions>,
    ) -> Result<u32> {
        let db = self.db()?;
        let p = parse_params(env, params)?;
        let (return_arrays, safe_integers) =
            resolve_query_flags(options, self.default_safe_integers);
        let mut count = 0u32;
        let mut cb_err: Option<Error> = None;
        db.query_each(&self.stmt, &p, |row_ref| {
            let cols = row_ref.columns();
            let vals = row_ref.values();
            let row_js: Unknown<'env> = if return_arrays {
                let mut arr = match env.create_array(u32::try_from(vals.len()).unwrap_or(0)) {
                    Ok(a) => a,
                    Err(e) => {
                        cb_err = Some(e);
                        return Ok(ControlFlow::Break(()));
                    }
                };
                for (j, val) in vals.iter().enumerate() {
                    let js_v = match value_to_js(env, val.clone(), safe_integers) {
                        Ok(v) => v,
                        Err(e) => {
                            cb_err = Some(e);
                            return Ok(ControlFlow::Break(()));
                        }
                    };
                    if let Err(e) = arr.set(u32::try_from(j).unwrap_or(0), js_v) {
                        cb_err = Some(e);
                        return Ok(ControlFlow::Break(()));
                    }
                }
                match arr.into_unknown(env) {
                    Ok(u) => u,
                    Err(e) => {
                        cb_err = Some(e);
                        return Ok(ControlFlow::Break(()));
                    }
                }
            } else {
                let mut obj = match Object::new(env) {
                    Ok(o) => o,
                    Err(e) => {
                        cb_err = Some(e);
                        return Ok(ControlFlow::Break(()));
                    }
                };
                for (col, val) in cols.iter().zip(vals.iter()) {
                    let js_v = match value_to_js(env, val.clone(), safe_integers) {
                        Ok(v) => v,
                        Err(e) => {
                            cb_err = Some(e);
                            return Ok(ControlFlow::Break(()));
                        }
                    };
                    if let Err(e) = obj.set_named_property(col, js_v) {
                        cb_err = Some(e);
                        return Ok(ControlFlow::Break(()));
                    }
                }
                match obj.into_unknown(env) {
                    Ok(u) => u,
                    Err(e) => {
                        cb_err = Some(e);
                        return Ok(ControlFlow::Break(()));
                    }
                }
            };
            count = count.saturating_add(1);
            match callback.call(row_js) {
                Ok(ret) => {
                    if let Ok(ValueType::Boolean) = ret.get_type()
                        && let Ok(false) = bool::from_unknown(ret)
                    {
                        return Ok(ControlFlow::Break(()));
                    }
                    Ok(ControlFlow::Continue(()))
                }
                Err(e) => {
                    cb_err = Some(e);
                    Ok(ControlFlow::Break(()))
                }
            }
        })
        .map_err(to_napi_err)?;
        if let Some(e) = cb_err {
            return Err(e);
        }
        Ok(count)
    }
}

#[napi]
pub struct NativePreparedSql {
    db: Weak<Database>,
    stmt: Arc<PreparedSql>,
    default_safe_integers: bool,
}

impl NativePreparedSql {
    fn db(&self) -> Result<Arc<Database>> {
        self.db
            .upgrade()
            .ok_or_else(|| state_err("STORAGE", "embedded database is closed"))
    }
}

#[napi]
impl NativePreparedSql {
    #[napi(getter)]
    pub fn uses_covering_index(&self) -> bool {
        self.stmt.uses_covering_index()
    }

    #[napi(getter)]
    pub fn uses_index_count(&self) -> bool {
        self.stmt.uses_index_count()
    }

    #[napi]
    pub fn execute<'env>(
        &self,
        env: &'env Env,
        params: Option<Unknown<'env>>,
        options: Option<JsQueryOptions>,
    ) -> Result<Object<'env>> {
        let db = self.db()?;
        let p = parse_params(env, params)?;
        let (return_arrays, safe_integers) =
            resolve_query_flags(options, self.default_safe_integers);
        let out = db
            .execute_prepared_sql(&self.stmt, &p)
            .map_err(to_napi_err)?;
        exec_result_to_js(env, extract_outcome(out, return_arrays, safe_integers))
    }

    #[napi]
    pub fn execute_async<'env>(
        &self,
        env: &'env Env,
        params: Option<Unknown<'env>>,
        options: Option<JsQueryOptions>,
    ) -> Result<AsyncTask<PreparedSqlExecTask>> {
        let db = self.db()?;
        let p = parse_params(env, params)?;
        let (return_arrays, safe_integers) =
            resolve_query_flags(options, self.default_safe_integers);
        Ok(AsyncTask::new(PreparedSqlExecTask {
            db,
            stmt: Arc::clone(&self.stmt),
            params: p,
            return_arrays,
            safe_integers,
        }))
    }

    #[napi]
    pub fn query<'env>(
        &self,
        env: &'env Env,
        params: Option<Unknown<'env>>,
        options: Option<JsQueryOptions>,
    ) -> Result<Array<'env>> {
        let db = self.db()?;
        let (return_arrays, safe_integers) =
            resolve_query_flags(options, self.default_safe_integers);
        let rows = if let Some(pos_vals) = try_parse_fast_positional(env, params.as_ref())? {
            if pos_vals.len() == 1 {
                db.query_prepared_sql_1(&self.stmt, "1", &pos_vals[0])
                    .map_err(to_napi_err)?
            } else {
                let slice: Vec<(&str, Value)> = pos_vals
                    .into_iter()
                    .enumerate()
                    .map(|(i, v)| (POS_PARAM_NAMES[i], v))
                    .collect();
                db.query_prepared_sql_args(&self.stmt, &slice)
                    .map_err(to_napi_err)?
            }
        } else {
            let p = parse_params(env, params)?;
            db.query_prepared_sql(&self.stmt, &p).map_err(to_napi_err)?
        };
        let data = extract_rows_data(rows, return_arrays, safe_integers);
        rows_to_js(env, &data.columns, data.rows, return_arrays, safe_integers)
    }

    #[napi]
    pub fn query_async<'env>(
        &self,
        env: &'env Env,
        params: Option<Unknown<'env>>,
        options: Option<JsQueryOptions>,
    ) -> Result<AsyncTask<PreparedSqlQueryTask>> {
        let db = self.db()?;
        let p = parse_params(env, params)?;
        let (return_arrays, safe_integers) =
            resolve_query_flags(options, self.default_safe_integers);
        Ok(AsyncTask::new(PreparedSqlQueryTask {
            db,
            stmt: Arc::clone(&self.stmt),
            params: p,
            return_arrays,
            safe_integers,
        }))
    }
}

#[napi]
pub struct NativeTx {
    tx: Arc<Mutex<Option<OwnedEmbeddedTx>>>,
    default_safe_integers: bool,
}

#[napi]
impl NativeTx {
    #[napi]
    pub fn execute<'env>(
        &self,
        env: &'env Env,
        statement: String,
        params: Option<Unknown<'env>>,
        options: Option<JsQueryOptions>,
    ) -> Result<Object<'env>> {
        let p = parse_params(env, params)?;
        let (return_arrays, safe_integers) =
            resolve_query_flags(options, self.default_safe_integers);
        let mut guard = self
            .tx
            .lock()
            .map_err(|_| state_err("STORAGE", "transaction lock poisoned"))?;
        let tx = guard
            .as_mut()
            .ok_or_else(|| state_err("TX_STATE", "transaction already finished"))?;
        let out = tx.execute(&statement, &p).map_err(to_napi_err)?;
        exec_result_to_js(env, extract_outcome(out, return_arrays, safe_integers))
    }

    #[napi]
    pub fn execute_async<'env>(
        &self,
        env: &'env Env,
        statement: String,
        params: Option<Unknown<'env>>,
        options: Option<JsQueryOptions>,
    ) -> Result<AsyncTask<TxExecTask>> {
        let p = parse_params(env, params)?;
        let (return_arrays, safe_integers) =
            resolve_query_flags(options, self.default_safe_integers);
        Ok(AsyncTask::new(TxExecTask {
            tx: Arc::clone(&self.tx),
            sql: statement,
            params: p,
            return_arrays,
            safe_integers,
        }))
    }

    #[napi]
    pub fn execute_prepared<'env>(
        &self,
        env: &'env Env,
        prepared: &NativePreparedStatement,
        params: Option<Unknown<'env>>,
        options: Option<JsQueryOptions>,
    ) -> Result<Object<'env>> {
        let p = parse_params(env, params)?;
        let (return_arrays, safe_integers) =
            resolve_query_flags(options, self.default_safe_integers);
        let mut guard = self
            .tx
            .lock()
            .map_err(|_| state_err("STORAGE", "transaction lock poisoned"))?;
        let tx = guard
            .as_mut()
            .ok_or_else(|| state_err("TX_STATE", "transaction already finished"))?;
        let out = tx
            .execute_prepared(&prepared.stmt, &p)
            .map_err(to_napi_err)?;
        exec_result_to_js(env, extract_outcome(out, return_arrays, safe_integers))
    }

    #[napi]
    pub fn execute_prepared_async<'env>(
        &self,
        env: &'env Env,
        prepared: &NativePreparedStatement,
        params: Option<Unknown<'env>>,
        options: Option<JsQueryOptions>,
    ) -> Result<AsyncTask<TxPreparedExecTask>> {
        let p = parse_params(env, params)?;
        let (return_arrays, safe_integers) =
            resolve_query_flags(options, self.default_safe_integers);
        Ok(AsyncTask::new(TxPreparedExecTask {
            tx: Arc::clone(&self.tx),
            stmt: Arc::clone(&prepared.stmt),
            params: p,
            return_arrays,
            safe_integers,
        }))
    }

    #[napi]
    pub fn query<'env>(
        &self,
        env: &'env Env,
        statement: String,
        params: Option<Unknown<'env>>,
        options: Option<JsQueryOptions>,
    ) -> Result<Array<'env>> {
        let p = parse_params(env, params)?;
        let (return_arrays, safe_integers) =
            resolve_query_flags(options, self.default_safe_integers);
        let mut guard = self
            .tx
            .lock()
            .map_err(|_| state_err("STORAGE", "transaction lock poisoned"))?;
        let tx = guard
            .as_mut()
            .ok_or_else(|| state_err("TX_STATE", "transaction already finished"))?;
        let rows = tx.query(&statement, &p).map_err(to_napi_err)?;
        let data = extract_rows_data(rows, return_arrays, safe_integers);
        rows_to_js(env, &data.columns, data.rows, return_arrays, safe_integers)
    }

    #[napi]
    pub fn query_async<'env>(
        &self,
        env: &'env Env,
        statement: String,
        params: Option<Unknown<'env>>,
        options: Option<JsQueryOptions>,
    ) -> Result<AsyncTask<TxQueryTask>> {
        let p = parse_params(env, params)?;
        let (return_arrays, safe_integers) =
            resolve_query_flags(options, self.default_safe_integers);
        Ok(AsyncTask::new(TxQueryTask {
            tx: Arc::clone(&self.tx),
            sql: statement,
            params: p,
            return_arrays,
            safe_integers,
        }))
    }

    #[napi]
    pub fn query_prepared<'env>(
        &self,
        env: &'env Env,
        prepared: &NativePreparedStatement,
        params: Option<Unknown<'env>>,
        options: Option<JsQueryOptions>,
    ) -> Result<Array<'env>> {
        let (return_arrays, safe_integers) =
            resolve_query_flags(options, self.default_safe_integers);
        let p = parse_params(env, params)?;
        let mut guard = self
            .tx
            .lock()
            .map_err(|_| state_err("STORAGE", "transaction lock poisoned"))?;
        let tx = guard
            .as_mut()
            .ok_or_else(|| state_err("TX_STATE", "transaction already finished"))?;
        let rows = tx.query_prepared(&prepared.stmt, &p).map_err(to_napi_err)?;
        let data = extract_rows_data(rows, return_arrays, safe_integers);
        rows_to_js(env, &data.columns, data.rows, return_arrays, safe_integers)
    }

    #[napi]
    pub fn query_prepared_async<'env>(
        &self,
        env: &'env Env,
        prepared: &NativePreparedStatement,
        params: Option<Unknown<'env>>,
        options: Option<JsQueryOptions>,
    ) -> Result<AsyncTask<TxPreparedQueryTask>> {
        let p = parse_params(env, params)?;
        let (return_arrays, safe_integers) =
            resolve_query_flags(options, self.default_safe_integers);
        Ok(AsyncTask::new(TxPreparedQueryTask {
            tx: Arc::clone(&self.tx),
            stmt: Arc::clone(&prepared.stmt),
            params: p,
            return_arrays,
            safe_integers,
        }))
    }

    #[napi]
    pub fn execute_many<'env>(
        &self,
        env: &'env Env,
        stmts: Vec<Either3<String, &NativePreparedStatement, &NativePreparedSql>>,
        params_list: Array<'env>,
        options: Option<JsQueryOptions>,
    ) -> Result<Array<'env>> {
        let parsed = parse_batch_items(env, stmts, params_list)?;
        let (return_arrays, safe_integers) =
            resolve_query_flags(options, self.default_safe_integers);
        let mut guard = self
            .tx
            .lock()
            .map_err(|_| state_err("STORAGE", "transaction lock poisoned"))?;
        let tx = guard
            .as_mut()
            .ok_or_else(|| state_err("TX_STATE", "transaction already finished"))?;
        let mut arr = env.create_array(u32::try_from(parsed.len()).unwrap_or(0))?;
        for (i, item) in parsed.iter().enumerate() {
            let out = match item {
                BatchItem::Prepared(stmt, params) => tx.execute_prepared(stmt, params),
                BatchItem::PreparedSql(stmt, params) => tx.execute_prepared_sql(stmt, params),
                BatchItem::Sql(sql, params) => tx.execute(sql, params),
            }
            .map_err(to_napi_err)?;
            arr.set(
                u32::try_from(i).unwrap_or(0),
                exec_result_to_js(env, extract_outcome(out, return_arrays, safe_integers))?,
            )?;
        }
        Ok(arr)
    }

    #[napi]
    pub fn execute_many_async<'env>(
        &self,
        env: &'env Env,
        stmts: Vec<Either3<String, &NativePreparedStatement, &NativePreparedSql>>,
        params_list: Array<'env>,
        options: Option<JsQueryOptions>,
    ) -> Result<AsyncTask<TxExecManyTask>> {
        let parsed = parse_batch_items(env, stmts, params_list)?;
        let (return_arrays, safe_integers) =
            resolve_query_flags(options, self.default_safe_integers);
        Ok(AsyncTask::new(TxExecManyTask {
            tx: Arc::clone(&self.tx),
            items: parsed,
            return_arrays,
            safe_integers,
        }))
    }

    #[napi]
    pub fn execute_sql<'env>(
        &self,
        env: &'env Env,
        sql: String,
        params: Option<Unknown<'env>>,
        options: Option<JsQueryOptions>,
    ) -> Result<Object<'env>> {
        let p = parse_params(env, params)?;
        let (return_arrays, safe_integers) =
            resolve_query_flags(options, self.default_safe_integers);
        let mut guard = self
            .tx
            .lock()
            .map_err(|_| state_err("STORAGE", "transaction lock poisoned"))?;
        let tx = guard
            .as_mut()
            .ok_or_else(|| state_err("TX_STATE", "transaction already finished"))?;
        let out = tx.execute_sql(&sql, &p).map_err(to_napi_err)?;
        exec_result_to_js(env, extract_outcome(out, return_arrays, safe_integers))
    }

    #[napi]
    pub fn execute_sql_async<'env>(
        &self,
        env: &'env Env,
        sql: String,
        params: Option<Unknown<'env>>,
        options: Option<JsQueryOptions>,
    ) -> Result<AsyncTask<TxSqlExecTask>> {
        let p = parse_params(env, params)?;
        let (return_arrays, safe_integers) =
            resolve_query_flags(options, self.default_safe_integers);
        Ok(AsyncTask::new(TxSqlExecTask {
            tx: Arc::clone(&self.tx),
            sql,
            params: p,
            return_arrays,
            safe_integers,
        }))
    }

    #[napi]
    pub fn query_sql<'env>(
        &self,
        env: &'env Env,
        sql: String,
        params: Option<Unknown<'env>>,
        options: Option<JsQueryOptions>,
    ) -> Result<Array<'env>> {
        let p = parse_params(env, params)?;
        let (return_arrays, safe_integers) =
            resolve_query_flags(options, self.default_safe_integers);
        let mut guard = self
            .tx
            .lock()
            .map_err(|_| state_err("STORAGE", "transaction lock poisoned"))?;
        let tx = guard
            .as_mut()
            .ok_or_else(|| state_err("TX_STATE", "transaction already finished"))?;
        let rows = tx.query_sql(&sql, &p).map_err(to_napi_err)?;
        let data = extract_rows_data(rows, return_arrays, safe_integers);
        rows_to_js(env, &data.columns, data.rows, return_arrays, safe_integers)
    }

    #[napi]
    pub fn query_sql_async<'env>(
        &self,
        env: &'env Env,
        sql: String,
        params: Option<Unknown<'env>>,
        options: Option<JsQueryOptions>,
    ) -> Result<AsyncTask<TxSqlQueryTask>> {
        let p = parse_params(env, params)?;
        let (return_arrays, safe_integers) =
            resolve_query_flags(options, self.default_safe_integers);
        Ok(AsyncTask::new(TxSqlQueryTask {
            tx: Arc::clone(&self.tx),
            sql,
            params: p,
            return_arrays,
            safe_integers,
        }))
    }

    #[napi]
    pub fn execute_prepared_sql<'env>(
        &self,
        env: &'env Env,
        prepared: &NativePreparedSql,
        params: Option<Unknown<'env>>,
        options: Option<JsQueryOptions>,
    ) -> Result<Object<'env>> {
        let p = parse_params(env, params)?;
        let (return_arrays, safe_integers) =
            resolve_query_flags(options, self.default_safe_integers);
        let mut guard = self
            .tx
            .lock()
            .map_err(|_| state_err("STORAGE", "transaction lock poisoned"))?;
        let tx = guard
            .as_mut()
            .ok_or_else(|| state_err("TX_STATE", "transaction already finished"))?;
        let out = tx
            .execute_prepared_sql(&prepared.stmt, &p)
            .map_err(to_napi_err)?;
        exec_result_to_js(env, extract_outcome(out, return_arrays, safe_integers))
    }

    #[napi]
    pub fn execute_prepared_sql_async<'env>(
        &self,
        env: &'env Env,
        prepared: &NativePreparedSql,
        params: Option<Unknown<'env>>,
        options: Option<JsQueryOptions>,
    ) -> Result<AsyncTask<TxPreparedSqlExecTask>> {
        let p = parse_params(env, params)?;
        let (return_arrays, safe_integers) =
            resolve_query_flags(options, self.default_safe_integers);
        Ok(AsyncTask::new(TxPreparedSqlExecTask {
            tx: Arc::clone(&self.tx),
            stmt: Arc::clone(&prepared.stmt),
            params: p,
            return_arrays,
            safe_integers,
        }))
    }

    #[napi]
    pub fn query_prepared_sql<'env>(
        &self,
        env: &'env Env,
        prepared: &NativePreparedSql,
        params: Option<Unknown<'env>>,
        options: Option<JsQueryOptions>,
    ) -> Result<Array<'env>> {
        let p = parse_params(env, params)?;
        let (return_arrays, safe_integers) =
            resolve_query_flags(options, self.default_safe_integers);
        let mut guard = self
            .tx
            .lock()
            .map_err(|_| state_err("STORAGE", "transaction lock poisoned"))?;
        let tx = guard
            .as_mut()
            .ok_or_else(|| state_err("TX_STATE", "transaction already finished"))?;
        let rows = tx
            .query_prepared_sql(&prepared.stmt, &p)
            .map_err(to_napi_err)?;
        let data = extract_rows_data(rows, return_arrays, safe_integers);
        rows_to_js(env, &data.columns, data.rows, return_arrays, safe_integers)
    }

    #[napi]
    pub fn query_prepared_sql_async<'env>(
        &self,
        env: &'env Env,
        prepared: &NativePreparedSql,
        params: Option<Unknown<'env>>,
        options: Option<JsQueryOptions>,
    ) -> Result<AsyncTask<TxPreparedSqlQueryTask>> {
        let p = parse_params(env, params)?;
        let (return_arrays, safe_integers) =
            resolve_query_flags(options, self.default_safe_integers);
        Ok(AsyncTask::new(TxPreparedSqlQueryTask {
            tx: Arc::clone(&self.tx),
            stmt: Arc::clone(&prepared.stmt),
            params: p,
            return_arrays,
            safe_integers,
        }))
    }

    #[napi]
    pub fn bulk_insert_positional<'env>(
        &self,
        env: &'env Env,
        table: String,
        rows: Array<'env>,
    ) -> Result<u32> {
        let mut parsed = Vec::with_capacity(rows.len() as usize);
        for i in 0..rows.len() {
            let row_arr: Array<'env> = rows
                .get(i)?
                .ok_or_else(|| state_err("TYPE_MISMATCH", "expected array row"))?;
            parsed.push(parse_value_array(env, row_arr)?);
        }
        let mut guard = self
            .tx
            .lock()
            .map_err(|_| state_err("STORAGE", "transaction lock poisoned"))?;
        let tx = guard
            .as_mut()
            .ok_or_else(|| state_err("TX_STATE", "transaction already finished"))?;
        let n = tx
            .bulk_insert_positional(&table, parsed)
            .map_err(to_napi_err)?;
        Ok(u32::try_from(n).unwrap_or(u32::MAX))
    }

    #[napi]
    pub fn bulk_update_by_pk<'env>(
        &self,
        env: &'env Env,
        table: String,
        set_cols: Vec<String>,
        updates: Array<'env>,
    ) -> Result<u32> {
        let mut parsed = Vec::with_capacity(updates.len() as usize);
        for i in 0..updates.len() {
            let pair: Array<'env> = updates
                .get(i)?
                .ok_or_else(|| state_err("TYPE_MISMATCH", "expected [pk, values] pair"))?;
            let pk_js: Unknown<'env> = pair
                .get(0)?
                .ok_or_else(|| state_err("TYPE_MISMATCH", "missing pk in update pair"))?;
            let vals_arr: Array<'env> = pair
                .get(1)?
                .ok_or_else(|| state_err("TYPE_MISMATCH", "missing values in update pair"))?;
            parsed.push((js_to_value(env, pk_js)?, parse_value_array(env, vals_arr)?));
        }
        let cols_ref: Vec<&str> = set_cols.iter().map(String::as_str).collect();
        let mut guard = self
            .tx
            .lock()
            .map_err(|_| state_err("STORAGE", "transaction lock poisoned"))?;
        let tx = guard
            .as_mut()
            .ok_or_else(|| state_err("TX_STATE", "transaction already finished"))?;
        let n = tx
            .bulk_update_by_pk(&table, &cols_ref, parsed)
            .map_err(to_napi_err)?;
        Ok(u32::try_from(n).unwrap_or(u32::MAX))
    }

    #[napi]
    pub fn savepoint(&self, name: String) -> Result<()> {
        let mut guard = self
            .tx
            .lock()
            .map_err(|_| state_err("STORAGE", "transaction lock poisoned"))?;
        let tx = guard
            .as_mut()
            .ok_or_else(|| state_err("TX_STATE", "transaction already finished"))?;
        tx.savepoint(&name).map_err(to_napi_err)
    }

    #[napi]
    pub fn release_savepoint(&self, name: String) -> Result<()> {
        let mut guard = self
            .tx
            .lock()
            .map_err(|_| state_err("STORAGE", "transaction lock poisoned"))?;
        let tx = guard
            .as_mut()
            .ok_or_else(|| state_err("TX_STATE", "transaction already finished"))?;
        tx.release_savepoint(&name).map_err(to_napi_err)
    }

    #[napi]
    pub fn rollback_to_savepoint(&self, name: String) -> Result<()> {
        let mut guard = self
            .tx
            .lock()
            .map_err(|_| state_err("STORAGE", "transaction lock poisoned"))?;
        let tx = guard
            .as_mut()
            .ok_or_else(|| state_err("TX_STATE", "transaction already finished"))?;
        tx.rollback_to_savepoint(&name).map_err(to_napi_err)
    }

    #[napi]
    pub fn commit(&self) -> Result<()> {
        let mut guard = self
            .tx
            .lock()
            .map_err(|_| state_err("STORAGE", "transaction lock poisoned"))?;
        let mut tx = guard
            .take()
            .ok_or_else(|| state_err("TX_STATE", "transaction already finished"))?;
        tx.commit().map_err(to_napi_err)
    }

    #[napi]
    pub fn commit_async(&self) -> AsyncTask<TxEndTask> {
        AsyncTask::new(TxEndTask {
            tx: Arc::clone(&self.tx),
            commit: true,
        })
    }

    #[napi]
    pub fn rollback(&self) -> Result<()> {
        let mut guard = self
            .tx
            .lock()
            .map_err(|_| state_err("STORAGE", "transaction lock poisoned"))?;
        if let Some(mut tx) = guard.take() {
            tx.rollback().map_err(to_napi_err)?;
        }
        Ok(())
    }

    #[napi]
    pub fn rollback_async(&self) -> AsyncTask<TxEndTask> {
        AsyncTask::new(TxEndTask {
            tx: Arc::clone(&self.tx),
            commit: false,
        })
    }
}

#[napi(object)]
pub struct JsSqliteImportOptions {
    pub flush_bytes: Option<f64>,
    pub batch_rows: Option<u32>,
    pub compact: Option<bool>,
}

#[napi(object)]
pub struct JsSqliteImportStats {
    pub tables: u32,
    pub indexes: u32,
    pub triggers: u32,
    pub rows: f64,
    pub duration_ms: f64,
}

impl From<SqliteImportStats> for JsSqliteImportStats {
    fn from(s: SqliteImportStats) -> Self {
        #[allow(clippy::cast_precision_loss)]
        Self {
            tables: u32::try_from(s.tables).unwrap_or(u32::MAX),
            indexes: u32::try_from(s.indexes).unwrap_or(u32::MAX),
            triggers: u32::try_from(s.triggers).unwrap_or(u32::MAX),
            rows: s.rows as f64,
            duration_ms: s.duration_ms,
        }
    }
}

fn parse_sqlite_import_options(opts: Option<JsSqliteImportOptions>) -> SqliteImportOptions {
    let mut out = SqliteImportOptions::default();
    if let Some(o) = opts {
        if let Some(fb) = o.flush_bytes
            && fb.is_finite()
            && fb >= 1_048_576.0
        {
            #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
            {
                out.flush_bytes = fb as usize;
            }
        }
        if let Some(br) = o.batch_rows {
            out.batch_rows = (br as usize).max(128);
        }
        if let Some(c) = o.compact {
            out.compact = c;
        }
    }
    out
}

pub struct SqliteImportTask {
    db: Arc<Database>,
    sqlite_path: String,
    opts: SqliteImportOptions,
}

impl Task for SqliteImportTask {
    type Output = SqliteImportStats;
    type JsValue = JsSqliteImportStats;

    fn compute(&mut self) -> Result<Self::Output> {
        self.db
            .import_sqlite_native(&self.sqlite_path, &self.opts)
            .map_err(to_napi_err)
    }

    fn resolve(&mut self, _env: Env, output: Self::Output) -> Result<Self::JsValue> {
        Ok(JsSqliteImportStats::from(output))
    }
}

pub struct BulkExtendTask {
    loader: Arc<Mutex<Option<OwnedBulkLoader>>>,
    table: String,
    rows: Vec<Vec<Value>>,
}

impl Task for BulkExtendTask {
    type Output = ();
    type JsValue = ();

    fn compute(&mut self) -> Result<Self::Output> {
        let rows = std::mem::take(&mut self.rows);
        let mut guard = self
            .loader
            .lock()
            .map_err(|_| state_err("STORAGE", "bulk loader lock poisoned"))?;
        let loader = guard
            .as_mut()
            .ok_or_else(|| state_err("TX_STATE", "bulk loader already finished"))?;
        loader.extend(&self.table, rows);
        Ok(())
    }

    fn resolve(&mut self, _env: Env, _output: Self::Output) -> Result<Self::JsValue> {
        Ok(())
    }
}

#[napi]
pub struct NativeBulkLoader {
    loader: Arc<Mutex<Option<OwnedBulkLoader>>>,
}

#[napi]
impl NativeBulkLoader {
    #[napi]
    pub fn push<'env>(&self, env: &'env Env, table: String, values: Array<'env>) -> Result<()> {
        let row = parse_value_array(env, values)?;
        let mut guard = self
            .loader
            .lock()
            .map_err(|_| state_err("STORAGE", "bulk loader lock poisoned"))?;
        let loader = guard
            .as_mut()
            .ok_or_else(|| state_err("TX_STATE", "bulk loader already finished"))?;
        loader.push(&table, row);
        Ok(())
    }

    #[napi]
    pub fn extend<'env>(&self, env: &'env Env, table: String, rows: Array<'env>) -> Result<()> {
        let mut parsed = Vec::with_capacity(rows.len() as usize);
        for i in 0..rows.len() {
            let row_arr: Array<'env> = rows
                .get(i)?
                .ok_or_else(|| state_err("TYPE_MISMATCH", "expected array row"))?;
            parsed.push(parse_value_array(env, row_arr)?);
        }
        let mut guard = self
            .loader
            .lock()
            .map_err(|_| state_err("STORAGE", "bulk loader lock poisoned"))?;
        let loader = guard
            .as_mut()
            .ok_or_else(|| state_err("TX_STATE", "bulk loader already finished"))?;
        loader.extend(&table, parsed);
        Ok(())
    }

    #[napi]
    pub fn extend_async<'env>(
        &self,
        env: &'env Env,
        table: String,
        rows: Array<'env>,
    ) -> Result<AsyncTask<BulkExtendTask>> {
        let mut parsed = Vec::with_capacity(rows.len() as usize);
        for i in 0..rows.len() {
            let row_arr: Array<'env> = rows
                .get(i)?
                .ok_or_else(|| state_err("TYPE_MISMATCH", "expected array row"))?;
            parsed.push(parse_value_array(env, row_arr)?);
        }
        Ok(AsyncTask::new(BulkExtendTask {
            loader: Arc::clone(&self.loader),
            table,
            rows: parsed,
        }))
    }

    #[napi]
    pub fn set_skip_fk_checks(&self, skip: bool) -> Result<()> {
        let mut guard = self
            .loader
            .lock()
            .map_err(|_| state_err("STORAGE", "bulk loader lock poisoned"))?;
        let loader = guard
            .as_mut()
            .ok_or_else(|| state_err("TX_STATE", "bulk loader already finished"))?;
        loader.set_skip_fk_checks(skip);
        Ok(())
    }

    #[napi(getter)]
    pub fn buffered_rows(&self) -> Result<u32> {
        let guard = self
            .loader
            .lock()
            .map_err(|_| state_err("STORAGE", "bulk loader lock poisoned"))?;
        Ok(guard
            .as_ref()
            .map_or(0, |l| u32::try_from(l.buffered_rows()).unwrap_or(u32::MAX)))
    }

    #[napi(getter)]
    pub fn buffered_bytes(&self) -> Result<f64> {
        let guard = self
            .loader
            .lock()
            .map_err(|_| state_err("STORAGE", "bulk loader lock poisoned"))?;
        #[allow(clippy::cast_precision_loss)]
        Ok(guard.as_ref().map_or(0.0, |l| l.buffered_bytes() as f64))
    }

    #[napi]
    pub fn flush_chunk(&self) -> Result<u32> {
        let mut guard = self
            .loader
            .lock()
            .map_err(|_| state_err("STORAGE", "bulk loader lock poisoned"))?;
        let loader = guard
            .as_mut()
            .ok_or_else(|| state_err("TX_STATE", "bulk loader already finished"))?;
        let n = loader.flush_chunk().map_err(to_napi_err)?;
        Ok(u32::try_from(n).unwrap_or(u32::MAX))
    }

    #[napi]
    pub fn flush_chunk_async(&self) -> AsyncTask<BulkFlushTask> {
        AsyncTask::new(BulkFlushTask {
            loader: Arc::clone(&self.loader),
            finish: false,
        })
    }

    #[napi]
    pub fn finish(&self) -> Result<u32> {
        let mut guard = self
            .loader
            .lock()
            .map_err(|_| state_err("STORAGE", "bulk loader lock poisoned"))?;
        let loader = guard
            .take()
            .ok_or_else(|| state_err("TX_STATE", "bulk loader already finished"))?;
        let n = loader.finish().map_err(to_napi_err)?;
        Ok(u32::try_from(n).unwrap_or(u32::MAX))
    }

    #[napi]
    pub fn finish_async(&self) -> AsyncTask<BulkFlushTask> {
        AsyncTask::new(BulkFlushTask {
            loader: Arc::clone(&self.loader),
            finish: true,
        })
    }
}

#[napi]
pub struct NativeTraversePlan {
    db: Weak<Database>,
    plan: Arc<TraversePlan>,
    default_safe_integers: bool,
}

impl NativeTraversePlan {
    fn db(&self) -> Result<Arc<Database>> {
        self.db
            .upgrade()
            .ok_or_else(|| state_err("STORAGE", "embedded database is closed"))
    }
}

#[napi]
impl NativeTraversePlan {
    #[napi]
    pub fn execute<'env>(
        &self,
        env: &'env Env,
        start: f64,
        allowed_kind: Option<String>,
        max_hops: u32,
        fan_out: u32,
        max_visited: u32,
    ) -> Result<Array<'env>> {
        let db = self.db()?;
        #[allow(clippy::cast_possible_truncation)]
        let start_i64 = start as i64;
        let nodes = db
            .execute_traverse_i64(
                &self.plan,
                start_i64,
                allowed_kind.as_deref(),
                max_hops as usize,
                fan_out as usize,
                max_visited as usize,
            )
            .map_err(to_napi_err)?;
        let mut arr = env.create_array(u32::try_from(nodes.len()).unwrap_or(0))?;
        for (i, (node, hop)) in nodes.into_iter().enumerate() {
            let mut item = Object::new(env)?;
            item.set_named_property(
                "node",
                value_to_js(env, Value::I64(node), self.default_safe_integers)?,
            )?;
            item.set_named_property("hop", u32::try_from(hop).unwrap_or(u32::MAX))?;
            arr.set(u32::try_from(i).unwrap_or(0), item)?;
        }
        Ok(arr)
    }

    #[napi]
    pub fn execute_async(
        &self,
        start: f64,
        allowed_kind: Option<String>,
        max_hops: u32,
        fan_out: u32,
        max_visited: u32,
    ) -> Result<AsyncTask<TraverseTask>> {
        let db = self.db()?;
        #[allow(clippy::cast_possible_truncation)]
        let start_i64 = start as i64;
        Ok(AsyncTask::new(TraverseTask {
            db,
            plan: Arc::clone(&self.plan),
            start: start_i64,
            allowed_kind,
            max_hops: max_hops as usize,
            fan_out: fan_out as usize,
            max_visited: max_visited as usize,
            safe_integers: self.default_safe_integers,
        }))
    }
}
