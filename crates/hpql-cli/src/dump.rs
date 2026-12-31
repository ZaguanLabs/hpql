#![forbid(unsafe_code)]

//! Logical dump / export helpers (`hpql dump`, `hpql export`) supporting portable
//! `.hpql` DDL+DML scripts (with FK topological ordering) and NDJSON table export.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fmt::Write as _;
use std::io::Write as IoWrite;

use anyhow::{Result, bail};
use hpql_client::Client;
use hpql_core::{
    ColumnType, FkAction, FulltextTokenizer, Row, SortOrder, TableDef, Value, VectorMetric,
};
use hpql_engine::{Engine, RowMap};
use hpql_wire::QueryResponse;

/// Options controlling logical dump output.
#[derive(Debug, Clone)]
pub(crate) struct DumpOptions {
    pub database: Option<String>,
    pub table: Option<String>,
    pub schema_only: bool,
    pub data_only: bool,
}

/// Validates an identifier before interpolating it into generated HPQL or SQL.
pub(crate) fn validate_dump_ident(ident: &str) -> Result<&str> {
    if ident.is_empty()
        || ident.len() > 128
        || ident
            .chars()
            .any(|c| c.is_control() || matches!(c, '`' | '.' | ':'))
    {
        bail!(
            "refusing to emit unsafe identifier `{}`",
            ident.escape_debug()
        );
    }
    Ok(ident)
}

/// Dumps one or all databases into a portable `.hpql` script (DDL + `PUT` statements).
pub(crate) fn dump_to_hpql(engine: &Engine, opts: &DumpOptions) -> Result<(usize, usize, String)> {
    let catalog = engine.catalog_snapshot()?;
    let mut out = String::new();
    out.push_str("-- HPQL Logical Dump (v1)\n\n");

    let mut total_tables = 0usize;
    let mut total_rows = 0usize;

    let db_names: Vec<String> = match &opts.database {
        Some(target) => {
            if !catalog.databases.contains_key(target) {
                bail!("database `{target}` does not exist");
            }
            vec![target.clone()]
        }
        None => catalog.databases.keys().cloned().collect(),
    };

    for db_name in db_names {
        let Some(db_meta) = catalog.databases.get(&db_name) else {
            continue;
        };
        if db_meta.tables.is_empty() && opts.database.is_none() {
            continue;
        }

        let ordered_tables = topo_sort_tables(&db_meta.tables);
        let selected: Vec<&TableDef> = ordered_tables
            .into_iter()
            .filter(|t| opts.table.as_deref().is_none_or(|want| want == t.name))
            .collect();

        if let Some(want_tbl) = &opts.table
            && selected.is_empty()
        {
            bail!("table `{db_name}.{want_tbl}` does not exist");
        }

        validate_dump_ident(&db_name)?;
        let _ = writeln!(out, "CREATE DATABASE IF NOT EXISTS `{db_name}`;");
        let _ = writeln!(out, "USE `{db_name}`;\n");

        if !opts.data_only {
            for tbl in &selected {
                out.push_str(&format_table_ddl(tbl)?);
                out.push_str("\n\n");
            }
        }

        if opts.schema_only {
            total_tables += selected.len();
        } else {
            for tbl in &selected {
                let rows = engine.export_table_rows(&db_name, &tbl.name)?;
                total_tables += 1;
                for row in &rows {
                    out.push_str(&format_put_stmt(tbl, row)?);
                    out.push('\n');
                    total_rows += 1;
                }
                if !rows.is_empty() {
                    out.push('\n');
                }
            }
        }
    }

    Ok((total_tables, total_rows, out))
}

/// Exports a single table's rows to NDJSON (one JSON object per line).
pub(crate) fn dump_table_ndjson(engine: &Engine, db: &str, table: &str) -> Result<(usize, String)> {
    let rows = engine.export_table_rows(db, table)?;
    let mut out = String::new();
    for row in &rows {
        let mut obj = serde_json::Map::with_capacity(row.len());
        for (k, v) in row {
            obj.insert(k.clone(), hpql_value_to_json(v));
        }
        out.push_str(&serde_json::to_string(&serde_json::Value::Object(obj))?);
        out.push('\n');
    }
    Ok((rows.len(), out))
}

const MARIADB_BATCH_ROWS: usize = 250;
const MARIADB_BATCH_BYTES: usize = 512 * 1024;
const REMOTE_PAGE_SIZE: usize = 250;

/// Streams a `MariaDB`-compatible transactional data sync script (`DELETE` + batched `INSERT`)
/// from a local embedded engine. Skips synthetic `_hpql_id` columns and preserves raw `Bytes`
/// (`X'...'`) and `Timestamp` (`FROM_UNIXTIME(...)`).
pub(crate) fn dump_to_mariadb_local<W: IoWrite>(
    engine: &Engine,
    db: &str,
    table: Option<&str>,
    out: &mut W,
) -> Result<(usize, usize)> {
    let catalog = engine.catalog_snapshot()?;
    let db_meta = catalog
        .databases
        .get(db)
        .ok_or_else(|| anyhow::anyhow!("database `{db}` does not exist"))?;
    let ordered = topo_sort_tables(&db_meta.tables);
    let selected: Vec<&TableDef> = ordered
        .into_iter()
        .filter(|t| table.is_none_or(|want| want == t.name))
        .collect();
    if let Some(want) = table
        && selected.is_empty()
    {
        bail!("table `{db}.{want}` does not exist");
    }

    write_mariadb_header(out, db)?;
    let mut total_rows = 0usize;
    for tbl in &selected {
        let col_names: Vec<String> = tbl
            .columns
            .iter()
            .filter(|c| c.name != "_hpql_id")
            .map(|c| c.name.clone())
            .collect();
        if col_names.is_empty() {
            continue;
        }
        validate_dump_ident(&tbl.name)?;
        let rows = engine.export_table_rows(db, &tbl.name)?;
        writeln!(out, "DELETE FROM `{}`;", tbl.name)?;
        if !rows.is_empty() {
            let mut batch = MariaDbInsertBatch::new(&tbl.name, &col_names)?;
            for r in &rows {
                let vals: Vec<Value> = col_names
                    .iter()
                    .map(|c| r.get(c).cloned().unwrap_or(Value::Null))
                    .collect();
                batch.push_row(&vals, out)?;
                total_rows += 1;
            }
            batch.flush(out)?;
        }
    }
    write_mariadb_footer(out)?;
    Ok((selected.len(), total_rows))
}

/// Streams a `MariaDB`-compatible transactional data sync script directly from a **live**
/// `hpqld` server (over Unix socket or TCP) using bounded paginated scans (`scan_window`),
/// keeping both client memory and wire frames small with zero downtime.
pub(crate) async fn dump_to_mariadb_remote<W: IoWrite>(
    client: &mut Client,
    db: &str,
    table: Option<&str>,
    out: &mut W,
) -> Result<(usize, usize)> {
    // The CLI owns this connection and drops it on any failed export.
    // Pin one snapshot across every table and every LIMIT/OFFSET page.
    client.query("BEGIN;", HashMap::new()).await?;
    let tables: Vec<String> = if let Some(t) = table {
        vec![t.to_owned()]
    } else {
        match client.query("SHOW TABLES;", HashMap::new()).await? {
            QueryResponse::Rows { rows, .. } => rows
                .into_iter()
                .filter_map(|r| match r.values.into_iter().next() {
                    Some(Value::Str(name)) => Some(name),
                    _ => None,
                })
                .collect(),
            other => bail!("unexpected SHOW TABLES response: {other:?}"),
        }
    };

    write_mariadb_header(out, db)?;
    let mut total_rows = 0usize;

    for tbl_name in &tables {
        validate_dump_ident(tbl_name)?;
        writeln!(out, "DELETE FROM `{tbl_name}`;")?;
        let mut offset = 0usize;
        let mut page_size = REMOTE_PAGE_SIZE;
        let mut batch: Option<MariaDbInsertBatch> = None;
        let mut keep_cols: Vec<usize> = Vec::new();

        loop {
            let stmt = format!("GET `{tbl_name}` SCAN LIMIT {page_size} OFFSET {offset} SELECT *;");
            let resp = match client.query(&stmt, HashMap::new()).await {
                Ok(r) => r,
                Err(e)
                    if page_size > 1
                        && (matches!(e, hpql_core::HpqlError::ResourceLimit(_))
                            || e.to_string().contains("frame")) =>
                {
                    page_size = (page_size / 2).max(1);
                    continue;
                }
                Err(e) => return Err(e.into()),
            };
            let QueryResponse::Rows { columns, rows, .. } = resp else {
                bail!("unexpected response while exporting `{tbl_name}`");
            };
            if rows.is_empty() {
                break;
            }
            if batch.is_none() {
                let mut col_names = Vec::with_capacity(columns.len());
                for (idx, col) in columns.iter().enumerate() {
                    if col != "_hpql_id" {
                        keep_cols.push(idx);
                        col_names.push(col.clone());
                    }
                }
                if col_names.is_empty() {
                    break;
                }
                batch = Some(MariaDbInsertBatch::new(tbl_name, &col_names)?);
            }
            let fetched = rows.len();
            if let Some(ref mut b) = batch {
                for Row { values } in rows {
                    let filtered: Vec<Value> = keep_cols
                        .iter()
                        .map(|&idx| values.get(idx).cloned().unwrap_or(Value::Null))
                        .collect();
                    b.push_row(&filtered, out)?;
                    total_rows += 1;
                }
            }
            offset += fetched;
            if fetched < page_size {
                break;
            }
        }

        if let Some(mut b) = batch {
            b.flush(out)?;
        }
    }

    // Never emit a destination COMMIT if the source snapshot was invalidated.
    client.query("COMMIT;", HashMap::new()).await?;
    write_mariadb_footer(out)?;
    Ok((tables.len(), total_rows))
}

fn write_mariadb_header<W: IoWrite>(out: &mut W, db: &str) -> Result<()> {
    validate_dump_ident(db)?;
    writeln!(out, "-- HPQL -> MariaDB Sync Dump (database `{db}`)")?;
    writeln!(out, "SET NAMES utf8mb4;")?;
    writeln!(out, "SET time_zone = '+00:00';")?;
    writeln!(out, "SET FOREIGN_KEY_CHECKS = 0;")?;
    writeln!(out, "SET UNIQUE_CHECKS = 0;")?;
    writeln!(out, "SET SQL_MODE = 'NO_AUTO_VALUE_ON_ZERO';")?;
    writeln!(out, "START TRANSACTION;")?;
    Ok(())
}

fn write_mariadb_footer<W: IoWrite>(out: &mut W) -> Result<()> {
    writeln!(out, "COMMIT;")?;
    writeln!(out, "SET UNIQUE_CHECKS = 1;")?;
    writeln!(out, "SET FOREIGN_KEY_CHECKS = 1;")?;
    out.flush()?;
    Ok(())
}

struct MariaDbInsertBatch {
    prefix: String,
    buf: String,
    rows_in_batch: usize,
}

impl MariaDbInsertBatch {
    fn new(table: &str, columns: &[String]) -> Result<Self> {
        validate_dump_ident(table)?;
        let mut cols = Vec::with_capacity(columns.len());
        for c in columns {
            validate_dump_ident(c)?;
            cols.push(format!("`{c}`"));
        }
        let prefix = format!("INSERT INTO `{table}` ({}) VALUES\n", cols.join(", "));
        Ok(Self {
            prefix,
            buf: String::new(),
            rows_in_batch: 0,
        })
    }

    fn push_row<W: IoWrite>(&mut self, values: &[Value], out: &mut W) -> Result<()> {
        if self.rows_in_batch == 0 {
            self.buf.clear();
            self.buf.push_str(&self.prefix);
        } else {
            self.buf.push_str(",\n");
        }
        self.buf.push('(');
        for (i, val) in values.iter().enumerate() {
            if i > 0 {
                self.buf.push_str(", ");
            }
            write_mariadb_literal(&mut self.buf, val);
        }
        self.buf.push(')');
        self.rows_in_batch += 1;
        if self.rows_in_batch >= MARIADB_BATCH_ROWS || self.buf.len() >= MARIADB_BATCH_BYTES {
            self.flush(out)?;
        }
        Ok(())
    }

    fn flush<W: IoWrite>(&mut self, out: &mut W) -> Result<()> {
        if self.rows_in_batch > 0 {
            self.buf.push_str(";\n");
            out.write_all(self.buf.as_bytes())?;
            self.buf.clear();
            self.rows_in_batch = 0;
        }
        Ok(())
    }
}

fn write_mariadb_literal(out: &mut String, val: &Value) {
    match val {
        Value::Bool(b) => out.push(if *b { '1' } else { '0' }),
        Value::I32(n) => {
            let _ = write!(out, "{n}");
        }
        Value::I64(n) => {
            let _ = write!(out, "{n}");
        }
        Value::Date(d) => {
            let _ = write!(out, "DATE_ADD('1970-01-01', INTERVAL {d} DAY)");
        }
        Value::Decimal { mantissa, scale } => {
            if *scale == 0 {
                let _ = write!(out, "{mantissa}");
            } else {
                let sign = if *mantissa < 0 { "-" } else { "" };
                let digits = mantissa.unsigned_abs().to_string();
                let s = usize::from(*scale);
                if digits.len() <= s {
                    let _ = write!(out, "{sign}0.{}{digits}", "0".repeat(s - digits.len()));
                } else {
                    let split = digits.len() - s;
                    let _ = write!(out, "{sign}{}.{}", &digits[..split], &digits[split..]);
                }
            }
        }
        Value::F64(f) => {
            if f.is_finite() {
                let _ = write!(out, "{f}");
            } else {
                out.push_str("NULL");
            }
        }
        Value::Timestamp(us) => {
            if *us < 0 {
                let formatted = format_utc_timestamp(*us);
                let _ = write!(out, "'{formatted}'");
            } else {
                let secs = us / 1_000_000;
                let rem = us % 1_000_000;
                let _ = write!(out, "FROM_UNIXTIME({secs}.{rem:06})");
            }
        }
        Value::Bytes(bytes) => {
            if bytes.is_empty() {
                out.push_str("''");
            } else {
                out.push_str("X'");
                for b in bytes {
                    let _ = write!(out, "{b:02X}");
                }
                out.push('\'');
            }
        }
        Value::Uuid(u) => {
            let _ = write!(out, "'{u}'");
        }
        Value::Str(s) | Value::Json(s) => write_mysql_escaped_str(out, s),
        Value::VecF32(v) => {
            let json = serde_json::to_string(v).unwrap_or_else(|_| "[]".to_owned());
            write_mysql_escaped_str(out, &json);
        }
        _ => out.push_str("NULL"),
    }
}

fn write_mysql_escaped_str(out: &mut String, s: &str) {
    out.push('\'');
    for ch in s.chars() {
        match ch {
            '\0' => out.push_str("\\0"),
            '\'' => out.push_str("\\'"),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\x1a' => out.push_str("\\Z"),
            other => out.push(other),
        }
    }
    out.push('\'');
}

/// Orders tables so FK target (parent) tables always appear before referencing (child) tables.
fn topo_sort_tables(tables: &BTreeMap<String, TableDef>) -> Vec<&TableDef> {
    fn visit<'a>(
        name: &str,
        tables: &'a BTreeMap<String, TableDef>,
        visited: &mut HashSet<String>,
        visiting: &mut HashSet<String>,
        ordered: &mut Vec<&'a TableDef>,
    ) {
        if visited.contains(name) || visiting.contains(name) {
            return;
        }
        let Some(tbl) = tables.get(name) else {
            return;
        };
        visiting.insert(name.to_owned());
        for col in &tbl.columns {
            if let Some(fk) = &col.foreign_key
                && fk.target_table != name
            {
                visit(&fk.target_table, tables, visited, visiting, ordered);
            }
        }
        visiting.remove(name);
        visited.insert(name.to_owned());
        ordered.push(tbl);
    }

    let mut visited = HashSet::new();
    let mut visiting = HashSet::new();
    let mut ordered = Vec::with_capacity(tables.len());
    for name in tables.keys() {
        visit(name, tables, &mut visited, &mut visiting, &mut ordered);
    }
    ordered
}

#[allow(clippy::too_many_lines)]
fn format_table_ddl(tbl: &TableDef) -> Result<String> {
    validate_dump_ident(&tbl.name)?;
    let mut out = String::new();
    let _ = writeln!(out, "TABLE IF NOT EXISTS `{}` {{", tbl.name);
    let mut items = Vec::new();

    let is_composite_pk = tbl.is_composite_pk();
    for col in &tbl.columns {
        validate_dump_ident(&col.name)?;
        let ty = format_col_type(&col.col_type);
        let null_mark = if col.nullable { "?" } else { "" };
        let mut line = format!("  `{}` {ty}{null_mark}", col.name);
        if col.primary_key && !is_composite_pk {
            line.push_str(" PRIMARY KEY");
        }
        if col.auto_increment {
            line.push_str(" AUTO_INCREMENT");
        }
        if let Some(default) = &col.default_value {
            let _ = write!(line, " DEFAULT {}", default.literal());
        }
        if col.unique && (!col.primary_key || is_composite_pk) {
            line.push_str(" UNIQUE");
        }
        if col.hidden {
            line.push_str(" HIDDEN");
        }
        if let Some(fk) = &col.foreign_key {
            validate_dump_ident(&fk.target_table)?;
            validate_dump_ident(&fk.target_column)?;
            let _ = write!(
                line,
                " REFERENCES `{}`(`{}`) ON DELETE {} ON UPDATE {}",
                fk.target_table,
                fk.target_column,
                format_fk_action(fk.on_delete),
                format_fk_action(fk.on_update),
            );
        }
        items.push(line);
    }

    if is_composite_pk {
        let mut pk_parts = Vec::new();
        for pk_col in tbl.pk_column_names() {
            validate_dump_ident(pk_col)?;
            pk_parts.push(format!("`{pk_col}`"));
        }
        items.push(format!("  PRIMARY KEY ({})", pk_parts.join(", ")));
    }

    for idx in &tbl.indexes {
        validate_dump_ident(&idx.name)?;
        let kw = if idx.unique { "UNIQUE" } else { "INDEX" };
        let mut cols = Vec::with_capacity(idx.columns.len());
        for (i, (c, ord)) in idx.columns.iter().enumerate() {
            let key_text = if let Some(expr_sql) = idx.key_expr_at(i) {
                expr_sql.to_owned()
            } else {
                validate_dump_ident(c)?;
                format!("`{c}`")
            };
            cols.push(match ord {
                SortOrder::Asc => key_text,
                SortOrder::Desc => format!("{key_text} DESC"),
            });
        }
        let mut line = format!("  {kw} `{}` ({})", idx.name, cols.join(", "));
        if !idx.include.is_empty() {
            let mut inc = Vec::with_capacity(idx.include.len());
            for ic in &idx.include {
                validate_dump_ident(ic)?;
                inc.push(format!("`{ic}`"));
            }
            let _ = std::fmt::Write::write_fmt(
                &mut line,
                format_args!(" INCLUDE ({})", inc.join(", ")),
            );
        }
        if let Some(where_sql) = &idx.where_sql {
            let _ = std::fmt::Write::write_fmt(&mut line, format_args!(" WHERE {where_sql}"));
        }
        items.push(line);
    }

    for vidx in &tbl.vector_indexes {
        validate_dump_ident(&vidx.name)?;
        validate_dump_ident(&vidx.column)?;
        let metric = match vidx.metric {
            VectorMetric::L2 => "l2",
            VectorMetric::Dot => "dot",
            _ => "cosine",
        };
        items.push(format!(
            "  VECTOR INDEX `{}` (`{}`) USING HNSW METRIC {metric}",
            vidx.name, vidx.column
        ));
    }

    for fidx in &tbl.fulltext_indexes {
        validate_dump_ident(&fidx.name)?;
        let mut cols = Vec::with_capacity(fidx.columns.len());
        for (c, weight_tenths) in &fidx.columns {
            validate_dump_ident(c)?;
            if *weight_tenths % 10 == 0 {
                cols.push(format!("`{c}` WEIGHT {}", weight_tenths / 10));
            } else {
                cols.push(format!(
                    "`{c}` WEIGHT {}.{}",
                    weight_tenths / 10,
                    weight_tenths % 10
                ));
            }
        }
        let tok_clause = match fidx.tokenizer {
            FulltextTokenizer::Trigram => " TOKENIZER trigram",
            FulltextTokenizer::UnicodeCjk => " TOKENIZER unicode_cjk",
            _ => "",
        };
        items.push(format!(
            "  FULLTEXT INDEX `{}` ({}){tok_clause}",
            fidx.name,
            cols.join(", ")
        ));
    }

    if let Some(ttl) = &tbl.ttl_column {
        validate_dump_ident(ttl)?;
        items.push(format!("  TTL `{ttl}`"));
    }

    out.push_str(&items.join(",\n"));
    out.push_str("\n};");
    for tr in &tbl.triggers {
        validate_dump_ident(&tr.name)?;
        let event_sql = match &tr.event {
            hpql_core::TriggerEvent::Delete => "DELETE".to_owned(),
            hpql_core::TriggerEvent::Update { columns: None } => "UPDATE".to_owned(),
            hpql_core::TriggerEvent::Update {
                columns: Some(cols),
            } => {
                let mut quoted = Vec::with_capacity(cols.len());
                for c in cols {
                    validate_dump_ident(c)?;
                    quoted.push(format!("`{c}`"));
                }
                format!("UPDATE OF {}", quoted.join(", "))
            }
            _ => "INSERT".to_owned(),
        };
        let when_sql = tr
            .when_expr
            .as_deref()
            .map(|w| format!(" WHEN {w}"))
            .unwrap_or_default();
        let body = tr
            .body_statements
            .iter()
            .map(|s| format!("  {};", s.trim_end_matches(';')))
            .collect::<Vec<_>>()
            .join("\n");
        let _ = std::fmt::Write::write_fmt(
            &mut out,
            format_args!(
                "\nCREATE TRIGGER `{}` AFTER {event_sql} ON `{}` FOR EACH ROW{when_sql} BEGIN\n{body}\nEND;",
                tr.name, tbl.name
            ),
        );
    }
    Ok(out)
}

fn format_col_type(ty: &ColumnType) -> String {
    match ty {
        ColumnType::Bool => "bool".to_owned(),
        ColumnType::I16 => "i16".to_owned(),
        ColumnType::U32 => "u32".to_owned(),
        ColumnType::Char(n) => format!("char({n})"),
        ColumnType::VarBinary(n) => format!("varbinary({n})"),
        ColumnType::Blob => "blob".to_owned(),
        ColumnType::MediumText => "mediumtext".to_owned(),
        ColumnType::LongText => "longtext".to_owned(),
        ColumnType::I32 => "i32".to_owned(),
        ColumnType::I64 => "i64".to_owned(),
        ColumnType::F64 => "f64".to_owned(),
        ColumnType::Decimal { precision, scale } => format!("decimal({precision}, {scale})"),
        ColumnType::Str { max_len: Some(n) } => format!("str({n})"),
        ColumnType::Bytes => "bytes".to_owned(),
        ColumnType::Uuid => "uuid".to_owned(),
        ColumnType::Uuid7 => "uuid7".to_owned(),
        ColumnType::Timestamp => "timestamp".to_owned(),
        ColumnType::Date => "date".to_owned(),
        ColumnType::Enum(variants) => {
            let quoted: Vec<String> = variants
                .iter()
                .map(|v| format!("'{}'", escape_hpql_str(v)))
                .collect();
            format!("enum({})", quoted.join(", "))
        }
        ColumnType::Json => "json".to_owned(),
        ColumnType::VecF32(dim) => format!("vec<f32, {dim}>"),
        ColumnType::VecF16(dim) => format!("vec<f16, {dim}>"),
        _ => "str".to_owned(),
    }
}

const fn format_fk_action(action: FkAction) -> &'static str {
    match action {
        FkAction::Cascade => "CASCADE",
        FkAction::SetNull => "SET NULL",
        FkAction::NoAction => "NO ACTION",
        _ => "RESTRICT",
    }
}

fn format_put_stmt(tbl: &TableDef, row: &RowMap) -> Result<String> {
    validate_dump_ident(&tbl.name)?;
    let mut fields = Vec::with_capacity(tbl.columns.len());
    for col in &tbl.columns {
        validate_dump_ident(&col.name)?;
        if let Some(val) = row.get(&col.name) {
            fields.push(format!("`{}`: {}", col.name, format_hpql_literal(val)));
        }
    }
    Ok(format!("PUT `{}` {{ {} }};", tbl.name, fields.join(", ")))
}

fn format_decimal(mantissa: i128, scale: u8) -> String {
    if scale == 0 {
        return mantissa.to_string();
    }
    let sign = if mantissa < 0 { "-" } else { "" };
    let digits = mantissa.unsigned_abs().to_string();
    let s = usize::from(scale);
    if digits.len() <= s {
        format!("{sign}0.{}{digits}", "0".repeat(s - digits.len()))
    } else {
        let split = digits.len() - s;
        format!("{sign}{}.{}", &digits[..split], &digits[split..])
    }
}

fn encode_hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        let _ = write!(out, "{b:02X}");
    }
    out
}

fn format_utc_timestamp(us: i64) -> String {
    let total_secs = us.div_euclid(1_000_000);
    let micros = u32::try_from(us.rem_euclid(1_000_000)).unwrap_or(0);
    let days = total_secs.div_euclid(86_400);
    let sec_of_day = total_secs.rem_euclid(86_400);
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = (y + i64::from(m <= 2)).clamp(1, 9999);
    let hour = sec_of_day / 3600;
    let min = (sec_of_day % 3600) / 60;
    let sec = sec_of_day % 60;
    if micros > 0 {
        format!("{year:04}-{m:02}-{d:02} {hour:02}:{min:02}:{sec:02}.{micros:06}")
    } else {
        format!("{year:04}-{m:02}-{d:02} {hour:02}:{min:02}:{sec:02}")
    }
}

fn format_hpql_literal(val: &Value) -> String {
    match val {
        Value::Bool(b) => b.to_string(),
        Value::I32(n) => n.to_string(),
        Value::I64(n) | Value::Timestamp(n) => n.to_string(),
        Value::Date(d) => d.to_string(),
        Value::Decimal { mantissa, scale } => {
            format!("'{}'", format_decimal(*mantissa, *scale))
        }
        Value::F64(f) => {
            if f.is_finite() {
                format!("{f:?}")
            } else {
                "null".to_owned()
            }
        }
        Value::Str(s) | Value::Json(s) => format!("'{}'", escape_hpql_str(s)),
        Value::Uuid(u) => format!("'{u}'"),
        Value::Bytes(b) => format!("unhex('{}')", encode_hex(b)),
        Value::VecF32(v) => {
            let elems: Vec<String> = v
                .iter()
                .map(|x| {
                    if x.is_finite() {
                        format!("{x:?}")
                    } else {
                        "0.0".to_owned()
                    }
                })
                .collect();
            format!("[{}]", elems.join(", "))
        }
        _ => "null".to_owned(),
    }
}

fn escape_hpql_str(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '\'' => out.push_str("\\'"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\0' => out.push_str("\\0"),
            other => out.push(other),
        }
    }
    out
}

fn hpql_value_to_json(val: &Value) -> serde_json::Value {
    match val {
        Value::Bool(b) => serde_json::Value::Bool(*b),
        Value::I32(n) => serde_json::Value::Number(serde_json::Number::from(*n)),
        Value::I64(n) | Value::Timestamp(n) => {
            serde_json::Value::Number(serde_json::Number::from(*n))
        }
        Value::Date(d) => serde_json::Value::Number(serde_json::Number::from(*d)),
        Value::Decimal { mantissa, scale } => {
            serde_json::Value::String(format_decimal(*mantissa, *scale))
        }
        Value::F64(f) => serde_json::Number::from_f64(*f)
            .map_or(serde_json::Value::Null, serde_json::Value::Number),
        Value::Str(s) => serde_json::Value::String(s.clone()),
        Value::Uuid(u) => serde_json::Value::String(u.to_string()),
        Value::Json(j) => {
            serde_json::from_str(j).unwrap_or_else(|_| serde_json::Value::String(j.clone()))
        }
        Value::VecF32(v) => serde_json::Value::Array(
            v.iter()
                .map(|&x| {
                    serde_json::Number::from_f64(f64::from(x))
                        .map_or(serde_json::Value::Null, serde_json::Value::Number)
                })
                .collect(),
        ),
        Value::Bytes(b) => {
            let mut obj = serde_json::Map::with_capacity(1);
            obj.insert("$hex".to_owned(), serde_json::Value::String(encode_hex(b)));
            serde_json::Value::Object(obj)
        }
        _ => serde_json::Value::Null,
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use hpql_engine::{Params, QueryResult, Session};
    use hpql_lang::parse_program;
    use hpql_storage::RedbStorage;

    use super::*;

    #[test]
    fn dump_and_reimport_round_trip_with_fks_and_vectors() -> Result<()> {
        let src_engine = Engine::open(Arc::new(RedbStorage::in_memory()?))?;
        let mut s = Session::default();
        let p = Params::new();

        src_engine.execute_str(&mut s, "CREATE DATABASE shop;", &p)?;
        src_engine.execute_str(&mut s, "USE shop;", &p)?;
        src_engine.execute_str(
            &mut s,
            "TABLE users { id i64 PRIMARY KEY AUTO_INCREMENT, email str UNIQUE, name str };",
            &p,
        )?;
        src_engine.execute_str(
            &mut s,
            "TABLE orders { id i64 PRIMARY KEY AUTO_INCREMENT, user_id i64 REFERENCES users(id) ON DELETE CASCADE, note str, INDEX idx_u (user_id) };",
            &p,
        )?;
        src_engine.execute_str(
            &mut s,
            "TABLE items { id i64 PRIMARY KEY, emb vec<f32, 3>, VECTOR INDEX idx_e (emb) USING HNSW METRIC cosine };",
            &p,
        )?;

        src_engine.execute_str(
            &mut s,
            "PUT users { email: 'a@b.c', name: 'O\\'Brien' };",
            &p,
        )?;
        src_engine.execute_str(
            &mut s,
            "PUT orders { user_id: 1, note: 'first order' };",
            &p,
        )?;
        src_engine.execute_str(&mut s, "PUT items { id: 10, emb: [1.0, 0.0, 0.0] };", &p)?;

        let (tbls, rows, script) = dump_to_hpql(
            &src_engine,
            &DumpOptions {
                database: Some("shop".to_owned()),
                table: None,
                schema_only: false,
                data_only: false,
            },
        )?;
        assert_eq!(tbls, 3);
        assert_eq!(rows, 3);

        // Re-import the dumped script into a completely fresh database engine!
        let dst_engine = Engine::open(Arc::new(RedbStorage::in_memory()?))?;
        let mut dst_s = Session::default();
        for stmt in parse_program(&script)? {
            dst_engine.execute(&mut dst_s, &stmt, &p)?;
        }

        let QueryResult::Rows { rows, .. } = dst_engine.execute_str(
            &mut dst_s,
            "GET users WHERE email = 'a@b.c' SELECT id, name, orders { id, note };",
            &p,
        )?
        else {
            panic!("expected rows");
        };
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].values[1], Value::Str("O'Brien".to_owned()));
        let Value::NestedRows(nested) = &rows[0].values[2] else {
            panic!("expected nested orders");
        };
        assert_eq!(nested.len(), 1);
        assert_eq!(nested[0].values[1], Value::Str("first order".to_owned()));
        Ok(())
    }

    #[test]
    fn mariadb_dump_formats_bytes_timestamps_bools_and_skips_hpql_id() -> Result<()> {
        let engine = Engine::open(Arc::new(RedbStorage::in_memory()?))?;
        let mut s = Session::default();
        let p = Params::new();

        engine.execute_str(&mut s, "CREATE DATABASE gitea;", &p)?;
        engine.execute_str(&mut s, "USE gitea;", &p)?;
        engine.execute_str(
            &mut s,
            "TABLE sess { `_hpql_id` uuid7 PRIMARY KEY, `key` str, `active` bool, `data` bytes, `created` timestamp, `note` str? };",
            &p,
        )?;
        let mut row = RowMap::new();
        row.insert("key".to_owned(), Value::Str("k1".to_owned()));
        row.insert("active".to_owned(), Value::Bool(true));
        row.insert(
            "data".to_owned(),
            Value::Bytes(vec![0xDE, 0xAD, 0xBE, 0xEF]),
        );
        row.insert(
            "created".to_owned(),
            Value::Timestamp(1_700_000_000_123_456),
        );
        row.insert("note".to_owned(), Value::Str("line1\nO'Brien".to_owned()));
        engine.bulk_insert_rows("gitea", "sess", vec![row])?;

        let mut buf = Vec::new();
        let (tbls, rows) = dump_to_mariadb_local(&engine, "gitea", None, &mut buf)?;
        assert_eq!(tbls, 1);
        assert_eq!(rows, 1);
        let sql = String::from_utf8(buf)?;
        assert!(
            !sql.contains("_hpql_id"),
            "must skip synthetic _hpql_id: {sql}"
        );
        assert!(sql.contains("DELETE FROM `sess`;"));
        assert!(sql.contains("X'DEADBEEF'"));
        assert!(sql.contains("FROM_UNIXTIME(1700000000.123456)"));
        assert!(sql.contains("'line1\\nO\\'Brien'"));
        assert!(sql.contains("SET time_zone = '+00:00';"));
        assert!(sql.contains("SET SQL_MODE = 'NO_AUTO_VALUE_ON_ZERO';"));
        Ok(())
    }

    #[test]
    fn dump_round_trips_decimal_binary_bytes_scientific_f64_and_pre_1970_utc() -> Result<()> {
        let src_engine = Engine::open(Arc::new(RedbStorage::in_memory()?))?;
        let mut s = Session::default();
        let p = Params::new();

        src_engine.execute_str(&mut s, "CREATE DATABASE ledger;", &p)?;
        src_engine.execute_str(&mut s, "USE ledger;", &p)?;
        src_engine.execute_str(
            &mut s,
            "TABLE tx { id i64 PRIMARY KEY, amount decimal(20, 4), raw bytes, tiny f64, note str, ts timestamp };",
            &p,
        )?;
        let mut row = RowMap::new();
        row.insert("id".to_owned(), Value::I64(1));
        row.insert(
            "amount".to_owned(),
            Value::Decimal {
                mantissa: -123_456_789_012_345_678,
                scale: 4,
            },
        );
        row.insert(
            "raw".to_owned(),
            Value::Bytes(vec![0x00, 0xFF, 0xDE, 0xAD, 0xBE, 0xEF]),
        );
        row.insert("tiny".to_owned(), Value::F64(1.25e-12));
        row.insert("note".to_owned(), Value::Str("a\nb\0c'd".to_owned()));
        // 1969-12-31 23:59:59.500000 UTC
        row.insert("ts".to_owned(), Value::Timestamp(-500_000));
        src_engine.bulk_insert_rows("ledger", "tx", vec![row])?;

        // 1. HPQL logical dump round-trip
        let (_, _, script) = dump_to_hpql(
            &src_engine,
            &DumpOptions {
                database: Some("ledger".to_owned()),
                table: None,
                schema_only: false,
                data_only: false,
            },
        )?;
        let dst_engine = Engine::open(Arc::new(RedbStorage::in_memory()?))?;
        let mut dst_s = Session::default();
        for stmt in parse_program(&script)? {
            dst_engine.execute(&mut dst_s, &stmt, &p)?;
        }
        let QueryResult::Rows { rows, .. } = dst_engine.execute_str(
            &mut dst_s,
            "GET tx WHERE id = 1 SELECT amount, raw, tiny, note, ts;",
            &p,
        )?
        else {
            panic!("expected rows");
        };
        assert_eq!(
            rows[0].values[0],
            Value::Decimal {
                mantissa: -123_456_789_012_345_678,
                scale: 4
            }
        );
        assert_eq!(
            rows[0].values[1],
            Value::Bytes(vec![0x00, 0xFF, 0xDE, 0xAD, 0xBE, 0xEF])
        );
        assert_eq!(rows[0].values[2], Value::F64(1.25e-12));
        assert_eq!(rows[0].values[3], Value::Str("a\nb\0c'd".to_owned()));
        assert_eq!(rows[0].values[4], Value::Timestamp(-500_000));

        // 2. MariaDB dump preserves pre-1970 UTC timestamp and blocks newline/backtick injection.
        let mut sql_buf = Vec::new();
        dump_to_mariadb_local(&src_engine, "ledger", None, &mut sql_buf)?;
        let sql = String::from_utf8(sql_buf)?;
        assert!(sql.contains("'1969-12-31 23:59:59.500000'"), "{sql}");
        assert!(write_mariadb_header(&mut Vec::new(), "db\nDROP TABLE x").is_err());
        assert!(validate_dump_ident("bad`name").is_err());

        // 3. NDJSON dump encodes Decimal as string and Bytes as {"$hex": ...}
        let (_, ndjson) = dump_table_ndjson(&src_engine, "ledger", "tx")?;
        assert!(ndjson.contains("\"-12345678901234.5678\""), "{ndjson}");
        assert!(ndjson.contains("\"$hex\":\"00FFDEADBEEF\""), "{ndjson}");
        Ok(())
    }
}
