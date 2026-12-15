#![forbid(unsafe_code)]

//! Logical dump / export helpers (`hpql dump`, `hpql export`) supporting portable
//! `.hpql` DDL+DML scripts (with FK topological ordering) and NDJSON table export.

use std::collections::{BTreeMap, HashSet};
use std::fmt::Write as _;

use anyhow::{Result, bail};
use hpql_core::{ColumnType, FkAction, SortOrder, TableDef, Value, VectorMetric};
use hpql_engine::{Engine, RowMap};

/// Options controlling logical dump output.
#[derive(Debug, Clone)]
pub(crate) struct DumpOptions {
    pub database: Option<String>,
    pub table: Option<String>,
    pub schema_only: bool,
    pub data_only: bool,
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

        let _ = writeln!(out, "CREATE DATABASE IF NOT EXISTS `{db_name}`;");
        let _ = writeln!(out, "USE `{db_name}`;\n");

        if !opts.data_only {
            for tbl in &selected {
                out.push_str(&format_table_ddl(tbl));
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
                    out.push_str(&format_put_stmt(tbl, row));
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
pub(crate) fn dump_table_ndjson(
    engine: &Engine,
    db: &str,
    table: &str,
) -> Result<(usize, String)> {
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

fn format_table_ddl(tbl: &TableDef) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "TABLE IF NOT EXISTS `{}` {{", tbl.name);
    let mut items = Vec::new();

    for col in &tbl.columns {
        let ty = format_col_type(&col.col_type);
        let null_mark = if col.nullable { "?" } else { "" };
        let mut line = format!("  `{}` {ty}{null_mark}", col.name);
        if col.primary_key {
            line.push_str(" PRIMARY KEY");
        }
        if col.auto_increment {
            line.push_str(" AUTO_INCREMENT");
        }
        if col.unique && !col.primary_key {
            line.push_str(" UNIQUE");
        }
        if let Some(fk) = &col.foreign_key {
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

    for idx in &tbl.indexes {
        let kw = if idx.unique { "UNIQUE" } else { "INDEX" };
        let cols: Vec<String> = idx
            .columns
            .iter()
            .map(|(c, ord)| match ord {
                SortOrder::Asc => format!("`{c}`"),
                SortOrder::Desc => format!("`{c}` DESC"),
            })
            .collect();
        items.push(format!("  {kw} `{}` ({})", idx.name, cols.join(", ")));
    }

    for vidx in &tbl.vector_indexes {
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

    if let Some(ttl) = &tbl.ttl_column {
        items.push(format!("  TTL `{ttl}`"));
    }

    out.push_str(&items.join(",\n"));
    out.push_str("\n};");
    out
}

fn format_col_type(ty: &ColumnType) -> String {
    match ty {
        ColumnType::Bool => "bool".to_owned(),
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
        _ => "RESTRICT",
    }
}

fn format_put_stmt(tbl: &TableDef, row: &RowMap) -> String {
    let mut fields = Vec::with_capacity(tbl.columns.len());
    for col in &tbl.columns {
        if let Some(val) = row.get(&col.name) {
            fields.push(format!("`{}`: {}", col.name, format_hpql_literal(val)));
        }
    }
    format!("PUT `{}` {{ {} }};", tbl.name, fields.join(", "))
}

fn format_hpql_literal(val: &Value) -> String {
    match val {
        Value::Bool(b) => b.to_string(),
        Value::I32(n) => n.to_string(),
        Value::I64(n) | Value::Timestamp(n) => n.to_string(),
        Value::Date(d) => d.to_string(),
        Value::F64(f) => format!("{f:?}"),
        Value::Str(s) | Value::Json(s) => format!("'{}'", escape_hpql_str(s)),
        Value::Uuid(u) => format!("'{u}'"),
        Value::Bytes(b) => {
            let s = String::from_utf8_lossy(b);
            format!("'{}'", escape_hpql_str(&s))
        }
        Value::VecF32(v) => {
            let elems: Vec<String> = v.iter().map(|x| format!("{x:?}")).collect();
            format!("[{}]", elems.join(", "))
        }
        _ => "null".to_owned(),
    }
}

fn escape_hpql_str(s: &str) -> String {
    s.replace('\\', "\\\\").replace('\'', "\\'")
}

fn hpql_value_to_json(val: &Value) -> serde_json::Value {
    match val {
        Value::Bool(b) => serde_json::Value::Bool(*b),
        Value::I32(n) => serde_json::Value::Number(serde_json::Number::from(*n)),
        Value::I64(n) | Value::Timestamp(n) => {
            serde_json::Value::Number(serde_json::Number::from(*n))
        }
        Value::Date(d) => serde_json::Value::Number(serde_json::Number::from(*d)),
        Value::F64(f) => serde_json::Number::from_f64(*f)
            .map_or(serde_json::Value::Null, serde_json::Value::Number),
        Value::Str(s) => serde_json::Value::String(s.clone()),
        Value::Uuid(u) => serde_json::Value::String(u.to_string()),
        Value::Json(j) => serde_json::from_str(j).unwrap_or_else(|_| serde_json::Value::String(j.clone())),
        Value::VecF32(v) => serde_json::Value::Array(
            v.iter()
                .map(|&x| {
                    serde_json::Number::from_f64(f64::from(x))
                        .map_or(serde_json::Value::Null, serde_json::Value::Number)
                })
                .collect(),
        ),
        Value::Bytes(b) => serde_json::Value::String(String::from_utf8_lossy(b).into_owned()),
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

        src_engine.execute_str(&mut s, "PUT users { email: 'a@b.c', name: 'O\\'Brien' };", &p)?;
        src_engine.execute_str(&mut s, "PUT orders { user_id: 1, note: 'first order' };", &p)?;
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
        )? else {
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
}
