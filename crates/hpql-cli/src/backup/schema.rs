//! Opt-in, offline column reconciliation during a restore to a fresh file.

use anyhow::{Context, Result, ensure};
use hpql_core::ColumnType;
use hpql_engine::{Catalog, catalog::DatabaseMeta};

#[derive(Default, Debug, Clone, PartialEq, Eq)]
pub(crate) struct Changes {
    pub(crate) defaults: usize,
    pub(crate) types: usize,
    pub(crate) nullability: usize,
}

fn refinement(old: &ColumnType, new: &ColumnType) -> bool {
    use ColumnType::{Blob, Bytes, Char, I16, I32, LongText, MediumText, Str, U32, VarBinary};
    matches!(
        (old, new),
        (I32, I16 | U32)
            | (Str { max_len: None }, Char(_) | MediumText | LongText)
            | (Bytes, VarBinary(_) | Blob)
    )
}

// Retain the source column order, indexes, accounts, sequences and all other
// databases. Only the authenticated archive supplies rows. The staging engine
// checks every value and rebuilds indexes before the output is published.
pub(super) fn reconcile(catalog: &mut Catalog, reference: &DatabaseMeta) -> Result<Changes> {
    let source = catalog
        .databases
        .get_mut(&reference.name)
        .context("selected database absent from backup")?;
    ensure!(
        source.tables.keys().eq(reference.tables.keys()),
        "different table sets"
    );
    // A changed target encoding can invalidate a child lookup even when
    // there are no child rows to check during this restore.
    let targets: std::collections::BTreeSet<_> = reference
        .tables
        .values()
        .flat_map(|t| &t.columns)
        .filter_map(|c| c.foreign_key.as_ref())
        .map(|fk| (&fk.target_table, &fk.target_column))
        .collect();
    let mut changes = Changes::default();
    for (name, table) in &mut source.tables {
        let target = &reference.tables[name];
        ensure!(
            table.columns.len() == target.columns.len(),
            "different column count in {name}"
        );
        let columns: std::collections::BTreeMap<_, _> =
            target.columns.iter().map(|c| (&c.name, c)).collect();
        for col in &mut table.columns {
            let field = &col.name;
            let to = columns
                .get(field)
                .with_context(|| format!("unmatched column {name}.{field}"))?;
            ensure!(
                col.primary_key == to.primary_key
                    && col.auto_increment == to.auto_increment
                    && col.unique == to.unique
                    && col.foreign_key == to.foreign_key,
                "different key constraints on {name}.{field}"
            );
            if col.default_value != to.default_value {
                ensure!(
                    col.default_value.is_none(),
                    "conflicting default on {name}.{field}"
                );
                col.default_value.clone_from(&to.default_value);
                changes.defaults += 1;
            }
            if col.col_type != to.col_type {
                ensure!(
                    refinement(&col.col_type, &to.col_type)
                        && !targets.contains(&(name, field))
                        && col.foreign_key.is_none()
                        && !col.auto_increment,
                    "incompatible type change on {name}.{field}"
                );
                col.col_type.clone_from(&to.col_type);
                changes.types += 1;
            }
            if col.nullable != to.nullable {
                ensure!(
                    !col.primary_key && !col.auto_increment && col.foreign_key.is_none(),
                    "cannot change key nullability on {name}.{field}"
                );
                col.nullable = to.nullable;
                changes.nullability += 1;
            }
        }
    }
    Ok(changes)
}
