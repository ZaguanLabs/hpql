//! Query-plan parsing and plan-cliff detection across `SQLite` and HPQL.

use serde::{Deserialize, Serialize};

/// Coarse access-path tier extracted from `EXPLAIN QUERY PLAN`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum PlanTier {
    /// Point lookup on primary key / rowid (`PK_LOOKUP`, `PK_MULTI_LOOKUP`,
    /// `SEARCH ... USING INTEGER PRIMARY KEY`, `SEARCH ... USING PRIMARY KEY`).
    PkLookup,
    /// Constant/index-only aggregate (`TABLE_COUNT`, `TABLE_MIN_MAX`, `STREAM COUNT`,
    /// `STREAM MIN_MAX`, `SEARCH ... USING COVERING INDEX` with aggregate).
    IndexFastAgg,
    /// Covering secondary index seek (`COVERING INDEX` / `PreparedSql::uses_covering_index`).
    CoveringIndexSeek,
    /// Secondary index seek, prefix scan, range scan, or multi-index OR.
    IndexSeek,
    /// Automatic transient index (`SQLite` `AUTOMATIC COVERING INDEX` / `AUTOMATIC PARTIAL COVERING INDEX`).
    AutoIndex,
    /// Materialized CTE / derived table / set operation / coroutine.
    Materialized,
    /// Full table scan without an index seek (`FULL_SCAN`, `SCAN <table>`).
    FullScan,
    /// Plan could not be classified (e.g. tableless `SELECT 1`, virtual system table, or empty).
    Other,
}

impl PlanTier {
    /// Returns `true` when this tier uses an explicit declared PK or secondary index seek.
    pub const fn is_declared_indexed(self) -> bool {
        matches!(
            self,
            Self::PkLookup | Self::IndexFastAgg | Self::CoveringIndexSeek | Self::IndexSeek
        )
    }
}

/// Structured summary of an `EXPLAIN QUERY PLAN` output.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[allow(clippy::struct_excessive_bools)]
pub struct PlanSummary {
    pub tier: PlanTier,
    /// Whether the plan performs an explicit sort / temp B-tree for `ORDER BY`.
    pub has_temp_sort: bool,
    /// Whether the plan streams ordered output directly from an index (`STREAM PAGE` or
    /// `SQLite` index-order scan without a temp B-tree).
    pub streams_order: bool,
    /// Whether `SQLite` scans an index (rather than the heap table) to satisfy order/covering.
    pub uses_index_scan: bool,
    /// Whether the query is a single-table base scan/seek without joins/CTEs/subqueries.
    pub is_simple_single_table: bool,
    /// Raw concatenated plan text.
    pub raw: String,
}

/// Parses `SQLite` `EXPLAIN QUERY PLAN` detail lines into a [`PlanSummary`].
pub fn parse_sqlite_plan(details: &[String]) -> PlanSummary {
    let raw = details.join(" | ");
    let upper = raw.to_ascii_uppercase();

    let has_temp_sort = upper.contains("USE TEMP B-TREE FOR") && upper.contains("ORDER BY");
    let has_materialized = upper.contains("MATERIALIZE")
        || upper.contains("CO-ROUTINE")
        || upper.contains("COMPOUND QUERY")
        || upper.contains("SUBQUERY")
        || upper.contains("SCALAR SUBQUERY");

    let table_ops = details
        .iter()
        .filter(|d| {
            let u = d.trim().to_ascii_uppercase();
            u.starts_with("SEARCH ") || u.starts_with("SCAN ")
        })
        .count();

    let is_simple_single_table = table_ops == 1 && !has_materialized;

    let mut has_pk_search = false;
    let mut has_covering_search = false;
    let mut has_index_search = false;
    let mut has_auto_index = false;
    let mut has_full_scan = false;
    let mut uses_index_scan = false;

    for line in details {
        let u = line.trim().to_ascii_uppercase();
        if u.contains("MULTI-INDEX OR") {
            has_index_search = true;
            uses_index_scan = true;
        }
        if u.starts_with("SEARCH ") {
            if u.contains("USING AUTOMATIC") {
                has_auto_index = true;
            } else if u.contains("USING INTEGER PRIMARY KEY")
                || (u.contains("USING PRIMARY KEY") && u.contains('('))
            {
                has_pk_search = true;
                uses_index_scan = true;
            } else if u.contains("USING PRIMARY KEY") {
                // SQLite reports `SEARCH t USING PRIMARY KEY` (with no key predicate `(...)`)
                // for full-table scans on `WITHOUT ROWID` tables (e.g. `SELECT MAX(unindexed_v)`).
                has_full_scan = true;
            } else if u.contains("USING COVERING INDEX") {
                has_covering_search = true;
                uses_index_scan = true;
            } else if u.contains("USING INDEX") {
                has_index_search = true;
                uses_index_scan = true;
            }
        } else if u.starts_with("SCAN ") {
            if u.contains("USING COVERING INDEX") || u.contains("USING INDEX") {
                // Full scan of an index (e.g. for ORDER BY or COUNT(*)): not a seek,
                // but does stream directly in index order.
                has_full_scan = true;
                uses_index_scan = true;
            } else if !u.contains("CONSTANT ROW") {
                has_full_scan = true;
            }
        }
    }

    let tier = if has_materialized && !has_pk_search && !has_covering_search && !has_index_search {
        PlanTier::Materialized
    } else if has_full_scan && table_ops > 1 && !has_pk_search && !has_index_search {
        PlanTier::FullScan
    } else if has_pk_search && !has_full_scan {
        PlanTier::PkLookup
    } else if has_covering_search && !has_full_scan {
        PlanTier::CoveringIndexSeek
    } else if has_index_search && !has_full_scan {
        PlanTier::IndexSeek
    } else if has_auto_index && !has_full_scan {
        PlanTier::AutoIndex
    } else if has_full_scan {
        PlanTier::FullScan
    } else if has_materialized {
        PlanTier::Materialized
    } else {
        PlanTier::Other
    };

    let streams_order = is_simple_single_table && !has_temp_sort && tier != PlanTier::Other;

    PlanSummary {
        tier,
        has_temp_sort,
        streams_order,
        uses_index_scan,
        is_simple_single_table,
        raw,
    }
}

/// Parses HPQL `EXPLAIN` / `EXPLAIN QUERY PLAN` lines (plus `PreparedSql` covering/count flags)
/// into a [`PlanSummary`].
pub fn parse_hpql_plan(
    details: &[String],
    uses_covering: bool,
    uses_index_count: bool,
) -> PlanSummary {
    let raw = details.join(" | ");
    let upper = raw.to_ascii_uppercase();

    // HPQL can format CTE / set-op EXPLAIN outputs joined by ` | ` on one line OR split across
    // multiple rows; split on both so nested `ACCESS ...` and `SORT` segments are always found.
    let segments: Vec<String> = details
        .iter()
        .flat_map(|line| line.split('\n'))
        .flat_map(|line| line.split(" | "))
        .map(|seg| seg.trim().to_ascii_uppercase())
        .filter(|seg| !seg.is_empty())
        .collect();

    let has_temp_sort = segments.iter().any(|s| s == "SORT");
    let streams_order = upper.contains("STREAM PAGE");
    let has_join = segments
        .iter()
        .any(|s| s.starts_with("JOIN ") || s.starts_with("REORDER INNER JOIN"));
    let has_materialized = segments.iter().any(|s| {
        s.starts_with("CTE_SCAN")
            || s.starts_with("DERIVED_SCAN")
            || s.contains("MATERIALIZED")
            || s.starts_with("BRANCH 0:")
    });
    let access_line = segments.iter().find(|s| s.starts_with("ACCESS ")).cloned();
    let is_simple_single_table = !has_join && !has_materialized && access_line.is_some();

    let tier = if uses_index_count
        || upper.contains("TABLE_COUNT")
        || upper.contains("TABLE_MIN_MAX")
        || upper.contains("STREAM COUNT")
        || upper.contains("STREAM MIN_MAX")
    {
        PlanTier::IndexFastAgg
    } else if let Some(acc) = &access_line {
        if acc.contains("PK_LOOKUP") || acc.contains("PK_MULTI_LOOKUP") {
            PlanTier::PkLookup
        } else if acc.contains("PK_PREFIX_SCAN") || acc.contains("PK_RANGE_SCAN") {
            PlanTier::IndexSeek
        } else if acc.contains("MULTI_INDEX_OR")
            || acc.contains("INDEX_SCAN")
            || acc.contains("INDEX_RANGE_SCAN")
            || acc.contains("INDEX_MULTI_SCAN")
        {
            if uses_covering {
                PlanTier::CoveringIndexSeek
            } else {
                PlanTier::IndexSeek
            }
        } else if acc.contains("FULL_SCAN") {
            PlanTier::FullScan
        } else {
            PlanTier::Other
        }
    } else if has_materialized {
        PlanTier::Materialized
    } else if upper.contains("FULL_SCAN") {
        PlanTier::FullScan
    } else {
        PlanTier::Other
    };

    let uses_index_scan = tier.is_declared_indexed() || streams_order;

    PlanSummary {
        tier,
        has_temp_sort,
        streams_order,
        uses_index_scan,
        is_simple_single_table,
        raw,
    }
}

/// Checks whether a single query exhibits a cross-engine plan cliff:
/// `SQLite` uses a declared PK or secondary index seek on a simple query while HPQL falls back
/// to a `FULL_SCAN` (excluding queries explicitly marked `NOT INDEXED`).
pub fn detect_cross_engine_plan_cliff(
    sql: &str,
    sqlite: &PlanSummary,
    hpql: &PlanSummary,
) -> Option<String> {
    let upper_sql = sql.to_ascii_uppercase();
    if upper_sql.contains("NOT INDEXED") {
        return None;
    }
    if sqlite.is_simple_single_table
        && hpql.is_simple_single_table
        && sqlite.tier.is_declared_indexed()
        && hpql.tier == PlanTier::FullScan
    {
        return Some(format!(
            "cross-engine plan cliff: SQLite used {:?} (`{}`) while HPQL fell back to FULL_SCAN (`{}`)",
            sqlite.tier, sqlite.raw, hpql.raw
        ));
    }
    // Streaming-order cliff on bounded ORDER BY ... LIMIT queries where SQLite streams from an
    // index without a temp B-tree while HPQL does FULL_SCAN + SORT.
    if upper_sql.contains(" ORDER BY ")
        && upper_sql.contains(" LIMIT ")
        && sqlite.is_simple_single_table
        && hpql.is_simple_single_table
        && sqlite.uses_index_scan
        && !sqlite.has_temp_sort
        && hpql.tier == PlanTier::FullScan
        && hpql.has_temp_sort
        && !hpql.streams_order
    {
        return Some(format!(
            "cross-engine streaming-order cliff: SQLite streamed via index without sort (`{}`) while HPQL did FULL_SCAN + SORT (`{}`)",
            sqlite.raw, hpql.raw
        ));
    }
    None
}

/// Checks whether an equivalence-preserving query mutation caused HPQL to fall off a plan cliff
/// (dropping from an indexed/streaming plan on `base_hpql` to `FULL_SCAN` on `mutant_hpql`,
/// while `SQLite` still uses a declared index on the mutant).
pub fn detect_mutation_plan_cliff(
    mutation_name: &str,
    mutant_sql: &str,
    base_hpql: &PlanSummary,
    mutant_hpql: &PlanSummary,
    mutant_sqlite: &PlanSummary,
) -> Option<String> {
    let upper = mutant_sql.to_ascii_uppercase();
    // `NOT INDEXED` and `AS MATERIALIZED` intentionally force scans/materialization.
    if upper.contains("NOT INDEXED") || upper.contains("AS MATERIALIZED") {
        return None;
    }
    if base_hpql.tier.is_declared_indexed()
        && mutant_hpql.tier == PlanTier::FullScan
        && mutant_sqlite.tier.is_declared_indexed()
    {
        return Some(format!(
            "mutation `{mutation_name}` caused HPQL plan cliff: base {:?} (`{}`) -> mutant FULL_SCAN (`{}`), while SQLite kept {:?} (`{}`)",
            base_hpql.tier, base_hpql.raw, mutant_hpql.raw, mutant_sqlite.tier, mutant_sqlite.raw
        ));
    }
    if base_hpql.streams_order
        && !mutant_hpql.streams_order
        && mutant_hpql.has_temp_sort
        && mutant_hpql.tier == PlanTier::FullScan
        && !mutant_sqlite.has_temp_sort
    {
        return Some(format!(
            "mutation `{mutation_name}` lost HPQL streaming order: base (`{}`) -> mutant FULL_SCAN+SORT (`{}`), while SQLite avoided temp B-tree (`{}`)",
            base_hpql.raw, mutant_hpql.raw, mutant_sqlite.raw
        ));
    }
    None
}

/// Checks whether a lifecycle event (`Compact` / `Reopen` / `PRAGMA`) degraded HPQL's plan
/// for an unchanged query on an unchanged schema.
pub fn detect_lifecycle_plan_cliff(
    trigger_label: &str,
    before: &PlanSummary,
    after: &PlanSummary,
) -> Option<String> {
    if before.tier.is_declared_indexed() && after.tier == PlanTier::FullScan {
        return Some(format!(
            "lifecycle `{trigger_label}` caused HPQL plan cliff: {:?} (`{}`) -> FULL_SCAN (`{}`)",
            before.tier, before.raw, after.raw
        ));
    }
    if before.streams_order && !after.streams_order && after.has_temp_sort {
        return Some(format!(
            "lifecycle `{trigger_label}` lost HPQL streaming order: (`{}`) -> (`{}`)",
            before.raw, after.raw
        ));
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_sqlite_and_hpql_plans_and_detects_cross_engine_cliff() {
        let sq = parse_sqlite_plan(&["SEARCH t0 USING INDEX idx_v (v=?)".to_owned()]);
        assert_eq!(sq.tier, PlanTier::IndexSeek);
        assert!(sq.is_simple_single_table);
        assert!(!sq.has_temp_sort);

        let hp_full = parse_hpql_plan(
            &["ACCESS t0: FULL_SCAN (explicit SCAN)".to_owned()],
            false,
            false,
        );
        assert_eq!(hp_full.tier, PlanTier::FullScan);
        assert!(hp_full.is_simple_single_table);

        let cliff = detect_cross_engine_plan_cliff("SELECT * FROM t0 WHERE v = 5", &sq, &hp_full);
        assert!(cliff.is_some());

        let suppressed = detect_cross_engine_plan_cliff(
            "SELECT * FROM t0 NOT INDEXED WHERE v = 5",
            &sq,
            &hp_full,
        );
        assert!(suppressed.is_none());
    }

    #[test]
    fn parses_pipe_delimited_cte_hpql_explain() {
        let hp = parse_hpql_plan(
            &["CTE c | ACCESS t0: PK_LOOKUP\nSTREAM PAGE Asc".to_owned()],
            false,
            false,
        );
        assert_eq!(hp.tier, PlanTier::PkLookup);
        assert!(hp.streams_order);
        assert!(!hp.has_temp_sort);
    }

    #[test]
    fn detects_mutation_and_lifecycle_cliffs() {
        let base = parse_hpql_plan(
            &["ACCESS t0: INDEX_SCAN USING idx_v (cols=1)".to_owned()],
            false,
            false,
        );
        let mut_hp = parse_hpql_plan(
            &["ACCESS t0: FULL_SCAN (explicit SCAN)".to_owned()],
            false,
            false,
        );
        let mut_sq = parse_sqlite_plan(&["SEARCH t0 USING INDEX idx_v (v=?)".to_owned()]);

        assert!(
            detect_mutation_plan_cliff(
                "commute_comparison",
                "SELECT * FROM t0 WHERE 5 = v",
                &base,
                &mut_hp,
                &mut_sq
            )
            .is_some()
        );
        assert!(detect_lifecycle_plan_cliff("Reopen", &base, &mut_hp).is_some());
    }
}
