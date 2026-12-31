//! Equivalence-preserving, `SQLancer` (TLP / `NoREC`), plan-cliff, and adversarial SQL query mutator.

use crate::model::{MutantQueryStep, MutationRelation, SqlParam};
use crate::prng::Rng;

/// Metadata about a base `SELECT` query enabling structured and syntax-aware mutations.
#[derive(Debug, Clone)]
#[allow(clippy::struct_excessive_bools)]
pub struct QueryContext {
    pub sql: String,
    pub params: Vec<SqlParam>,
    pub table: String,
    pub single_pk_col: Option<String>,
    pub select_items: Vec<String>,
    pub where_clause: Option<String>,
    pub order_by: Option<String>,
    pub pk_order_by: String,
    pub order_sensitive: bool,
    pub is_simple_single_table: bool,
    pub is_aggregate: bool,
    pub has_limit: bool,
    pub check_plan: bool,
    pub usable_indexes: Vec<String>,
    pub dead_join_candidate: Option<(String, String, String)>,
    pub sample_tlp_pred: Option<String>,
}

/// A single candidate mutation produced from a [`QueryContext`].
#[derive(Debug, Clone)]
pub struct MutationCandidate {
    pub name: String,
    pub relation: MutationRelation,
    pub base_sql: String,
    pub base_params: Vec<SqlParam>,
    pub mutant_sql: String,
    pub mutant_params: Vec<SqlParam>,
    pub order_sensitive: bool,
    pub check_plan: bool,
}

/// Generates up to `count` diverse mutated queries from `ctx`.
pub fn generate_mutant_steps(
    rng: &mut Rng,
    ctx: &QueryContext,
    count: usize,
    check_plans: bool,
    check_prepared: bool,
) -> Vec<MutantQueryStep> {
    let mut pool = collect_all_mutations(ctx);
    if pool.is_empty() {
        return Vec::new();
    }
    rng.shuffle(&mut pool);

    // Also try one compound (chained) mutation combining two SQL transforms on simple queries.
    if let Some(chained) = build_compound_mutation(rng, ctx) {
        pool.push(chained);
        rng.shuffle(&mut pool);
    }

    pool.into_iter()
        .take(count)
        .map(|cand| MutantQueryStep {
            mutation_name: cand.name,
            relation: cand.relation,
            base_sql: cand.base_sql,
            base_params: cand.base_params,
            mutant_sql: cand.mutant_sql,
            mutant_params: cand.mutant_params,
            order_sensitive: cand.order_sensitive,
            check_plan: check_plans && cand.check_plan,
            check_prepared,
        })
        .collect()
}

/// Collects every applicable single-step mutation for a [`QueryContext`].
#[allow(clippy::too_many_lines)]
pub fn collect_all_mutations(ctx: &QueryContext) -> Vec<MutationCandidate> {
    let mut out = Vec::new();
    let upper_sql = ctx.sql.to_ascii_uppercase();

    // 1. Equivalence-preserving wrapper mutations (tests CTE flattening / derived flattening / plan stability!)
    if ctx.is_simple_single_table && !upper_sql.starts_with("WITH ") {
        out.push(MutationCandidate {
            name: "wrap_not_materialized_cte".to_owned(),
            relation: MutationRelation::Equivalent,
            base_sql: ctx.sql.clone(),
            base_params: ctx.params.clone(),
            mutant_sql: format!(
                "WITH _mut_cte AS NOT MATERIALIZED ({}) SELECT * FROM _mut_cte",
                ctx.sql
            ),
            mutant_params: ctx.params.clone(),
            order_sensitive: ctx.order_sensitive,
            check_plan: ctx.check_plan,
        });
        out.push(MutationCandidate {
            name: "wrap_materialized_cte".to_owned(),
            relation: MutationRelation::Equivalent,
            base_sql: ctx.sql.clone(),
            base_params: ctx.params.clone(),
            mutant_sql: format!(
                "WITH _mut_cte AS MATERIALIZED ({}) SELECT * FROM _mut_cte",
                ctx.sql
            ),
            mutant_params: ctx.params.clone(),
            order_sensitive: ctx.order_sensitive,
            check_plan: false,
        });
        out.push(MutationCandidate {
            name: "wrap_derived_table".to_owned(),
            relation: MutationRelation::Equivalent,
            base_sql: ctx.sql.clone(),
            base_params: ctx.params.clone(),
            mutant_sql: format!("SELECT * FROM ({}) AS _mut_sub", ctx.sql),
            mutant_params: ctx.params.clone(),
            order_sensitive: ctx.order_sensitive,
            check_plan: ctx.check_plan,
        });

        // Pushdown probe: move base table into a derived table while keeping WHERE/ORDER/LIMIT outside.
        if !ctx.is_aggregate && ctx.where_clause.is_some() && !upper_sql.contains("INDEXED") {
            let from_needle = format!(" FROM {}", ctx.table);
            if ctx.sql.contains(&from_needle) {
                let pushed = ctx.sql.replacen(
                    &from_needle,
                    &format!(" FROM (SELECT * FROM {}) AS _push", ctx.table),
                    1,
                );
                out.push(MutationCandidate {
                    name: "derived_predicate_pushdown".to_owned(),
                    relation: MutationRelation::Equivalent,
                    base_sql: ctx.sql.clone(),
                    base_params: ctx.params.clone(),
                    mutant_sql: pushed,
                    mutant_params: ctx.params.clone(),
                    order_sensitive: ctx.order_sensitive,
                    check_plan: ctx.check_plan,
                });
            }
        }
    }

    // 2. WHERE predicate equivalence, 3VL, & plan-cliff rewrites
    if let Some(where_expr) = &ctx.where_clause {
        if let Some(mutated) = replace_where(&ctx.sql, &format!("({where_expr}) AND (1 = 1)")) {
            out.push(MutationCandidate {
                name: "add_tautology_and".to_owned(),
                relation: MutationRelation::Equivalent,
                base_sql: ctx.sql.clone(),
                base_params: ctx.params.clone(),
                mutant_sql: mutated,
                mutant_params: ctx.params.clone(),
                order_sensitive: ctx.order_sensitive,
                check_plan: ctx.check_plan,
            });
        }
        if let Some(mutated) = replace_where(&ctx.sql, &format!("({where_expr}) OR (1 = 0)")) {
            out.push(MutationCandidate {
                name: "add_false_or".to_owned(),
                relation: MutationRelation::Equivalent,
                base_sql: ctx.sql.clone(),
                base_params: ctx.params.clone(),
                mutant_sql: mutated,
                mutant_params: ctx.params.clone(),
                order_sensitive: ctx.order_sensitive,
                check_plan: ctx.check_plan,
            });
        }
        if let Some(mutated) = replace_where(&ctx.sql, &format!("NOT (NOT ({where_expr}))")) {
            out.push(MutationCandidate {
                name: "double_negate_where".to_owned(),
                relation: MutationRelation::Equivalent,
                base_sql: ctx.sql.clone(),
                base_params: ctx.params.clone(),
                mutant_sql: mutated,
                mutant_params: ctx.params.clone(),
                order_sensitive: ctx.order_sensitive,
                check_plan: ctx.check_plan,
            });
        }
        if let Some(mutated) = replace_where(&ctx.sql, &format!("(({where_expr}))")) {
            out.push(MutationCandidate {
                name: "redundant_parens".to_owned(),
                relation: MutationRelation::Equivalent,
                base_sql: ctx.sql.clone(),
                base_params: ctx.params.clone(),
                mutant_sql: mutated,
                mutant_params: ctx.params.clone(),
                order_sensitive: ctx.order_sensitive,
                check_plan: ctx.check_plan,
            });
        }
        if let Some(mutated) = replace_where(
            &ctx.sql,
            &format!("CASE WHEN ({where_expr}) THEN 1 ELSE 0 END = 1"),
        ) {
            out.push(MutationCandidate {
                name: "case_when_where".to_owned(),
                relation: MutationRelation::Equivalent,
                base_sql: ctx.sql.clone(),
                base_params: ctx.params.clone(),
                mutant_sql: mutated,
                mutant_params: ctx.params.clone(),
                order_sensitive: ctx.order_sensitive,
                check_plan: false,
            });
        }

        // Commute `col <op> lit` -> `lit <flipped_op> col` (classic planner cliff probe!)
        if let Some(commuted) = commute_simple_comparison(where_expr)
            && let Some(mutated) = replace_where(&ctx.sql, &commuted)
        {
            out.push(MutationCandidate {
                name: "commute_comparison".to_owned(),
                relation: MutationRelation::Equivalent,
                base_sql: ctx.sql.clone(),
                base_params: ctx.params.clone(),
                mutant_sql: mutated,
                mutant_params: ctx.params.clone(),
                order_sensitive: ctx.order_sensitive,
                check_plan: ctx.check_plan,
            });
        }

        // Rewrite `col = lit` -> `col IN (lit)` (single-element IN plan-cliff probe!)
        if let Some(in_single) = rewrite_eq_to_single_in(where_expr)
            && let Some(mutated) = replace_where(&ctx.sql, &in_single)
        {
            out.push(MutationCandidate {
                name: "single_eq_to_in".to_owned(),
                relation: MutationRelation::Equivalent,
                base_sql: ctx.sql.clone(),
                base_params: ctx.params.clone(),
                mutant_sql: mutated,
                mutant_params: ctx.params.clone(),
                order_sensitive: ctx.order_sensitive,
                check_plan: ctx.check_plan,
            });
        }

        // Reorder top-level `A AND B` -> `B AND A` (when no positional params would swap order!)
        if ctx.params.is_empty()
            && let Some((lhs, rhs)) = split_top_level_two_and(where_expr)
        {
            if let Some(mutated) = replace_where(&ctx.sql, &format!("{rhs} AND {lhs}")) {
                out.push(MutationCandidate {
                    name: "reorder_and_conjuncts".to_owned(),
                    relation: MutationRelation::Equivalent,
                    base_sql: ctx.sql.clone(),
                    base_params: Vec::new(),
                    mutant_sql: mutated,
                    mutant_params: Vec::new(),
                    order_sensitive: ctx.order_sensitive,
                    check_plan: ctx.check_plan,
                });
            }
            // De Morgan 3VL rewrite: `A AND B` <-> `NOT ((NOT A) OR (NOT B))`
            if let Some(mutated) =
                replace_where(&ctx.sql, &format!("NOT ((NOT ({lhs})) OR (NOT ({rhs})))"))
            {
                out.push(MutationCandidate {
                    name: "demorgan_and".to_owned(),
                    relation: MutationRelation::Equivalent,
                    base_sql: ctx.sql.clone(),
                    base_params: Vec::new(),
                    mutant_sql: mutated,
                    mutant_params: Vec::new(),
                    order_sensitive: ctx.order_sensitive,
                    check_plan: false,
                });
            }
        }

        // Rewrite `col BETWEEN a AND b` -> `(col >= a AND col <= b)`
        if let Some(rewritten) = rewrite_between_to_range(where_expr)
            && let Some(mutated) = replace_where(&ctx.sql, &rewritten)
        {
            out.push(MutationCandidate {
                name: "between_to_range".to_owned(),
                relation: MutationRelation::Equivalent,
                base_sql: ctx.sql.clone(),
                base_params: ctx.params.clone(),
                mutant_sql: mutated,
                mutant_params: ctx.params.clone(),
                order_sensitive: ctx.order_sensitive,
                check_plan: ctx.check_plan,
            });
        }

        // Rewrite `col IN (a, b, ...)` -> `(col = a OR col = b OR ...)`
        if let Some(rewritten) = rewrite_in_to_or(where_expr)
            && let Some(mutated) = replace_where(&ctx.sql, &rewritten)
        {
            out.push(MutationCandidate {
                name: "in_to_or".to_owned(),
                relation: MutationRelation::Equivalent,
                base_sql: ctx.sql.clone(),
                base_params: ctx.params.clone(),
                mutant_sql: mutated,
                mutant_params: ctx.params.clone(),
                order_sensitive: ctx.order_sensitive,
                check_plan: ctx.check_plan,
            });
        }

        // Rewrite single-table query via uncorrelated PK semi-join `WHERE pk IN (SELECT pk FROM t WHERE W)`
        if ctx.is_simple_single_table
            && !ctx.is_aggregate
            && ctx.params.is_empty()
            && let Some(pk_col) = &ctx.single_pk_col
            && let Some(mutated) = replace_where(
                &ctx.sql,
                &format!(
                    "{pk_col} IN (SELECT {pk_col} FROM {} WHERE {where_expr})",
                    ctx.table
                ),
            )
        {
            out.push(MutationCandidate {
                name: "pk_semijoin_rewrite".to_owned(),
                relation: MutationRelation::Equivalent,
                base_sql: ctx.sql.clone(),
                base_params: Vec::new(),
                mutant_sql: mutated,
                mutant_params: Vec::new(),
                order_sensitive: ctx.order_sensitive,
                check_plan: false,
            });
        }

        // Adversarial: inject NULL into IN / NOT IN list (3VL trap!)
        if let Some(rewritten) = inject_null_into_in_list(where_expr)
            && let Some(mutated) = replace_where(&ctx.sql, &rewritten)
        {
            out.push(MutationCandidate {
                name: "inject_null_in_list".to_owned(),
                relation: MutationRelation::Differential,
                base_sql: ctx.sql.clone(),
                base_params: ctx.params.clone(),
                mutant_sql: mutated,
                mutant_params: ctx.params.clone(),
                order_sensitive: ctx.order_sensitive,
                check_plan: false,
            });
        }

        // Adversarial: strip column affinity via unary `+` (`col = x` -> `+col = x`)
        if let Some(rewritten) = add_unary_plus_to_lhs(where_expr)
            && let Some(mutated) = replace_where(&ctx.sql, &rewritten)
        {
            out.push(MutationCandidate {
                name: "unary_plus_affinity_strip".to_owned(),
                relation: MutationRelation::Differential,
                base_sql: ctx.sql.clone(),
                base_params: ctx.params.clone(),
                mutant_sql: mutated,
                mutant_params: ctx.params.clone(),
                order_sensitive: ctx.order_sensitive,
                check_plan: false,
            });
        }
    }

    // 3. Literal <-> bound-parameter round-trip mutations
    if ctx.params.is_empty() {
        if let Some((param_sql, lifted_params)) = parameterize_where_literals(&ctx.sql) {
            out.push(MutationCandidate {
                name: "parameterize_literals".to_owned(),
                relation: MutationRelation::Equivalent,
                base_sql: ctx.sql.clone(),
                base_params: Vec::new(),
                mutant_sql: param_sql,
                mutant_params: lifted_params,
                order_sensitive: ctx.order_sensitive,
                check_plan: ctx.check_plan,
            });
        }
    } else if let Some(inlined_sql) = inline_positional_params(&ctx.sql, &ctx.params) {
        out.push(MutationCandidate {
            name: "inline_params_to_literals".to_owned(),
            relation: MutationRelation::Equivalent,
            base_sql: ctx.sql.clone(),
            base_params: ctx.params.clone(),
            mutant_sql: inlined_sql,
            mutant_params: Vec::new(),
            order_sensitive: ctx.order_sensitive,
            check_plan: ctx.check_plan,
        });
    }

    // 4. ORDER BY direction flip (tests reverse index scan & deterministic ordering parity!)
    if ctx.is_simple_single_table
        && ctx.order_by.is_some()
        && let Some(flipped_sql) = flip_order_by_directions(&ctx.sql)
    {
        out.push(MutationCandidate {
            name: "flip_order_direction".to_owned(),
            relation: MutationRelation::Differential,
            base_sql: ctx.sql.clone(),
            base_params: ctx.params.clone(),
            mutant_sql: flipped_sql,
            mutant_params: ctx.params.clone(),
            order_sensitive: ctx.order_sensitive,
            check_plan: ctx.check_plan,
        });
    }

    // 5. Index-hint mutations: `NOT INDEXED` (index vs full scan oracle!) and `INDEXED BY <idx>`
    if ctx.is_simple_single_table && !upper_sql.contains("INDEXED") {
        let from_needle = format!(" FROM {}", ctx.table);
        if ctx.sql.contains(&from_needle) {
            let not_indexed =
                ctx.sql
                    .replacen(&from_needle, &format!(" FROM {} NOT INDEXED", ctx.table), 1);
            out.push(MutationCandidate {
                name: "not_indexed_oracle".to_owned(),
                relation: MutationRelation::Equivalent,
                base_sql: ctx.sql.clone(),
                base_params: ctx.params.clone(),
                mutant_sql: not_indexed,
                mutant_params: ctx.params.clone(),
                order_sensitive: ctx.order_sensitive,
                check_plan: false,
            });

            if let Some(idx_name) = ctx.usable_indexes.first() {
                let indexed_by = ctx.sql.replacen(
                    &from_needle,
                    &format!(" FROM {} INDEXED BY {idx_name}", ctx.table),
                    1,
                );
                out.push(MutationCandidate {
                    name: format!("indexed_by_{idx_name}"),
                    relation: MutationRelation::Differential,
                    base_sql: ctx.sql.clone(),
                    base_params: ctx.params.clone(),
                    mutant_sql: indexed_by,
                    mutant_params: ctx.params.clone(),
                    order_sensitive: ctx.order_sensitive,
                    check_plan: false,
                });
            }
        }
    }

    // 6. Dead 1-to-1 PK LEFT JOIN injection (tests dead LEFT JOIN elimination + plan stability!)
    if ctx.is_simple_single_table
        && !ctx.is_aggregate
        && !ctx.select_items.is_empty()
        && let Some((other_tbl, other_pk, local_col)) = &ctx.dead_join_candidate
    {
        let proj = ctx
            .select_items
            .iter()
            .map(|c| format!("_l.{c}"))
            .collect::<Vec<_>>()
            .join(", ");
        let order_suffix = if ctx.order_sensitive {
            format!(" ORDER BY {}", prefix_order_cols(&ctx.pk_order_by, "_l"))
        } else {
            String::new()
        };
        let base_no_limit = format!(
            "SELECT {} FROM {}{}",
            ctx.select_items.join(", "),
            ctx.table,
            if ctx.order_sensitive {
                format!(" ORDER BY {}", ctx.pk_order_by)
            } else {
                String::new()
            }
        );
        let mutant = format!(
            "SELECT {proj} FROM {} AS _l LEFT JOIN {other_tbl} AS _dead ON _dead.{other_pk} = _l.{local_col}{order_suffix}",
            ctx.table
        );
        out.push(MutationCandidate {
            name: "dead_pk_left_join".to_owned(),
            relation: MutationRelation::Equivalent,
            base_sql: base_no_limit,
            base_params: Vec::new(),
            mutant_sql: mutant,
            mutant_params: Vec::new(),
            order_sensitive: ctx.order_sensitive,
            check_plan: false,
        });
    }

    // 7. SQLancer TLP (Ternary Logic Partitioning) + Aggregate TLP + NoREC oracles!
    if ctx.is_simple_single_table
        && !ctx.is_aggregate
        && !ctx.select_items.is_empty()
        && let Some(pred) = &ctx.sample_tlp_pred
    {
        let cols = ctx.select_items.join(", ");
        let base_sql = format!("SELECT {cols} FROM {}", ctx.table);
        let tlp_sql = format!(
            "SELECT {cols} FROM {} WHERE ({pred}) \
             UNION ALL SELECT {cols} FROM {} WHERE NOT ({pred}) \
             UNION ALL SELECT {cols} FROM {} WHERE ({pred}) IS NULL",
            ctx.table, ctx.table, ctx.table
        );
        out.push(MutationCandidate {
            name: "tlp_partition".to_owned(),
            relation: MutationRelation::EquivalentMultiset,
            base_sql,
            base_params: Vec::new(),
            mutant_sql: tlp_sql,
            mutant_params: Vec::new(),
            order_sensitive: false,
            check_plan: false,
        });

        let agg_base = format!("SELECT COUNT(*) FROM {}", ctx.table);
        let agg_tlp = format!(
            "SELECT (SELECT COUNT(*) FROM {} WHERE ({pred})) + \
             (SELECT COUNT(*) FROM {} WHERE NOT ({pred})) + \
             (SELECT COUNT(*) FROM {} WHERE ({pred}) IS NULL)",
            ctx.table, ctx.table, ctx.table
        );
        out.push(MutationCandidate {
            name: "tlp_aggregate_count".to_owned(),
            relation: MutationRelation::Equivalent,
            base_sql: agg_base,
            base_params: Vec::new(),
            mutant_sql: agg_tlp,
            mutant_params: Vec::new(),
            order_sensitive: true,
            check_plan: false,
        });

        // SQLancer NoREC (Non-Optimizing Reference Engine Construction) oracle!
        let opt_sql = format!("SELECT COUNT(*) FROM {} WHERE ({pred})", ctx.table);
        let norec_sql = format!(
            "SELECT COALESCE(SUM(CASE WHEN ({pred}) THEN 1 ELSE 0 END), 0) FROM {}",
            ctx.table
        );
        out.push(MutationCandidate {
            name: "norec_count".to_owned(),
            relation: MutationRelation::Equivalent,
            base_sql: opt_sql,
            base_params: Vec::new(),
            mutant_sql: norec_sql,
            mutant_params: Vec::new(),
            order_sensitive: true,
            check_plan: false,
        });
    }

    // 8. Adversarial DISTINCT, empty UNION ALL, and high-LIMIT mutations
    if ctx.is_simple_single_table && !ctx.has_limit && !ctx.is_aggregate {
        if let Some(rest) = ctx.sql.strip_prefix("SELECT ")
            && !rest.to_ascii_uppercase().starts_with("DISTINCT ")
        {
            out.push(MutationCandidate {
                name: "toggle_distinct".to_owned(),
                relation: MutationRelation::Differential,
                base_sql: ctx.sql.clone(),
                base_params: ctx.params.clone(),
                mutant_sql: format!("SELECT DISTINCT {rest}"),
                mutant_params: ctx.params.clone(),
                order_sensitive: ctx.order_sensitive,
                check_plan: false,
            });
        }
        out.push(MutationCandidate {
            name: "add_large_limit".to_owned(),
            relation: MutationRelation::Equivalent,
            base_sql: ctx.sql.clone(),
            base_params: ctx.params.clone(),
            mutant_sql: format!("{} LIMIT 1000000", ctx.sql),
            mutant_params: ctx.params.clone(),
            order_sensitive: ctx.order_sensitive,
            check_plan: ctx.check_plan,
        });
        if ctx.params.is_empty() && !upper_sql.contains(" ORDER BY ") {
            out.push(MutationCandidate {
                name: "union_all_empty".to_owned(),
                relation: MutationRelation::EquivalentMultiset,
                base_sql: ctx.sql.clone(),
                base_params: Vec::new(),
                mutant_sql: format!(
                    "SELECT * FROM ({}) AS _u1 UNION ALL SELECT * FROM ({}) AS _u2 WHERE 1 = 0",
                    ctx.sql, ctx.sql
                ),
                mutant_params: Vec::new(),
                order_sensitive: false,
                check_plan: false,
            });
        }
    }

    out
}

fn build_compound_mutation(rng: &mut Rng, ctx: &QueryContext) -> Option<MutationCandidate> {
    if !ctx.is_simple_single_table || (ctx.params.is_empty() && ctx.where_clause.is_none()) {
        return None;
    }
    let where_expr = ctx.where_clause.as_ref()?;
    let mut expr = where_expr.clone();
    let mut names = Vec::new();
    if let Some(c) = commute_simple_comparison(&expr) {
        expr = c;
        names.push("commute");
    } else if ctx.params.is_empty()
        && let Some((lhs, rhs)) = split_top_level_two_and(&expr)
    {
        expr = format!("{rhs} AND {lhs}");
        names.push("reorder");
    }
    if rng.bool() {
        expr = format!("({expr}) AND (1 = 1)");
        names.push("tautology");
    } else {
        expr = format!("NOT (NOT ({expr}))");
        names.push("dblneg");
    }
    let mutated = replace_where(&ctx.sql, &expr)?;
    let (final_sql, final_params) = if ctx.params.is_empty() && rng.bool() {
        if let Some((ps, pp)) = parameterize_where_literals(&mutated) {
            names.push("param");
            (ps, pp)
        } else {
            (mutated, ctx.params.clone())
        }
    } else {
        (mutated, ctx.params.clone())
    };
    Some(MutationCandidate {
        name: format!("compound_{}", names.join("_")),
        relation: MutationRelation::Equivalent,
        base_sql: ctx.sql.clone(),
        base_params: ctx.params.clone(),
        mutant_sql: final_sql,
        mutant_params: final_params,
        order_sensitive: ctx.order_sensitive,
        check_plan: ctx.check_plan,
    })
}

/// Replaces positional `?` placeholders outside quotes with literal representations of `params`.
pub(crate) fn inline_positional_params(sql: &str, params: &[SqlParam]) -> Option<String> {
    let bytes = sql.as_bytes();
    let mut out = String::with_capacity(sql.len() + params.len() * 8);
    let mut p_idx = 0usize;
    let mut i = 0usize;
    let mut in_single = false;

    while i < bytes.len() {
        let b = bytes[i];
        if in_single {
            if let Some(ch) = sql[i..].chars().next() {
                out.push(ch);
                i += ch.len_utf8();
                if ch == '\'' {
                    if bytes.get(i) == Some(&b'\'') {
                        out.push('\'');
                        i += 1;
                    } else {
                        in_single = false;
                    }
                }
            } else {
                break;
            }
            continue;
        }
        if b == b'\'' {
            in_single = true;
            out.push('\'');
            i += 1;
            continue;
        }
        if b == b'?' {
            let param = params.get(p_idx)?;
            out.push_str(&param.to_sql_literal());
            p_idx += 1;
            i += 1;
            continue;
        }
        if let Some(ch) = sql[i..].chars().next() {
            out.push(ch);
            i += ch.len_utf8();
        } else {
            break;
        }
    }

    if p_idx == params.len() {
        Some(out)
    } else {
        None
    }
}

/// Replaces the top-level `WHERE <expr>` clause in a single-table `SELECT` statement.
pub(crate) fn replace_where(sql: &str, new_where: &str) -> Option<String> {
    let (start, end) = find_top_level_where_span(sql)?;
    let mut out = String::with_capacity(sql.len() + new_where.len());
    out.push_str(&sql[..start]);
    out.push_str(new_where);
    out.push_str(&sql[end..]);
    Some(out)
}

/// Returns `(expr_start, expr_end)` byte offsets of the top-level `WHERE` expression.
pub(crate) fn find_top_level_where_span(sql: &str) -> Option<(usize, usize)> {
    let bytes = sql.as_bytes();
    let mut depth = 0usize;
    let mut in_single = false;
    let mut i = 0usize;
    let mut where_end = None;

    while i < bytes.len() {
        let b = bytes[i];
        if in_single {
            if b == b'\'' {
                if bytes.get(i + 1) == Some(&b'\'') {
                    i += 2;
                    continue;
                }
                in_single = false;
            }
            i += 1;
            continue;
        }
        match b {
            b'\'' => in_single = true,
            b'(' => depth += 1,
            b')' => depth = depth.saturating_sub(1),
            _ if depth == 0 && b.is_ascii_alphabetic() => {
                let start = i;
                while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                    i += 1;
                }
                let word = &sql[start..i];
                if where_end.is_none() {
                    if word.eq_ignore_ascii_case("WHERE") {
                        let mut expr_start = i;
                        while expr_start < bytes.len() && bytes[expr_start].is_ascii_whitespace() {
                            expr_start += 1;
                        }
                        where_end = Some(expr_start);
                    }
                } else if word.eq_ignore_ascii_case("ORDER")
                    || word.eq_ignore_ascii_case("GROUP")
                    || word.eq_ignore_ascii_case("HAVING")
                    || word.eq_ignore_ascii_case("LIMIT")
                    || word.eq_ignore_ascii_case("UNION")
                    || word.eq_ignore_ascii_case("INTERSECT")
                    || word.eq_ignore_ascii_case("EXCEPT")
                {
                    let mut expr_end = start;
                    while expr_end > 0 && bytes[expr_end - 1].is_ascii_whitespace() {
                        expr_end -= 1;
                    }
                    return where_end.map(|ws| (ws, expr_end));
                }
                continue;
            }
            _ => {}
        }
        i += 1;
    }

    where_end.map(|ws| (ws, sql.trim_end().len()))
}

fn commute_simple_comparison(where_expr: &str) -> Option<String> {
    let trimmed = where_expr.trim();
    let upper = trimmed.to_ascii_uppercase();
    if upper.contains(" AND ")
        || upper.contains(" OR ")
        || upper.contains(" COLLATE ")
        || upper.contains(" IS ")
        || upper.contains(" IN ")
        || upper.contains(" BETWEEN ")
        || upper.contains(" LIKE ")
        || upper.contains(" GLOB ")
    {
        return None;
    }
    for (op, flipped) in [
        ("<=", ">="),
        (">=", "<="),
        ("!=", "!="),
        ("=", "="),
        ("<", ">"),
        (">", "<"),
    ] {
        if let Some((lhs, rhs)) = split_top_level_binop(trimmed, op) {
            return Some(format!("{rhs} {flipped} {lhs}"));
        }
    }
    None
}

fn rewrite_eq_to_single_in(where_expr: &str) -> Option<String> {
    let trimmed = where_expr.trim();
    let upper = trimmed.to_ascii_uppercase();
    if upper.contains(" AND ")
        || upper.contains(" OR ")
        || upper.contains(" COLLATE ")
        || upper.contains(" IS ")
        || upper.contains(" IN ")
        || upper.contains(" BETWEEN ")
        || upper.contains(" LIKE ")
        || upper.contains(" GLOB ")
        || upper.contains("!=")
        || upper.contains("<=")
        || upper.contains(">=")
        || upper.contains("->")
    {
        return None;
    }
    let (lhs, rhs) = split_top_level_binop(trimmed, "=")?;
    if lhs.contains(' ') || lhs.contains('(') || lhs.contains(')') {
        return None;
    }
    Some(format!("{lhs} IN ({rhs})"))
}

/// Splits `expr` on the first top-level (depth 0, outside quotes) binary operator ` {op} `.
fn split_top_level_binop<'a>(expr: &'a str, op: &str) -> Option<(&'a str, &'a str)> {
    let needle = format!(" {op} ");
    let nbytes = needle.as_bytes();
    let bytes = expr.as_bytes();
    let mut depth = 0usize;
    let mut in_single = false;
    let mut i = 0usize;

    while i < bytes.len() {
        let b = bytes[i];
        if in_single {
            if b == b'\'' {
                if bytes.get(i + 1) == Some(&b'\'') {
                    i += 2;
                    continue;
                }
                in_single = false;
            }
            i += 1;
            continue;
        }
        match b {
            b'\'' => in_single = true,
            b'(' => depth += 1,
            b')' => depth = depth.saturating_sub(1),
            _ if depth == 0 && bytes[i..].starts_with(nbytes) => {
                let lhs = expr[..i].trim();
                let rhs = expr[(i + nbytes.len())..].trim();
                if !lhs.is_empty() && !rhs.is_empty() {
                    return Some((lhs, rhs));
                }
                return None;
            }
            _ => {}
        }
        i += 1;
    }
    None
}

fn split_top_level_two_and(where_expr: &str) -> Option<(String, String)> {
    let bytes = where_expr.as_bytes();
    let mut depth = 0usize;
    let mut in_single = false;
    let mut i = 0usize;
    let mut and_spans = Vec::new();
    let mut in_between = false;

    while i < bytes.len() {
        let b = bytes[i];
        if in_single {
            if b == b'\'' {
                if bytes.get(i + 1) == Some(&b'\'') {
                    i += 2;
                    continue;
                }
                in_single = false;
            }
            i += 1;
            continue;
        }
        match b {
            b'\'' => in_single = true,
            b'(' => depth += 1,
            b')' => depth = depth.saturating_sub(1),
            _ if depth == 0 && b.is_ascii_alphabetic() => {
                let start = i;
                while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                    i += 1;
                }
                let word = &where_expr[start..i];
                if word.eq_ignore_ascii_case("BETWEEN") {
                    in_between = true;
                } else if word.eq_ignore_ascii_case("OR") {
                    return None;
                } else if word.eq_ignore_ascii_case("AND") {
                    if in_between {
                        in_between = false;
                    } else {
                        and_spans.push((start, i));
                    }
                }
                continue;
            }
            _ => {}
        }
        i += 1;
    }

    if and_spans.len() != 1 {
        return None;
    }
    let (s, e) = and_spans[0];
    let lhs = where_expr[..s].trim();
    let rhs = where_expr[e..].trim();
    if lhs.is_empty() || rhs.is_empty() {
        return None;
    }
    Some((lhs.to_owned(), rhs.to_owned()))
}

fn flip_order_by_directions(sql: &str) -> Option<String> {
    let bytes = sql.as_bytes();
    let mut depth = 0usize;
    let mut in_single = false;
    let mut i = 0usize;
    let mut order_start = None;
    let mut order_end = sql.len();

    while i < bytes.len() {
        let b = bytes[i];
        if in_single {
            if b == b'\'' {
                if bytes.get(i + 1) == Some(&b'\'') {
                    i += 2;
                    continue;
                }
                in_single = false;
            }
            i += 1;
            continue;
        }
        match b {
            b'\'' => in_single = true,
            b'(' => depth += 1,
            b')' => depth = depth.saturating_sub(1),
            _ if depth == 0 && b.is_ascii_alphabetic() => {
                let start = i;
                while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                    i += 1;
                }
                let word = &sql[start..i];
                if order_start.is_none() && word.eq_ignore_ascii_case("ORDER") {
                    order_start = Some(start);
                } else if order_start.is_some() && word.eq_ignore_ascii_case("LIMIT") {
                    order_end = start;
                    break;
                }
                continue;
            }
            _ => {}
        }
        i += 1;
    }

    let os = order_start?;
    let segment = &sql[os..order_end];
    if segment.to_ascii_uppercase().contains("NULLS ") {
        return None;
    }
    let mut changed = false;
    let mut flipped = String::with_capacity(segment.len() + 8);
    let mut idx = 0usize;
    let sb = segment.as_bytes();
    while idx < sb.len() {
        if sb[idx].is_ascii_alphabetic() {
            let ws = idx;
            while idx < sb.len() && (sb[idx].is_ascii_alphanumeric() || sb[idx] == b'_') {
                idx += 1;
            }
            let tok = &segment[ws..idx];
            if tok.eq_ignore_ascii_case("ASC") {
                flipped.push_str("DESC");
                changed = true;
            } else if tok.eq_ignore_ascii_case("DESC") {
                flipped.push_str("ASC");
                changed = true;
            } else {
                flipped.push_str(tok);
            }
        } else if let Some(ch) = segment[idx..].chars().next() {
            flipped.push(ch);
            idx += ch.len_utf8();
        } else {
            break;
        }
    }

    if !changed {
        return None;
    }
    Some(format!("{}{flipped}{}", &sql[..os], &sql[order_end..]))
}

fn rewrite_between_to_range(where_expr: &str) -> Option<String> {
    let upper = where_expr.to_ascii_uppercase();
    if upper.contains(" OR ") || upper.contains("NOT BETWEEN") {
        return None;
    }
    let bpos = upper.find(" BETWEEN ")?;
    let lhs = where_expr[..bpos].trim();
    let rest = &where_expr[bpos + " BETWEEN ".len()..];
    let rest_upper = rest.to_ascii_uppercase();
    let apos = rest_upper.find(" AND ")?;
    let lo = rest[..apos].trim();
    let hi = rest[apos + " AND ".len()..].trim();
    if lhs.is_empty() || lo.is_empty() || hi.is_empty() || hi.to_ascii_uppercase().contains(" AND ")
    {
        return None;
    }
    Some(format!("({lhs} >= {lo} AND {lhs} <= {hi})"))
}

fn rewrite_in_to_or(where_expr: &str) -> Option<String> {
    let upper = where_expr.to_ascii_uppercase();
    if upper.contains("NOT IN") || upper.contains("SELECT ") {
        return None;
    }
    let ipos = upper.find(" IN (")?;
    let lhs = where_expr[..ipos].trim();
    let rest = &where_expr[ipos + " IN (".len()..];
    let close = rest.find(')')?;
    let tail = rest[close + 1..].trim();
    if !tail.is_empty() || lhs.contains(' ') {
        return None;
    }
    let items: Vec<&str> = rest[..close]
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .collect();
    if items.is_empty() {
        return None;
    }
    let disj = items
        .into_iter()
        .map(|it| format!("{lhs} = {it}"))
        .collect::<Vec<_>>()
        .join(" OR ");
    Some(format!("({disj})"))
}

fn inject_null_into_in_list(where_expr: &str) -> Option<String> {
    let upper = where_expr.to_ascii_uppercase();
    if upper.contains("SELECT ") || upper.contains("NULL") {
        return None;
    }
    let ipos = upper.find(" IN (")?;
    let prefix = &where_expr[..ipos + " IN (".len()];
    let rest = &where_expr[ipos + " IN (".len()..];
    if rest.starts_with(')') {
        return Some(format!("{prefix}NULL{rest}"));
    }
    Some(format!("{prefix}NULL, {rest}"))
}

fn add_unary_plus_to_lhs(where_expr: &str) -> Option<String> {
    let trimmed = where_expr.trim();
    let first_tok: String = trimmed
        .chars()
        .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
        .collect();
    if first_tok.is_empty() || first_tok.chars().next().is_some_and(|c| c.is_ascii_digit()) {
        return None;
    }
    let upper = first_tok.to_ascii_uppercase();
    if matches!(
        upper.as_str(),
        "NOT"
            | "CASE"
            | "COALESCE"
            | "IIF"
            | "NULLIF"
            | "EXISTS"
            | "LOWER"
            | "UPPER"
            | "LENGTH"
            | "HEX"
            | "CAST"
            | "JSON_EXTRACT"
            | "JSON_VALID"
    ) {
        return None;
    }
    let rest = trimmed[first_tok.len()..].trim_start();
    if rest.starts_with('=')
        || rest.starts_with('<')
        || rest.starts_with('>')
        || rest.starts_with("!=")
    {
        return Some(format!("+{trimmed}"));
    }
    None
}

/// Lifts simple numeric/string literals inside a top-level `WHERE` clause into positional `?` parameters.
#[allow(clippy::too_many_lines)]
pub(crate) fn parameterize_where_literals(sql: &str) -> Option<(String, Vec<SqlParam>)> {
    let (ws, we) = find_top_level_where_span(sql)?;
    let where_str = &sql[ws..we];
    let bytes = where_str.as_bytes();
    let mut new_where = String::with_capacity(where_str.len());
    let mut params = Vec::new();
    let mut i = 0usize;

    while i < bytes.len() {
        let b = bytes[i];
        // Hex blob literal `X'...'` -> leave intact (avoid mistaking `'` for string)
        if (b == b'X' || b == b'x') && bytes.get(i + 1) == Some(&b'\'') {
            let start = i;
            i += 2;
            while i < bytes.len() && bytes[i] != b'\'' {
                i += 1;
            }
            if i < bytes.len() {
                i += 1;
            }
            new_where.push_str(&where_str[start..i]);
            continue;
        }
        // Single-quoted string literal
        if b == b'\'' {
            i += 1;
            let mut val = String::new();
            while i < bytes.len() {
                if bytes[i] == b'\'' {
                    if bytes.get(i + 1) == Some(&b'\'') {
                        val.push('\'');
                        i += 2;
                        continue;
                    }
                    i += 1;
                    break;
                }
                if let Some(ch) = where_str[i..].chars().next() {
                    val.push(ch);
                    i += ch.len_utf8();
                } else {
                    break;
                }
            }
            // Don't parameterize JSON path args like `json_extract(doc, '$.tag')`
            if val.starts_with("$.") {
                new_where.push('\'');
                new_where.push_str(&val.replace('\'', "''"));
                new_where.push('\'');
            } else {
                params.push(SqlParam::Text(val));
                new_where.push('?');
            }
            continue;
        }

        // Signed or unsigned integer/float literal preceded by comparison/delimiter
        let prev_allows_num =
            i == 0 || matches!(bytes[i - 1], b' ' | b'(' | b',' | b'=' | b'<' | b'>');
        if prev_allows_num
            && (b.is_ascii_digit()
                || (b == b'-' && bytes.get(i + 1).is_some_and(u8::is_ascii_digit)))
        {
            let start = i;
            if b == b'-' {
                i += 1;
            }
            while i < bytes.len() && bytes[i].is_ascii_digit() {
                i += 1;
            }
            let is_float = i < bytes.len() && bytes[i] == b'.';
            if is_float {
                i += 1;
                while i < bytes.len() && bytes[i].is_ascii_digit() {
                    i += 1;
                }
                let tok = &where_str[start..i];
                if let Ok(f) = tok.parse::<f64>() {
                    params.push(SqlParam::Float(f));
                    new_where.push('?');
                    continue;
                }
            } else {
                let next_is_ident = bytes
                    .get(i)
                    .is_some_and(|c| c.is_ascii_alphabetic() || *c == b'_');
                if !next_is_ident && let Ok(n) = where_str[start..i].parse::<i64>() {
                    params.push(SqlParam::Int(n));
                    new_where.push('?');
                    continue;
                }
            }
            new_where.push_str(&where_str[start..i]);
            continue;
        }

        if let Some(ch) = where_str[i..].chars().next() {
            new_where.push(ch);
            i += ch.len_utf8();
        } else {
            break;
        }
    }

    if params.is_empty() {
        return None;
    }

    let mut out = String::with_capacity(sql.len());
    out.push_str(&sql[..ws]);
    out.push_str(&new_where);
    out.push_str(&sql[we..]);
    Some((out, params))
}

fn prefix_order_cols(order_by: &str, alias: &str) -> String {
    order_by
        .split(',')
        .map(|part| {
            let t = part.trim();
            if t.contains('.') {
                t.to_owned()
            } else {
                format!("{alias}.{t}")
            }
        })
        .collect::<Vec<_>>()
        .join(", ")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rewrites_predicates_and_orders_cleanly() {
        assert_eq!(
            commute_simple_comparison("v < 10").as_deref(),
            Some("10 > v")
        );
        assert_eq!(commute_simple_comparison("NOT (id = 5)"), None);
        assert_eq!(
            rewrite_eq_to_single_in("v = 42").as_deref(),
            Some("v IN (42)")
        );
        assert_eq!(
            rewrite_between_to_range("v BETWEEN 1 AND 5").as_deref(),
            Some("(v >= 1 AND v <= 5)")
        );
        assert_eq!(
            rewrite_in_to_or("v IN (1, 2, 3)").as_deref(),
            Some("(v = 1 OR v = 2 OR v = 3)")
        );
        assert_eq!(
            split_top_level_two_and("(v > 1) AND (tag = 'a')"),
            Some(("(v > 1)".to_owned(), "(tag = 'a')".to_owned()))
        );
        assert_eq!(
            flip_order_by_directions("SELECT id FROM t0 ORDER BY v DESC, id ASC LIMIT 3")
                .as_deref(),
            Some("SELECT id FROM t0 ORDER BY v ASC, id DESC LIMIT 3")
        );
    }

    #[test]
    fn parameterize_and_inline_roundtrip() {
        let sql = "SELECT id FROM t0 WHERE v = 42 AND tag = 'a''b' ORDER BY id ASC";
        let (param_sql, params) = parameterize_where_literals(sql).expect("parameterize");
        assert_eq!(
            param_sql,
            "SELECT id FROM t0 WHERE v = ? AND tag = ? ORDER BY id ASC"
        );
        assert_eq!(
            params,
            vec![SqlParam::Int(42), SqlParam::Text("a'b".to_owned())]
        );
        let inlined = inline_positional_params(&param_sql, &params).expect("inline");
        assert_eq!(inlined, sql);
    }
}
