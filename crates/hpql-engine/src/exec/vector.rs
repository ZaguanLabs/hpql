//! Snapshot capture, exact NEAR access paths and runtime counters.
use super::{
    AccessPlan, Engine, Expr, GetQuery, HashMap, HpqlError, Params, QueryResult, RowMap, Session,
    Statement, TableDef, Uuid, Value, charge, compare_values, eval_expr, eval_vector_filter,
    expr_has_qualifier, statement_has_for_update,
};
use super::{decode_row_for_table, has_aggregates, now_micros, row_bytes};
use hpql_storage::RowScan;
use hpql_storage::vector::{Projection, TextField, VectorSnapshot};

#[derive(Debug)]
pub(crate) struct Pinned {
    pub(super) id: Uuid,
    pub(super) schema_generation: u64,
    pub(super) scope_stamp: Option<u64>,
    pub(super) indexes: HashMap<(String, String), VectorSnapshot>,
}

#[derive(Default, Debug, serde::Serialize)]
pub(super) struct Stats {
    pub eligible_keys: usize,
    pub vectors_visited: usize,
    pub vectors_scored: usize,
    pub whole_index_passes: usize,
    pub rows_fetched: usize,
    pub generation: Option<u64>,
}

impl Stats {
    fn record(&self, session: &Session) -> Result<(), HpqlError> {
        if let Some(total) = session.stats.lock().map_err(poisoned)?.as_mut() {
            total.generation = self.generation;
            total.vectors_scored += self.vectors_scored;
            total.vectors_visited += self.vectors_visited;
            total.rows_fetched += self.rows_fetched;
            total.eligible_keys += self.eligible_keys;
            total.whole_index_passes += self.whole_index_passes;
        }
        Ok(())
    }
}

pub(super) fn poisoned<T>(_: std::sync::PoisonError<T>) -> HpqlError {
    HpqlError::Storage("vector publication lock poisoned".into())
}

// Position is the table column ordinal, shared by ingestion, ALTER and recovery.
// Bound retained text even on wide schemas. Missing fields force a row plan.
pub(super) fn projection(tbl: &TableDef, row: &RowMap, previous: Option<&RowMap>) -> Projection {
    let text = tbl
        .columns
        .iter()
        .enumerate()
        .filter_map(|(i, c)| {
            let value = row.get(&c.name)?;
            let Value::Str(s) = value else { return None };
            let unchanged = previous.and_then(|r| r.get(&c.name)) == Some(value);
            Some(TextField::new(i, s.len(), unchanged))
        })
        .collect();
    let mut remaining = 512;
    let fields = tbl
        .columns
        .iter()
        .take(32)
        .map(|c| {
            let v = row.get(&c.name)?;
            match v {
                Value::Null
                | Value::Bool(_)
                | Value::I32(_)
                | Value::I64(_)
                | Value::Date(_)
                | Value::Timestamp(_)
                | Value::Uuid(_) => Some(v.clone()),
                Value::Str(s) if s.len() <= remaining.min(256) => {
                    remaining -= s.len();
                    Some(v.clone())
                }
                _ => None,
            }
        })
        .collect();
    Projection { fields, text }
}

pub(super) fn describe(plan: &AccessPlan) -> String {
    match plan {
        AccessPlan::PkLookup { .. } | AccessPlan::PkMultiLookup { .. } => {
            "PK_LOOKUP + SCORE".into()
        }
        AccessPlan::IndexScan { index_name, .. }
        | AccessPlan::IndexMultiScan { index_name, .. } => {
            format!("INDEX_SCAN USING {index_name} + SCORE")
        }
        AccessPlan::MultiIndexOr { .. } => "MULTI_INDEX_OR + SCORE".into(),
        _ => "VISIBLE_ROWS + SCORE".into(),
    }
}

fn needs_distance(e: &Expr) -> bool {
    match e {
        Expr::Col(c) => c.name == "_distance",
        Expr::Not(x) | Expr::IsNull { expr: x, .. } => needs_distance(x),
        Expr::Binary { left, right, .. } => needs_distance(left) || needs_distance(right),
        Expr::InList { expr, list, .. } => needs_distance(expr) || list.iter().any(needs_distance),
        Expr::GroupConcat(group) => group.expressions().any(needs_distance),
        Expr::OrderedAgg(oa) => oa.expressions().any(needs_distance),
        Expr::FilteredAgg { agg, filter } => needs_distance(agg) || needs_distance(filter),
        Expr::FuncCall { args, .. } => args.iter().any(needs_distance),
        Expr::Case {
            subject,
            branches,
            else_expr,
        } => {
            subject.as_deref().is_some_and(needs_distance)
                || branches
                    .iter()
                    .any(|(a, b)| needs_distance(a) || needs_distance(b))
                || else_expr.as_deref().is_some_and(needs_distance)
        }
        Expr::Null
        | Expr::Bool(_)
        | Expr::Int(_)
        | Expr::Float(_)
        | Expr::Str(_)
        | Expr::Param(_)
        | Expr::VecLit(_) => false,
        _ => true,
    }
}

impl Session {
    pub(super) fn pinned(&self) -> Result<&Pinned, HpqlError> {
        self.tx
            .as_ref()
            .map(|tx| &tx.pinned)
            .or(self.pinned.as_ref())
            .ok_or_else(|| HpqlError::Storage("missing pinned snapshot".into()))
    }
}

impl Engine {
    pub(super) fn pin(&self, db: &str) -> Result<(hpql_storage::Transaction, Pinned), HpqlError> {
        let _read = self.publication.read().map_err(poisoned)?;
        let scope_stamp = self.scopes.lock().map_err(poisoned)?.stamp();
        let data = self.storage.begin_db_transaction(db)?;
        let mut indexes = HashMap::new();
        for ((database, table, column), index) in &*self.vectors.read().map_err(poisoned)? {
            if database == db {
                indexes.insert((table.clone(), column.clone()), index.snapshot()?);
            }
        }
        Ok((
            data,
            Pinned {
                id: Uuid::new_v4(),
                schema_generation: self
                    .schema_generation
                    .load(std::sync::atomic::Ordering::Acquire),
                scope_stamp,
                indexes,
            },
        ))
    }

    /// Distinguish skewed predicates such as a large owner partition and a
    /// rare kind. Probe only secondary keys. The winner still goes through
    /// the transactional overlay and every predicate is checked again.
    pub(super) fn refine_prefix(
        &self,
        s: &Session,
        tbl: &TableDef,
        plan: &mut AccessPlan,
        eq: &[(String, Value)],
    ) -> Result<(), HpqlError> {
        let AccessPlan::IndexScan {
            index_name,
            prefix_vals,
            ..
        } = plan
        else {
            return Ok(());
        };
        if eq.len() <= prefix_vals.len() {
            return Ok(());
        }
        let view =
            s.tx.as_ref()
                .map_or_else(|| s.view(self), |tx| tx.data.snapshot());
        let probe = |name: &str, vals: &[Value], cap| {
            let prefix =
                Self::encode_index_prefix_vals(vals, &Self::index_column_orders(tbl, name));
            let index = Self::idx_table_name(&s.database, &tbl.name, name);
            view.estimate_prefix(&index, &prefix, cap)
        };
        let mut best = None;
        let mut remaining = 4;
        for idx in Self::all_indexes(tbl) {
            if remaining == 0 {
                break;
            }
            if &idx.name == index_name {
                continue;
            }
            let mut values = Vec::new();
            for (name, _) in &idx.columns {
                let Some((_, v)) = eq.iter().find(|(col, _)| col == name) else {
                    break;
                };
                charge(super::heap_bytes(v) + 64, 1)?;
                values.push(super::coerce_for_table_col(tbl, name, v));
            }
            if values.is_empty() {
                continue;
            }
            remaining -= 1;
            let cap = if let Some(n) = best {
                n
            } else {
                let Some(n) = probe(index_name, prefix_vals, 128)? else {
                    return Ok(());
                };
                best = Some(n);
                n
            };
            if cap == 0 {
                break;
            }
            if let Some(n) = probe(&idx.name, &values, cap)?
                && n < cap
            {
                *index_name = idx.name;
                *prefix_vals = values;
                best = Some(n);
            }
        }
        Ok(())
    }

    pub(super) fn refine_near(
        &self,
        s: &Session,
        tbl: &TableDef,
        plan: &mut AccessPlan,
        q: &GetQuery,
        params: &Params,
    ) -> Result<(), HpqlError> {
        if let AccessPlan::VectorSearch { source, .. } = plan
            && matches!(**source, AccessPlan::IndexScan { .. })
            && let Some(filter) = &q.filter
        {
            let eq =
                super::collect_eq_predicates(filter, &tbl.name, q.alias.as_deref(), None, params);
            self.refine_prefix(s, tbl, source, &eq)?;
        }
        Ok(())
    }

    pub(super) fn analyze(
        &self,
        session: &Session,
        q: &GetQuery,
        params: &Params,
    ) -> Result<QueryResult, HpqlError> {
        let stmt = Statement::Get(Box::new(q.clone()));
        if statement_has_for_update(&stmt) {
            return Err(HpqlError::TransactionState(
                "ANALYZE requires a read-only query",
            ));
        }
        let QueryResult::Explain(plan) = self.exec_explain(session, &stmt, params)? else {
            unreachable!()
        };
        *session.stats.lock().map_err(poisoned)? = Some(Stats::default());
        let result = self.exec_get(session, q, params);
        let stats = session.stats.lock().map_err(poisoned)?.take();
        let result = result?;
        let mut writer = hpql_core::budget::PayloadWriter::new(std::io::sink());
        serde_json::to_writer(&mut writer, &result).map_err(|e| HpqlError::Wire(e.to_string()))?;
        Ok(QueryResult::Explain(
            serde_json::json!({
                "plan":plan,"vector":stats,"work_charged":hpql_core::budget::work_used(),
                "bytes_returned":writer.bytes_written(),"boundary":session.pinned()?.id,
            })
            .to_string(),
        ))
    }

    /// Common streaming path for large scans and single index prefixes.
    /// Decoded source rows die after the callback. Multi-key plans retain
    /// the ordinary executor's de-duplication and transactional overlay.
    pub(super) fn visit_eligible(
        &self,
        session: &Session,
        tbl: &TableDef,
        plan: &AccessPlan,
        mut visit: impl FnMut(RowMap) -> Result<(), HpqlError>,
    ) -> Result<(), HpqlError> {
        let db = &session.database;
        let data = Self::data_table_name(db, &tbl.name);
        let name;
        let prefix;
        let index = match plan {
            AccessPlan::FullScan => None,
            AccessPlan::IndexScan {
                index_name,
                prefix_vals,
                ..
            } => {
                name = Self::idx_table_name(db, &tbl.name, index_name);
                prefix = Self::encode_index_prefix_vals(
                    prefix_vals,
                    &Self::index_column_orders(tbl, index_name),
                );
                Some((name.as_str(), prefix.as_slice()))
            }
            _ => {
                for row in self.fetch_candidates(session, tbl, plan, None, true, &Params::new())? {
                    visit(row)?;
                }
                return Ok(());
            }
        };
        let now = now_micros();
        session.view(self).walk_rows(
            RowScan {
                data: &data,
                index,
                reverse: false,
            },
            &mut |_, raw| {
                let row = hpql_core::budget::temporary(|| decode_row_for_table(tbl, raw))?;
                if !Self::is_expired(tbl, &row, now) {
                    visit(row)?;
                }
                Ok(true)
            },
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn packed_near(
        &self,
        session: &Session,
        tbl: &TableDef,
        column: &str,
        index: &VectorSnapshot,
        scorer: hpql_storage::vector::Scorer<'_>,
        need: usize,
        stats: &mut Stats,
    ) -> Result<Vec<RowMap>, HpqlError> {
        let mut deltas = HashMap::new();
        if let Some(tx) = &session.tx {
            tx.data
                .watch_prefix(&Self::data_table_name(&session.database, &tbl.name), &[])?;
            for ((db, t, c, key), value) in &tx.vectors {
                if db == &session.database && t == &tbl.name && c == column {
                    charge(64, 1)?;
                    deltas.insert(
                        key.as_slice(),
                        value.as_ref().map(|v| v.coordinates.as_slice()),
                    );
                }
            }
        }
        let batch = index.batch(&[scorer], need, &deltas, || Ok(()))?;
        stats.whole_index_passes = usize::from(!index.is_empty());
        stats.vectors_visited = index.len() + deltas.len();
        stats.vectors_scored = batch.scored;
        stats.eligible_keys = batch.scored;
        let hits = batch.hits.into_iter().next().unwrap_or_default();
        self.fetch_near_hits(session, tbl, hits, stats)
    }

    fn fetch_near_hits<K: AsRef<[u8]>>(
        &self,
        session: &Session,
        tbl: &TableDef,
        hits: impl IntoIterator<Item = (K, f64)>,
        stats: &mut Stats,
    ) -> Result<Vec<RowMap>, HpqlError> {
        let mut rows = Vec::new();
        for (key, distance) in hits {
            let mut row = Self::fetch_row_by_pk_bytes(
                session.view(self),
                &session.database,
                tbl,
                key.as_ref(),
            )?
            .ok_or_else(|| HpqlError::Storage("inconsistent vector snapshot".into()))?;
            stats.rows_fetched += 1;
            row.insert("_distance".into(), Value::F64(distance));
            rows.push(row);
        }
        Ok(rows)
    }

    fn projected_probe<'a>(
        tbl: &TableDef,
        index: &VectorSnapshot,
        filter: &'a Expr,
    ) -> Option<(&'a super::ColRef, usize, usize)> {
        let constant = |e: &Expr| {
            matches!(
                e,
                Expr::Int(_) | Expr::Bool(_) | Expr::Str(_) | Expr::Param(_)
            )
        };
        let column = match filter {
            Expr::InList {
                expr,
                list,
                negated: false,
            } if list.iter().all(constant) => expr,
            Expr::Binary {
                left,
                op: super::BinOp::Eq,
                right,
            } if constant(right) => left,
            _ => return None,
        };
        let Expr::Col(col) = column.as_ref() else {
            return None;
        };
        let projected = |name: &str| {
            tbl.columns
                .iter()
                .position(|c| c.name == name)
                .filter(|&i| index.projected(i))
        };
        let (Some(field), Some(pk)) = (
            projected(&col.name),
            projected(&Self::pk_col(tbl).ok()?.name),
        ) else {
            return None;
        };
        Some((col, field, pk))
    }

    /// For a single indexed equality or IN predicate, read primary keys
    /// directly from the secondary index. Re-evaluate the predicate against
    /// the projected scalar and materialize only the winning base rows.
    #[allow(clippy::too_many_arguments)]
    fn indexed_near(
        &self,
        session: &Session,
        tbl: &TableDef,
        source: &AccessPlan,
        q: &GetQuery,
        params: &Params,
        index: &VectorSnapshot,
        scorer: hpql_storage::vector::Scorer<'_>,
        need: usize,
        stats: &mut Stats,
    ) -> Result<Option<Vec<RowMap>>, HpqlError> {
        if session.tx.is_some() || tbl.ttl_column.is_some() {
            return Ok(None);
        }
        let Some(filter) = q.filter.as_ref() else {
            return Ok(None);
        };
        let Some((col, field, pk)) = Self::projected_probe(tbl, index, filter) else {
            return Ok(None);
        };
        let single;
        let (name, prefixes) = match source {
            AccessPlan::IndexMultiScan {
                index_name,
                prefixes,
            } => (index_name, prefixes.as_slice()),
            AccessPlan::IndexScan {
                index_name,
                prefix_vals,
                ..
            } => {
                single = Self::encode_index_prefix_vals(
                    prefix_vals,
                    &Self::index_column_orders(tbl, index_name),
                );
                (index_name, std::slice::from_ref(&single))
            }
            _ => return Ok(None),
        };
        let db = &session.database;
        let near = q.near.as_ref().expect("NEAR plan");
        let key = (db.clone(), tbl.name.clone(), near.column.clone());
        let Some(directory) = self.vectors.read().map_err(poisoned)?.get(&key).cloned() else {
            return Ok(None);
        };
        let name = Self::idx_table_name(db, &tbl.name, name);
        let mut fallback = false;
        let mut top = Vec::<(usize, f64)>::new();
        let mut visited = 0;
        let mut evaluations = 0;
        let id = |slot| index.field(slot, pk).expect("projected key");
        let mut row = RowMap::from([(col.name.clone(), Value::Null)]);
        charge(need * size_of::<(usize, f64)>(), 0)?;
        for prefix in prefixes {
            session
                .view(self)
                .visit_prefix(&name, prefix, &mut |_, key| {
                    charge(0, 1)?;
                    if fallback {
                        return Ok(());
                    }
                    let Some(slot) = directory.slot_in(index, key)? else {
                        fallback = true;
                        return Ok(());
                    };
                    visited += 1;
                    let matches = hpql_core::budget::temporary(|| {
                        *row.get_mut(&col.name).expect("filter field") =
                            index.field(slot, field).expect("projected field").clone();
                        eval_vector_filter(
                            filter,
                            tbl,
                            q.alias.as_deref(),
                            &row,
                            col.qualifier.is_some(),
                            params,
                        )
                    })?;
                    if matches {
                        charge(0, index.dimension())?;
                        evaluations += 1;
                        let d = index.score_slot(slot, &scorer)?;
                        let pos = top.partition_point(|&(old, dist)| {
                            compare_values(&Value::F64(dist), &Value::F64(d))
                                .then_with(|| compare_values(id(old), id(slot)))
                                .is_le()
                        });
                        if pos < need {
                            if top.len() == need {
                                top.pop();
                            }
                            top.insert(pos, (slot, d));
                        }
                    }
                    Ok(())
                })?;
            if fallback {
                return Ok(None);
            }
        }
        stats.vectors_visited = visited;
        stats.vectors_scored = evaluations;
        stats.eligible_keys = evaluations;
        let hits = top
            .into_iter()
            .map(|(slot, d)| (index.get(slot).expect("pinned slot").0, d));
        self.fetch_near_hits(session, tbl, hits, stats).map(Some)
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn fetch_vector_candidates(
        &self,
        session: &Session,
        tbl: &TableDef,
        source: &AccessPlan,
        packed: bool,
        q: &GetQuery,
        top_level: bool,
        params: &Params,
    ) -> Result<Vec<RowMap>, HpqlError> {
        let near = q
            .near
            .as_ref()
            .ok_or_else(|| HpqlError::Storage("missing NEAR".into()))?;
        let Value::VecF32(query) = eval_expr(&near.query_vec, None, params)? else {
            return Err(HpqlError::TypeMismatch {
                expected: "vec<f32, N>".into(),
                actual: "non-vector".into(),
            });
        };
        let index = session
            .pinned()?
            .indexes
            .get(&(tbl.name.clone(), near.column.clone()))
            .ok_or_else(|| HpqlError::Storage("vector index not loaded".into()))?;
        let scorer = index.scorer(&query)?;
        let mut stats = Stats {
            generation: Some(index.generation),
            ..Stats::default()
        };
        let need = q
            .limit
            .unwrap_or(near.limit)
            .saturating_add(q.offset.unwrap_or_default())
            .saturating_add(1);
        let mut rows;
        if packed {
            rows = self.packed_near(session, tbl, &near.column, index, scorer, need, &mut stats)?;
        } else {
            rows = Vec::new();
            // Let the relational executor resolve joins, correlated subqueries,
            // TTL and residual predicates before applying the final LIMIT.
            let filter = q
                .filter
                .as_ref()
                .filter(|e| top_level && q.joins.is_empty() && !needs_distance(e));
            let qualified = filter.is_some_and(expr_has_qualifier);
            let pk = &Self::pk_col(tbl)?.name;
            let order = |a: &RowMap, b: &RowMap| {
                compare_values(&a["_distance"], &b["_distance"])
                    .then_with(|| compare_values(&a[pk], &b[pk]))
            };

            let bounded = top_level
                && q.joins.is_empty()
                && (q.filter.is_none() || filter.is_some())
                && !q.distinct
                && q.order_by.is_empty()
                && q.group_by.is_empty()
                && !has_aggregates(&q.select)
                && q.after.is_none()
                && need <= 256;
            if bounded
                && let Some(winners) = self.indexed_near(
                    session, tbl, source, q, params, index, scorer, need, &mut stats,
                )?
            {
                rows = winners;
            } else {
                self.visit_eligible(session, tbl, source, |mut row| {
                    stats.rows_fetched += 1;
                    let Some(Value::VecF32(v)) = row.get(&near.column) else {
                        return Ok(());
                    };
                    stats.vectors_visited += 1;
                    if let Some(f) = filter
                        && !hpql_core::budget::temporary(|| {
                            eval_vector_filter(f, tbl, q.alias.as_deref(), &row, qualified, params)
                        })?
                    {
                        return Ok(());
                    }
                    charge(0, query.len())?;
                    let d = scorer.score(v)?;
                    stats.vectors_scored += 1;
                    stats.eligible_keys += 1;
                    row.insert("_distance".into(), Value::F64(d));
                    if bounded {
                        let pos = rows.partition_point(|prev| order(prev, &row).is_le());
                        if pos < need {
                            let old = if rows.len() == need {
                                row_bytes(&rows.pop().expect("bounded nonempty"))
                            } else {
                                0
                            };
                            charge(row_bytes(&row).saturating_sub(old), 1)?;
                            rows.insert(pos, row);
                        }
                    } else {
                        charge(row_bytes(&row), 1)?;
                        rows.push(row);
                    }
                    Ok(())
                })?;
                if !bounded {
                    rows.sort_unstable_by(order);
                }
            }
        }
        stats.record(session)?;
        Ok(rows)
    }
}
