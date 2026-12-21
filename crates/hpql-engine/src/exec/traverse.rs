//! Bounded breadth-first traversal over an ordinary, versioned edge table.
use super::search::{column, filters, invalid, matches, response, scalar, value};
use super::{
    BTreeMap, BTreeSet, Engine, HpqlError, QueryResult, RowScan, Session, TableDef, charge,
    decode_row_for_table, now_micros,
};
use hpql_core::search::Scalar;
use serde::Deserialize;
use serde_json::json;
use std::collections::VecDeque;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Traverse {
    #[serde(default)]
    dependencies: Vec<hpql_core::search::Dependency>,
    start: Scalar,
    source: String,
    target: String,
    direction: Direction,
    filter: BTreeMap<String, Scalar>,
    kind: String,
    types: Vec<Scalar>,
    max_hops: usize,
    fan_out: usize,
    max_visited: usize,
    valid_at: Option<i64>,
    valid_from: Option<String>,
    valid_to: Option<String>,
}

#[derive(Deserialize, Clone, Copy)]
#[serde(rename_all = "snake_case")]
enum Direction {
    In,
    Out,
    Both,
}

fn endpoint(d: &TableDef, key: &str) -> Result<String, HpqlError> {
    Engine::all_indexes(d)
        .into_iter()
        .find(|idx| idx.columns.first().is_some_and(|(k, _)| k == key))
        .map(|idx| idx.name)
        .ok_or_else(|| HpqlError::UnindexedQuery {
            table: d.name.clone(),
            hint: format!("index edge endpoint {key}"),
        })
}

impl Engine {
    #[allow(clippy::too_many_lines)]
    pub(super) fn traverse(
        &self,
        s: &Session,
        table: &str,
        q: &Traverse,
    ) -> Result<QueryResult, HpqlError> {
        if !(1..=16).contains(&q.max_hops)
            || !(1..=1024).contains(&q.fan_out)
            || !(1..=100_000).contains(&q.max_visited)
            || q.types.is_empty()
        {
            return Err(invalid("invalid traversal limits or missing edge types"));
        }
        let tbl = self.get_table(&s.database, table)?;
        let pk = &Self::pk_col(&tbl)?.name;
        if column(&tbl, &q.source)?.col_type != column(&tbl, &q.target)?.col_type {
            return Err(invalid("incompatible endpoints"));
        }
        let data = Self::data_table_name(&s.database, table);
        let filter = filters(&tbl, &q.filter)?;
        if tbl.columns.iter().any(|c| c.name == "owner_id") && !q.filter.contains_key("owner_id") {
            return Err(invalid("owner_id equality filter required"));
        }
        let fences = self.fences(s, &tbl, &q.dependencies)?;
        if tbl.columns.iter().any(|c| c.name == "status") && !q.filter.contains_key("status") {
            return Err(invalid("explicit edge status required"));
        }
        let kinds = q
            .types
            .iter()
            .map(|t| value(&tbl, &q.kind, t))
            .collect::<Result<Vec<_>, _>>()?;
        let mut dirs = Vec::new();
        if matches!(q.direction, Direction::Out | Direction::Both) {
            dirs.push((&q.source, &q.target, endpoint(&tbl, &q.source)?));
        }
        if matches!(q.direction, Direction::In | Direction::Both) {
            dirs.push((&q.target, &q.source, endpoint(&tbl, &q.target)?));
        }
        let start = scalar(&value(&tbl, &q.source, &q.start)?)?;
        let mut seen = BTreeSet::from([start.clone()]);
        let mut queue = VecDeque::from([(vec![start], Vec::<Scalar>::new())]);
        let mut paths = Vec::new();
        let mut visited = 0;
        let mut truncated = false;
        let now = now_micros();
        while let Some((path, edges)) = queue.pop_front() {
            let mut fan = 0;
            if edges.len() >= q.max_hops {
                continue;
            }
            for (from, to, index) in &dirs {
                if fan >= q.fan_out || visited >= q.max_visited {
                    truncated = true;
                    break;
                }
                let node = value(&tbl, from, path.last().expect("nonempty path"))?;
                let prefix = Self::encode_index_prefix_vals(
                    &[node],
                    &Self::index_column_orders(&tbl, index),
                );
                let idx = Self::idx_table_name(&s.database, table, index);
                let scan = RowScan {
                    data: &data,
                    index: Some((&idx, &prefix)),
                    reverse: false,
                };
                s.view(self).walk_rows(scan, &mut |_, raw| {
                    if visited >= q.max_visited || fan >= q.fan_out {
                        truncated = true;
                        return Ok(false);
                    }
                    visited += 1;
                    let row = decode_row_for_table(&tbl, raw)?;
                    if Self::is_expired(&tbl, &row, now)
                        || !matches(&row, &filter)
                        || !self.fresh(s, &row, &fences)?
                        || !row.get(&q.kind).is_some_and(|v| kinds.contains(v))
                    {
                        return Ok(true);
                    }
                    if !super::search::valid(
                        &row,
                        q.valid_at,
                        q.valid_from.as_deref(),
                        q.valid_to.as_deref(),
                    )? {
                        return Ok(true);
                    }
                    let next = scalar(&row[*to])?;
                    if seen.insert(next.clone()) {
                        charge((path.len() + 1) * 384, 1)?;
                        let mut nodes = path.clone();
                        nodes.push(next);
                        let mut links = edges.clone();
                        links.push(scalar(&row[pk])?);
                        paths.push(json!({"nodes":nodes,"edges":links}));
                        queue.push_back((nodes, links));
                        fan += 1;
                    }
                    Ok(true)
                })?;
            }
            if visited >= q.max_visited && !queue.is_empty() {
                truncated = true;
                break;
            }
        }
        response(
            &json!({"paths":paths,"visited":visited,"truncated":truncated,"boundary":s.pinned()?.id}),
        )
    }
}
