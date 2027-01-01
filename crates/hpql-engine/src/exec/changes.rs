//! Opt-in, table-scoped journal. The row, indexes, cursor and before-images
//! all use the same storage transaction. No side files or background poller.
use super::search::{column, invalid, response, scalar, value};
use super::{
    ActiveTx, BTreeMap, BatchOp, Engine, HpqlError, QueryResult, RowMap, Session, TableDef, Uuid,
    Value, charge, decode_row_payload, encode_key_value, encode_row_payload, now_micros,
};
use hpql_core::search::Scalar;
use hpql_storage::ReadView;
use serde::{Deserialize, Serialize};
use serde_json::json;

const HEAD: &[u8] = b"head";

pub(super) fn name(db: &str, table: &str) -> String {
    Engine::idx_table_name(db, table, "internal:changes")
}

pub(super) fn is_tracked(view: &dyn ReadView, db: &str, table: &str) -> Result<bool, HpqlError> {
    Ok(view.get(&name(db, table), HEAD)?.is_some())
}

#[derive(Deserialize, Default)]
#[serde(default, deny_unknown_fields)]
pub(super) struct Track {
    retention: u64,
    history: bool,
    version: Option<String>,
    #[serde(default)]
    visible: Option<String>,
    reset: bool,
    disable: bool,
}

#[derive(Serialize, Deserialize)]
struct Head {
    epoch: Uuid,
    last: u64,
    floor: u64,
    history: bool,
    retention: u64,
    version: Option<String>,
    #[serde(default)]
    visible: Option<String>,
}

impl Head {
    fn cursor(&self, n: u64) -> String {
        format!("{}-{n:016x}", self.epoch.simple())
    }
    fn parse(&self, cursor: &str) -> Result<u64, HpqlError> {
        let (epoch, seq) = cursor.split_once('-').ok_or(HpqlError::Resnapshot)?;
        let n = u64::from_str_radix(seq, 16).map_err(|_| HpqlError::Resnapshot)?;
        if epoch != self.epoch.simple().to_string() || n < self.floor || n > self.last {
            return Err(HpqlError::Resnapshot);
        }
        Ok(n)
    }
}

#[derive(Serialize, Deserialize)]
struct Event {
    id: Scalar,
    operation: String,
    commit: Uuid,
    ordinal: u64,
    old_version: Option<Scalar>,
    new_version: Option<Scalar>,
}

#[derive(Deserialize, Default)]
#[serde(default, deny_unknown_fields)]
pub(super) struct Changes {
    since: Option<String>,
    through: Option<String>,
    limit: Option<usize>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct History {
    id: Scalar,
    as_of: String,
    valid_at: Option<i64>,
    valid_from: Option<String>,
    valid_to: Option<String>,
    fields: Vec<String>,
}

fn encode(v: &impl Serialize) -> Result<Vec<u8>, HpqlError> {
    serde_json::to_vec(v).map_err(|e| HpqlError::Storage(e.to_string()))
}

fn read<T: serde::de::DeserializeOwned>(
    view: &dyn ReadView,
    table: &str,
    key: &[u8],
) -> Result<T, HpqlError> {
    let bytes = view.get(table, key)?.ok_or(HpqlError::Resnapshot)?;
    serde_json::from_slice(&bytes).map_err(|_| HpqlError::Storage("corrupt journal entry".into()))
}

fn event(n: u64) -> Vec<u8> {
    [b"e".as_slice(), &n.to_be_bytes()].concat()
}
fn prefix(pk: &[u8]) -> Vec<u8> {
    [b"v".as_slice(), &(pk.len() as u64).to_be_bytes(), pk].concat()
}
fn history_key(pk: &[u8], n: u64) -> Vec<u8> {
    [prefix(pk).as_slice(), &n.to_be_bytes()].concat()
}

// A page may end inside a transaction, but AS OF and the upper bound
// of a feed run must identify a committed state.
fn require_boundary(view: &dyn ReadView, log: &str, head: &Head, at: u64) -> Result<(), HpqlError> {
    if at < head.last && read::<Event>(view, log, &event(at + 1))?.ordinal != 0 {
        return Err(invalid("cursor is inside a transaction"));
    }
    Ok(())
}

fn committed<'a>(engine: &'a Engine, session: &'a Session) -> &'a dyn ReadView {
    session
        .tx
        .as_ref()
        .map_or_else(|| session.view(engine), |tx| tx.data.snapshot())
}

fn version(row: Option<&RowMap>, head: &Head) -> Result<Option<Scalar>, HpqlError> {
    match (row, &head.version) {
        (Some(r), Some(col)) => Ok(Some(scalar(
            r.get(col)
                .ok_or_else(|| invalid("missing tracked version"))?,
        )?)),
        _ => Ok(None),
    }
}

// Read the head through the transaction to serialize changes for this table.
// Other tables need no journal, history copy or sequence write.
pub(super) fn record(
    tx: &mut ActiveTx,
    db: &str,
    tbl: &TableDef,
    pk: &[u8],
    old: Option<&RowMap>,
    new: Option<&RowMap>,
) -> Result<(), HpqlError> {
    if !tx
        .any_change_tracked
        .load(std::sync::atomic::Ordering::Acquire)
        || tx.untracked.contains(&tbl.name)
    {
        return Ok(());
    }
    let table = name(db, &tbl.name);
    let Some(bytes) = tx.data.get(&table, HEAD)? else {
        tx.untracked.insert(tbl.name.clone());
        return Ok(());
    };
    let mut head: Head = serde_json::from_slice(&bytes)
        .map_err(|_| HpqlError::Storage("corrupt journal header".into()))?;
    let key = &Engine::pk_col(tbl)?.name;
    let id = scalar(
        new.or(old)
            .and_then(|r| r.get(key))
            .ok_or_else(|| invalid("missing tracked id"))?,
    )?;
    let ordinal = tx.ordinals.entry(tbl.name.clone()).or_default();
    let op = if new.is_none() {
        "delete"
    } else if old.is_none() {
        "insert"
    } else {
        "update"
    };
    let ev = Event {
        id,
        operation: op.into(),
        commit: tx.pinned.id,
        ordinal: *ordinal,
        old_version: version(old, &head)?,
        new_version: version(new, &head)?,
    };
    *ordinal += 1;
    head.last = head.last.checked_add(1).ok_or(HpqlError::Resnapshot)?;
    let put = |key: Vec<u8>, value: Vec<u8>| BatchOp::Put {
        table: table.clone(),
        key,
        value,
    };
    let delete = |key: Vec<u8>| BatchOp::Delete {
        table: table.clone(),
        key,
    };
    let mut ops = vec![put(event(head.last), encode(&ev)?)];
    if head.history {
        if new.is_none() {
            for (key, _) in tx.data.scan_prefix(&table, &prefix(pk))? {
                ops.push(delete(key));
            }
        } else {
            // Empty before-image denotes a new incarnation. It also fences
            // earlier history when a deleted primary key is reused.
            let payload = old.map(encode_row_payload).transpose()?.unwrap_or_default();
            ops.push(put(history_key(pk, head.last), payload));
        }
    }
    if head.last - head.floor > head.retention {
        head.floor += 1;
        if head.history {
            let removed: Event = read(&tx.data, &table, &event(head.floor))?;
            let k = encode_key_value(&value(tbl, key, &removed.id)?);
            ops.push(delete(history_key(&k, head.floor)));
        }
        ops.push(delete(event(head.floor)));
    }
    ops.push(put(HEAD.to_vec(), encode(&head)?));
    tx.data.stage(ops)
}

impl Engine {
    pub(super) fn check_tracking(
        &self,
        db: &str,
        table: &str,
        dropped: &super::BTreeSet<String>,
    ) -> Result<(), HpqlError> {
        let log = name(db, table);
        let view = self.storage.begin_db_transaction(db)?;
        if let Some(raw) = view.get(&log, HEAD)? {
            let head: Head = serde_json::from_slice(&raw)
                .map_err(|_| HpqlError::Storage("corrupt journal header".into()))?;
            // A re-added name must never expose an old, dropped field.
            if head.history
                || head
                    .version
                    .iter()
                    .chain(head.visible.iter())
                    .any(|name| dropped.contains(name))
            {
                return Err(invalid(
                    "disable tracking before dropping historical or tracked columns",
                ));
            }
        }
        Ok(())
    }

    pub(super) fn track(
        &self,
        s: &Session,
        table: &str,
        req: Track,
    ) -> Result<QueryResult, HpqlError> {
        let tbl = self.session_table(s, &s.database, table)?;
        if let Some(col) = &req.version {
            use hpql_core::ColumnType;
            let version = column(&tbl, col)?;
            if version.nullable
                || !matches!(
                    version.col_type,
                    ColumnType::I16
                        | ColumnType::I32
                        | ColumnType::I64
                        | ColumnType::U32
                        | ColumnType::Str { .. }
                        | ColumnType::Char(_)
                        | ColumnType::Uuid
                        | ColumnType::Uuid7
                        | ColumnType::Timestamp
                        | ColumnType::Date
                )
            {
                return Err(invalid("expected a non-null version identifier"));
            }
        }
        if let Some(visible) = &req.visible
            && column(&tbl, visible)?.col_type != hpql_core::ColumnType::Bool
        {
            return Err(invalid("visibility column must be boolean"));
        }
        let log = name(&s.database, table);
        let mut tx = self.storage.begin_db_transaction(&s.database)?;
        let mut ops = Vec::new();
        if req.reset || req.disable {
            tx.watch_prefix(&log, &[])?;
            Self::stage_clear(tx.snapshot(), &log, &mut ops)?;
        } else if tx.get(&log, HEAD)?.is_some() {
            return Err(invalid("tracking active, use reset to replace history"));
        }
        if !req.disable {
            if req.retention == 0 {
                return Err(invalid("set a positive event retention"));
            }
            let head = Head {
                epoch: Uuid::new_v4(),
                last: 0,
                floor: 0,
                history: req.history,
                retention: req.retention,
                version: req.version,
                visible: req.visible,
            };
            ops.push(BatchOp::Put {
                table: log,
                key: HEAD.to_vec(),
                value: encode(&head)?,
            });
        }
        tx.stage(ops)?;
        self.storage.commit(tx)?;
        response(&json!({"tracking":!req.disable,"retention":req.retention}))
    }

    pub(super) fn changes(
        &self,
        s: &Session,
        table: &str,
        req: &Changes,
    ) -> Result<QueryResult, HpqlError> {
        self.session_table(s, &s.database, table)?;
        let view = committed(self, s);
        let log = name(&s.database, table);
        let head: Head = read(view, &log, HEAD)?;
        let through = req
            .through
            .as_deref()
            .map(|c| head.parse(c))
            .transpose()?
            .unwrap_or(head.last);
        require_boundary(view, &log, &head, through)?;
        let mut pos = req
            .since
            .as_deref()
            .map(|c| head.parse(c))
            .transpose()?
            .unwrap_or(through);
        let limit = req.limit.unwrap_or(500);
        if pos > through || !(1..=10_000).contains(&limit) {
            return Err(invalid("invalid feed window"));
        }
        let mut events = Vec::new();
        while pos < through && events.len() < limit {
            pos += 1;
            let e: Event = read(view, &log, &event(pos))?;
            let end =
                pos == head.last || read::<Event>(view, &log, &event(pos + 1))?.commit != e.commit;
            charge(1024, 1)?;
            events.push(json!({"event":e,"cursor":head.cursor(pos),"end":end}));
        }
        response(
            &json!({"events":events,"next":head.cursor(pos),"through":head.cursor(through),"oldest":head.cursor(head.floor),
            "retention":head.retention,"lag":head.last-pos,"backlog":through-pos,"boundary":s.pinned()?.id}),
        )
    }

    pub(super) fn history(
        &self,
        s: &Session,
        table: &str,
        req: History,
    ) -> Result<QueryResult, HpqlError> {
        let tbl = self.session_table(s, &s.database, table)?;
        let log = name(&s.database, table);
        let view = committed(self, s);
        let head: Head = read(view, &log, HEAD)?;
        if !head.history {
            return Err(invalid("history disabled"));
        }
        let target = head.parse(&req.as_of)?;
        require_boundary(view, &log, &head, target)?;
        let pk = encode_key_value(&value(&tbl, &Self::pk_col(&tbl)?.name, &req.id)?);
        let absent = || response(&json!({"row":null}));
        let Some(mut row) = Self::fetch_row_by_pk_bytes(view, &s.database, &tbl, &pk)? else {
            return absent();
        };
        if head
            .visible
            .as_ref()
            .is_some_and(|k| row.get(k) != Some(&Value::Bool(true)))
        {
            return absent();
        }
        let owner = row.get("owner_id").cloned();
        if s.tx.is_some() {
            let Some(local) = Self::fetch_row_by_pk_bytes(s.view(self), &s.database, &tbl, &pk)?
            else {
                return absent();
            };
            if local.get("owner_id") != owner.as_ref()
                || head
                    .visible
                    .as_ref()
                    .is_some_and(|k| local.get(k) != Some(&Value::Bool(true)))
            {
                return absent();
            }
        }
        // A pinned reader cannot recover a source removed or changed since
        // its snapshot. Retention and deletion fences use the live view too.
        let live = self.storage.begin_db_transaction(&s.database)?;
        let current: Head = read(live.snapshot(), &log, HEAD)?;
        current.parse(&req.as_of)?;
        if current.last != head.last {
            return Err(HpqlError::TransactionConflict);
        }
        if target < head.last {
            let mut found = false;
            for (k, v) in view.scan_prefix(&log, &prefix(&pk))? {
                let seq =
                    u64::from_be_bytes(k.last_chunk::<8>().copied().ok_or(HpqlError::Resnapshot)?);
                if seq <= target {
                    continue;
                }
                if v.is_empty() {
                    return absent();
                }
                if !found {
                    row = decode_row_payload(&v)?;
                    found = true;
                }
            }
        }
        if Self::is_expired(&tbl, &row, now_micros())
            || head
                .visible
                .as_ref()
                .is_some_and(|k| row.get(k) != Some(&Value::Bool(true)))
        {
            return absent();
        }
        if row.get("owner_id") != owner.as_ref()
            || !super::search::valid(
                &row,
                req.valid_at,
                req.valid_from.as_deref(),
                req.valid_to.as_deref(),
            )?
        {
            return absent();
        }
        let mut fields = BTreeMap::new();
        for f in req.fields {
            column(&tbl, &f)?;
            let v = match row.get(&f) {
                Some(Value::Null) | None => None,
                Some(v) => Some(scalar(v)?),
            };
            fields.insert(f, v);
        }
        response(&json!({"row":fields,"as_of":req.as_of}))
    }
}
