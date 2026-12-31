//! Persistent `python3` `sqlite3` oracle subprocess speaking newline-delimited JSON.
//!
//! Keeping a single worker alive across hundreds of workloads and minimizer iterations
//! avoids per-query process spawn overhead while executing against real on-disk `SQLite`.

use std::io::{BufRead, BufReader, Read, Write};
use std::path::Path;
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};

use anyhow::{Context, Result, bail};
use serde_json::{Value as JsonValue, json};

use crate::model::{ExecResult, NormVal, SqlParam};

const ORACLE_PY: &str = r#"
import json, math, sqlite3, sys

con = None

def encode_val(v):
    if v is None:
        return {"t": "null"}
    if isinstance(v, bool):
        return {"t": "int", "v": 1 if v else 0}
    if isinstance(v, int):
        return {"t": "int", "v": v}
    if isinstance(v, float):
        if math.isnan(v):
            return {"t": "null"}
        if math.isinf(v):
            return {"t": "text", "v": "Inf" if v > 0 else "-Inf"}
        return {"t": "float", "v": 0.0 if v == 0.0 else v}
    if isinstance(v, bytes):
        return {"t": "blob", "v": v.hex().upper()}
    return {"t": "text", "v": str(v)}

def decode_param(p):
    t = p.get("t")
    if t == "null":
        return None
    if t == "int":
        return int(p["v"])
    if t == "float":
        return float(p["v"])
    if t == "text":
        return str(p["v"])
    if t == "blob":
        return bytes.fromhex(p["v"])
    return None

def send(obj):
    sys.stdout.write(json.dumps(obj, allow_nan=False) + "\n")
    sys.stdout.flush()

for line in sys.stdin:
    line = line.strip()
    if not line:
        continue
    req = json.loads(line)
    op = req["op"]
    if op == "open":
        if con is not None:
            try:
                con.close()
            except Exception:
                pass
            con = None
        path = req["path"]
        con = sqlite3.connect(path, isolation_level=None)
        fk = 1 if req.get("fk", True) else 0
        rt = 1 if req.get("rec_trig", True) else 0
        con.execute(f"PRAGMA foreign_keys = {fk}")
        con.execute(f"PRAGMA recursive_triggers = {rt}")
        send({"ok": True})
    elif op == "close":
        if con is not None:
            try:
                con.close()
            except Exception:
                pass
            con = None
        send({"ok": True})
    elif op == "exec":
        if con is None:
            send({"ok": False, "err": "no open sqlite connection"})
            continue
        sql = req["sql"]
        params = [decode_param(p) for p in req.get("params", [])]
        try:
            cur = con.execute(sql, params)
            if cur.description is not None:
                cols = len(cur.description)
                rows = [[encode_val(cell) for cell in row] for row in cur.fetchall()]
                send({"ok": True, "has_rows": True, "columns": cols, "rows": rows})
            else:
                send({"ok": True, "has_rows": False})
        except Exception as exc:
            send({"ok": False, "err": str(exc)})
    elif op == "explain":
        if con is None:
            send({"ok": False, "err": "no open sqlite connection"})
            continue
        sql = req["sql"]
        params = [decode_param(p) for p in req.get("params", [])]
        try:
            cur = con.execute("EXPLAIN QUERY PLAN " + sql, params)
            details = [str(row[3]) for row in cur.fetchall() if len(row) >= 4]
            send({"ok": True, "details": details})
        except Exception as exc:
            send({"ok": False, "err": str(exc)})
    elif op == "in_tx":
        send({"ok": True, "in_tx": bool(con is not None and con.in_transaction)})
    elif op == "version":
        send({"ok": True, "version": sqlite3.sqlite_version})
    else:
        send({"ok": False, "err": f"unknown op: {op}"})
"#;

/// Persistent `SQLite` oracle worker backed by `python3`'s stdlib `sqlite3`.
pub struct SqliteOracle {
    child: Child,
    stdin: ChildStdin,
    stdout: BufReader<ChildStdout>,
    buf: String,
}

impl std::fmt::Debug for SqliteOracle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SqliteOracle")
            .field("pid", &self.child.id())
            .finish_non_exhaustive()
    }
}

impl SqliteOracle {
    /// Spawns a persistent `python3` `SQLite` oracle worker.
    pub fn spawn() -> Result<Self> {
        let mut child = Command::new("python3")
            .arg("-u")
            .arg("-c")
            .arg(ORACLE_PY)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .context("failed to spawn python3 sqlite3 oracle worker")?;
        let stdin = child.stdin.take().context("missing oracle stdin")?;
        let stdout = BufReader::new(child.stdout.take().context("missing oracle stdout")?);
        Ok(Self {
            child,
            stdin,
            stdout,
            buf: String::new(),
        })
    }

    fn rpc(&mut self, req: &JsonValue) -> Result<JsonValue> {
        let mut payload = serde_json::to_string(req)?;
        payload.push('\n');
        self.stdin
            .write_all(payload.as_bytes())
            .context("failed writing request to sqlite3 oracle")?;
        self.stdin.flush()?;
        self.buf.clear();
        let n = self
            .stdout
            .read_line(&mut self.buf)
            .context("failed reading response from sqlite3 oracle")?;
        if n == 0 {
            let mut stderr_msg = String::new();
            if let Some(mut err) = self.child.stderr.take() {
                let _ = err.read_to_string(&mut stderr_msg);
            }
            if stderr_msg.is_empty() {
                bail!("sqlite3 oracle worker exited unexpectedly");
            }
            bail!(
                "sqlite3 oracle worker exited unexpectedly: {}",
                stderr_msg.trim()
            );
        }
        let parsed: JsonValue =
            serde_json::from_str(&self.buf).context("failed parsing sqlite3 oracle JSON")?;
        Ok(parsed)
    }

    /// Queries the underlying `SQLite` version string (e.g. `"3.51.3"`).
    pub fn sqlite_version(&mut self) -> Result<String> {
        let resp = self.rpc(&json!({"op": "version"}))?;
        Ok(resp["version"].as_str().unwrap_or("unknown").to_owned())
    }

    /// Opens (or reopens) an on-disk `SQLite` database file and syncs initial session PRAGMAs.
    pub fn open(
        &mut self,
        path: &Path,
        foreign_keys: bool,
        recursive_triggers: bool,
    ) -> Result<()> {
        let resp = self.rpc(&json!({
            "op": "open",
            "path": path.to_string_lossy(),
            "fk": foreign_keys,
            "rec_trig": recursive_triggers,
        }))?;
        if !resp["ok"].as_bool().unwrap_or(false) {
            bail!(
                "sqlite3 oracle open failed: {}",
                resp["err"].as_str().unwrap_or("unknown")
            );
        }
        Ok(())
    }

    /// Closes the currently open `SQLite` database connection (rolling back uncommitted work).
    pub fn close(&mut self) -> Result<()> {
        let _ = self.rpc(&json!({"op": "close"}))?;
        Ok(())
    }

    /// Executes a SQL statement with positional parameters against `SQLite`.
    pub fn exec(&mut self, sql: &str, params: &[SqlParam]) -> Result<ExecResult> {
        let encoded: Vec<JsonValue> = params.iter().map(SqlParam::to_oracle_json).collect();
        let resp = self.rpc(&json!({
            "op": "exec",
            "sql": sql,
            "params": encoded,
        }))?;
        if !resp["ok"].as_bool().unwrap_or(false) {
            return Ok(ExecResult::Err(
                resp["err"].as_str().unwrap_or("sqlite error").to_owned(),
            ));
        }
        if !resp["has_rows"].as_bool().unwrap_or(false) {
            return Ok(ExecResult::OkNoRows);
        }
        let columns = usize::try_from(resp["columns"].as_u64().unwrap_or(0)).unwrap_or(0);
        let rows = resp["rows"]
            .as_array()
            .map(|arr| {
                arr.iter()
                    .map(|row| {
                        row.as_array()
                            .map(|cells| cells.iter().map(NormVal::from_oracle_json).collect())
                            .unwrap_or_default()
                    })
                    .collect()
            })
            .unwrap_or_default();
        Ok(ExecResult::Rows { columns, rows })
    }

    /// Runs `EXPLAIN QUERY PLAN` against `SQLite` and returns the `detail` lines.
    pub fn explain_query_plan(
        &mut self,
        sql: &str,
        params: &[SqlParam],
    ) -> Result<Result<Vec<String>, String>> {
        let encoded: Vec<JsonValue> = params.iter().map(SqlParam::to_oracle_json).collect();
        let resp = self.rpc(&json!({
            "op": "explain",
            "sql": sql,
            "params": encoded,
        }))?;
        if !resp["ok"].as_bool().unwrap_or(false) {
            return Ok(Err(resp["err"]
                .as_str()
                .unwrap_or("explain error")
                .to_owned()));
        }
        let details = resp["details"]
            .as_array()
            .map(|arr| {
                arr.iter()
                    .filter_map(JsonValue::as_str)
                    .map(ToOwned::to_owned)
                    .collect()
            })
            .unwrap_or_default();
        Ok(Ok(details))
    }

    /// Returns whether `SQLite` currently has an active transaction open.
    pub fn in_transaction(&mut self) -> Result<bool> {
        let resp = self.rpc(&json!({"op": "in_tx"}))?;
        Ok(resp["in_tx"].as_bool().unwrap_or(false))
    }
}

impl Drop for SqliteOracle {
    fn drop(&mut self) {
        let _ = self.rpc(&json!({"op": "close"}));
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}
