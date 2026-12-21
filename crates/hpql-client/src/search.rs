//! Typed retrieval over ordinary HPQL/1 requests. Servers advertise packed
//! input support in the first JSON response on a connection.
use base64::{Engine as _, engine::general_purpose::STANDARD};
pub use hpql_core::search::{
    Cost, Dependency, Hit, Input, Lexical, Matches, Mode, Scalar, Search, SearchEstimate,
    SearchResult, SearchTimings,
};
use hpql_core::{HpqlError, Value};
use hpql_wire::QueryResponse;
use std::collections::HashMap;

use crate::Client;

impl Client {
    /// Plan a page using just the first input. The response includes the
    /// read boundary and an estimate, with no scored vectors or hits.
    pub async fn estimate_search(
        &mut self,
        table: &str,
        request: &Search,
    ) -> Result<SearchResult, HpqlError> {
        let mut probe = request.clone();
        probe.inputs.truncate(1);
        probe.estimate_only = true;
        self.search(table, &probe).await
    }

    /// Rank distinct groups for every input on one read boundary.
    pub async fn search(
        &mut self,
        table: &str,
        request: &Search,
    ) -> Result<SearchResult, HpqlError> {
        if table.is_empty()
            || table.len() > 128
            || !table
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || c == b'_')
        {
            return Err(HpqlError::InvalidIdentifier(table.into()));
        }
        let dim = request.inputs.first().map_or(0, |i| i.vector.len());
        if !(1..=128).contains(&request.inputs.len())
            || request
                .inputs
                .iter()
                .any(|i| i.vector.len() != dim || !i.vector.iter().all(|v| v.is_finite()))
            || request.max_distance.is_some_and(|v| !v.is_finite())
        {
            return Err(HpqlError::Wire(
                "invalid search batch shape or value".into(),
            ));
        }
        let mut packed;
        let payload = if self.packed_search && dim > 0 {
            packed = request.clone();
            let mut bytes = Vec::new();
            for input in &mut packed.inputs {
                for value in input.vector.drain(..) {
                    bytes.extend_from_slice(&value.to_le_bytes());
                }
            }
            packed.packed_f32_le = Some(STANDARD.encode(bytes));
            &packed
        } else {
            request
        };
        let json = serde_json::to_string(payload).map_err(|e| HpqlError::Wire(e.to_string()))?;
        let params = HashMap::from([("request".into(), Value::Json(json))]);
        let result = self
            .query(&format!("SEARCH `{table}` $request;"), params)
            .await?;
        if let QueryResponse::Rows { rows, .. } = result
            && let Some(Value::Json(body)) = rows.first().and_then(|row| row.values.first())
        {
            let response: SearchResult =
                serde_json::from_str(body).map_err(|e| HpqlError::Wire(e.to_string()))?;
            self.packed_search = response.packed_supported;
            return Ok(response);
        }
        Err(HpqlError::Wire("invalid search response".into()))
    }
}
