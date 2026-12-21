//! Shared SEARCH request and response types. IDs never travel through
//! floating-point JSON numbers, even when a client uses JavaScript.
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(untagged)]
pub enum Scalar {
    Bool(bool),
    Integer(i64),
    Text(String),
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Mode {
    #[default]
    Exact,
    Approximate,
    Auto,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct Input {
    pub id: String,
    pub vector: Vec<f32>,
    pub text: String,
    pub profile: Option<Scalar>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct Search {
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub estimate_only: bool,
    pub column: String,
    pub inputs: Vec<Input>,
    pub filter: BTreeMap<String, Scalar>,
    pub valid_at: Option<i64>,
    pub valid_from: Option<String>,
    pub valid_to: Option<String>,
    pub group_by: Option<String>,
    /// Optional target family size including ranked hits and corrections.
    #[serde(skip_serializing_if = "is_zero")]
    pub family_limit: usize,
    pub version: Option<String>,
    pub profile_column: Option<String>,
    pub limit: usize,
    pub max_distance: Option<f64>,
    pub mode: Mode,
    pub effort: usize,
    pub degree: usize,
    pub build_effort: usize,
    pub allow_approximate: bool,
    pub background: bool,
    pub timeout_ms: Option<u32>,
    pub lexical: Option<Lexical>,
    pub cost: Option<Cost>,
    pub fields: Vec<String>,
    pub max_per_group: Option<usize>,
    pub packed_f32_le: Option<String>,
    pub dependencies: Vec<Dependency>,
}

#[allow(clippy::trivially_copy_pass_by_ref)]
fn is_zero(v: &usize) -> bool {
    *v == 0
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct Lexical {
    pub column: String,
    pub phrase: bool,
    pub keep_punctuation: bool,
    pub depth: usize,
    #[serde(skip_serializing_if = "is_zero")]
    pub max_depth: usize,
    pub rrf_k: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Cost {
    pub column: String,
    pub profile: String,
    pub budget: u64,
    pub required: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Hit {
    pub group: Scalar,
    pub id: Scalar,
    pub version: Option<Scalar>,
    pub distance: Option<f64>,
    pub vector_rank: Option<usize>,
    pub text_rank: Option<usize>,
    pub score: Option<f64>,
    pub fields: BTreeMap<String, Scalar>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Matches {
    pub input_id: String,
    pub hits: Vec<Hit>,
    #[serde(default)]
    pub corrections: Vec<Hit>,
    #[serde(default)]
    pub context: Vec<Hit>,
    pub used_cost: u64,
    pub omitted: usize,
    pub incomplete: bool,
    #[serde(default)]
    pub vector_truncated: bool,
    #[serde(default)]
    pub text_truncated: bool,
    #[serde(default)]
    pub depth_used: usize,
}

#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize)]
pub struct SearchTimings {
    pub selection_us: u64,
    pub dependencies_us: u64,
    pub scoring_us: u64,
    pub collection_us: u64,
    pub lexical_us: u64,
    pub fetch_us: u64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct SearchEstimate {
    pub eligible_text_bytes: Option<usize>,
    pub cold_work_lower_bound: Option<usize>,
    pub lexical_work_lower_bound: Option<usize>,
    pub lexical_preparation: String,
    pub cache_admission: String,
    pub scope_cache_limit_bytes: usize,
    pub single_input_exceeds_work_limit: bool,
    pub rows: usize,
    pub work_per_input: usize,
    pub fixed_work: usize,
    pub memory_per_input: usize,
    pub work_limit: Option<usize>,
    pub memory_limit: Option<usize>,
    pub suggested_inputs: usize,
    pub exact_scope: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[allow(clippy::struct_excessive_bools)]
pub struct SearchResult {
    #[serde(default)]
    pub packed_supported: bool,
    #[serde(default)]
    pub timings: SearchTimings,
    #[serde(default)]
    pub estimate: Option<SearchEstimate>,
    #[serde(default)]
    pub scope_cached: bool,
    #[serde(default)]
    pub scope_cache_limit_bytes: usize,
    #[serde(default)]
    pub scope_admitted: bool,
    #[serde(default)]
    pub scope_miss_reason: Option<String>,
    #[serde(default)]
    pub postings_bytes: usize,
    #[serde(default)]
    pub text_rows_reused: usize,
    #[serde(default)]
    pub text_rows_indexed: usize,
    #[serde(default)]
    pub text_rows_fetched: usize,
    #[serde(default)]
    pub family_rows_fetched: usize,
    #[serde(default)]
    pub family_plan: Option<String>,
    #[serde(default)]
    pub fallback_reason: Option<String>,
    #[serde(default)]
    pub scope_bytes: usize,
    #[serde(default)]
    pub dependency_checks: usize,
    #[serde(default)]
    pub dependency_reused: usize,
    #[serde(default)]
    pub dependency_rejections: usize,
    #[serde(default)]
    pub eligibility_deferred: bool,
    pub boundary: String,
    pub plan: String,
    pub generation: Option<u64>,
    pub eligible_keys: usize,
    pub vectors_visited: usize,
    pub vectors_scored: usize,
    pub rows_fetched: usize,
    pub work_charged: Option<usize>,
    pub whole_index_passes: usize,
    pub index_bytes: usize,
    pub graph_bytes: usize,
    pub building_rows: Option<usize>,
    pub indexed_vectors: usize,
    pub build_comparisons: usize,
    pub engine_us: u64,
    pub results: Vec<Matches>,
}

/// Resolve a dependency against the primary key and version in a source table.
/// A missing, expired, withdrawn or replaced source invalidates the dependent.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Dependency {
    pub table: String,
    pub source_id: String,
    pub source_version: String,
    pub version: String,
    #[serde(default)]
    pub filter: BTreeMap<String, Scalar>,
}
