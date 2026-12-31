#![forbid(unsafe_code)]

//! `hpql-sqldiff`: randomized SQL/DML/DDL generator, query mutator, dual `SQLite`/HPQL
//! differential runner (with random `PRAGMA`, compaction, and reopen points), and
//! hierarchical delta-debugging minimizer for row-set, ordering, error, and plan-cliff mismatches.

pub mod generator;
pub mod minimizer;
pub mod model;
pub mod mutator;
pub mod oracle;
pub mod plan;
pub mod prng;
pub mod runner;

use std::collections::HashSet;
use std::path::PathBuf;

use anyhow::Result;
use serde::{Deserialize, Serialize};

use crate::generator::{GeneratorConfig, generate_workload};
use crate::minimizer::{MinimizeOptions, MinimizedReport, minimize_workload};
use crate::model::{Mismatch, Workload};
use crate::oracle::SqliteOracle;
use crate::runner::{RunOptions, run_workload};

/// Configuration for a multi-seed differential fuzzing campaign.
#[derive(Debug, Clone)]
pub struct CampaignConfig {
    pub start_seed: u64,
    pub seeds: u64,
    pub generator: GeneratorConfig,
    pub run: RunOptions,
    pub minimize: bool,
    pub minimize_opts: MinimizeOptions,
    pub stop_on_first: bool,
    pub save_dir: Option<PathBuf>,
    pub verbose: bool,
}

impl Default for CampaignConfig {
    fn default() -> Self {
        Self {
            start_seed: 1,
            seeds: 20,
            generator: GeneratorConfig::default(),
            run: RunOptions::default(),
            minimize: true,
            minimize_opts: MinimizeOptions::default(),
            stop_on_first: false,
            save_dir: None,
            verbose: false,
        }
    }
}

/// A single discovered (and optionally minimized) failure case from a fuzzing campaign.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FailureCase {
    pub seed: u64,
    pub initial_mismatch: Mismatch,
    pub minimized: Option<MinimizedReport>,
    pub workload: Workload,
}

/// Aggregate summary of a differential fuzzing campaign.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CampaignReport {
    pub sqlite_version: String,
    pub seeds_run: u64,
    pub total_steps_executed: usize,
    pub total_plans_checked: usize,
    pub failures: Vec<FailureCase>,
}

/// Executes a multi-seed randomized differential fuzzing campaign against `SQLite` and HPQL.
pub fn run_campaign(cfg: &CampaignConfig) -> Result<CampaignReport> {
    let mut oracle = SqliteOracle::spawn()?;
    let sqlite_version = oracle.sqlite_version()?;

    if let Some(dir) = &cfg.save_dir {
        std::fs::create_dir_all(dir)?;
    }

    let mut total_steps_executed = 0usize;
    let mut total_plans_checked = 0usize;
    let mut failures = Vec::new();
    let mut seen_signatures: HashSet<String> = HashSet::new();
    let mut seeds_run = 0u64;

    for offset in 0..cfg.seeds {
        let seed = cfg.start_seed.wrapping_add(offset);
        seeds_run += 1;
        let workload = generate_workload(seed, &cfg.generator);
        let run_rep = run_workload(&mut oracle, &workload, cfg.run)?;
        total_steps_executed += run_rep.steps_executed;
        total_plans_checked += run_rep.plans_checked;

        if cfg.verbose {
            match &run_rep.mismatch {
                Some(m) => eprintln!(
                    "[seed={seed}] MISMATCH {:?} ({}) at step {}/{}",
                    m.kind,
                    m.signature,
                    m.step_index,
                    workload.steps.len()
                ),
                None => eprintln!(
                    "[seed={seed}] OK ({} steps, {} plans)",
                    run_rep.steps_executed, run_rep.plans_checked
                ),
            }
        }

        if let Some(mismatch) = run_rep.mismatch {
            let minimized = if cfg.minimize {
                let mut mopts = cfg.minimize_opts;
                mopts.run_options = cfg.run;
                Some(minimize_workload(&mut oracle, &workload, &mismatch, mopts)?)
            } else {
                None
            };

            let final_workload = minimized
                .as_ref()
                .map_or_else(|| workload.clone(), |m| m.workload.clone());
            let final_mismatch = minimized
                .as_ref()
                .map_or_else(|| mismatch.clone(), |m| m.mismatch.clone());

            let dedup_key = format!(
                "{:?}:{}:{}",
                final_mismatch.kind, final_mismatch.signature, final_mismatch.sql
            );
            let is_new = seen_signatures.insert(dedup_key);

            if let Some(dir) = &cfg.save_dir
                && is_new
            {
                let stem =
                    format!("repro_seed_{seed}_{:?}", final_mismatch.kind).to_ascii_lowercase();
                let json_path = dir.join(format!("{stem}.json"));
                let sql_path = dir.join(format!("{stem}.sql"));
                let payload = serde_json::to_string_pretty(&final_workload)?;
                std::fs::write(&json_path, payload)?;
                let mut transcript = final_workload.to_transcript();
                transcript.push_str("\n-- MISMATCH:\n");
                for line in final_mismatch.to_string().lines() {
                    transcript.push_str("-- ");
                    transcript.push_str(line);
                    transcript.push('\n');
                }
                std::fs::write(&sql_path, transcript)?;
            }

            failures.push(FailureCase {
                seed,
                initial_mismatch: mismatch,
                minimized,
                workload: final_workload,
            });

            if cfg.stop_on_first {
                break;
            }
        }
    }

    Ok(CampaignReport {
        sqlite_version,
        seeds_run,
        total_steps_executed,
        total_plans_checked,
        failures,
    })
}
