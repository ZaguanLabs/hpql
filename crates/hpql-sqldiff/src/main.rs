#![forbid(unsafe_code)]

//! CLI entry point for `hpql-sqldiff`: run randomized differential fuzzing campaigns,
//! replay saved JSON reproducers, minimize failures, or inspect generated workloads.

use std::path::{Path, PathBuf};
use std::process::ExitCode;

use anyhow::{Context, Result};
use clap::{Args, Parser, Subcommand};
use hpql_sqldiff::generator::{GeneratorConfig, generate_workload};
use hpql_sqldiff::minimizer::{MinimizeOptions, minimize_workload};
use hpql_sqldiff::model::Workload;
use hpql_sqldiff::oracle::SqliteOracle;
use hpql_sqldiff::runner::{RunOptions, run_workload};
use hpql_sqldiff::{CampaignConfig, run_campaign};

#[derive(Debug, Parser)]
#[command(
    name = "hpql-sqldiff",
    about = "Randomized SQL/DML/DDL generator, query mutator, and minimizer comparing SQLite and HPQL"
)]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Debug, Args)]
#[allow(clippy::struct_excessive_bools)]
struct FuzzArgs {
    /// First PRNG seed.
    #[arg(long, default_value_t = 1)]
    start_seed: u64,
    /// Number of seeds to execute.
    #[arg(long, default_value_t = 25)]
    seeds: u64,
    /// Randomized steps per workload (after initial DDL + seed rows).
    #[arg(long, default_value_t = 70)]
    steps: usize,
    /// Mutated queries generated per mutation step.
    #[arg(long, default_value_t = 2)]
    mutants: usize,
    /// Disable `EXPLAIN QUERY PLAN` plan-cliff checks.
    #[arg(long)]
    no_plan_cliffs: bool,
    /// Disable `PreparedSql` parity checks.
    #[arg(long)]
    no_prepared: bool,
    /// Disable `FTS5` virtual table generation.
    #[arg(long)]
    no_fts5: bool,
    /// Avoid known `SQLite`-translator syntax gaps (`IN ()`, `NULLS FIRST/LAST`, nested `->>`)
    /// so campaigns explore deeper row-set, ordering, compaction, reopen, and plan-cliff bugs.
    #[arg(long)]
    avoid_known_gaps: bool,
    /// Disable automatic delta-debugging minimization on failures.
    #[arg(long)]
    no_minimize: bool,
    /// Maximum candidate evaluations per minimization.
    #[arg(long, default_value_t = 300)]
    max_min_evals: usize,
    /// Stop campaign after the first failure.
    #[arg(long)]
    stop_on_first: bool,
    /// Optional directory to save minimized JSON + SQL reproducers.
    #[arg(long)]
    save_dir: Option<PathBuf>,
    /// Optional path to write the full JSON campaign report.
    #[arg(long)]
    json_report: Option<PathBuf>,
    /// Print per-seed progress to stderr.
    #[arg(long, short)]
    verbose: bool,
}

#[derive(Debug, Subcommand)]
enum Cmd {
    /// Run a randomized differential fuzzing campaign across N seeds.
    Fuzz(FuzzArgs),
    /// Replay a saved JSON workload file against `SQLite` and HPQL.
    Replay {
        /// Path to the JSON workload file.
        path: PathBuf,
        /// Minimize the workload if it reproduces a mismatch.
        #[arg(long)]
        minimize: bool,
        /// Write minimized JSON reproducer to this path.
        #[arg(long)]
        save_min: Option<PathBuf>,
        /// Maximum minimizer evaluations.
        #[arg(long, default_value_t = 300)]
        max_min_evals: usize,
        /// Disable plan-cliff checks during replay.
        #[arg(long)]
        no_plan_cliffs: bool,
    },
    /// Print the generated SQL + lifecycle transcript for a single seed.
    Dump {
        #[arg(long, default_value_t = 1)]
        seed: u64,
        #[arg(long, default_value_t = 50)]
        steps: usize,
        /// Avoid known `SQLite`-translator syntax gaps.
        #[arg(long)]
        avoid_known_gaps: bool,
    },
}

fn main() -> ExitCode {
    match run() {
        Ok(code) => code,
        Err(err) => {
            eprintln!("error: {err:#}");
            ExitCode::FAILURE
        }
    }
}

fn run() -> Result<ExitCode> {
    let cli = Cli::parse();
    match cli.cmd {
        Cmd::Fuzz(args) => run_fuzz(args),
        Cmd::Replay {
            path,
            minimize,
            save_min,
            max_min_evals,
            no_plan_cliffs,
        } => run_replay(&path, minimize, save_min, max_min_evals, no_plan_cliffs),
        Cmd::Dump {
            seed,
            steps,
            avoid_known_gaps,
        } => {
            let w = generate_workload(
                seed,
                &GeneratorConfig {
                    steps,
                    avoid_known_syntax_gaps: avoid_known_gaps,
                    ..GeneratorConfig::default()
                },
            );
            print!("{}", w.to_transcript());
            Ok(ExitCode::SUCCESS)
        }
    }
}

fn run_fuzz(args: FuzzArgs) -> Result<ExitCode> {
    let gen_cfg = GeneratorConfig {
        steps: args.steps,
        mutants_per_query: args.mutants,
        enable_fts5: !args.no_fts5,
        check_plans: !args.no_plan_cliffs,
        check_prepared: !args.no_prepared,
        avoid_known_syntax_gaps: args.avoid_known_gaps,
        ..GeneratorConfig::default()
    };
    let run_opts = RunOptions {
        check_plan_cliffs: !args.no_plan_cliffs,
        check_prepared_parity: !args.no_prepared,
        check_lifecycle_plan_stability: !args.no_plan_cliffs,
    };
    let cfg = CampaignConfig {
        start_seed: args.start_seed,
        seeds: args.seeds,
        generator: gen_cfg,
        run: run_opts,
        minimize: !args.no_minimize,
        minimize_opts: MinimizeOptions {
            max_evals: args.max_min_evals,
            preserve_signature: true,
            pin_trigger_step: true,
            run_options: run_opts,
        },
        stop_on_first: args.stop_on_first,
        save_dir: args.save_dir,
        verbose: args.verbose,
    };
    let report = run_campaign(&cfg)?;
    if let Some(json_path) = args.json_report {
        std::fs::write(&json_path, serde_json::to_string_pretty(&report)?)?;
    }
    println!(
        "hpql-sqldiff finished: sqlite={} seeds={} steps={} plans_checked={} failures={}",
        report.sqlite_version,
        report.seeds_run,
        report.total_steps_executed,
        report.total_plans_checked,
        report.failures.len()
    );
    for (i, fail) in report.failures.iter().enumerate() {
        println!("\n=== Failure #{} (seed={}) ===", i + 1, fail.seed);
        if let Some(min) = &fail.minimized {
            println!(
                "Minimized: {} -> {} steps ({} -> {} SQL bytes, {} evals)",
                min.original_steps,
                min.minimized_steps,
                min.original_sql_bytes,
                min.minimized_sql_bytes,
                min.evaluations
            );
            print!("{}", min.mismatch);
            println!("{}", min.workload.to_transcript());
        } else {
            print!("{}", fail.initial_mismatch);
            println!("{}", fail.workload.to_transcript());
        }
    }
    if report.failures.is_empty() {
        Ok(ExitCode::SUCCESS)
    } else {
        Ok(ExitCode::from(2))
    }
}

fn run_replay(
    path: &Path,
    minimize: bool,
    save_min: Option<PathBuf>,
    max_min_evals: usize,
    no_plan_cliffs: bool,
) -> Result<ExitCode> {
    let raw = std::fs::read_to_string(path)
        .with_context(|| format!("failed reading {}", path.display()))?;
    let workload: Workload = serde_json::from_str(&raw)
        .with_context(|| format!("failed parsing workload JSON {}", path.display()))?;
    let mut oracle = SqliteOracle::spawn()?;
    let run_opts = RunOptions {
        check_plan_cliffs: !no_plan_cliffs,
        ..RunOptions::default()
    };
    let report = run_workload(&mut oracle, &workload, run_opts)?;
    if let Some(m) = report.mismatch {
        println!("Reproduced mismatch:\n{m}");
        if minimize {
            let min = minimize_workload(
                &mut oracle,
                &workload,
                &m,
                MinimizeOptions {
                    max_evals: max_min_evals,
                    preserve_signature: true,
                    pin_trigger_step: true,
                    run_options: run_opts,
                },
            )?;
            println!(
                "Minimized: {} -> {} steps ({} -> {} SQL bytes, {} evals)\n{}",
                min.original_steps,
                min.minimized_steps,
                min.original_sql_bytes,
                min.minimized_sql_bytes,
                min.evaluations,
                min.workload.to_transcript()
            );
            if let Some(out) = save_min {
                std::fs::write(&out, serde_json::to_string_pretty(&min.workload)?)?;
                println!("Saved minimized workload to {}", out.display());
            }
        }
        Ok(ExitCode::from(2))
    } else {
        println!(
            "No mismatch reproduced ({} steps, {} plans checked).",
            report.steps_executed, report.plans_checked
        );
        Ok(ExitCode::SUCCESS)
    }
}
