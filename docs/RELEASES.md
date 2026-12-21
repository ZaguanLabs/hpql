# Linux release checks

Build in a disposable, unprivileged workspace with no production credentials, mounts, sockets or network access to production. The scripts use private temporary directories, temporary keys, fresh logins and Unix sockets. They never install a package, start a system service, publish an artifact or deploy to a host.

## Build and test

```bash
# One release build, tests and verification. Discard the test package.
python3 -B scripts/release.py

# Run the checks and build twice. Keep the result only if the manifests match.
python3 -B scripts/release.py --output target/hpql-release
```

Choose a new output directory each time. The build host needs Python 3.11+, the toolchain in `rust-toolchain.toml` with rustfmt and Clippy, a C compiler and linker, binutils, Git, Bash, systemd-analyze, the MariaDB command-line client, Go 1.22+, Bun and PHP CLI 8.2+. No database service is required. Allow executable temporary storage. The checks refresh the RustSec advisories and Cargo registry before running frozen builds. Install the audit tools on the builder ahead of time.

```bash
cargo install --locked --version 0.22.2 cargo-audit
cargo install --locked --version 0.22.0 cargo-deny
```

The check runs script syntax and package rejection tests, formatting, dependency checks, Clippy with warnings denied, and workspace tests. It checks all three release binaries for imported glibc symbol versions above 2.34 and validates both primary systemd units with paths pointing to the temporary binaries. Exercise on the actual target OS in staging as well. A symbol check cannot verify every system library or runtime configuration.

The release test starts the daemon, checks admin and scoped health responses, exercises MariaDB access, rollback, column defaults, metadata, counter upserts and aggregate assignments through the bridge, runs the Go, TypeScript, Python and PHP SDK tests, and checks committed data after encrypted backup and restore. The smoke test also restarts a disposable daemon with a deliberately unreachable free-space threshold. It verifies refused writes, read access and readiness metrics without filling the disk. The TypeScript suite seeds fixtures for Python and PHP. The bridge currently requires explicit column names in `INSERT` statements. Run the separate [Gitea compatibility and recovery test](GITEA_TESTS.md) with the intended application version and rehearse the upgrade in staging.

For analytics workloads, follow the [Matomo compatibility checks](MATOMO.md) on an isolated copy before switching application traffic.

## Retrieval release checks

Use the built binaries with disposable synthetic data. The [ten-year workload](RETRIEVAL_BENCHMARKS.md) needs Bun and the bundled SDK. It tests default-limit errors and pagination, restarts with a test-only work allowance, and records scoped, grouped, verified, hybrid and 32-input searches alongside bare `NEAR`. Record the daemon digest with the JSON. Compare cold engine counters and warm latency separately. The prose variant includes 65,700 passages of 619 bytes. Both runs check the 256-to-257 byte transition on an excluded row, background matching, required reversals and exact membership of a 15-row evidence packet.

```bash
sha256sum target/release/hpqld
python3 -B scripts/bench-retrieval.py --life --requests 40
python3 -B scripts/bench-retrieval.py --life --prose --requests 20
python3 -B scripts/bench-retrieval.py --life --archive uniform --requests 20
python3 -B scripts/bench-retrieval.py --life --archive common --requests 20
python3 -B scripts/life-replay.py --days 3650
```

Both archive runs compare the complete evidence packet before and after inserting an unrelated parent. The repeat must perform zero parent checks and fetch zero text bodies for indexing. Withdrawing one referenced parent must recheck its three passages and reuse the other 109,497 checks. The Rust retrieval tests also compare revision, owner and visibility changes with a cold search while another session holds the original snapshot.

## Reproducing the bundle

Release builds use fresh Cargo targets, remapped build paths, a fixed source date, `CFLAGS=-std=gnu11` and the checked-in lockfile. Compare results with the same Linux architecture, Rust distribution, native compiler, linker and build environment. The build records compiler identity, package version, architecture, glibc requirements and a source fingerprint in `build-info.json`. The fingerprint includes local edits. Use a clean, reviewed revision for distribution and record the revision alongside the printed digest.

The directory contains the three binaries, license, lockfile, release metadata, service templates, example environment, Gitea account and sync helpers, and `SHA256SUMS`. It excludes live keys, configuration, databases and migration inputs. The comparison covers file names and bytes. Filesystem timestamps, owner and transport archive metadata can differ.

## Verification before installation

Keep the printed **SHA-256 of SHA256SUMS** in a separately trusted release record. A checksum supplied with a download cannot establish its origin. Use the verifier from a trusted checkout of the matching revision. Transfer the entire release directory as regular files, preserving the names. The verifier rejects changed, extra, missing or linked files, unsupported hosts and incompatible glibc versions.

```bash
# Supply the path and trusted digest from the approved release.
python3 -I -B deploy/verify_release.py "$RELEASE_DIR" "$RELEASE_SHA256"
# For installation, copy to a new directory under a trusted, root-owned parent.
sudo python3 -I -B deploy/verify_release.py "$RELEASE_DIR" "$RELEASE_SHA256" \
  --stage /var/lib/hpql-release-candidate
```

Staging verifies the copied bytes and refuses to overwrite an existing destination. No service is stopped. Keep staging separate from the HPQL data directory. Before replacing binaries on an existing system, follow the [backup and coordinated upgrade procedure](DEPLOYMENT.md#existing-gitea-installations). Verify the new daemon with `hpql health --metrics`, then check the bridge using a scoped login and exercise Gitea before resuming writes. Keep the previous matching release and tested backup available throughout the rollback window.

The fresh-install Gitea migration helper now takes the release directory and trusted digest as its two arguments. Run it from a trusted checkout only for a new installation. It verifies a private copy before reading Gitea credentials, sourcing the helper or installing binaries. Never run this migration to upgrade an existing HPQL server.

## Gitea Actions

[The workflow](../.gitea/workflows/ci.yaml) runs the full two-build check on pushes, pull requests and a weekly schedule. Enable Actions on the repository and map `hpql-linux-x64` to an isolated, disposable Linux x86-64 runner with the builder tools above and Node.js 24 for the pinned checkout action. The runner needs read access to this repository, the action, the Cargo registry and the RustSec advisory database. Keep secrets and deployment access off this runner. The workflow retains no deployment credentials and makes no production changes.

For dependency updates, use a targeted `cargo update -p NAME`, inspect the lockfile diff and run the complete checks. Keep internal dependency version requirements aligned with the workspace package version. Security warnings fail the audit. Multiple allowed transitive versions still generate review warnings under `deny.toml`.
