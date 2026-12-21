# Gitea compatibility and crash recovery

Use a trusted local Gitea executable and matching HPQL binaries. Run as an unprivileged user on Linux with Git and Python 3.11 or newer. The test uses Linux process statistics during timed runs. The script does not download Gitea. Verify the executable independently before use. For the local runs below we checked the Linux amd64 executable against the SHA-256 file in the [Gitea 1.27.3 release directory](https://dl.gitea.com/gitea/1.27.3/).

```bash
python3 -B scripts/check-gitea.py --gitea /path/to/gitea --bin-dir target/hpql-release
python3 -B scripts/check-gitea.py --gitea /path/to/gitea --bin-dir target/hpql-release \
    --workers 5 --seconds 300
```

Set `--bin-dir` to a verified [release directory](RELEASES.md). Use the same binary versions planned for deployment. Leave `--seconds` at zero for the shorter functional and recovery run. Run in a disposable workspace with ample free storage on the filesystem containing `target`. The test writes real database and repository files. A longer run can accumulate substantial edit history.

## What the script verifies

1. Start an encrypted HPQL database with a fresh key, a dedicated database and a scoped application account. Use private Unix sockets for HPQL, the bridge and HTTP. Set a temporary Gitea home, work path and configuration. Disable SSH, Actions, registration and scheduled jobs.
2. Run Gitea migrations, create a test user, generate a scoped API token and boot the web server. Create a private repository and issue, add a comment and close the issue.
3. Create at least 20 additional issues concurrently in that repository. Check the exact issue number range, every title and body, the repository counter, the closed issue and its comment history.
4. During timed traffic, each worker edits a different issue and checks the next nine reads against its last write. A native reader pins a snapshot for up to the first minute and checks its original issue body while HTTP clients change it. After rollback, the native reader checks the latest committed body. The script reports request counts and samples resident memory roughly once a second.
5. After the API workload, leave one private transaction open per worker with a staged insert. Send `SIGKILL` only to the child HPQL daemon, stop the test application and bridge, then restart all three against the same files. Verify the committed probe row, absence of every uncommitted row, all expected Gitea data, and allocation of the next issue number.

The test also creates a second repository with 50 commits and two CI statuses per commit. Gitea requests the latest statuses with a long list of predicates joined by `OR`. The branch history page must return HTTP 200 and show the latest commit both before and after recovery. This check reproduced HTTP 500 with Gitea 28.5.0 and HPQL v0.4.0 and passed with HPQL v0.5.0.

The test fails on an unexpected response or value. It never retries a failed application write. It removes its temporary files on normal exit and handled failures. It does not read the deployed Gitea configuration or connect to a running database. Separate Rust [recovery tests](WRITE_PERFORMANCE.md#recovery-checks) interrupt active group commits and check acknowledged rows, indexes and counters.

## Bridge behavior and limits

- Use an explicit column list for `INSERT`. The bridge translates `ON DUPLICATE KEY UPDATE max_index = max_index + 1` into one HPQL upsert. Assignments operate on the existing row. Expressions using MySQL's `VALUES(column)` and `INSERT IGNORE` are unsupported.
- HPQL checks primary and unique keys for conflicts. A named conflict target currently does not restrict those checks. Each affected row contributes one to the count, including an updated duplicate. Avoid depending on MySQL-specific affected counts or insert ID semantics for duplicates.
- The [transaction rules](TRANSACTIONS.md) describe first-statement locking, conflict handling and scalar assignments. A later conflict can still require an application retry.
- The bridge handles [literal column defaults](GRAMMAR.md#column-defaults) on table creation and column addition. It forwards `ALTER TABLE ... ALTER COLUMN ... SET DEFAULT` and `DROP DEFAULT`. It still ignores MySQL `MODIFY` and `CHANGE` operations. Review generated migrations and confirm the resulting schema in staging. Existing tables do not regain defaults discarded by previous versions.
- A clean migration and issue workflow cover only part of Gitea. Existing schemas and data, upgrades, Git transfers, pull requests, Actions, external integrations and standby synchronization need separate staging tests. Follow the [existing installation procedure](DEPLOYMENT.md#existing-gitea-installations) and rehearse a restore before a live change.

## Checking schema defaults

For an existing installation, see the [Gitea 28.4.0 rehearsal](GITEA_UPGRADE.md). It covers existing repositories, attachments, synthetic Git LFS transfers, storage accounting and rollback. A restore using a clean reference schema eliminated all 214 column warnings on the copied database. An ordinary upgrade leaves existing column definitions unchanged.

With Gitea 1.27.3 the fresh migration now records `action_run_job.continue_on_error` as `FALSE`. The original warning for that column disappeared. The test checks the declared defaults of that field and `label.archived_unix` when present, then checks them again after restart. Actions were disabled during these runs.

Two startup warnings about defaults remained. Gitea created `system_setting.version` as nullable `INT` without a default and later expected `1`. Its migration explicitly specified `DEFAULT NULL` for `label.archived_unix`. HPQL retains the declaration, but Gitea reports an empty default when comparing it to `NULL`. The bridge also approximates some MySQL types, including text lengths and small integers. Review the intended schema for the installed Gitea version before changing any existing defaults.

Use the native CLI on an isolated copy to check the stored declarations.

```hpql
SHOW COLUMNS FROM action_run_job;
SHOW COLUMNS FROM system_setting;
SHOW COLUMNS FROM label;
```

If the deployed schema calls for a constant default, `ALTER TABLE action_run_job ALTER COLUMN continue_on_error SET DEFAULT FALSE;` is an example of a metadata-only change. Existing rows retain their values. Recheck the schema after restart. The compatibility run does not patch the application database to hide warnings.

## Local measurements

A five-worker development run of Gitea 1.27.3 on local ext4 completed 26,647 API requests including 2,668 body edits in 300.2 seconds. Every checked read and the post-crash verification passed. This run preceded the additional native snapshot check and used optimized builds with LTO disabled. Compilation and shorter test runs overlapped part of the interval. Use these results as a correctness check under load. They do not predict production throughput.

| Process | Initial RSS, MiB | Sampled peak, MiB | Final RSS, MiB |
| --- | ---: | ---: | ---: |
| hpqld | 67.0 | 67.0 | 42.9 |
| MySQL bridge | 8.5 | 10.8 | 9.2 |
| Gitea | 204.6 | 238.5 | 233.6 |

RSS includes shared resident pages. The samples can miss short spikes. A short run with one repository and a small set of issues cannot rule out memory growth over days or with a larger working set.

### Verified release build

The next run used five workers, a 120-second window and a native snapshot held during the first minute. The client verified 21,439 API requests including 2,147 edits. The snapshot retained the original value. The final native read and Gitea API agreed on the latest edit. All recovery checks passed. Another run created 20 issues with 12 workers and passed the same functional and restart checks.

| Process | Initial RSS, MiB | Sampled peak, MiB | Final RSS, MiB |
| --- | ---: | ---: | ---: |
| hpqld | 44.0 | 192.2 | 34.7 |
| MySQL bridge | 9.0 | 10.1 | 9.5 |
| Gitea | 202.1 | 237.8 | 231.3 |

The verified release manifest digest was `1bd63452a388c52b9cca8b1094d4e5ec527248fac9c38d510c92ba95369fe764`. The two clean builds and the binaries used by the API test matched. The duration, build settings and external machine load differed across runs, so the request rates cannot establish a speedup.

### Snapshot storage cost

A 95-second repeat with the same release sampled the daemon RSS and encrypted file length each second. We also sampled the file's allocated disk blocks on ext4 with `stat` during the run. The two samplers ran independently. The snapshot opened before the workload and was released at 60.1 seconds. Five workers continued editing and reading throughout, completing 22,152 requests including 2,217 edits. The functional and recovery checks passed.

| Elapsed seconds | Reader | Daemon RSS, MiB | File length, MiB | Disk blocks, MiB |
| ---: | --- | ---: | ---: | ---: |
| 1 | Open | 58.6 | 4.6 | — |
| 23 | Open | 104.4 | 130.3 | 118.6 |
| 53 | Open | 200.9 | 260.0 | 260.6 |
| 60 | Before rollback | 82.8 | 519.5 | 290.5 |
| 63 | Released | 46.8 | 519.5 | 288.5 |
| 76 | Released | 46.9 | 4.0 | 4.0 |
| 94 | Released | 44.0 | 4.0 | 4.0 |

The memory peak occurred while the snapshot was open. RSS had already fallen before rollback. Disk use fell back to about 4 MiB within 16 seconds of rollback as writes continued. This one observation gives no guaranteed reclamation time. Retaining a read snapshot during frequent writes can consume substantial temporary disk space. Keep transactions short, check free space during live exports and size storage for peak usage.

### Release with transaction limits and column defaults

The release with manifest digest `48d5e1b86ca772cad279fff09729fc45390202339602a9e8763d6e4730e32593` passed a fresh Gitea 1.27.3 migration, 20 concurrent issue creations, 19,852 mixed requests including 1,987 edits over 75 seconds, and the crash and restart checks. Five workers ran while a native reader held its snapshot for the first 60 seconds. The daemon's resident memory started at 58.8 MiB, peaked at a sampled 205.7 MiB and finished at 48.2 MiB. The bridge peaked at 12.9 MiB. Part of the run overlapped the second clean build. These checks cover persisted application records. The intentional database interruption can disrupt background issue indexing, and the script does not check the search index.

Separate daemon checks used a two-second transaction idle limit and four-second lifetime. The idle session expired first. The session sending pings expired at the absolute deadline. Both watches disappeared from metrics and the staged row was absent. A new writer acquired the same key. The release smoke test uses a high free-space threshold on a disposable database to exercise the low-space path safely.
