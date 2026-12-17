# Gitea 28.4.0 upgrade and recovery

## Phase 14 — Production cutover on 17 December 2026

Gitea is running on the Phase 14 daemon and bridge. The verified release manifest digest is `a04fa4c371b8fa0d486cd2de546f74e18272c49b75b244ffd2ef64e9acddeb39`. The two clean builds matched. Checks included 156 Rust tests, four packaging tests, four SDK suites, a MySQL bridge test of the scheduled label query, Clippy, dependency checks and service unit verification.

### Why the first attempt rolled back

The Phase 13 rehearsal disabled scheduled tasks. During isolated production startup, Gitea's health endpoint passed while the scheduled closed-issue count for labels hit the 64 MiB query allocation limit. The supervisor restored the original database, application files, services and permissions before reopening traffic. The first maintenance window lasted about 89 seconds.

On the isolated copy, the query failed even at 256 MiB. A temporary index on the link table did not fix the join. Phase 14 [filters the links and probes matching issues](QUERY_PLANS.md#correlated-counts-over-a-comma-join). Gitea's scheduled checks then passed with the original 64 MiB statement limit, 256 MiB shared pool and original indexes. A separate count over 141 labels, 51 links and 242 issues matched the query on both the copy and the live database.

### Accepted recovery point

We captured a fresh checkpoint after stopping writers again. It contained three more rows than the first attempt. The old CLI produced an encrypted archive from a copy of the stopped database. The Phase 14 restore took 23.6 seconds. Full comparisons covered all three databases, 321 tables, 297,911 rows, 1,047 indexes, 1,646,028 index entries, 63 sequences and four prior accounts. Only the expected 165 defaults, 48 types and two nullability declarations differed. We added the dedicated Gitea login after verification.

The second maintenance window lasted about 85 seconds. Before releasing traffic, we checked the native health response, socket restrictions, application login, isolation from other databases, scheduled checks and Gitea startup on a private network. Both isolated and ordinary startup reported zero column warnings and zero errors. The host's HTTPS frontend returned HTTP 200 for the home page, health endpoint and version API. The write and restart tests used a clone to keep synthetic records out of production.

### Operating this installation

The deployed service units use `/opt/hpql/gitea-a04fa4c3`. Use its **matching CLI** for this database. Separate staging services still use the earlier binaries under `/usr/local/bin`. The bridge runs with group `hpql-clients` and socket mode `0660`. The Git account belongs to that group. The native socket remains `0600`. The bridge no longer loads legacy credentials. The Gitea application configuration and HPQL encryption key stayed unchanged.

The checkpoint covers all three databases and coordinated copies of the repositories, LFS, application data and configuration. **Traffic has resumed.** A restore to this checkpoint would lose later writes unless they are reconciled across all databases and application files. Take a new recovery set before further maintenance. Keep the matching key and configuration under separate access controls.

The accepted checkpoint is `/var/backups/hpql-gitea-20261217-1243/` on the host. Read its root-only `README` before recovery. The earlier checkpoint ending in `1227` belongs to the rolled-back attempt. A separate restore of `phase14-start.bak`, created from the migrated file before Gitea started, matched all rows, index entries, sequences and five accounts under a new test key. The encrypted database archives and the application file copies contain sensitive data. The application directories are ordinary filesystem copies protected by root-only parent access.

### Independent recovery check

The accepted checkpoint, including the matching configuration and database key, was compressed and encrypted to a separate OpenPGP recovery key. The 6,439,125,025-byte archive was copied to a second physical disk and to an off-host backup server. Its SHA-256 digest is `ae09d88bc5ceedeb16eb02ecf80ee46d742a3645a513796b62bdfd05a8e60cbe`. The SSH upload identity can write to a restricted inbox. Completed backups sit outside that inbox. The private decryption key is held on the operator's workstation.

The independent check streamed the off-host copy to the workstation over the home network without using the database host. It verified OpenPGP integrity and compared the names, types, ownership, modes, sizes and file contents of 72,292 files and 23,114 directories against the source inventory. In a temporary memory filesystem with external networking disabled, the recovered Phase 14 CLI restored the encrypted database archive under a new key. Checks returned three databases, 321 tables, 297,911 rows, five accounts, 79 repositories, 35 attachments, 141 labels, 242 issues and 51 issue-label links.

The check covered the database restore and the archived files. It did not start a replacement Gitea site on a separate host. This was a one-time checkpoint at 12:47:48 UTC on 17 December 2026. A later write needs a newer recovery point. Keep an independently protected copy of the private recovery key.

## Phase 13 — Existing Git repositories, attachments and LFS

On 17 December 2026 the Phase 13 release passed an isolated migration, an original-schema restore and a post-migration restore. The rehearsal used the running Gitea version and separate copies on the database host. The subsequent cutover exposed the scheduled check described above.

The Phase 13 `SHA256SUMS` digest is `343383953462c02fc05c5b877403351a221c621a0daddd137c1ae903ce03503b`. Two clean builds produced identical manifests. Both hosts verified the release. Checks included 155 Rust tests, four packaging tests, four SDK suites, a MySQL bridge test of the LFS query, Clippy, dependency checks and service unit validation. The earlier manifest digests appear under Phase 12.

### Capture and isolation

We verified all 59,752 copied files (4,058,896,043 bytes) against their SHA-256 digests. Source file and directory metadata stayed stable across the database capture. Two independent encrypted database clones matched. The capture spanned three filesystems with writers still running, so a coordinated offline checkpoint remains necessary at cutover.

Separate private environments ran Gitea as the host's Git user and the database and bridge as the HPQL user. A temporary numeric group modeled `hpql-clients`. With group access, the Git user could connect to the bridge socket (`0660`) and was denied access to the native socket (`0600`). Without the group, the same user was denied access to both. The bridge and Gitea had no database file or key mount. There was no external network access. The test used temporary secrets and a database-scoped login.

### What survived the upgrade

- All 81 bare Git stores passed `git fsck`, including two wikis. Gitea reported the expected 74 default-branch tips and five empty repositories. All original ref names and targets matched. A smart HTTP fetch over a private Unix socket produced a valid pack for the synthetic repository.
- All 35 original attachment files matched their recorded sizes and original bytes. Authenticated requests returned identical bytes for 31 linked attachments. The four records without issue, comment or release links returned HTTP 404 before and after migration. We preserved them. Their intended visibility needs separate review.
- Gitea regenerated four hook scripts per Git store to use private paths. All 324 generated scripts matched the pre-migration rehearsal checkpoint in the migrated and restored copies. The other 59,428 files matched the original hashes in the post-migration restore and both fallback copies.
- The source had no LFS records or files. We added a private repository, a commit, issues, a release attachment and a 22,528-byte LFS object before taking the test checkpoint. A second repository, commit, attachment and 22,542-byte LFS object exercised candidate writes. The issue history, Git checks, both attachment downloads, both LFS downloads and the 45,070-byte stored LFS total survived a full restart and a restore under a new key.

### LFS accounting and recovery

Phase 12 transferred the LFS object successfully but Gitea failed to update the repository's recorded size after a push. HPQL missed the aggregate in `COALESCE(SUM(size), 0)`. Phase 13 evaluates the full group before pagination and keeps [integer totals exact](GRAMMAR.md#numeric-aggregates). The isolated single-object test went from zero recorded bytes to 22,528. Phase 10 also left the recorded size at zero.

An intermediate build compared integer sums to floating-point thresholds by type name. It let a total of 1 pass `HAVING SUM(n) > 50.0`. The final build compares those results numerically. A separate decimal calculation matched 2,184 comparisons across 156 queries, including values around 2⁵³ and the signed 64-bit limits.

| Offline operation | Rows | Index entries | Restore time | Gitea column warnings | Stored LFS bytes after push |
| --- | ---: | ---: | ---: | ---: | ---: |
| Phase 13 migration of the Phase 10 checkpoint | 297,938 | 1,646,168 | 17.1 s | 0 | 45,070 |
| Phase 10 restore of the original checkpoint | 297,938 | 1,646,168 | 17.2 s | 214 | 0 of 22,528 |
| Phase 13 restore of the original checkpoint without schema changes | 297,938 | 1,646,168 | 17.5 s | 214 | 22,528 |
| Phase 13 restore of the post-migration archive | 297,971 | 1,646,346 | 17.3 s | 0 | 45,070 retained |

Counts describe the restored databases before application writes. Timings exclude copying files, verification and application checks. All three databases matched the expected catalogs, identities, 64 sequences and per-table and per-index digests using the comparison described under Phase 12. The reference migration changed 165 defaults, 48 types and two nullability declarations. Both original-schema restores brought back the earlier commit and closed issue, removed the candidate-only repository and accepted new repository and issue writes that persisted through restart.

**If only the schema change must be reversed**, restore the pre-migration archive into a new file using Phase 13 without `--schema-from`. Restore the matching application files as well. If a binary rollback is required, Phase 10 can restore the original checkpoint but has the LFS accounting defect. Keep writes paused if correct accounting is required and the chosen stack fails the size check. No earlier stack was verified as a full replacement for Phase 13.

## Phase 12 — Reference schema and fallback

The follow-up on 17 December 2026 used a new pair of matching encrypted file clones. The deployed HPQL binaries, configuration and databases remained in service. No application or database key left the host. The private environment used the installed Gitea 28.4.0 executable, temporary credentials, Unix sockets and synthetic Git files. External networking was unavailable.

| Role | SHA-256 of the release manifest |
| --- | --- |
| Phase 12 candidate | `b5ee7d6e141b9cae00b3191d5fda2526983182ab422f6c7d7b5d01106027f85f` |
| Phase 10 fallback | `48d5e1b86ca772cad279fff09729fc45390202339602a9e8763d6e4730e32593` |

### Schema evidence

We ran the same Gitea build against fresh, isolated MariaDB and HPQL databases. MariaDB supplied an independent check of the column declarations. The reference for the [offline migration](DEPLOYMENT.md#restore-with-a-reference-schema) was the empty site's HPQL database after Gitea initialization. It had 117 tables and 1,103 columns including two internal HPQL identifiers. Seven index names differed from the archived schema. Comparing indexed columns, order and uniqueness showed equivalent definitions. The migration preserved archived indexes and their names.

| Difference | Applied to the isolated restore |
| --- | --- |
| 164 default warnings | Added the 164 missing values and one explicit `DEFAULT NULL` from the reference. Existing rows retained their values. |
| 48 type warnings | Restored 21 long text, 4 medium text, 9 fixed-width character, 6 blob, 1 variable binary, 4 small integer and 3 unsigned integer declarations. |
| 2 nullability warnings | Allowed nulls in `notice.description` and required `review_state.commit_sha`. |

The 165 default declarations include a distinction that the warning count misses. Explicit SQL null and an absent default were indistinguishable in that startup check. The new `char(N)` check counts Unicode scalar values and preserves spaces. The rehearsal verifies the Gitea workflows below. It does not establish full MySQL compatibility for padding, collation, every SQL type or all DDL operations.

### Results with verified binaries

The two clean candidate builds produced identical manifests. Release checks included 151 Rust tests, four release packaging tests, the Go, TypeScript, Python and PHP SDK checks, Clippy, dependency checks and the bridge smoke test. Both the candidate and fallback packages passed verification on the database host.

| Test | Database rows | Index entries | Restore time | Result |
| --- | ---: | ---: | ---: | --- |
| Candidate migration of the installed CLI's encrypted archive | 297,904 | 1,645,985 | 17.8 s | Matched |
| Candidate migration of the Phase 10 checkpoint with the synthetic repository | 297,929 | 1,646,115 | 16.6 s | Matched |
| Phase 10 restore of the same pre-migration checkpoint after the candidate writes | 297,929 | 1,646,115 | 16.6 s | Matched |
| Ordinary Phase 12 restore of the post-migration backup under a new key | 297,957 | 1,646,259 | 17.0 s | Matched |

An independent comparison used the candidate reader on both sides. It checked the catalog against the expected column changes, including every other database, account, grant and sequence. It compared per-table digests of ordered typed rows and per-index digests of ordered key/value pairs. For the three columns promoted from signed `i32` to unsigned `u32`, it normalized the wider integer representation to compare numeric values. No row or index differences remained. The fallback matched the pre-migration catalog exactly. Timings exclude verification, Git files, application startup and traffic management.

Gitea reported **zero column warnings** on the candidate, including after a full restart. The application initialized a private repository, created and read two issues there and allocated issue 3 on the existing test repository. A new file, second commit, reopened issue and additional comment survived restart. Strict Git integrity checks passed.

After rollback, the original commit, closed issue and first comment returned. The candidate-only file and repository were absent. Phase 10 initialized another private repository, created its first two issues and allocated issue 3 on the restored repository. Those writes survived restart and strict Git integrity checks. The original 214 warnings returned with the original schema.

The post-migration backup also passed the same read and Git checks after restoration without a reference database. Gitea reported zero column warnings. All rehearsal copies, archives, keys and temporary executables were removed. The three production services remained active with their original process IDs.

### Phase 12 binary rollback

Preserve the **pre-migration archive, keys and matching Git and application files**. Use the verified Phase 10 CLI, daemon and bridge together with the scoped account and restricted socket setup. Restore into a new file. The fallback cannot decode the new column types. The originally installed binaries have the write failures documented below.

The rehearsal kept other writers out. After reopening traffic, a restore would lose subsequent changes unless they are reconciled first. The recovery point spans all three databases in this file. Keep the application closed to outside traffic through acceptance.

## Phase 11 — Initial rehearsal

The first rehearsal exposed two write failures on the originally installed stack. This section records that baseline. Phase 10 was the candidate during that run.

The candidate release manifest SHA-256 was `48d5e1b86ca772cad279fff09729fc45390202339602a9e8763d6e4730e32593`. The rehearsal used copies of the running Gitea, HPQL daemon and bridge executables and the installed CLI. The release verified on both machines. No production service was replaced or restarted.

### What was copied

Two independent XFS clones of the encrypted file matched byte for byte. The source inode, length, mtime and ctime stayed stable across the capture. One clone remained outside the test environment. This was a live capture for testing. A cutover needs a coordinated offline checkpoint of HPQL and the application files.

The copies, keys and archives stayed on the database host. Only offline tools could read the original key, through a read-only mount. Restores used temporary keys. The application ran with private Unix sockets, isolated networking, temporary credentials and a synthetic Git repository. It had no access to the live database, sockets, repositories, application configuration or original key. Temporary files were removed after verification.

### Data verification

| Scope | Result before application writes |
| --- | ---: |
| Databases in the file | 3 |
| Tables / rows | 321 / 297,904 |
| Gitea tables / rows | 117 / 192,099 |
| Indexes / entries | 1,047 / 1,645,985 |
| Sequence entries | 63 |
| Tables with an expiry cutoff | 0 |

An offline verifier compared the decoded catalogs, including identity records, grants, table definitions and sequences. It computed one BLAKE2b-512 digest per table over ordered, length-prefixed typed rows and one per index over ordered, length-prefixed keys and values. The engine also checked row keys against primary keys. The comparison used the candidate reader on both sides. The installed CLI independently exported and restored the old format.

| Operation | Elapsed time | Result |
| --- | ---: | --- |
| Installed CLI encrypted backup | 3.9 s | 174,046,758 bytes |
| Candidate restore of that archive | 17.7 s | Full match |
| Installed CLI restore of that archive | 13.2 s | Full match |
| Candidate encrypted backup of its restore | 1.5 s | 174,688,571 bytes |
| Candidate restore of its own archive | 17.0 s | Full match |

These are individual runs with low scheduling priority and different cache states. They exclude application file recovery and service checks. They cannot establish a speedup or a downtime bound.

### Application checks

- The staged account helper and candidate CLI provisioned a scoped account on a private copy running the old daemon. The candidate then opened that database. The account could select the Gitea database and was denied access to the default database. Gitea authenticated through the new bridge on a mode `0660` socket.
- A separate candidate restore passed Gitea migration. Comparing immediately before and after the migration, with the temporary account already present, found no changes to the catalog, rows or indexes.
- Gitea created a temporary user, issued a scoped token and initialized a private repository. The candidate created issues 1 and 2, recorded comments and handled closing and reopening an issue. A second Git commit added a file. The API returned its exact contents and the original commit remained in history. The changed issue, comments and Git history survived a full restart. Strict Git integrity checks passed.

### Rollback results

Gitea returned HTTP 500 on the installed stack when asked to create a private repository with automatic initialization. HPQL rejected arithmetic with mixed `i32` and `i64` operands. The candidate completed the same operation, so we used it to seed the synthetic repository for the paired rollback test. The installed stack could read that repository and its first issue before the checkpoint.

The installed CLI saved an encrypted backup alongside a separate copy of the test repository and Gitea files while the private services were stopped. After the candidate wrote a second commit, reopened the issue and added a comment, the previous release restored the checkpoint into a fresh file in 13.1 seconds. All 297,927 rows and 1,646,097 index entries matched the checkpoint, as did the catalog and repository files. The old application returned the original commit, closed issue and first comment. The later file and comment were absent.

**Write recovery failed on the old stack.** Creating issue 2 returned HTTP 500 with a primary key conflict in `issue_index`. The same failure occurred on an independent copy of the pre-restore database. The candidate created and read back issue 2 both on a copy of that database and after a fresh restore of the paired archive. Treat the old stack as a limited recovery option until a fallback passes both writes.

### Existing schema

Gitea reported the same 214 distinct column warnings on each version. The copied Gitea catalog had 1,103 columns and no declared defaults. Running the migration did not repair the differences.

| Warnings | Finding |
| ---: | --- |
| 164 | Gitea reported an empty database default where its model expected a value. |
| 48 | Type differences included text lengths, binary types and integer widths. |
| 1 | `notice.description` was required in HPQL and nullable in Gitea. |
| 1 | `review_state.commit_sha` was nullable in HPQL and required in Gitea. |

Neither of those two columns contained a null in the sample. Compare the intended schema for this Gitea version with stored definitions and observed inserts before changing constraints or defaults. A missing declaration and an explicit `NULL` have different meanings. Avoid blanket changes based on startup warnings.

## Checklist for future cutovers

1. Follow the [existing installation procedure](DEPLOYMENT.md#existing-gitea-installations). Provision the scoped login and real client group, retire legacy bridge credentials and verify the service users, unit restrictions and socket access under systemd. The private test did not change the live accounts, group memberships or service configuration.
2. Pause all writers and create a coordinated recovery set covering all databases, Git, attachments, LFS, other application data and protected configuration. Verify the keys separately and rehearse recovery from that exact set. The temporary rehearsal files were removed.
3. Check external authentication, production hooks, mail, Actions, remote Git clients and standby synchronization as applicable. These were outside the isolated test. Repeat repository and issue writes, attachment retrieval and LFS accounting before reopening traffic. Review the four unlinked attachments without making them public.
4. Keep a verified recovery path available. Reconcile any later writes across all databases and application files before restoring an earlier checkpoint.

See also the [fresh migration and load tests](GITEA_TESTS.md).
