# Reading HPQL query plans

Use `EXPLAIN GET` to see which index HPQL plans to read, whether it can stop after a page, and how it will handle joins and grouping. The output describes the plan before execution. It does not measure actual rows read.

Use [`EXPLAIN ANALYZE GET`](RETRIEVAL.md#starting-with-exact-retrieval) to execute a non-locking read and inspect vector comparisons, physical passes, fetched candidates, work and output bytes.

## Newest actions in one repository

The following example uses the same keys as the local benchmark.

```hpql
TABLE action {
  id i64 PRIMARY KEY,
  repo_id i64,
  act_user_id i64,
  op_type i64,
  created_unix i64,
  ref_name str,
  INDEX by_repo (repo_id),
  INDEX by_time (repo_id, created_unix)
};

EXPLAIN GET action WHERE repo_id=7
    ORDER BY created_unix DESC, id DESC LIMIT 20 SELECT id;
```

```text
ACCESS action: INDEX_SCAN USING by_time (cols=1)
STREAM PAGE Desc
```

The equality on `repo_id` fixes the first index column. The remaining entries are ordered by time and then by the primary key, which HPQL appends to every secondary key. Reading backwards puts the newest actions first. The explicit `id DESC` breaks ties when timestamps match. For `ORDER BY id DESC` alone, the shorter `by_repo` index fits.

| Plan text | What HPQL does |
| --- | --- |
| `STREAM PAGE Asc` or `Desc` | Read forwards or backwards, skip expired rows, apply the filter, skip the offset and stop after one extra match for the cursor. |
| `SORT` | Collect candidates and sort in memory. Mixed directions, unsupported key encodings and reverse searches without a primary key tie breaker can require this. |
| `TABLE_COUNT` | Read the snapshot count for an unfiltered `COUNT(*)` on a table without TTL. A transaction adjusts this for its own writes. The usual index rules still apply. Use `GET action SCAN SELECT COUNT(*);` in strict mode. |
| `JOIN ... LOOKUP` | For up to 128 distinct non-null keys on the left, fetch matching rows using the right primary key or a single-column index. Recheck the full join condition. Larger key sets fall back to a scan. |
| `HASH GROUP` | Group rows using typed keys. Apply `HAVING` and order groups before pagination. An aggregate or its selected alias can be used in `ORDER BY`. |
| `HASH DISTINCT` | Remove duplicate projected rows in encounter order before `OFFSET` and `LIMIT`. |

### Correlated counts over a comma join

The bridge represents a two-table comma join as an inner join with `ON true`. For example, Gitea checks each label's closed-issue count with a query of this form.

```sql
SELECT label.id FROM label
WHERE label.num_closed_issues != (
    SELECT COUNT(*) FROM issue_label, issue
    WHERE issue_label.label_id = label.id
      AND issue_label.issue_id = issue.id
      AND issue.is_closed = 1
);
```

HPQL checks the leading equality with the outer label before copying each link into the joined rows. The qualified equality to the integer primary key of `issue` lets it probe matching issues. The complete filter still runs on the resulting rows. This preserves duplicate links, ignores missing issues and applies the closed-issue condition.

The optimization requires a single physical inner join with `ON true`. The primary-key lookup requires a mandatory equality between qualified integer columns. A left join, a disjunction that makes the equality optional, or an ambiguous column falls outside that optimization. Use `EXPLAIN` on the inner query to check for `LOOKUP PRIMARY`.

### Aggregates with a fallback value

The planner recognizes aggregates inside nested `COALESCE` and `IFNULL` calls. For example, `GET objects WHERE repository_id=5 LIMIT 1 SELECT COALESCE(SUM(size),0);` includes every matching object in the total. The limit applies to result rows. An empty selection produces one zero. Fallback arguments are evaluated only until the first non-null result. A projection containing only scalar calls can still stream.

In `HAVING` and result sorting, HPQL compares integer totals with floating-point thresholds or fallback values numerically. It checks the integer parts before comparing the fraction, preserving integer precision beyond 2⁵³. A comparison with a null aggregate cannot pass the `HAVING` filter. Use an explicit fallback when the group should count as zero. See [numeric aggregate result types](GRAMMAR.md#numeric-aggregates) for overflow behavior.

### Limits and compatibility

- Page size bounds the number of matches retained on a streaming plan. Sparse filters, large offsets and expired rows can still require a long traversal. With staged changes, a transaction may need to merge the full affected range from its snapshot.
- `AFTER` currently searches materialized results. Use an explicit, stable order ending in a unique key and pass the previous `next_cursor` back unchanged. If the key disappears, the search starts at the beginning. A base primary key alone cannot distinguish multiple rows of a one-to-many join.
- `FOR UPDATE`, grouped results, joins, `DISTINCT` and queries with subqueries can require the complete candidate set. Grouping and sorting use memory, with no disk spill. Review the [server resource limits](DEPLOYMENT.md#resource-limits) before running large reports.
- An index name must be unique within its table, and every indexed column must exist. Drop dependent indexes when removing a column. Dropping or replacing a secondary index clears its old entries in the same commit as the catalog change. A large rebuild may reach the statement budget and roll back.
- Upgrading alone does not rewrite existing indexes. If an earlier release reused a dropped index name, verify affected queries against a restored copy before rollout. Rebuilding the affected index with this release clears obsolete keys. No storage format change is required.

## Reproducing the local benchmark

```bash
cargo build --release --bin hpqld --bin hpql
python3 scripts/bench-query-plans.py --rounds 5
```

Pass `--baseline-dir /path/to/earlier/release` to compare against an earlier pair of binaries. The script starts a separate encrypted database on a temporary Unix socket for each pair, ignores inherited `HPQL_*` settings and checks the expected rows before timing. It uses 4,000 generated repositories and 8,000 actions. Repository 7 owns half of the actions and several actions share each timestamp. No connection to a running deployment is needed.

### Local results, 2026-12-16

The comparison used release builds immediately before and after the query changes on Linux with a Ryzen 9 5950X and Rust 1.95.0. The table shows median per-round p50 and p95 in **microseconds** across five alternating rounds with one connected client. Each round used 4,000 point reads, 1,000 activity reads and 64 reads per other case. Timings exclude connection and authentication.

| Read | Before p50 | After p50 | Before p95 | After p95 |
| --- | ---: | ---: | ---: | ---: |
| Action by primary key | 7 | 7 | 9 | 9 |
| Unfiltered count | 3,616 | 9 | 4,061 | 13 |
| Filtered scan, first 20 matches | 4,150 | 61 | 4,663 | 91 |
| Repository activity, five columns, limit 20 | 39 | 39 | 49 | 47 |
| Newest IDs with filter and offset | 3,213 | 115 | 4,468 | 153 |
| Newest actions by time and ID | 3,168 | 35 | 3,392 | 52 |
| One action joined to its repository | 1,366 | 19 | 1,523 | 31 |
| One repository joined to three actions | 4,086 | 27 | 4,285 | 42 |
| Group by actor and count | 12,888 | 4,111 | 13,587 | 4,356 |
| Distinct actors | 12,832 | 4,188 | 14,520 | 4,924 |

The largest gains come from avoiding work on rows outside the result. Counting depends on the absence of TTL and filters. Join time depends on how many rows match, even with one lookup key. These synthetic reads do not predict production throughput, write latency or recovery time.
