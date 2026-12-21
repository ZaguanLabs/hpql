# Running Matomo through the HPQL MySQL bridge

HPQL v0.5.2 supports the Matomo queries exercised during sign-in, tracking, reporting, archiving and site access changes. Test plugins and upgrades on a private copy first. The bridge implements a subset of MariaDB SQL.

## Connect to a shared server

Use the [production deployment guide](DEPLOYMENT.md) to install a matching daemon, bridge and CLI. Give Matomo its own logical database and a dedicated account with `READ`, `WRITE` and `DDL` on that database only. Archiving creates tables for new periods. Allow the PHP workers and archive job to use the bridge socket. Keep the native socket and master key private to the database service.

For an existing installation, keep the table prefix and application settings. Configure the PDO MySQL adapter with the application's credentials. On the tested Linux installation the socket path goes in `port`. These settings belong in the existing sections of `config/config.ini.php`.

```ini
[database]
adapter = "PDO\MYSQL"
host = "localhost"
port = "/run/hpqld/mysql.sock"
dbname = "analytics"
username = "analytics_app"

[General]
enable_segments_cache = 0
enable_load_data_infile = 0
```

These options skip temporary segment tables and select Matomo's batched inserts. Keep the existing password in protected configuration. Never put credentials in the command line.

## What changed in v0.5.2

- The bridge binds binary session and archive values before UTF-8 decoding. It uses column types to distinguish numeric parameters from text with leading zeros.
- Aggregation supports computed grouping keys, aliases, ordered `GROUP_CONCAT` and `WITH ROLLUP`. Each subtotal counts distinct values across the underlying rows. SQL projection division preserves fractional results.
- Ranking queries can use local zero-initialized counters over an ordered derived result. Only self-increments by one are supported. These counters expire at the end of the query.
- The bridge can reduce a leading `RIGHT JOIN` to an inner join when a mandatory comparison on the left input removes unmatched rows. General right outer joins remain unsupported.
- `INSERT … SELECT` with explicit destination columns reads the source in the write transaction. The engine checks permissions for both the destination and the source.
- Named locks belong to the connection and are released on disconnect. Run a single bridge for clients that coordinate through these locks. Separate bridge processes do not share lock state.

## Verify the cutover

1. Preserve an encrypted recovery point, the matching key and the original application configuration. Account for tracking requests and archive jobs during the final copy. A full HPQL restore replaces the complete catalog. Always restore to a fresh directory when moving one database into an existing deployment.
2. Compare table counts, row counts, sequence values and representative binary data. Check that the application login cannot read another database. Verify both the PHP worker and scheduler identities.
3. On the private copy, track two pages for one visitor. Check that both actions belong to one visit. Test a new account, grant it site access, remove it and verify that granting access to the missing account fails.
4. Run `php console core:archive --url=https://analytics.example.org/ --disable-scheduled-tasks` with the correct URL. Review errors and warnings. Compare daily visits, actions and unique visitors with the raw logs using each site's time zone. Compare historical numeric reports with the original archives, including a day with conversions.
5. Check the real-time dashboard, historical date ranges and concurrent requests. Confirm the scheduled backup restores both the existing databases and Matomo before retiring the rollback copy.
