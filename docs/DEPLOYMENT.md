# Production Deployment & Giggin Global Cutover Guide

This guide covers building, hardening, deploying, backing up, and migrating a live MariaDB/Prisma application (such as Giggin Global on `fidelity`) to `hpqld`.

---

## 1. Build Portable Linux Release Binaries

For EL9 (`glibc 2.34`) compatibility when compiling on newer Linux distributions (e.g., Mageia 10 / Fedora / Arch), pass `CFLAGS="-std=gnu11"` so `libmimalloc-sys` avoids `GLIBC_2.38` C23 `strtol` symbols:

```bash
CFLAGS="-std=gnu11" cargo build --release --bin hpqld --bin hpql
objdump -T target/release/hpqld | grep -oE 'GLIBC_[0-9]+\.[0-9]+' | sort -Vu | tail -n 3
# Verify max version <= target server's `ldd --version` (e.g. GLIBC_2.34 for EL9)
```

Install the two stripped binaries (~4.4 MB + ~3.7 MB):

```bash
sudo install -m 0755 target/release/hpqld /usr/local/bin/hpqld
sudo install -m 0755 target/release/hpql /usr/local/bin/hpql
```

---

## 2. Provision User, Encryption Key & `systemd` Service

```bash
sudo useradd --system --home-dir /var/lib/hpqld --shell /usr/sbin/nologin hpql
sudo mkdir -p /etc/hpqld /var/lib/hpqld
sudo chown root:hpql /etc/hpqld && sudo chmod 0750 /etc/hpqld
sudo chown hpql:hpql /var/lib/hpqld && sudo chmod 0700 /var/lib/hpqld

# Generate 256-bit master encryption key (BACK THIS UP IN A SEPARATE SECRET MANAGER!)
sudo /usr/local/bin/hpql keygen /etc/hpqld/master.key
sudo chown hpql:hpql /etc/hpqld/master.key && sudo chmod 0600 /etc/hpqld/master.key

# Configure environment and install hardened systemd unit
sudo cp deploy/hpqld.env.example /etc/hpqld/hpqld.env
sudo chown root:hpql /etc/hpqld/hpqld.env && sudo chmod 0640 /etc/hpqld/hpqld.env
sudo cp deploy/hpqld.service /etc/systemd/system/hpqld.service

sudo systemctl daemon-reload
sudo systemctl enable --now hpqld
sudo systemctl status hpqld
```

> [!CAUTION]
> **`/etc/hpqld/master.key` is required to decrypt `/var/lib/hpqld/hpql.hpqldb`.** Store an offline backup of the key separately from your database backups. Without it, the encrypted database is cryptographically unrecoverable.

---

## 3. Create Scoped Application Users (MariaDB-Style)

```bash
hpql -S /run/hpqld/hpql.sock -u root -p "$HPQL_ROOT_PASSWORD" query "CREATE DATABASE giggin;"
hpql -S /run/hpqld/hpql.sock -u root -p "$HPQL_ROOT_PASSWORD" query \
  "CREATE USER 'giggin_app'@'localhost' IDENTIFIED BY '<strong-app-password>';"
hpql -S /run/hpqld/hpql.sock -u root -p "$HPQL_ROOT_PASSWORD" query \
  "GRANT READ, WRITE ON giggin.* TO 'giggin_app'@'localhost';"
```

Add the web application user (e.g., `stig` or `www-data`) to the `hpql` group so it can connect over `/run/hpqld/hpql.sock` with zero TCP overhead.

---

## 4. Safe Migration from Live MariaDB

1. **Dry-run & bulk migrate (100% read-only against MariaDB):**
   ```bash
   chmod +x deploy/migrate-mariadb-to-hpql.sh
   DATABASE_URL="mysql://..." ./deploy/migrate-mariadb-to-hpql.sh \
     --prisma ~/www/giggin.es/prisma/schema.prisma \
     --out-db /var/lib/hpqld/hpql.hpqldb \
     --key-file /etc/hpqld/master.key \
     --db-name giggin
   ```
2. **Generate TypeScript types for Next.js:**
   ```bash
   hpql import prisma prisma/schema.prisma -o schema.hpql
   hpql codegen ts schema.hpql -o src/db/hpql.types.ts
   ```
3. **Shadow-read verification:** Run read-heavy endpoints (e.g., `PostalReference`, public artist/venue profiles, feeds) against both MariaDB and `@hpql/client/next` in parallel, comparing payloads and latency before flipping writes.
4. **Online schema changes post-cutover:**
   ```hpql
   ALTER TABLE gigs ADD summary str?, ADD INDEX idx_city_date (city, starts_at DESC);
   ```

---

## 5. Backups, Restore & Logical Dumps

Create portable `HPQLBAK1` backup archives (encrypted with `XChaCha20-Poly1305` by default, or unencrypted with FNV-1a checksum when `--no-encrypt` is passed):

```bash
# Encrypted backup (defaults to --key-file, or pass a separate --backup-key-file)
hpql --local /var/lib/hpqld/hpql.hpqldb \
  --key-file /etc/hpqld/master.key \
  backup "/backups/hpql-$(date +%F-%H%M).hpqlbak"

# Unencrypted checksummed backup (e.g., when shipping to Restic / Borg / S3-KMS)
hpql --local /var/lib/hpqld/hpql.hpqldb \
  --key-file /etc/hpqld/master.key \
  backup --no-encrypt "/backups/hpql-plain-$(date +%F-%H%M).hpqlbak"

# Restore (auto-detects encrypted vs. unencrypted; works even onto a new master.key!)
hpql --local /var/lib/hpqld/restored.hpqldb \
  --key-file /etc/hpqld/new-master.key \
  restore /backups/hpql-2026-12-15.hpqlbak \
  --backup-key-file /etc/hpqld/master.key

# Logical portable dump / export and re-import
hpql --local /var/lib/hpqld/hpql.hpqldb --key-file /etc/hpqld/master.key -d giggin dump -o giggin.dump.hpql
hpql --local /var/lib/hpqld/target.hpqldb --key-file /etc/hpqld/master.key import hpql giggin.dump.hpql
```
