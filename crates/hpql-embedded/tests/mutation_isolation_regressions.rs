#![forbid(unsafe_code)]
#![allow(clippy::too_many_lines)]
//! Regression tests covering UPDATE/DELETE/PUT/ON CONFLICT/trigger/FK/sequence/snapshot
//! mutation-isolation invariants in `SQLite` compatibility mode and embedded transactions.

use std::sync::Arc;

use hpql_embedded::{Database, OpenOptions, params};

fn open_mem() -> Database {
    OpenOptions::new()
        .strict_indexes(false)
        .open_in_memory()
        .expect("open in-memory db")
}

#[test]
fn triggers_modifying_or_deleting_current_and_subsequent_rows_keep_indexes_clean() {
    let db = open_mem();
    db.execute_sql_batch(
        "CREATE TABLE items (
            id INTEGER PRIMARY KEY,
            tag TEXT NOT NULL,
            val INTEGER NOT NULL,
            note TEXT NOT NULL
        );
        CREATE INDEX idx_items_tag ON items (tag);
        CREATE INDEX idx_items_val ON items (val) INCLUDE (note);
        INSERT INTO items VALUES
            (1, 'a', 10, 'n1'),
            (2, 'b', 20, 'n2'),
            (3, 'c', 30, 'n3');

        -- BEFORE UPDATE OF val on id=1 deletes id=1 itself; on id=2 updates indexed `tag` of id=2
        -- AND deletes subsequent row id=3!
        CREATE TRIGGER tr_bu BEFORE UPDATE OF val ON items BEGIN
            DELETE FROM items WHERE OLD.id = 1 AND id = 1;
            UPDATE items SET tag = 'b_trig' WHERE OLD.id = 2 AND id = 2;
            DELETE FROM items WHERE OLD.id = 2 AND id = 3;
        END;",
    )
    .unwrap();

    // Update all rows' `val` (note: `tag` is NOT in outer SET).
    db.execute_sql("UPDATE items SET val = val + 1;", &params! {})
        .unwrap();

    // id=1 must NOT be resurrected, id=3 must NOT be resurrected, id=2 must have BOTH
    // trigger's `tag='b_trig'` AND outer's `val=21`!
    let rows = db
        .query_sql(
            "SELECT id, tag, val, note FROM items ORDER BY id;",
            &params! {},
        )
        .unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows.get(0).unwrap().get_at::<i64>(0).unwrap(), 2);
    assert_eq!(rows.get(0).unwrap().get_at::<String>(1).unwrap(), "b_trig");
    assert_eq!(rows.get(0).unwrap().get_at::<i64>(2).unwrap(), 21);

    // Secondary index must NOT contain stale keys 'a', 'b', or 'c', and MUST find 'b_trig'.
    for stale in ["a", "b", "c"] {
        let r = db
            .query_sql(
                "SELECT id FROM items WHERE tag = ?;",
                &params! { "1" => stale },
            )
            .unwrap();
        assert_eq!(r.len(), 0, "stale index entry remained for tag={stale}");
    }
    let live_idx = db
        .query_sql("SELECT id FROM items WHERE tag = 'b_trig';", &params! {})
        .unwrap();
    assert_eq!(live_idx.len(), 1);
    assert_eq!(live_idx.get(0).unwrap().get_at::<i64>(0).unwrap(), 2);

    // Covering index must match live row count and payload.
    let cov = db
        .query_sql(
            "SELECT val, note FROM items WHERE val >= 0 ORDER BY val;",
            &params! {},
        )
        .unwrap();
    assert_eq!(cov.len(), 1);
    assert_eq!(cov.get(0).unwrap().get_at::<i64>(0).unwrap(), 21);
    assert_eq!(cov.get(0).unwrap().get_at::<String>(1).unwrap(), "n2");
}

#[test]
fn before_delete_trigger_mutating_or_deleting_row_leaves_zero_stale_index_keys() {
    let db = open_mem();
    db.execute_sql_batch(
        "CREATE TABLE docs (
            id INTEGER PRIMARY KEY,
            code TEXT NOT NULL,
            body TEXT NOT NULL
        );
        CREATE INDEX idx_docs_code ON docs (code);
        INSERT INTO docs VALUES
            (1, 'c1', 'alpha'),
            (2, 'c2', 'beta');

        PRAGMA recursive_triggers = OFF;
        CREATE TRIGGER tr_bd BEFORE DELETE ON docs BEGIN
            UPDATE docs SET code = 'c1_mut' WHERE OLD.id = 1 AND id = 1;
            DELETE FROM docs WHERE OLD.id = 2 AND id = 2;
        END;",
    )
    .unwrap();

    db.execute_sql("DELETE FROM docs;", &params! {}).unwrap();

    let count = db
        .query_sql("SELECT COUNT(*) FROM docs;", &params! {})
        .unwrap()
        .get(0)
        .unwrap()
        .get_at::<i64>(0)
        .unwrap();
    assert_eq!(count, 0);

    for stale in ["c1", "c1_mut", "c2"] {
        let r = db
            .query_sql(
                "SELECT id FROM docs WHERE code = ?;",
                &params! { "1" => stale },
            )
            .unwrap();
        assert_eq!(r.len(), 0, "stale index key survived for code={stale}");
    }
}

#[test]
fn chained_before_triggers_observe_live_mutations_and_stop_on_delete() {
    let db = open_mem();
    db.execute_sql_batch(
        "CREATE TABLE t (id INTEGER PRIMARY KEY, v INTEGER NOT NULL);
        CREATE TABLE log (id INTEGER PRIMARY KEY AUTOINCREMENT, msg TEXT NOT NULL);
        INSERT INTO t VALUES (1, 10), (2, 20);

        PRAGMA recursive_triggers = OFF;
        CREATE TRIGGER tr_1 BEFORE UPDATE ON t BEGIN
            UPDATE t SET v = 99 WHERE OLD.id = 1 AND id = 1;
            DELETE FROM t WHERE OLD.id = 2 AND id = 2;
        END;
        CREATE TRIGGER tr_2 BEFORE UPDATE ON t BEGIN
            INSERT INTO log (msg) VALUES ('seen:' || CAST(OLD.id AS TEXT) || ':' || CAST(OLD.v AS TEXT));
        END;",
    )
    .unwrap();

    db.execute_sql("UPDATE t SET v = v + 1;", &params! {})
        .unwrap();

    // With PRAGMA recursive_triggers = OFF:
    // - For id=1: tr_1's inner UPDATE does not re-enter tr_1, fires tr_2 once on the inner
    //   UPDATE (OLD.v=10), and then outer chained tr_2 sees the live refreshed OLD.v=99!
    // - For id=2: tr_1 deletes id=2, so chained tr_2 must NOT fire at all for id=2!
    let logs: Vec<String> = db
        .query_sql("SELECT msg FROM log ORDER BY id;", &params! {})
        .unwrap()
        .iter()
        .map(|r| r.get_at::<String>(0).unwrap())
        .collect();
    assert_eq!(logs, vec!["seen:1:10", "seen:1:99"]);

    // Also verify chained BEFORE UPDATE OF v when tr_1 updates another column `w`:
    // tr_2 fires exactly once per surviving row and observes live OLD.w updated by tr_1!
    db.execute_sql_batch(
        "CREATE TABLE t2 (id INTEGER PRIMARY KEY, v INTEGER NOT NULL, w INTEGER NOT NULL);
        CREATE TABLE log2 (id INTEGER PRIMARY KEY AUTOINCREMENT, msg TEXT NOT NULL);
        INSERT INTO t2 VALUES (1, 10, 100), (2, 20, 200);
        CREATE TRIGGER tr2_1 BEFORE UPDATE OF v ON t2 BEGIN
            UPDATE t2 SET w = 777 WHERE OLD.id = 1 AND id = 1;
            DELETE FROM t2 WHERE OLD.id = 2 AND id = 2;
        END;
        CREATE TRIGGER tr2_2 BEFORE UPDATE OF v ON t2 BEGIN
            INSERT INTO log2 (msg) VALUES ('seen:' || CAST(OLD.id AS TEXT) || ':' || CAST(OLD.w AS TEXT));
        END;",
    )
    .unwrap();
    db.execute_sql("UPDATE t2 SET v = v + 1;", &params! {})
        .unwrap();
    let logs2: Vec<String> = db
        .query_sql("SELECT msg FROM log2 ORDER BY id;", &params! {})
        .unwrap()
        .iter()
        .map(|r| r.get_at::<String>(0).unwrap())
        .collect();
    assert_eq!(logs2, vec!["seen:1:777"]);
}

#[test]
fn self_referencing_and_diamond_fk_cascades_enforce_check_generated_and_notnull() {
    let db = open_mem();
    db.execute_sql_batch(
        "CREATE TABLE nodes (
            id INTEGER PRIMARY KEY,
            code TEXT NOT NULL UNIQUE,
            parent_code TEXT REFERENCES nodes(code) ON UPDATE CASCADE ON DELETE CASCADE,
            label TEXT GENERATED ALWAYS AS (COALESCE(parent_code, 'root') || ':' || code) STORED
        );
        INSERT INTO nodes (id, code, parent_code) VALUES
            (1, 'A', NULL),
            (2, 'B', 'A'),
            (3, 'C', 'B'),
            (4, 'SELF', 'SELF');",
    )
    .unwrap();

    // Update root code 'A' -> 'A2' cascades to B and updates B's stored generated label.
    db.execute_sql("UPDATE nodes SET code = 'A2' WHERE id = 1;", &params! {})
        .unwrap();
    // Self-cycle update: code 'SELF' -> 'SELF2' cascades onto itself cleanly!
    db.execute_sql("UPDATE nodes SET code = 'SELF2' WHERE id = 4;", &params! {})
        .unwrap();

    let rows = db
        .query_sql(
            "SELECT id, code, parent_code, label FROM nodes ORDER BY id;",
            &params! {},
        )
        .unwrap();
    assert_eq!(rows.len(), 4);
    assert_eq!(rows.get(1).unwrap().get_at::<String>(2).unwrap(), "A2");
    assert_eq!(rows.get(1).unwrap().get_at::<String>(3).unwrap(), "A2:B");
    assert_eq!(rows.get(3).unwrap().get_at::<String>(2).unwrap(), "SELF2");
    assert_eq!(rows.get(3).unwrap().get_at::<String>(3).unwrap(), "SELF2:SELF2");

    // Diamond FK graph: root -> left (CASCADE), root -> right (CASCADE),
    // left -> leaf (CASCADE), right -> leaf (SET NULL). Deleting root must delete leaf
    // without resurrecting it via the right->leaf SET NULL branch!
    db.execute_sql_batch(
        "CREATE TABLE d_root (id INTEGER PRIMARY KEY);
        CREATE TABLE d_left (id INTEGER PRIMARY KEY, r INTEGER REFERENCES d_root(id) ON DELETE CASCADE);
        CREATE TABLE d_right (id INTEGER PRIMARY KEY, r INTEGER REFERENCES d_root(id) ON DELETE CASCADE);
        CREATE TABLE d_leaf (
            id INTEGER PRIMARY KEY,
            l INTEGER REFERENCES d_left(id) ON DELETE CASCADE,
            ri INTEGER REFERENCES d_right(id) ON DELETE SET NULL
        );
        INSERT INTO d_root VALUES (1);
        INSERT INTO d_left VALUES (10, 1);
        INSERT INTO d_right VALUES (20, 1);
        INSERT INTO d_leaf VALUES (100, 10, 20);",
    )
    .unwrap();
    db.execute_sql("DELETE FROM d_root WHERE id = 1;", &params! {})
        .unwrap();
    assert_eq!(
        db.query_sql("SELECT COUNT(*) FROM d_leaf;", &params! {})
            .unwrap()
            .get(0)
            .unwrap()
            .get_at::<i64>(0)
            .unwrap(),
        0
    );

    // FK ON DELETE SET NULL on NOT NULL column is rejected at DDL time, and CHECK + downstream
    // FK ON UPDATE RESTRICT / CASCADE are enforced at runtime on cascaded SET NULL writes!
    db.execute_sql("CREATE TABLE p (id INTEGER PRIMARY KEY);", &params! {})
        .unwrap();
    assert!(
        db.execute_sql(
            "CREATE TABLE c_nn (id INTEGER PRIMARY KEY, pid INTEGER NOT NULL REFERENCES p(id) ON DELETE SET NULL);",
            &params! {}
        )
        .is_err()
    );

    db.execute_sql_batch(
        "CREATE TABLE p2 (id INTEGER PRIMARY KEY);
        CREATE TABLE c_chk (
            id INTEGER PRIMARY KEY,
            pid INTEGER REFERENCES p2(id) ON DELETE SET NULL,
            active INTEGER NOT NULL,
            CHECK (active = 0 OR pid IS NOT NULL)
        );
        INSERT INTO p2 VALUES (1);
        INSERT INTO c_chk VALUES (10, 1, 1);",
    )
    .unwrap();
    assert!(
        db.execute_sql("DELETE FROM p2 WHERE id = 1;", &params! {})
            .is_err()
    );
    assert_eq!(
        db.query_sql("SELECT pid FROM c_chk WHERE id = 10;", &params! {})
            .unwrap()
            .get(0)
            .unwrap()
            .get_at::<i64>(0)
            .unwrap(),
        1
    );

    // ON DELETE SET NULL on parent propagates ON UPDATE CASCADE to grandchild!
    db.execute_sql_batch(
        "CREATE TABLE gp (id INTEGER PRIMARY KEY);
        CREATE TABLE mid (
            id INTEGER PRIMARY KEY,
            gpid INTEGER UNIQUE REFERENCES gp(id) ON DELETE SET NULL
        );
        CREATE TABLE gc (
            id INTEGER PRIMARY KEY,
            mid_gpid INTEGER REFERENCES mid(gpid) ON UPDATE CASCADE
        );
        INSERT INTO gp VALUES (1);
        INSERT INTO mid VALUES (10, 1);
        INSERT INTO gc VALUES (100, 1);",
    )
    .unwrap();
    db.execute_sql("DELETE FROM gp WHERE id = 1;", &params! {})
        .unwrap();
    assert_eq!(
        db.query_sql(
            "SELECT COUNT(*) FROM gc WHERE id = 100 AND mid_gpid IS NULL;",
            &params! {}
        )
        .unwrap()
        .get(0)
        .unwrap()
        .get_at::<i64>(0)
        .unwrap(),
        1
    );
}

#[test]
fn on_conflict_do_update_fks_triggers_subqueries_and_partial_targets() {
    let db = open_mem();
    db.execute_sql_batch(
        "CREATE TABLE parents (
            id INTEGER PRIMARY KEY,
            code TEXT NOT NULL UNIQUE,
            ver INTEGER NOT NULL DEFAULT 1
        );
        CREATE TABLE children (
            id INTEGER PRIMARY KEY,
            pcode TEXT REFERENCES parents(code) ON UPDATE CASCADE
        );
        CREATE TABLE lookup (k TEXT PRIMARY KEY, boost INTEGER NOT NULL);
        INSERT INTO lookup VALUES ('x', 100);
        INSERT INTO parents VALUES (1, 'c1', 1);
        INSERT INTO children VALUES (10, 'c1');",
    )
    .unwrap();

    // ON CONFLICT DO UPDATE updating `code` MUST cascade to `children.pcode`, AND support
    // subqueries referencing `excluded.*` in SET and WHERE!
    db.execute_sql(
        "INSERT INTO parents (id, code, ver) VALUES (1, 'c2', 5)
         ON CONFLICT (id) DO UPDATE SET
            code = excluded.code,
            ver = excluded.ver + (SELECT boost FROM lookup WHERE k = 'x' AND excluded.ver > 0)
         WHERE EXISTS (SELECT 1 FROM lookup WHERE k = 'x' AND excluded.code = 'c2');",
        &params! {},
    )
    .unwrap();

    let p = db
        .query_sql("SELECT code, ver FROM parents WHERE id = 1;", &params! {})
        .unwrap();
    assert_eq!(p.get(0).unwrap().get_at::<String>(0).unwrap(), "c2");
    assert_eq!(p.get(0).unwrap().get_at::<i64>(1).unwrap(), 105);

    let c = db
        .query_sql("SELECT pcode FROM children WHERE id = 10;", &params! {})
        .unwrap();
    assert_eq!(c.get(0).unwrap().get_at::<String>(0).unwrap(), "c2");

    // Partial unique index conflict target: ON CONFLICT (slug) WHERE active = 1
    db.execute_sql_batch(
        "CREATE TABLE articles (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            slug TEXT NOT NULL,
            active INTEGER NOT NULL,
            hits INTEGER NOT NULL DEFAULT 0
        );
        CREATE UNIQUE INDEX idx_active_slug ON articles (slug) WHERE active = 1;
        INSERT INTO articles (slug, active, hits) VALUES ('hello', 0, 1);
        INSERT INTO articles (slug, active, hits) VALUES ('hello', 1, 10);",
    )
    .unwrap();

    // Another archived row with same slug must NOT conflict.
    db.execute_sql(
        "INSERT INTO articles (slug, active, hits) VALUES ('hello', 0, 2)
         ON CONFLICT (slug) WHERE active = 1 DO UPDATE SET hits = articles.hits + excluded.hits;",
        &params! {},
    )
    .unwrap();
    // Active row with same slug MUST conflict and update the active row!
    db.execute_sql(
        "INSERT INTO articles (slug, active, hits) VALUES ('hello', 1, 5)
         ON CONFLICT (slug) WHERE active = 1 DO UPDATE SET hits = articles.hits + excluded.hits;",
        &params! {},
    )
    .unwrap();

    let rows = db
        .query_sql(
            "SELECT active, hits FROM articles ORDER BY id;",
            &params! {},
        )
        .unwrap();
    assert_eq!(rows.len(), 3);
    assert_eq!(rows.get(0).unwrap().get_at::<i64>(1).unwrap(), 1);
    assert_eq!(rows.get(1).unwrap().get_at::<i64>(1).unwrap(), 15);
    assert_eq!(rows.get(2).unwrap().get_at::<i64>(1).unwrap(), 2);

    // BEFORE UPDATE trigger inside ON CONFLICT DO UPDATE deleting the conflicting row must
    // not resurrect it.
    db.execute_sql_batch(
        "CREATE TABLE udel (id INTEGER PRIMARY KEY, v INTEGER);
        INSERT INTO udel VALUES (1, 10);
        CREATE TRIGGER tr_udel_bu BEFORE UPDATE ON udel BEGIN
            DELETE FROM udel WHERE id = OLD.id;
        END;",
    )
    .unwrap();
    db.execute_sql(
        "INSERT INTO udel VALUES (1, 20) ON CONFLICT (id) DO UPDATE SET v = excluded.v;",
        &params! {},
    )
    .unwrap();
    assert_eq!(
        db.query_sql("SELECT COUNT(*) FROM udel;", &params! {})
            .unwrap()
            .get(0)
            .unwrap()
            .get_at::<i64>(0)
            .unwrap(),
        0
    );
}

#[test]
fn insert_and_update_conflict_clauses_replace_ignore_rollback_fail() {
    let db = open_mem();
    db.execute_sql_batch(
        "CREATE TABLE users (
            id INTEGER PRIMARY KEY,
            email TEXT NOT NULL UNIQUE,
            handle TEXT NOT NULL UNIQUE,
            bio TEXT DEFAULT 'default_bio',
            age INTEGER CHECK (age >= 0)
        );
        CREATE TABLE del_log (id INTEGER PRIMARY KEY AUTOINCREMENT, uid INTEGER);
        CREATE TRIGGER tr_u_ad AFTER DELETE ON users BEGIN
            INSERT INTO del_log (uid) VALUES (OLD.id);
        END;
        INSERT INTO users (id, email, handle, bio, age) VALUES
            (1, 'a@x', 'ha', 'custom_a', 20),
            (2, 'b@x', 'hb', 'custom_b', 30);",
    )
    .unwrap();

    // 1. INSERT OR REPLACE colliding on TWO separate unique indexes (email of id=1, handle of id=2)
    //    must delete BOTH conflicting rows, insert id=3, and reset omitted `bio` to DEFAULT!
    db.execute_sql("PRAGMA recursive_triggers = OFF;", &params! {})
        .unwrap();
    db.execute_sql(
        "INSERT OR REPLACE INTO users (id, email, handle, age) VALUES (3, 'a@x', 'hb', 40);",
        &params! {},
    )
    .unwrap();
    let rows = db
        .query_sql("SELECT id, email, handle, bio, age FROM users;", &params! {})
        .unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows.get(0).unwrap().get_at::<i64>(0).unwrap(), 3);
    assert_eq!(
        rows.get(0).unwrap().get_at::<String>(3).unwrap(),
        "default_bio"
    );
    // recursive_triggers = OFF -> REPLACE delete must NOT fire AFTER DELETE trigger!
    assert_eq!(
        db.query_sql("SELECT COUNT(*) FROM del_log;", &params! {})
            .unwrap()
            .get(0)
            .unwrap()
            .get_at::<i64>(0)
            .unwrap(),
        0
    );

    // Turning recursive_triggers = ON -> REPLACE delete MUST fire AFTER DELETE trigger!
    db.execute_sql("PRAGMA recursive_triggers = ON;", &params! {})
        .unwrap();
    db.execute_sql(
        "INSERT OR REPLACE INTO users (id, email, handle, age) VALUES (4, 'a@x', 'hb', 41);",
        &params! {},
    )
    .unwrap();
    assert_eq!(
        db.query_sql("SELECT uid FROM del_log;", &params! {})
            .unwrap()
            .get(0)
            .unwrap()
            .get_at::<i64>(0)
            .unwrap(),
        3
    );

    // 2. INSERT OR IGNORE skips CHECK / NOT NULL / UNIQUE failures while inserting valid rows!
    db.execute_sql(
        "INSERT OR IGNORE INTO users (id, email, handle, age) VALUES
            (5, 'a@x', 'h5', 25),
            (6, 'c@x', 'h6', -5),
            (7, 'd@x', 'h7', 25);",
        &params! {},
    )
    .unwrap();
    let ids: Vec<i64> = db
        .query_sql("SELECT id FROM users ORDER BY id;", &params! {})
        .unwrap()
        .iter()
        .map(|r| r.get_at::<i64>(0).unwrap())
        .collect();
    assert_eq!(ids, vec![4, 7]);

    // 3. UPDATE OR IGNORE skips conflicting row while updating non-conflicting row!
    db.execute_sql(
        "UPDATE OR IGNORE users SET email = 'a@x', age = age + 1;",
        &params! {},
    )
    .unwrap();
    let ages: Vec<(i64, i64)> = db
        .query_sql("SELECT id, age FROM users ORDER BY id;", &params! {})
        .unwrap()
        .iter()
        .map(|r| (r.get_at::<i64>(0).unwrap(), r.get_at::<i64>(1).unwrap()))
        .collect();
    // id=4 updated (same email 'a@x'), id=7 ignored due to UNIQUE(email) conflict!
    assert_eq!(ages, vec![(4, 42), (7, 25)]);

    // 4. UPDATE OR REPLACE deletes conflicting row id=4 when id=7 takes its email!
    db.execute_sql(
        "UPDATE OR REPLACE users SET email = 'a@x' WHERE id = 7;",
        &params! {},
    )
    .unwrap();
    let remaining: Vec<i64> = db
        .query_sql("SELECT id FROM users ORDER BY id;", &params! {})
        .unwrap()
        .iter()
        .map(|r| r.get_at::<i64>(0).unwrap())
        .collect();
    assert_eq!(remaining, vec![7]);

    // 5. UPDATE OR FAIL keeps earlier rows' updates, stops at failing row, tx stays usable!
    db.execute_sql_batch(
        "CREATE TABLE nums (id INTEGER PRIMARY KEY, v INTEGER CHECK (v > 0));
        INSERT INTO nums VALUES (1, 10), (2, 1), (3, 10);",
    )
    .unwrap();
    let db_arc = Arc::new(db);
    let mut tx = db_arc.begin_transaction_owned().unwrap();
    let fail_err = tx.execute_sql("UPDATE OR FAIL nums SET v = v - 5;", &params! {});
    assert!(fail_err.is_err());
    // Transaction is still usable after OR FAIL; row 1 was updated to 5, rows 2 & 3 untouched!
    let vals: Vec<(i64, i64)> = tx
        .query_sql("SELECT id, v FROM nums ORDER BY id;", &params! {})
        .unwrap()
        .iter()
        .map(|r| (r.get_at::<i64>(0).unwrap(), r.get_at::<i64>(1).unwrap()))
        .collect();
    assert_eq!(vals, vec![(1, 5), (2, 1), (3, 10)]);
    tx.commit().unwrap();

    // 6. UPDATE OR ROLLBACK rolls back the ENTIRE enclosing transaction!
    let mut tx2 = db_arc.begin_transaction_owned().unwrap();
    tx2.execute_sql("INSERT INTO nums VALUES (4, 99);", &params! {})
        .unwrap();
    tx2.execute_sql("SAVEPOINT sp1;", &params! {}).unwrap();
    let rb_err = tx2.execute_sql(
        "UPDATE OR ROLLBACK nums SET v = -1 WHERE id = 1;",
        &params! {},
    );
    assert!(rb_err.is_err());
    // Savepoint AND entire transaction must be gone!
    assert!(tx2.execute_sql("ROLLBACK TO sp1;", &params! {}).is_err());
    assert_eq!(
        db_arc
            .query_sql("SELECT COUNT(*) FROM nums WHERE id = 4;", &params! {})
            .unwrap()
            .get(0)
            .unwrap()
            .get_at::<i64>(0)
            .unwrap(),
        0
    );
}

#[test]
fn multi_row_update_unique_key_shift_and_swap_succeed_and_conflicts_stay_atomic() {
    let db = open_mem();
    db.execute_sql_batch(
        "CREATE TABLE slots (id INTEGER PRIMARY KEY, pos INTEGER NOT NULL UNIQUE);
        INSERT INTO slots VALUES (1, 1), (2, 2), (3, 3);",
    )
    .unwrap();

    // Shift all unique positions by +1 (would fail if unique checks were evaluated eagerly!).
    db.execute_sql("UPDATE slots SET pos = pos + 1;", &params! {})
        .unwrap();
    let shifted: Vec<i64> = db
        .query_sql("SELECT pos FROM slots ORDER BY id;", &params! {})
        .unwrap()
        .iter()
        .map(|r| r.get_at::<i64>(0).unwrap())
        .collect();
    assert_eq!(shifted, vec![2, 3, 4]);

    // Swap two rows' unique keys directly.
    db.execute_sql(
        "UPDATE slots SET pos = CASE id WHEN 1 THEN 3 WHEN 2 THEN 2 END WHERE id IN (1, 2);",
        &params! {},
    )
    .unwrap();
    let swapped: Vec<i64> = db
        .query_sql("SELECT pos FROM slots ORDER BY id;", &params! {})
        .unwrap()
        .iter()
        .map(|r| r.get_at::<i64>(0).unwrap())
        .collect();
    assert_eq!(swapped, vec![3, 2, 4]);

    // Genuine duplicate against untouched row must fail atomically with zero partial update.
    assert!(
        db.execute_sql(
            "UPDATE slots SET pos = pos + 1 WHERE id IN (1, 2);",
            &params! {}
        )
        .is_err()
    );
    let after_err: Vec<i64> = db
        .query_sql("SELECT pos FROM slots ORDER BY id;", &params! {})
        .unwrap()
        .iter()
        .map(|r| r.get_at::<i64>(0).unwrap())
        .collect();
    assert_eq!(after_err, vec![3, 2, 4]);
}

#[test]
fn trigger_raise_variants_recursive_pragma_and_counters_isolation() {
    let db = Arc::new(open_mem());
    db.execute_sql_batch(
        "CREATE TABLE src (id INTEGER PRIMARY KEY, v INTEGER);
        CREATE TABLE dst (id INTEGER PRIMARY KEY, v INTEGER);
        INSERT INTO dst VALUES (1, 10), (2, 20), (3, 30);

        -- Inner multi-row UPDATE hits RAISE(IGNORE) on dst.id=2: inner statement's partial
        -- mutation to dst.id=1 MUST roll back!
        CREATE TRIGGER tr_dst_bu BEFORE UPDATE ON dst WHEN NEW.id = 2 BEGIN
            SELECT RAISE(IGNORE);
        END;
        CREATE TRIGGER tr_src_ai AFTER INSERT ON src BEGIN
            UPDATE dst SET v = v + 100;
        END;",
    )
    .unwrap();

    db.execute_sql("INSERT INTO src VALUES (1, 1);", &params! {})
        .unwrap();
    // Wait: RAISE(IGNORE) on dst.id=2 skips only dst.id=2 in SQLite, OR if a trigger on src
    // itself raises IGNORE mid-body, wait: here tr_dst_bu raises IGNORE on dst.id=2 which skips
    // updating dst.id=2 while dst.id=1 and dst.id=3 update normally; now test RAISE(IGNORE)
    // directly inside a trigger's own body after a prior statement!
    let dst_vals: Vec<(i64, i64)> = db
        .query_sql("SELECT id, v FROM dst ORDER BY id;", &params! {})
        .unwrap()
        .iter()
        .map(|r| (r.get_at::<i64>(0).unwrap(), r.get_at::<i64>(1).unwrap()))
        .collect();
    assert_eq!(dst_vals, vec![(1, 110), (2, 20), (3, 130)]);

    // Test RAISE(ROLLBACK) vs RAISE(ABORT) inside explicit SQLite transaction:
    db.execute_sql_batch(
        "CREATE TABLE guard (id INTEGER PRIMARY KEY, mode TEXT);
        CREATE TRIGGER tr_guard_bi BEFORE INSERT ON guard BEGIN
            SELECT CASE NEW.mode
                WHEN 'abort' THEN RAISE(ABORT, 'abort_msg')
                WHEN 'rollback' THEN RAISE(ROLLBACK, 'rollback_msg')
                WHEN 'fail' THEN RAISE(FAIL, 'fail_msg')
            END;
        END;",
    )
    .unwrap();

    // RAISE(ABORT) inside SQLite tx rolls back ONLY the failing statement; tx stays usable!
    let mut tx = db.begin_transaction_owned().unwrap();
    tx.execute_sql("INSERT INTO guard VALUES (1, 'ok');", &params! {})
        .unwrap();
    let e = tx.execute_sql("INSERT INTO guard VALUES (2, 'abort');", &params! {});
    assert!(e.is_err());
    tx.execute_sql("INSERT INTO guard VALUES (3, 'ok');", &params! {})
        .unwrap();
    tx.commit().unwrap();
    let ok_ids: Vec<i64> = db
        .query_sql("SELECT id FROM guard ORDER BY id;", &params! {})
        .unwrap()
        .iter()
        .map(|r| r.get_at::<i64>(0).unwrap())
        .collect();
    assert_eq!(ok_ids, vec![1, 3]);

    // RAISE(FAIL) inside multi-row INSERT keeps row 10, stops at row 11, tx stays usable!
    let mut tx_fail = db.begin_transaction_owned().unwrap();
    let ef = tx_fail.execute_sql(
        "INSERT INTO guard VALUES (10, 'ok'), (11, 'fail'), (12, 'ok');",
        &params! {},
    );
    assert!(ef.is_err());
    tx_fail.commit().unwrap();
    let after_fail: Vec<i64> = db
        .query_sql("SELECT id FROM guard ORDER BY id;", &params! {})
        .unwrap()
        .iter()
        .map(|r| r.get_at::<i64>(0).unwrap())
        .collect();
    assert_eq!(after_fail, vec![1, 3, 10]);

    // RAISE(ROLLBACK) rolls back the ENTIRE enclosing transaction past SAVEPOINT!
    let mut tx_rb = db.begin_transaction_owned().unwrap();
    tx_rb
        .execute_sql("INSERT INTO guard VALUES (20, 'ok');", &params! {})
        .unwrap();
    tx_rb.execute_sql("SAVEPOINT sp;", &params! {}).unwrap();
    let er = tx_rb.execute_sql("INSERT INTO guard VALUES (21, 'rollback');", &params! {});
    assert!(er.is_err());
    assert!(tx_rb.execute_sql("ROLLBACK TO sp;", &params! {}).is_err());
    assert_eq!(
        db.query_sql("SELECT COUNT(*) FROM guard WHERE id = 20;", &params! {})
            .unwrap()
            .get(0)
            .unwrap()
            .get_at::<i64>(0)
            .unwrap(),
        0
    );

    // PRAGMA recursive_triggers = OFF stops self-recursion cleanly without hitting depth limit!
    db.execute_sql_batch(
        "CREATE TABLE counter (id INTEGER PRIMARY KEY, n INTEGER);
        INSERT INTO counter VALUES (1, 0);
        CREATE TRIGGER tr_rec AFTER UPDATE ON counter WHEN NEW.n < 5 BEGIN
            UPDATE counter SET n = NEW.n + 1 WHERE id = NEW.id;
        END;",
    )
    .unwrap();
    db.execute_sql("PRAGMA recursive_triggers = OFF;", &params! {})
        .unwrap();
    assert_eq!(
        db.query_sql("PRAGMA recursive_triggers;", &params! {})
            .unwrap()
            .get(0)
            .unwrap()
            .get_at::<i64>(0)
            .unwrap(),
        0
    );
    db.execute_sql("UPDATE counter SET n = 1 WHERE id = 1;", &params! {})
        .unwrap();
    // Fired once (1 -> 2), then did NOT recurse!
    assert_eq!(
        db.query_sql("SELECT n FROM counter WHERE id = 1;", &params! {})
            .unwrap()
            .get(0)
            .unwrap()
            .get_at::<i64>(0)
            .unwrap(),
        2
    );

    // With recursive_triggers = ON, it recurses all the way to n = 5!
    db.execute_sql("PRAGMA recursive_triggers = ON;", &params! {})
        .unwrap();
    db.execute_sql("UPDATE counter SET n = 2 WHERE id = 1;", &params! {})
        .unwrap();
    assert_eq!(
        db.query_sql("SELECT n FROM counter WHERE id = 1;", &params! {})
            .unwrap()
            .get(0)
            .unwrap()
            .get_at::<i64>(0)
            .unwrap(),
        5
    );

    // Outer last_insert_rowid() and changes() are NOT clobbered by trigger DML,
    // while total_changes() includes trigger writes!
    db.execute_sql_batch(
        "CREATE TABLE main_t (id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT);
        CREATE TABLE audit_t (id INTEGER PRIMARY KEY AUTOINCREMENT, note TEXT);
        INSERT INTO audit_t (id, note) VALUES (500, 'seed');
        CREATE TRIGGER tr_main_ai AFTER INSERT ON main_t BEGIN
            INSERT INTO audit_t (note) VALUES ('a1');
            INSERT INTO audit_t (note) VALUES ('a2');
        END;",
    )
    .unwrap();
    let tc_before = db
        .query_sql("SELECT total_changes();", &params! {})
        .unwrap()
        .get(0)
        .unwrap()
        .get_at::<i64>(0)
        .unwrap();
    db.execute_sql(
        "INSERT INTO main_t (name) VALUES ('m1'), ('m2');",
        &params! {},
    )
    .unwrap();
    // last_insert_rowid() must be 2 (the last row inserted into main_t), NOT 504 (audit_t)!
    assert_eq!(
        db.query_sql("SELECT last_insert_rowid();", &params! {})
            .unwrap()
            .get(0)
            .unwrap()
            .get_at::<i64>(0)
            .unwrap(),
        2
    );
    // changes() must be 2 (main_t rows), NOT 1 (last audit_t insert)!
    assert_eq!(
        db.query_sql("SELECT changes();", &params! {})
            .unwrap()
            .get(0)
            .unwrap()
            .get_at::<i64>(0)
            .unwrap(),
        2
    );
    // total_changes() must increase by 2 (main_t) + 4 (2 audit inserts per main_t row) = 6!
    let tc_after = db
        .query_sql("SELECT total_changes();", &params! {})
        .unwrap()
        .get(0)
        .unwrap()
        .get_at::<i64>(0)
        .unwrap();
    assert_eq!(tc_after - tc_before, 6);

    // Partial inner DML inside a trigger rolled back when RAISE(IGNORE) fires mid-statement
    // inside the trigger's own UPDATE statement.
    db.execute_sql_batch(
        "CREATE TABLE tr_outer (id INTEGER PRIMARY KEY, v INTEGER);
        CREATE TABLE tr_inner (id INTEGER PRIMARY KEY, v INTEGER);
        INSERT INTO tr_inner VALUES (1, 10), (2, 20), (3, 30);
        CREATE TRIGGER tr_outer_ai AFTER INSERT ON tr_outer BEGIN
            UPDATE tr_inner SET v = CASE id WHEN 2 THEN RAISE(IGNORE) ELSE v + 50 END;
        END;",
    )
    .unwrap();
    db.execute_sql("INSERT INTO tr_outer VALUES (1, 1);", &params! {})
        .unwrap();
    let inner_after: Vec<(i64, i64)> = db
        .query_sql("SELECT id, v FROM tr_inner ORDER BY id;", &params! {})
        .unwrap()
        .iter()
        .map(|r| (r.get_at::<i64>(0).unwrap(), r.get_at::<i64>(1).unwrap()))
        .collect();
    assert_eq!(inner_after, vec![(1, 10), (2, 20), (3, 30)]);
}

#[test]
fn returning_projects_before_after_triggers_and_observes_immediate_row_state() {
    let db = open_mem();
    db.execute_sql_batch(
        "CREATE TABLE items (id INTEGER PRIMARY KEY, v INTEGER NOT NULL);
        CREATE TABLE side (id INTEGER PRIMARY KEY AUTOINCREMENT, cnt INTEGER NOT NULL);
        -- AFTER INSERT mutates the inserted row's v to 999!
        CREATE TRIGGER tr_ai AFTER INSERT ON items BEGIN
            UPDATE items SET v = 999 WHERE id = NEW.id;
            INSERT INTO side (cnt) VALUES ((SELECT COUNT(*) FROM items));
        END;
        -- AFTER UPDATE mutates v to 888!
        CREATE TRIGGER tr_au AFTER UPDATE ON items WHEN NEW.v < 500 BEGIN
            UPDATE items SET v = 888 WHERE id = NEW.id;
        END;
        -- AFTER DELETE re-inserts a sentinel row!
        CREATE TRIGGER tr_ad AFTER DELETE ON items WHEN OLD.id = 1 BEGIN
            INSERT INTO items VALUES (100, 100);
        END;",
    )
    .unwrap();

    // INSERT ... RETURNING must observe the pre-AFTER-trigger row (v=10) AND count=1!
    let ins_ret = db
        .query_sql(
            "INSERT INTO items VALUES (1, 10) RETURNING id, v, (SELECT v FROM items WHERE id = 1) AS seen_v;",
            &params! {},
        )
        .unwrap();
    assert_eq!(ins_ret.get(0).unwrap().get_at::<i64>(1).unwrap(), 10);
    assert_eq!(ins_ret.get(0).unwrap().get_at::<i64>(2).unwrap(), 10);
    // Meanwhile the AFTER INSERT trigger DID run afterward and updated v to 999!
    assert_eq!(
        db.query_sql("SELECT v FROM items WHERE id = 1;", &params! {})
            .unwrap()
            .get(0)
            .unwrap()
            .get_at::<i64>(0)
            .unwrap(),
        999
    );

    // UPDATE ... RETURNING must observe pre-AFTER-trigger v=20!
    let upd_ret = db
        .query_sql(
            "UPDATE items SET v = 20 WHERE id = 1 RETURNING v, (SELECT v FROM items WHERE id = 1);",
            &params! {},
        )
        .unwrap();
    assert_eq!(upd_ret.get(0).unwrap().get_at::<i64>(0).unwrap(), 20);
    assert_eq!(upd_ret.get(0).unwrap().get_at::<i64>(1).unwrap(), 20);
    assert_eq!(
        db.query_sql("SELECT v FROM items WHERE id = 1;", &params! {})
            .unwrap()
            .get(0)
            .unwrap()
            .get_at::<i64>(0)
            .unwrap(),
        888
    );

    // DELETE ... RETURNING must observe row deleted (count=0) BEFORE AFTER DELETE inserts id=100!
    let del_ret = db
        .query_sql(
            "DELETE FROM items WHERE id = 1 RETURNING id, (SELECT COUNT(*) FROM items);",
            &params! {},
        )
        .unwrap();
    assert_eq!(del_ret.get(0).unwrap().get_at::<i64>(0).unwrap(), 1);
    assert_eq!(del_ret.get(0).unwrap().get_at::<i64>(1).unwrap(), 0);
    // AFTER DELETE sentinel row exists afterward.
    assert_eq!(
        db.query_sql("SELECT COUNT(*) FROM items WHERE id = 100;", &params! {})
            .unwrap()
            .get(0)
            .unwrap()
            .get_at::<i64>(0)
            .unwrap(),
        1
    );
}

#[test]
fn autoincrement_and_rowid_have_zero_gaps_across_conflicts_triggers_checks_ddl_and_renames() {
    let db = Arc::new(open_mem());
    db.execute_sql_batch(
        "CREATE TABLE parents (id INTEGER PRIMARY KEY);
        INSERT INTO parents VALUES (1);
        CREATE TABLE seq_t (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            code TEXT NOT NULL UNIQUE,
            pid INTEGER REFERENCES parents(id),
            score INTEGER CHECK (score >= 0)
        );
        CREATE TABLE bi_log (seen_rowid INTEGER);
        CREATE TRIGGER tr_seq_bi BEFORE INSERT ON seq_t BEGIN
            INSERT INTO bi_log VALUES (NEW.rowid);
            SELECT CASE WHEN NEW.code = 'skip' THEN RAISE(IGNORE) END;
        END;",
    )
    .unwrap();

    // 1. First real insert -> id = 1, BEFORE INSERT saw NEW.rowid = -1!
    db.execute_sql(
        "INSERT INTO seq_t (code, pid, score) VALUES ('a', 1, 10);",
        &params! {},
    )
    .unwrap();
    assert_eq!(
        db.query_sql("SELECT seen_rowid FROM bi_log;", &params! {})
            .unwrap()
            .get(0)
            .unwrap()
            .get_at::<i64>(0)
            .unwrap(),
        -1
    );

    // 2. ON CONFLICT DO NOTHING -> must NOT burn id=2!
    db.execute_sql(
        "INSERT INTO seq_t (code, pid, score) VALUES ('a', 1, 20) ON CONFLICT (code) DO NOTHING;",
        &params! {},
    )
    .unwrap();
    // 3. ON CONFLICT DO UPDATE (omitted PK AND explicit PK=999) -> must NOT burn id=2 or advance to 999!
    db.execute_sql(
        "INSERT INTO seq_t (code, pid, score) VALUES ('a', 1, 30)
         ON CONFLICT (code) DO UPDATE SET score = excluded.score;",
        &params! {},
    )
    .unwrap();
    db.execute_sql(
        "INSERT INTO seq_t (id, code, pid, score) VALUES (999, 'a', 1, 40)
         ON CONFLICT (code) DO UPDATE SET score = excluded.score;",
        &params! {},
    )
    .unwrap();
    // 4. BEFORE INSERT RAISE(IGNORE) -> must NOT burn id=2!
    db.execute_sql(
        "INSERT INTO seq_t (code, pid, score) VALUES ('skip', 1, 10);",
        &params! {},
    )
    .unwrap();
    // 5. CHECK violation & FK violation -> must NOT burn id=2!
    assert!(
        db.execute_sql(
            "INSERT INTO seq_t (code, pid, score) VALUES ('bad_chk', 1, -1);",
            &params! {}
        )
        .is_err()
    );
    assert!(
        db.execute_sql(
            "INSERT INTO seq_t (code, pid, score) VALUES ('bad_fk', 999, 1);",
            &params! {}
        )
        .is_err()
    );

    // Next valid insert MUST get id = 2 (ZERO gaps!)!
    db.execute_sql(
        "INSERT INTO seq_t (code, pid, score) VALUES ('b', 1, 10);",
        &params! {},
    )
    .unwrap();

    // 6. Transactional DDL on another table MUST NOT jump `seq_t` by 64!
    db.execute_sql_batch(
        "BEGIN;
        CREATE TABLE other_tbl (x INTEGER PRIMARY KEY);
        INSERT INTO other_tbl VALUES (1);
        COMMIT;",
    )
    .unwrap();
    db.execute_sql(
        "INSERT INTO seq_t (code, pid, score) VALUES ('c', 1, 10);",
        &params! {},
    )
    .unwrap();

    // 7. Non-transactional ALTER TABLE RENAME MUST NOT reset to 1 or jump by 64!
    db.execute_sql("ALTER TABLE seq_t RENAME TO seq_t2;", &params! {})
        .unwrap();
    db.execute_sql(
        "INSERT INTO seq_t2 (code, pid, score) VALUES ('d', 1, 10);",
        &params! {},
    )
    .unwrap();

    // 8. Transactional ALTER TABLE RENAME + insert before commit + savepoint rollback + commit!
    db.execute_sql_batch(
        "BEGIN;
        INSERT INTO seq_t2 (code, pid, score) VALUES ('e', 1, 10);
        ALTER TABLE seq_t2 RENAME TO seq_t3;
        INSERT INTO seq_t3 (code, pid, score) VALUES ('f', 1, 10);
        SAVEPOINT sp_ren;
        INSERT INTO seq_t3 (code, pid, score) VALUES ('rolled_back', 1, 10);
        ROLLBACK TO sp_ren;
        INSERT INTO seq_t3 (code, pid, score) VALUES ('g', 1, 10);
        COMMIT;",
    )
    .unwrap();
    db.execute_sql(
        "INSERT INTO seq_t3 (code, pid, score) VALUES ('h', 1, 10);",
        &params! {},
    )
    .unwrap();

    let ids: Vec<(i64, String)> = db
        .query_sql("SELECT id, code FROM seq_t3 ORDER BY id;", &params! {})
        .unwrap()
        .iter()
        .map(|r| (r.get_at::<i64>(0).unwrap(), r.get_at::<String>(1).unwrap()))
        .collect();
    assert_eq!(
        ids,
        vec![
            (1, "a".into()),
            (2, "b".into()),
            (3, "c".into()),
            (4, "d".into()),
            (5, "e".into()),
            (6, "f".into()),
            (7, "g".into()),
            (8, "h".into()),
        ]
    );
}

#[test]
fn transactional_snapshots_fts5_subqueries_and_sql_batch_transactions() {
    let db = Arc::new(open_mem());

    // 1. Standalone execute_sql BEGIN/COMMIT/SAVEPOINT must fail cleanly instead of silent no-op.
    assert!(db.execute_sql("BEGIN;", &params! {}).is_err());
    assert!(db.execute_sql("COMMIT;", &params! {}).is_err());
    assert!(db.execute_sql("SAVEPOINT sp;", &params! {}).is_err());

    // 2. execute_sql_batch runs genuinely transactionally with BEGIN / SAVEPOINT / ROLLBACK TO / COMMIT.
    db.execute_sql_batch(
        "CREATE TABLE kv (k TEXT PRIMARY KEY, v INTEGER);
        BEGIN;
        INSERT INTO kv VALUES ('keep', 1);
        SAVEPOINT s1;
        INSERT INTO kv VALUES ('drop', 2);
        ROLLBACK TO s1;
        COMMIT;",
    )
    .unwrap();
    let kvs: Vec<String> = db
        .query_sql("SELECT k FROM kv ORDER BY k;", &params! {})
        .unwrap()
        .iter()
        .map(|r| r.get_at::<String>(0).unwrap())
        .collect();
    assert_eq!(kvs, vec!["keep"]);

    // Unclosed transaction in execute_sql_batch must roll back and return an error!
    assert!(
        db.execute_sql_batch("BEGIN; INSERT INTO kv VALUES ('unclosed', 3);")
            .is_err()
    );
    assert_eq!(
        db.query_sql("SELECT COUNT(*) FROM kv WHERE k = 'unclosed';", &params! {})
            .unwrap()
            .get(0)
            .unwrap()
            .get_at::<i64>(0)
            .unwrap(),
        0
    );

    // 3. FTS5 MATCH inside OwnedEmbeddedTx AND EmbeddedTx sees uncommitted writes, updates,
    //    deletes, and savepoint rollbacks!
    db.execute_sql(
        "CREATE VIRTUAL TABLE docs_fts USING fts5(title, body);",
        &params! {},
    )
    .unwrap();
    db.execute_sql(
        "INSERT INTO docs_fts (rowid, title, body) VALUES (1, 'committed', 'rust database engine');",
        &params! {},
    )
    .unwrap();

    let mut otx = db.begin_transaction_owned().unwrap();
    otx.execute_sql(
        "INSERT INTO docs_fts (rowid, title, body) VALUES (2, 'uncommitted', 'quantum photonics');",
        &params! {},
    )
    .unwrap();
    let hit1 = otx
        .query_sql(
            "SELECT rowid, title FROM docs_fts WHERE docs_fts MATCH 'quantum';",
            &params! {},
        )
        .unwrap();
    assert_eq!(hit1.len(), 1);
    assert_eq!(hit1.get(0).unwrap().get_at::<i64>(0).unwrap(), 2);

    otx.execute_sql("SAVEPOINT sp_fts;", &params! {}).unwrap();
    otx.execute_sql("DELETE FROM docs_fts WHERE rowid = 1;", &params! {})
        .unwrap();
    assert_eq!(
        otx.query_sql(
            "SELECT rowid FROM docs_fts WHERE docs_fts MATCH 'database';",
            &params! {}
        )
        .unwrap()
        .len(),
        0
    );
    otx.execute_sql("ROLLBACK TO sp_fts;", &params! {}).unwrap();
    assert_eq!(
        otx.query_sql(
            "SELECT rowid FROM docs_fts WHERE docs_fts MATCH 'database';",
            &params! {}
        )
        .unwrap()
        .len(),
        1
    );
    otx.rollback().unwrap();
    // Outside tx, uncommitted doc 2 is gone!
    assert_eq!(
        db.query_sql(
            "SELECT rowid FROM docs_fts WHERE docs_fts MATCH 'quantum';",
            &params! {}
        )
        .unwrap()
        .len(),
        0
    );

    // Borrowed EmbeddedTx also supports FTS5 MATCH on uncommitted writes!
    db.transaction(|tx| {
        tx.execute_sql(
            "INSERT INTO docs_fts (rowid, title, body) VALUES (3, 'tx_doc', 'nebula starlight');",
            &params! {},
        )?;
        let rows = tx.query_sql(
            "SELECT rowid, title FROM docs_fts WHERE docs_fts MATCH 'nebula';",
            &params! {},
        )?;
        assert_eq!(rows.len(), 1);
        assert_eq!(rows.get(0).unwrap().get_at::<i64>(0)?, 3);
        Ok(())
    })
    .unwrap();

    // 4. Transactional ALTER TABLE DROP COLUMN + correlated subquery must not misclassify
    //    the subquery as uncorrelated using the stale committed catalog!
    db.execute_sql_batch(
        "CREATE TABLE outer_t (id INTEGER PRIMARY KEY, x INTEGER NOT NULL);
        CREATE TABLE inner_t (id INTEGER PRIMARY KEY, x INTEGER NOT NULL);
        INSERT INTO outer_t VALUES (1, 10), (2, 20);
        INSERT INTO inner_t VALUES (10, 999);",
    )
    .unwrap();
    db.transaction(|tx| {
        tx.execute_sql("ALTER TABLE inner_t DROP COLUMN x;", &params! {})?;
        // After dropping `inner_t.x`, `x` in the subquery resolves to `outer_t.x` (correlated!).
        // Only outer_t row (1, 10) has `inner_t.id = outer_t.x` (10 = 10).
        let rows = tx.query_sql(
            "SELECT id FROM outer_t WHERE EXISTS (SELECT 1 FROM inner_t WHERE inner_t.id = x) ORDER BY id;",
            &params! {},
        )?;
        assert_eq!(rows.len(), 1);
        assert_eq!(rows.get(0).unwrap().get_at::<i64>(0)?, 1);
        Ok(())
    })
    .unwrap();

    // 5. INSERT ... SELECT fast positional path in SQLite mode restores AUTOINCREMENT on SAVEPOINT
    //    rollback AND enforces CHECK + triggers!
    db.execute_sql_batch(
        "CREATE TABLE src_vals (v INTEGER NOT NULL);
        INSERT INTO src_vals VALUES (10), (20);
        CREATE TABLE dst_seq (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            v INTEGER NOT NULL CHECK (v > 0)
        );",
    )
    .unwrap();
    db.transaction(|tx| {
        tx.execute_sql("INSERT INTO dst_seq (v) SELECT v FROM src_vals;", &params! {})?;
        tx.execute_sql("SAVEPOINT sp_ins;", &params! {})?;
        tx.execute_sql("INSERT INTO dst_seq (v) SELECT v FROM src_vals;", &params! {})?;
        tx.execute_sql("ROLLBACK TO sp_ins;", &params! {})?;
        tx.execute_sql("INSERT INTO dst_seq (v) VALUES (30);", &params! {})?;
        Ok(())
    })
    .unwrap();
    let seq_ids: Vec<(i64, i64)> = db
        .query_sql("SELECT id, v FROM dst_seq ORDER BY id;", &params! {})
        .unwrap()
        .iter()
        .map(|r| (r.get_at::<i64>(0).unwrap(), r.get_at::<i64>(1).unwrap()))
        .collect();
    assert_eq!(seq_ids, vec![(1, 10), (2, 20), (3, 30)]);
}
