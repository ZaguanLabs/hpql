package hpql_test

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"testing"

	hpql "github.com/ZaguanLabs/hpql/sdk/go"
	_ "github.com/ZaguanLabs/hpql/sdk/go/hpqlsql"
)

func TestGoSDKAndDatabaseSQLBridgeE2E(t *testing.T) {
	sock := os.Getenv("HPQL_TEST_SOCKET")
	if sock == "" {
		t.Skip("set HPQL_TEST_SOCKET to run live E2E test against hpqld")
	}
	pw := os.Getenv("HPQL_TEST_PASSWORD")
	if pw == "" {
		pw = "go-e2e-pw"
	}

	ctx := context.Background()

	// 1. Native Go HPQL Client over Unix socket
	client, err := hpql.Connect(ctx, hpql.Config{
		SocketPath: sock,
		Username:   "root",
		Password:   pw,
	})
	if err != nil {
		t.Fatalf("connect failed: %v", err)
	}
	defer client.Close()

	if err := client.Ping(ctx); err != nil {
		t.Fatalf("ping failed: %v", err)
	}
	health, err := client.Health(ctx, true)
	if err != nil || !health.Ready || health.Metrics == nil || health.Metrics.MaxConnections <= 0 {
		t.Fatalf("health(metrics=true) failed: status=%+v err=%v", health, err)
	}
	if _, err := client.Query(ctx, "CREATE DATABASE gitea_test;", nil); err != nil {
		t.Fatalf("create db: %v", err)
	}
	if _, err := client.Query(ctx, "USE gitea_test;", nil); err != nil {
		t.Fatalf("use db: %v", err)
	}
	if _, err := client.Query(ctx, "TABLE `repository` { id i64 PRIMARY KEY AUTO_INCREMENT, owner_id i64, name str, INDEX idx_owner (owner_id) };", nil); err != nil {
		t.Fatalf("create table: %v", err)
	}
	rows, err := client.QueryRows(ctx, "PUT `repository` { owner_id: $oid, name: $name } RETURN id;", map[string]any{
		"oid":  int64(42),
		"name": "hpql-core",
	})
	if err != nil || len(rows) != 1 || rows[0]["id"] != int64(1) {
		t.Fatalf("expected auto_increment id=1, got rows=%v err=%v", rows, err)
	}

	// 2. Standard Go `database/sql` driver over Unix socket
	dsn := fmt.Sprintf("unix://%s?user=root&password=%s&database=gitea_test&strict_indexes=false", sock, pw)
	db, err := sql.Open("hpql", dsn)
	if err != nil {
		t.Fatalf("sql.Open: %v", err)
	}
	defer db.Close()

	if err := db.PingContext(ctx); err != nil {
		t.Fatalf("sql.Ping: %v", err)
	}

	// INSERT via standard SQL -> translated to HPQL PUT + verifies LastInsertId()
	res, err := db.ExecContext(ctx, "INSERT INTO `repository` (owner_id, name) VALUES (?, ?)", int64(42), "hpql-go")
	if err != nil {
		t.Fatalf("sql INSERT: %v", err)
	}
	lid, err := res.LastInsertId()
	if err != nil || lid != 2 {
		t.Fatalf("expected LastInsertId()=2, got %d err=%v", lid, err)
	}

	// XORM-style CREATE TABLE + CREATE INDEX + IN (SELECT ...) subquery + large LZ4 row round-trip via database/sql!
	if _, err := db.ExecContext(ctx, "CREATE TABLE IF NOT EXISTS `action_run` (`id` BIGINT NOT NULL PRIMARY KEY AUTO_INCREMENT, `repo_id` BIGINT NOT NULL, `workflow_yaml` LONGTEXT NOT NULL) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4"); err != nil {
		t.Fatalf("sql CREATE TABLE: %v", err)
	}
	if _, err := db.ExecContext(ctx, "CREATE INDEX idx_action_repo ON `action_run` (`repo_id`)"); err != nil {
		t.Fatalf("sql CREATE INDEX: %v", err)
	}
	bigYAML := strings.Repeat("name: ci-build\non: [push, pull_request]\njobs:\n  test:\n    runs-on: ubuntu-latest\n", 160)
	if _, err := db.ExecContext(ctx, "INSERT INTO `action_run` (repo_id, workflow_yaml) VALUES (?, ?)", int64(2), bigYAML); err != nil {
		t.Fatalf("sql INSERT action_run: %v", err)
	}
	var gotYAML string
	if err := db.QueryRowContext(ctx, "SELECT workflow_yaml FROM `action_run` WHERE repo_id = ?", int64(2)).Scan(&gotYAML); err != nil {
		t.Fatalf("sql SELECT large workflow_yaml: %v", err)
	}
	if gotYAML != bigYAML {
		t.Fatalf("LZ4 large row mismatch: got len %d, want %d", len(gotYAML), len(bigYAML))
	}
	var subName string
	if err := db.QueryRowContext(ctx, "SELECT name FROM `repository` WHERE id IN (SELECT repo_id FROM `action_run`)").Scan(&subName); err != nil {
		t.Fatalf("sql IN (SELECT ...) subquery: %v", err)
	}
	if subName != "hpql-go" {
		t.Fatalf("expected 'hpql-go' from IN subquery, got %q", subName)
	}

	// SELECT with LIKE + ORDER BY + LIMIT + OFFSET
	var id int64
	var name string
	err = db.QueryRowContext(
		ctx,
		"SELECT id, name FROM `repository` WHERE name LIKE ? ORDER BY id ASC LIMIT 1 OFFSET 1",
		"hpql-%",
	).Scan(&id, &name)
	if err != nil {
		t.Fatalf("sql SELECT: %v", err)
	}
	if id != 2 || name != "hpql-go" {
		t.Fatalf("unexpected row: id=%d name=%q", id, name)
	}

	// Interactive SQL transaction + ROLLBACK verification
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatalf("BeginTx: %v", err)
	}
	if _, err := tx.ExecContext(ctx, "UPDATE `repository` SET name = ? WHERE id = ?", "rolled-back", int64(2)); err != nil {
		t.Fatalf("tx UPDATE: %v", err)
	}
	if err := tx.Rollback(); err != nil {
		t.Fatalf("tx Rollback: %v", err)
	}

	if err := db.QueryRowContext(ctx, "SELECT name FROM `repository` WHERE id = ?", int64(2)).Scan(&name); err != nil {
		t.Fatalf("post-rollback SELECT: %v", err)
	}
	if name != "hpql-go" {
		t.Fatalf("expected rollback to preserve 'hpql-go', got %q", name)
	}

	// 3. Native Client BulkInsert, Transaction, and Vector SEARCH / EstimateSearch
	if _, err := client.Query(ctx, "TABLE `docs` { id i64 PRIMARY KEY, title str, emb vec<f32, 3>, VECTOR INDEX idx_emb (emb) USING HNSW METRIC cosine };", nil); err != nil {
		t.Fatalf("create docs table: %v", err)
	}
	added, err := client.BulkInsert(ctx, "docs", []map[string]any{
		{"id": int64(1), "title": "alpha", "emb": []float32{1, 0, 0}},
		{"id": int64(2), "title": "beta", "emb": []float32{0, 1, 0}},
	})
	if err != nil || added != 2 {
		t.Fatalf("BulkInsert failed: added=%d err=%v", added, err)
	}
	txErr := client.Transaction(ctx, func(ctx context.Context, tx *hpql.Client) error {
		if _, err := tx.Query(ctx, "DELETE `docs` WHERE id = 2;", nil); err != nil {
			return err
		}
		return fmt.Errorf("force rollback")
	})
	if txErr == nil {
		t.Fatalf("expected forced rollback error")
	}
	est, err := client.EstimateSearch(ctx, "docs", map[string]any{
		"column": "emb",
		"limit":  1,
		"inputs": []map[string]any{{"id": "q1", "vector": []float32{1, 0, 0}}},
	})
	if err != nil {
		t.Fatalf("EstimateSearch failed: %v", err)
	}
	if rowsEst, _ := est["rows"].(json.Number); rowsEst.String() != "2" {
		t.Fatalf("expected 2 estimated rows, got %#v", est["rows"])
	}
	sr, err := client.Search(ctx, "docs", map[string]any{
		"column": "emb",
		"limit":  1,
		"inputs": []map[string]any{{"id": "q1", "vector": []float32{1, 0, 0}}},
	})
	if err != nil {
		t.Fatalf("Search failed: %v", err)
	}
	results, _ := sr["results"].([]any)
	if len(results) != 1 {
		t.Fatalf("expected 1 search result batch, got %#v", sr["results"])
	}
}
