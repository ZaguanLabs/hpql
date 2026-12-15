package hpql_test

import (
	"context"
	"database/sql"
	"fmt"
	"os"
	"testing"

	hpql "github.com/zaguan/hpql/sdk/go"
	_ "github.com/zaguan/hpql/sdk/go/hpqlsql"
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

	// INSERT via standard SQL -> translated to HPQL PUT
	if _, err := db.ExecContext(ctx, "INSERT INTO `repository` (owner_id, name) VALUES (?, ?)", int64(42), "hpql-go"); err != nil {
		t.Fatalf("sql INSERT: %v", err)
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
}
