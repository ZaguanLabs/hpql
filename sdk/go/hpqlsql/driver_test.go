package hpqlsql

import (
	"context"
	"database/sql"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"testing"

	hpql "github.com/ZaguanLabs/hpql/sdk/go"
)

const (
	wireOpAuthRequest = 0x01
	wireOpAuthOK      = 0x02
	wireOpClose       = 0x05
	wireOpQuery       = 0x13
	wireOpResultSet   = 0x14
	wireOpError       = 0xFF
)

func readTestFrame(conn net.Conn) (uint32, byte, []byte, error) {
	var hdr [10]byte
	if _, err := io.ReadFull(conn, hdr[:]); err != nil {
		return 0, 0, nil, err
	}
	plen := binary.LittleEndian.Uint32(hdr[0:4])
	streamID := binary.LittleEndian.Uint32(hdr[4:8])
	opcode := hdr[8]
	payload := make([]byte, plen)
	if plen > 0 {
		if _, err := io.ReadFull(conn, payload); err != nil {
			return 0, 0, nil, err
		}
	}
	return streamID, opcode, payload, nil
}

func writeTestJSONFrame(conn net.Conn, streamID uint32, opcode byte, v any) error {
	payload, err := json.Marshal(v)
	if err != nil {
		return err
	}
	var hdr [10]byte
	binary.LittleEndian.PutUint32(hdr[0:4], uint32(len(payload)))
	binary.LittleEndian.PutUint32(hdr[4:8], streamID)
	hdr[8] = opcode
	hdr[9] = 0
	if _, err := conn.Write(hdr[:]); err != nil {
		return err
	}
	_, err = conn.Write(payload)
	return err
}

func handleHandshake(conn net.Conn) error {
	var pre [8]byte
	if _, err := io.ReadFull(conn, pre[:]); err != nil {
		return err
	}
	streamID, opcode, _, err := readTestFrame(conn)
	if err != nil {
		return err
	}
	if opcode != wireOpAuthRequest {
		return fmt.Errorf("expected auth request, got 0x%x", opcode)
	}
	return writeTestJSONFrame(conn, streamID, wireOpAuthOK, map[string]any{
		"server_version": "test",
		"session_id":     1,
		"database":       "app",
	})
}

func TestExecContextDoesNotAutoRetryAfterRequestSent(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()

	var writesReceived atomic.Int32
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				if err := handleHandshake(c); err != nil {
					return
				}
				for {
					streamID, opcode, payload, err := readTestFrame(c)
					if err != nil || opcode == wireOpClose {
						return
					}
					if opcode != wireOpQuery {
						return
					}
					var req struct {
						Statement string `json:"statement"`
					}
					_ = json.Unmarshal(payload, &req)
					count := writesReceived.Add(1)
					if count == 1 {
						// Simulate server committing write #1 and dropping the socket
						// BEFORE the reply arrives. `database/sql` MUST NOT auto-retry!
						return
					}
					_ = writeTestJSONFrame(c, streamID, wireOpResultSet, map[string]any{
						"Rows": map[string]any{
							"columns":        []string{},
							"rows":           []any{},
							"next_cursor":    nil,
							"affected":       1,
							"last_insert_id": count,
						},
					})
				}
			}(conn)
		}
	}()

	addr := ln.Addr().(*net.TCPAddr)
	dsn := fmt.Sprintf("hpql://root:pw@127.0.0.1:%d/app?insecure=true", addr.Port)
	db, err := sql.Open("hpql", dsn)
	if err != nil {
		t.Fatalf("sql.Open: %v", err)
	}
	defer db.Close()

	// Write #1 loses its reply after reaching the server.
	_, err = db.ExecContext(context.Background(), "INSERT INTO items (id) VALUES (?)", 1)
	if err == nil {
		t.Fatalf("expected error on dropped reply after sent write, got nil")
	}
	if got := writesReceived.Load(); got != 1 {
		t.Fatalf("database/sql silently retried a sent write: expected 1 server execution, got %d", got)
	}

	// The poisoned connection must be evicted by ResetSession so the next Exec opens a fresh conn.
	res, err := db.ExecContext(context.Background(), "INSERT INTO items (id) VALUES (?)", 2)
	if err != nil {
		t.Fatalf("subsequent ExecContext on fresh connection failed: %v", err)
	}
	affected, _ := res.RowsAffected()
	if affected != 1 {
		t.Fatalf("expected 1 affected row, got %d", affected)
	}
	if got := writesReceived.Load(); got != 2 {
		t.Fatalf("expected 2 total server executions, got %d", got)
	}

	_ = ln.Close()
	wg.Wait()
}

func TestGoClientTransactionRollsBackOnCommit503(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()

	var mu sync.Mutex
	var statements []string
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		if err := handleHandshake(conn); err != nil {
			return
		}
		for {
			streamID, opcode, payload, err := readTestFrame(conn)
			if err != nil || opcode == wireOpClose {
				return
			}
			var req struct {
				Statement string `json:"statement"`
			}
			_ = json.Unmarshal(payload, &req)
			mu.Lock()
			statements = append(statements, req.Statement)
			mu.Unlock()
			if req.Statement == "COMMIT;" {
				_ = writeTestJSONFrame(conn, streamID, wireOpError, map[string]any{
					"code":    503,
					"message": "server busy: request queue timed out",
				})
				continue
			}
			_ = writeTestJSONFrame(conn, streamID, wireOpResultSet, map[string]any{
				"Message": "OK",
			})
		}
	}()

	addr := ln.Addr().(*net.TCPAddr)
	client, err := hpql.Connect(context.Background(), hpql.Config{
		Host:     "127.0.0.1",
		Port:     addr.Port,
		Insecure: true,
		Username: "root",
		Password: "pw",
		Database: "app",
	})
	if err != nil {
		t.Fatalf("Connect: %v", err)
	}
	err = client.Transaction(context.Background(), func(ctx context.Context, c *hpql.Client) error {
		_, qerr := c.Query(ctx, "PUT items { id: 1 };", nil)
		return qerr
	})
	var herr *hpql.Error
	if !errors.As(err, &herr) || herr.Code != 503 {
		t.Fatalf("expected 503 HpqlError, got %v", err)
	}
	_ = client.Close()
	wg.Wait()

	mu.Lock()
	defer mu.Unlock()
	want := []string{"BEGIN;", "PUT items { id: 1 };", "COMMIT;", "ROLLBACK;"}
	if len(statements) != len(want) {
		t.Fatalf("statements = %v, want %v", statements, want)
	}
	for i := range want {
		if statements[i] != want[i] {
			t.Fatalf("statements[%d] = %q, want %q (all=%v)", i, statements[i], want[i], statements)
		}
	}
}
