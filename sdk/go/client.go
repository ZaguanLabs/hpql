package hpql

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"sync"
	"time"
)

// Config configures a connection to `hpqld`.
type Config struct {
	// SocketPath connects over a local Unix domain socket (lowest latency, preferred).
	SocketPath string
	// Host and Port are used for TCP connections when SocketPath is empty.
	Host string
	Port int
	// Insecure opts into plaintext TCP (trusted private networks only). Default: false (TLS 1.3).
	Insecure bool
	// CACertPath optionally specifies a PEM CA certificate for TLS 1.3 verification.
	CACertPath string
	Username   string
	Password   string
	Database   string
	Timeout    time.Duration
}

// Result represents a response returned from an HPQL query.
type Result struct {
	Kind         string // "rows", "message", or "explain"
	Text         string
	Columns      []string
	Rows         [][]any
	NextCursor   string
	Affected     int64
	LastInsertID int64
}

// Client is a thread-safe `HPQL/1` binary protocol client for `hpqld`.
type Client struct {
	mu            sync.Mutex
	conn          net.Conn
	nextStreamID  uint32
	ioTimeout     time.Duration
	poisoned      bool
	closed        bool
	ServerVersion string
	SessionID     uint64
	Database      string
}

func applyContextDeadline(ctx context.Context, conn net.Conn, fallback time.Duration) (func(), error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	deadline, hasDeadline := ctx.Deadline()
	if !hasDeadline && fallback > 0 {
		deadline = time.Now().Add(fallback)
		hasDeadline = true
	}
	if hasDeadline {
		if err := conn.SetDeadline(deadline); err != nil {
			return nil, err
		}
	}
	stop := context.AfterFunc(ctx, func() {
		_ = conn.SetDeadline(time.Now())
	})
	return func() {
		stop()
		_ = conn.SetDeadline(time.Time{})
	}, nil
}

// Connect dials `hpqld` over Unix socket, TLS 1.3, or opt-in TCP and authenticates.
func Connect(ctx context.Context, cfg Config) (*Client, error) {
	timeout := cfg.Timeout
	if timeout <= 0 {
		timeout = 5 * time.Second
	}
	dialer := &net.Dialer{Timeout: timeout}

	var (
		conn net.Conn
		err  error
	)
	if cfg.SocketPath != "" {
		conn, err = dialer.DialContext(ctx, "unix", cfg.SocketPath)
	} else {
		host := cfg.Host
		if host == "" {
			host = "127.0.0.1"
		}
		port := cfg.Port
		if port == 0 {
			port = 7432
		}
		addr := net.JoinHostPort(host, fmt.Sprintf("%d", port))
		if cfg.Insecure {
			conn, err = dialer.DialContext(ctx, "tcp", addr)
		} else {
			tlsCfg := &tls.Config{
				MinVersion: tls.VersionTLS13,
				ServerName: host,
			}
			if cfg.CACertPath != "" {
				pemBytes, rerr := os.ReadFile(cfg.CACertPath)
				if rerr != nil {
					return nil, fmt.Errorf("read ca cert: %w", rerr)
				}
				pool := x509.NewCertPool()
				if !pool.AppendCertsFromPEM(pemBytes) {
					return nil, fmt.Errorf("invalid CA PEM in %s", cfg.CACertPath)
				}
				tlsCfg.RootCAs = pool
			}
			tlsDialer := &tls.Dialer{NetDialer: dialer, Config: tlsCfg}
			conn, err = tlsDialer.DialContext(ctx, "tcp", addr)
		}
	}
	if err != nil {
		return nil, err
	}

	cleanup, err := applyContextDeadline(ctx, conn, timeout)
	if err != nil {
		_ = conn.Close()
		return nil, err
	}
	defer cleanup()

	if _, err := conn.Write(handshakePreamble[:]); err != nil {
		_ = conn.Close()
		return nil, err
	}

	var dbOpt *string
	if cfg.Database != "" {
		db := cfg.Database
		dbOpt = &db
	}
	authReq := map[string]any{
		"username": cfg.Username,
		"password": cfg.Password,
		"database": dbOpt,
	}
	if err := writeJSONFrame(conn, 0, opAuthRequest, authReq); err != nil {
		_ = conn.Close()
		return nil, err
	}

	reply, err := readFrame(conn)
	if err != nil {
		_ = conn.Close()
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, err
	}
	if reply.opcode == opError {
		_ = conn.Close()
		var herr Error
		_ = json.Unmarshal(reply.payload, &herr)
		return nil, &herr
	}
	if reply.opcode != opAuthOK {
		_ = conn.Close()
		return nil, fmt.Errorf("unexpected auth opcode 0x%02x", reply.opcode)
	}

	var ok struct {
		ServerVersion string `json:"server_version"`
		SessionID     uint64 `json:"session_id"`
		Database      string `json:"database"`
	}
	if err := json.Unmarshal(reply.payload, &ok); err != nil {
		_ = conn.Close()
		return nil, err
	}

	ioTimeout := cfg.Timeout
	if ioTimeout <= 0 {
		ioTimeout = 30 * time.Second
	}
	return &Client{
		conn:          conn,
		nextStreamID:  1,
		ioTimeout:     ioTimeout,
		ServerVersion: ok.ServerVersion,
		SessionID:     ok.SessionID,
		Database:      ok.Database,
	}, nil
}

// IsBroken reports whether the client socket has been closed or poisoned by a transport/protocol error.
func (c *Client) IsBroken() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.closed || c.poisoned
}

func (c *Client) poisonLocked() {
	c.poisoned = true
	if !c.closed && c.conn != nil {
		c.closed = true
		_ = c.conn.Close()
	}
}

// Ping sends a Ping frame and verifies the matching Pong.
func (c *Client) Ping(ctx context.Context) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed || c.poisoned {
		return errors.New("hpql connection is closed or poisoned")
	}

	cleanup, err := applyContextDeadline(ctx, c.conn, c.ioTimeout)
	if err != nil {
		return err
	}
	defer cleanup()

	c.poisoned = true
	nonce := []byte{1, 2, 3, 4, 5, 6, 7, 8}
	if err := writeFrame(c.conn, 0, opPing, nonce); err != nil {
		c.poisonLocked()
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return err
	}
	reply, err := readFrame(c.conn)
	if err != nil {
		c.poisonLocked()
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return err
	}
	if reply.streamID != 0 || reply.opcode != opPong || string(reply.payload) != string(nonce) {
		c.poisonLocked()
		return fmt.Errorf("invalid pong response")
	}
	c.poisoned = false
	return nil
}

// Query executes a single HPQL statement with optional named `$param` bindings.
func (c *Client) Query(ctx context.Context, statement string, params map[string]any) (*Result, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed || c.poisoned {
		return nil, errors.New("hpql connection is closed or poisoned")
	}

	cleanup, err := applyContextDeadline(ctx, c.conn, c.ioTimeout)
	if err != nil {
		return nil, err
	}
	defer cleanup()

	streamID := c.nextStreamID
	c.nextStreamID++
	if c.nextStreamID == 0 {
		c.nextStreamID = 1
	}

	encoded := make(map[string]any, len(params))
	for k, v := range params {
		encoded[k] = EncodeParam(v)
	}

	req := map[string]any{
		"tx_id":     0,
		"statement": statement,
		"params":    encoded,
	}

	c.poisoned = true
	if err := writeJSONFrame(c.conn, streamID, opQuery, req); err != nil {
		c.poisonLocked()
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, err
	}
	reply, err := readFrame(c.conn)
	if err != nil {
		c.poisonLocked()
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, err
	}
	if reply.streamID != streamID {
		c.poisonLocked()
		return nil, fmt.Errorf("stream id mismatch: expected %d, got %d", streamID, reply.streamID)
	}
	if reply.opcode == opError {
		c.poisoned = false
		var herr Error
		_ = json.Unmarshal(reply.payload, &herr)
		return nil, &herr
	}
	if reply.opcode != opResultSet {
		c.poisonLocked()
		return nil, fmt.Errorf("unexpected response opcode 0x%02x", reply.opcode)
	}
	c.poisoned = false

	var body map[string]any
	if err := decodeJSONWithNumbers(reply.payload, &body); err != nil {
		return nil, err
	}
	if msg, ok := body["Message"].(string); ok {
		return &Result{Kind: "message", Text: msg}, nil
	}
	if exp, ok := body["Explain"].(string); ok {
		return &Result{Kind: "explain", Text: exp}, nil
	}
	if rowsObj, ok := body["Rows"].(map[string]any); ok {
		rawCols, _ := rowsObj["columns"].([]any)
		cols := make([]string, len(rawCols))
		for i, col := range rawCols {
			cols[i], _ = col.(string)
		}
		rawRows, _ := rowsObj["rows"].([]any)
		rows := make([][]any, len(rawRows))
		for i, r := range rawRows {
			if rm, ok := r.(map[string]any); ok {
				if vals, ok := rm["values"].([]any); ok {
					row := make([]any, len(vals))
					for j, cell := range vals {
						row[j] = DecodeValue(cell)
					}
					rows[i] = row
				}
			}
		}
		res := &Result{
			Kind:    "rows",
			Columns: cols,
			Rows:    rows,
		}
		if cur, ok := rowsObj["next_cursor"].(string); ok {
			res.NextCursor = cur
		}
		if aff, ok := asInt64(rowsObj["affected"]); ok {
			res.Affected = aff
		}
		if lid, ok := asInt64(rowsObj["last_insert_id"]); ok {
			res.LastInsertID = lid
		}
		return res, nil
	}

	return nil, fmt.Errorf("malformed ResultSet payload")
}

// QueryRows executes a query and hydrates each row into a map[column]value.
func (c *Client) QueryRows(ctx context.Context, statement string, params map[string]any) ([]map[string]any, error) {
	res, err := c.Query(ctx, statement, params)
	if err != nil {
		return nil, err
	}
	if res.Kind != "rows" {
		return nil, fmt.Errorf("expected rows result, got %s", res.Kind)
	}
	out := make([]map[string]any, len(res.Rows))
	for i, row := range res.Rows {
		m := make(map[string]any, len(res.Columns))
		for j, col := range res.Columns {
			if j < len(row) {
				m[col] = row[j]
			}
		}
		out[i] = m
	}
	return out, nil
}

// Close sends a graceful Close frame and closes the underlying socket.
func (c *Client) Close() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return nil
	}
	c.closed = true
	if !c.poisoned {
		_ = c.conn.SetWriteDeadline(time.Now().Add(time.Second))
		_ = writeFrame(c.conn, 0, opClose, nil)
	}
	return c.conn.Close()
}
