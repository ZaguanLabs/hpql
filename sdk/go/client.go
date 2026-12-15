package hpql

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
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
	ServerVersion string
	SessionID     uint64
	Database      string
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

	return &Client{
		conn:          conn,
		nextStreamID:  1,
		ServerVersion: ok.ServerVersion,
		SessionID:     ok.SessionID,
		Database:      ok.Database,
	}, nil
}

// Ping sends a Ping frame and verifies the matching Pong.
func (c *Client) Ping(_ context.Context) error {
	c.mu.Lock()
	defer c.mu.Unlock()

	nonce := []byte{1, 2, 3, 4, 5, 6, 7, 8}
	if err := writeFrame(c.conn, 0, opPing, nonce); err != nil {
		return err
	}
	reply, err := readFrame(c.conn)
	if err != nil {
		return err
	}
	if reply.opcode != opPong || string(reply.payload) != string(nonce) {
		return fmt.Errorf("invalid pong response")
	}
	return nil
}

// Query executes a single HPQL statement with optional named `$param` bindings.
func (c *Client) Query(_ context.Context, statement string, params map[string]any) (*Result, error) {
	c.mu.Lock()
	defer c.mu.Unlock()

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
	if err := writeJSONFrame(c.conn, streamID, opQuery, req); err != nil {
		return nil, err
	}
	reply, err := readFrame(c.conn)
	if err != nil {
		return nil, err
	}
	if reply.opcode == opError {
		var herr Error
		_ = json.Unmarshal(reply.payload, &herr)
		return nil, &herr
	}
	if reply.opcode != opResultSet {
		return nil, fmt.Errorf("unexpected response opcode 0x%02x", reply.opcode)
	}

	var body map[string]any
	if err := json.Unmarshal(reply.payload, &body); err != nil {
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
		if aff, ok := rowsObj["affected"].(float64); ok {
			res.Affected = int64(aff)
		}
		if lid, ok := rowsObj["last_insert_id"].(float64); ok {
			res.LastInsertID = int64(lid)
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
	_ = writeFrame(c.conn, 0, opClose, nil)
	return c.conn.Close()
}
