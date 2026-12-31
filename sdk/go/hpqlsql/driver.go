package hpqlsql

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"fmt"
	"io"
	"net/url"
	"strconv"
	"strings"

	hpql "github.com/ZaguanLabs/hpql/sdk/go"
)

func init() {
	sql.Register("hpql", &Driver{})
}

// Driver implements Go's standard `database/sql/driver.Driver` backed by `hpqld`.
type Driver struct{}

// Open opens a connection from a DSN:
//   - `unix:///run/hpqld/hpql.sock?user=root&password=pw&database=gitea&strict_indexes=false`
//   - `hpql://user:pw@127.0.0.1:7432/gitea?insecure=true`
func (d *Driver) Open(dsn string) (driver.Conn, error) {
	cfg, strictIndexes, err := parseDSN(dsn)
	if err != nil {
		return nil, err
	}
	client, err := hpql.Connect(context.Background(), cfg)
	if err != nil {
		return nil, err
	}
	if !strictIndexes {
		if _, err := client.Query(context.Background(), "SET strict_indexes = false;", nil); err != nil {
			_ = client.Close()
			return nil, err
		}
	}
	return &Conn{client: client}, nil
}

func parseDSN(dsn string) (hpql.Config, bool, error) {
	u, err := url.Parse(dsn)
	if err != nil {
		// Never return *url.Error directly: it embeds the raw DSN including plaintext passwords.
		return hpql.Config{}, true, errors.New("hpqlsql: invalid DSN syntax")
	}
	if u.Scheme != "unix" && u.Scheme != "hpql" {
		return hpql.Config{}, true, fmt.Errorf("hpqlsql: unsupported DSN scheme %q", u.Scheme)
	}
	q := u.Query()
	cfg := hpql.Config{
		Username:   q.Get("user"),
		Password:   q.Get("password"),
		Database:   q.Get("database"),
		CACertPath: q.Get("ca_cert"),
		Insecure:   q.Get("insecure") == "true" || q.Get("insecure") == "1",
	}
	if u.User != nil {
		if cfg.Username == "" {
			cfg.Username = u.User.Username()
		}
		if pw, ok := u.User.Password(); ok && cfg.Password == "" {
			cfg.Password = pw
		}
	}
	if u.Scheme == "unix" {
		cfg.SocketPath = u.Path
	} else {
		cfg.Host = u.Hostname()
		if p := u.Port(); p != "" {
			port, perr := strconv.Atoi(p)
			if perr != nil || port < 1 || port > 65535 {
				return hpql.Config{}, true, errors.New("hpqlsql: invalid DSN port")
			}
			cfg.Port = port
		}
		if cfg.Database == "" {
			cfg.Database = strings.TrimPrefix(u.Path, "/")
		}
	}
	strict := q.Get("strict_indexes") != "false" && q.Get("strict_indexes") != "0"
	return cfg, strict, nil
}

// Conn implements `driver.Conn`, `driver.ExecerContext`, `driver.QueryerContext`,
// `driver.ConnBeginTx`, `driver.Pinger`, `driver.SessionResetter`, and `driver.Validator`.
type Conn struct {
	client *hpql.Client
	inTx   bool
}

// mapPreSendErr maps errors for idempotent, side-effect-free operations (BeginTx, Ping)
// where `database/sql` may safely retry on a fresh connection.
func (c *Conn) mapPreSendErr(err error) error {
	if err == nil {
		return nil
	}
	var herr *hpql.Error
	if errors.As(err, &herr) {
		return err
	}
	if c.client.IsBroken() {
		return driver.ErrBadConn
	}
	return err
}

// mapQueryErr maps errors for arbitrary statements (ExecContext, QueryContext, Tx.Commit/Rollback).
// It ONLY returns `driver.ErrBadConn` when the connection was already closed/poisoned BEFORE
// any request bytes were written (`hpql.ErrConnBroken`); once bytes may have been sent, returning
// the underlying error prevents `database/sql` from silently retrying and duplicating writes while
// `ResetSession`/`IsValid` still evicts the poisoned connection from the pool.
func (c *Conn) mapQueryErr(err error) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, hpql.ErrConnBroken) {
		return driver.ErrBadConn
	}
	return err
}

func (c *Conn) Prepare(query string) (driver.Stmt, error) {
	if c.client.IsBroken() {
		return nil, driver.ErrBadConn
	}
	return &Stmt{conn: c, query: query}, nil
}

func (c *Conn) Close() error {
	return c.client.Close()
}

func (c *Conn) IsValid() bool {
	return !c.client.IsBroken() && !c.inTx
}

func (c *Conn) ResetSession(_ context.Context) error {
	if c.client.IsBroken() || c.inTx {
		return driver.ErrBadConn
	}
	return nil
}

func (c *Conn) Begin() (driver.Tx, error) {
	return c.BeginTx(context.Background(), driver.TxOptions{})
}

func (c *Conn) BeginTx(ctx context.Context, opts driver.TxOptions) (driver.Tx, error) {
	if opts.ReadOnly {
		return nil, errors.New("hpqlsql: read-only transactions are not supported")
	}
	if opts.Isolation != driver.IsolationLevel(sql.LevelDefault) {
		return nil, errors.New("hpqlsql: custom transaction isolation levels are not supported")
	}
	if _, err := c.client.Query(ctx, "BEGIN;", nil); err != nil {
		return nil, c.mapPreSendErr(err)
	}
	c.inTx = true
	return &Tx{conn: c}, nil
}

func (c *Conn) Ping(ctx context.Context) error {
	return c.mapPreSendErr(c.client.Ping(ctx))
}

func (c *Conn) ExecContext(ctx context.Context, query string, args []driver.NamedValue) (driver.Result, error) {
	stmt := TranslateSQL(query)
	params := namedArgsToParams(args)
	res, err := c.client.Query(ctx, stmt, params)
	if err != nil {
		return nil, c.mapQueryErr(err)
	}
	return &execResult{affected: res.Affected, lastInsertID: res.LastInsertID}, nil
}

func (c *Conn) QueryContext(ctx context.Context, query string, args []driver.NamedValue) (driver.Rows, error) {
	stmt := TranslateSQL(query)
	params := namedArgsToParams(args)
	res, err := c.client.Query(ctx, stmt, params)
	if err != nil {
		return nil, c.mapQueryErr(err)
	}
	return &Rows{columns: res.Columns, rows: res.Rows}, nil
}

func namedArgsToParams(args []driver.NamedValue) map[string]any {
	params := make(map[string]any, len(args))
	for i, arg := range args {
		if arg.Name != "" {
			params[arg.Name] = arg.Value
		} else {
			params[fmt.Sprintf("p%d", i+1)] = arg.Value
		}
	}
	return params
}

// Stmt implements `driver.Stmt`.
type Stmt struct {
	conn  *Conn
	query string
}

func (s *Stmt) Close() error  { return nil }
func (s *Stmt) NumInput() int { return -1 }

func (s *Stmt) Exec(args []driver.Value) (driver.Result, error) {
	named := make([]driver.NamedValue, len(args))
	for i, v := range args {
		named[i] = driver.NamedValue{Ordinal: i + 1, Value: v}
	}
	return s.conn.ExecContext(context.Background(), s.query, named)
}

func (s *Stmt) Query(args []driver.Value) (driver.Rows, error) {
	named := make([]driver.NamedValue, len(args))
	for i, v := range args {
		named[i] = driver.NamedValue{Ordinal: i + 1, Value: v}
	}
	return s.conn.QueryContext(context.Background(), s.query, named)
}

// Tx implements `driver.Tx`.
type Tx struct {
	conn *Conn
}

func (t *Tx) Commit() error {
	_, err := t.conn.client.Query(context.Background(), "COMMIT;", nil)
	if err == nil {
		t.conn.inTx = false
	}
	return t.conn.mapQueryErr(err)
}

func (t *Tx) Rollback() error {
	_, err := t.conn.client.Query(context.Background(), "ROLLBACK;", nil)
	if err == nil {
		t.conn.inTx = false
	}
	return t.conn.mapQueryErr(err)
}

type execResult struct {
	affected     int64
	lastInsertID int64
}

func (r *execResult) LastInsertId() (int64, error) { return r.lastInsertID, nil }
func (r *execResult) RowsAffected() (int64, error) { return r.affected, nil }

// Rows implements `driver.Rows`.
type Rows struct {
	columns []string
	rows    [][]any
	idx     int
}

func (r *Rows) Columns() []string { return r.columns }
func (r *Rows) Close() error      { return nil }

func (r *Rows) Next(dest []driver.Value) error {
	if r.idx >= len(r.rows) {
		return io.EOF
	}
	row := r.rows[r.idx]
	r.idx++
	for i := range dest {
		if i < len(row) {
			dest[i] = row[i]
		} else {
			dest[i] = nil
		}
	}
	return nil
}
