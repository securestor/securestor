package database

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"sync/atomic"
	"time"

	"github.com/google/uuid"
)

// Request-scoped row-level security.
//
// Handlers and services already pass the request context to every query. A
// context marked WithTenantScope makes the connection that runs the query
// carry app.tenant_id = <tenant>, so the tenant_isolation policies filter
// rows in the database even where a query forgets "WHERE tenant_id = ...".
// WithSystemScope marks platform work (operators, background jobs) that may
// see every tenant. A context with neither is unscoped: allowed while
// tenant_rls_config.strict is false, denied once it is true.
//
// The scope is a session setting applied by a driver wrapper (scopedConn)
// just before each statement, only when the connection's current scope
// differs, so a pooled connection never serves one tenant with another's
// scope and the common case costs nothing. This needs a session-pooled or
// direct connection: behind PgBouncer in transaction mode, session settings
// do not follow the client, so set TENANT_RLS_SCOPE=false there and rely on
// WithTenant transactions.

type scopeKey struct{}

type scope struct {
	tenant string // "" when unscoped or system
	system bool
}

// WithTenantScope makes queries run with ctx see only tenantID's rows.
func WithTenantScope(ctx context.Context, tenantID uuid.UUID) context.Context {
	if tenantID == uuid.Nil {
		return ctx
	}
	return context.WithValue(ctx, scopeKey{}, scope{tenant: tenantID.String()})
}

// WithSystemScope lets queries run with ctx see every tenant. Use it only for
// platform operations and background jobs, never for tenant requests.
func WithSystemScope(ctx context.Context) context.Context {
	return context.WithValue(ctx, scopeKey{}, scope{system: true})
}

// TenantScopeOf reports the tenant ctx is scoped to, if any.
func TenantScopeOf(ctx context.Context) (uuid.UUID, bool) {
	s, _ := ctx.Value(scopeKey{}).(scope)
	if s.tenant == "" {
		return uuid.Nil, false
	}
	id, err := uuid.Parse(s.tenant)
	return id, err == nil
}

func scopeOf(ctx context.Context) scope {
	if ctx == nil {
		return scope{}
	}
	s, _ := ctx.Value(scopeKey{}).(scope)
	return s
}

var unscopedStatements atomic.Int64

// UnscopedStatements counts statements run without a tenant or system scope
// since start. It must stay flat under load before strict mode is turned on.
func UnscopedStatements() int64 { return unscopedStatements.Load() }

const setScopeSQL = `SELECT set_config('app.tenant_id', $1, false), set_config('app.bypass_rls', $2, false)`

const setUTCSQL = `SET TIME ZONE 'UTC'`

// scopedConnector wraps another connector so its connections run in UTC (see
// Open) and follow ctx scope.
type scopedConnector struct {
	base    driver.Connector
	noScope bool // TENANT_RLS_SCOPE=false: UTC only
}

// NewScopedConnector wraps base; use with sql.OpenDB.
func NewScopedConnector(base driver.Connector) driver.Connector {
	return &scopedConnector{base: base}
}

func (c *scopedConnector) Connect(ctx context.Context) (driver.Conn, error) {
	conn, err := c.base.Connect(ctx)
	if err != nil {
		return nil, err
	}
	ex, ok := conn.(driver.ExecerContext)
	if !ok {
		conn.Close()
		return nil, errNoContextExec
	}
	if _, err := ex.ExecContext(ctx, setUTCSQL, nil); err != nil {
		conn.Close()
		return nil, err
	}
	return &scopedConn{base: conn, noScope: c.noScope}, nil
}

func (c *scopedConnector) Driver() driver.Driver { return c.base.Driver() }

// scopedConn tracks the scope its session currently has. database/sql uses a
// connection from one goroutine at a time, so no locking is needed.
type scopedConn struct {
	base    driver.Conn
	noScope bool  // leave the scope settings alone
	known   bool  // cur reflects the session
	cur     scope // the session's scope when known
	inTx    bool
	dirty   bool // scope changed inside a transaction: a rollback would undo it
}

var errNoContextExec = errors.New("database: driver cannot execute with a context")

// apply gives the session ctx's scope. It fails closed: when the scope cannot
// be set, the statement is not run.
func (c *scopedConn) apply(ctx context.Context) error {
	if c.noScope {
		return nil
	}
	want := scopeOf(ctx)
	if !want.system && want.tenant == "" {
		unscopedStatements.Add(1)
	}
	if c.known && c.cur == want {
		return nil
	}
	ex, ok := c.base.(driver.ExecerContext)
	if !ok {
		return errNoContextExec
	}
	bypass := ""
	if want.system {
		bypass = "on"
	}
	// Run even when ctx is cancelled: the following statement fails anyway, and
	// a half-known session must not be trusted.
	if _, err := ex.ExecContext(context.WithoutCancel(ctx), setScopeSQL, []driver.NamedValue{
		{Ordinal: 1, Value: want.tenant},
		{Ordinal: 2, Value: bypass},
	}); err != nil {
		c.known = false
		return err
	}
	c.known, c.cur = true, want
	if c.inTx {
		c.dirty = true
	}
	return nil
}

// CheckNamedValue converts arguments as database/sql does by default, and times
// to UTC: PostgreSQL drops the offset of a value for a TIMESTAMP column, so a
// local time would be stored as the local wall clock.
func (c *scopedConn) CheckNamedValue(nv *driver.NamedValue) error {
	v, err := driver.DefaultParameterConverter.ConvertValue(nv.Value)
	if err != nil {
		return err
	}
	if t, ok := v.(time.Time); ok {
		v = t.UTC()
	}
	nv.Value = v
	return nil
}

func (c *scopedConn) Prepare(query string) (driver.Stmt, error) {
	return c.PrepareContext(context.Background(), query)
}

func (c *scopedConn) PrepareContext(ctx context.Context, query string) (driver.Stmt, error) {
	var (
		st  driver.Stmt
		err error
	)
	if p, ok := c.base.(driver.ConnPrepareContext); ok {
		st, err = p.PrepareContext(ctx, query)
	} else {
		st, err = c.base.Prepare(query)
	}
	if err != nil {
		return nil, err
	}
	return &scopedStmt{base: st, conn: c}, nil
}

func (c *scopedConn) Close() error { return c.base.Close() }

func (c *scopedConn) Begin() (driver.Tx, error) {
	return c.BeginTx(context.Background(), driver.TxOptions{})
}

func (c *scopedConn) BeginTx(ctx context.Context, opts driver.TxOptions) (driver.Tx, error) {
	// Set before BEGIN so the scope survives a rollback.
	if err := c.apply(ctx); err != nil {
		return nil, err
	}
	var (
		tx  driver.Tx
		err error
	)
	if b, ok := c.base.(driver.ConnBeginTx); ok {
		tx, err = b.BeginTx(ctx, opts)
	} else {
		tx, err = c.base.Begin() //nolint:staticcheck // fallback for drivers without BeginTx
	}
	if err != nil {
		return nil, err
	}
	c.inTx, c.dirty = true, false
	return &scopedTx{base: tx, conn: c}, nil
}

func (c *scopedConn) ExecContext(ctx context.Context, query string, args []driver.NamedValue) (driver.Result, error) {
	ex, ok := c.base.(driver.ExecerContext)
	if !ok {
		return nil, driver.ErrSkip
	}
	if err := c.apply(ctx); err != nil {
		return nil, err
	}
	return ex.ExecContext(ctx, query, args)
}

func (c *scopedConn) QueryContext(ctx context.Context, query string, args []driver.NamedValue) (driver.Rows, error) {
	q, ok := c.base.(driver.QueryerContext)
	if !ok {
		return nil, driver.ErrSkip
	}
	if err := c.apply(ctx); err != nil {
		return nil, err
	}
	return q.QueryContext(ctx, query, args)
}

func (c *scopedConn) Ping(ctx context.Context) error {
	if p, ok := c.base.(driver.Pinger); ok {
		return p.Ping(ctx)
	}
	return nil
}

func (c *scopedConn) ResetSession(ctx context.Context) error {
	if r, ok := c.base.(driver.SessionResetter); ok {
		return r.ResetSession(ctx)
	}
	return nil
}

func (c *scopedConn) IsValid() bool {
	if v, ok := c.base.(driver.Validator); ok {
		return v.IsValid()
	}
	return true
}

type scopedTx struct {
	base driver.Tx
	conn *scopedConn
}

func (t *scopedTx) end(err error) error {
	if t.conn.dirty || err != nil {
		t.conn.known = false
	}
	t.conn.inTx, t.conn.dirty = false, false
	return err
}

func (t *scopedTx) Commit() error   { return t.end(t.base.Commit()) }
func (t *scopedTx) Rollback() error { return t.end(t.base.Rollback()) }

// scopedStmt applies the scope of the context each execution runs with.
type scopedStmt struct {
	base driver.Stmt
	conn *scopedConn
}

func (s *scopedStmt) Close() error  { return s.base.Close() }
func (s *scopedStmt) NumInput() int { return s.base.NumInput() }

func (s *scopedStmt) Exec(args []driver.Value) (driver.Result, error) {
	if err := s.conn.apply(context.Background()); err != nil {
		return nil, err
	}
	return s.base.Exec(args) //nolint:staticcheck // required by driver.Stmt
}

func (s *scopedStmt) Query(args []driver.Value) (driver.Rows, error) {
	if err := s.conn.apply(context.Background()); err != nil {
		return nil, err
	}
	return s.base.Query(args) //nolint:staticcheck // required by driver.Stmt
}

func (s *scopedStmt) ExecContext(ctx context.Context, args []driver.NamedValue) (driver.Result, error) {
	if err := s.conn.apply(ctx); err != nil {
		return nil, err
	}
	if e, ok := s.base.(driver.StmtExecContext); ok {
		return e.ExecContext(ctx, args)
	}
	vals, err := namedToValues(args)
	if err != nil {
		return nil, err
	}
	return s.base.Exec(vals) //nolint:staticcheck // fallback
}

func (s *scopedStmt) QueryContext(ctx context.Context, args []driver.NamedValue) (driver.Rows, error) {
	if err := s.conn.apply(ctx); err != nil {
		return nil, err
	}
	if q, ok := s.base.(driver.StmtQueryContext); ok {
		return q.QueryContext(ctx, args)
	}
	vals, err := namedToValues(args)
	if err != nil {
		return nil, err
	}
	return s.base.Query(vals) //nolint:staticcheck // fallback
}

func namedToValues(args []driver.NamedValue) ([]driver.Value, error) {
	out := make([]driver.Value, len(args))
	for i, a := range args {
		if a.Name != "" {
			return nil, errors.New("database: named arguments are not supported")
		}
		out[i] = a.Value
	}
	return out, nil
}

// compile-time checks
var (
	_ driver.ConnBeginTx        = (*scopedConn)(nil)
	_ driver.ExecerContext      = (*scopedConn)(nil)
	_ driver.QueryerContext     = (*scopedConn)(nil)
	_ driver.ConnPrepareContext = (*scopedConn)(nil)
	_ driver.SessionResetter    = (*scopedConn)(nil)
	_ driver.Validator          = (*scopedConn)(nil)
	_ driver.Pinger             = (*scopedConn)(nil)
	_ driver.NamedValueChecker  = (*scopedConn)(nil)
	_ driver.StmtExecContext    = (*scopedStmt)(nil)
	_ driver.StmtQueryContext   = (*scopedStmt)(nil)
	_                           = sql.ErrNoRows
)
