package database

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"io"
	"strings"
	"sync"
	"testing"

	"github.com/google/uuid"
)

// fakeDB records what reaches the server and models session and
// transaction-local settings the way Postgres does.
type fakeDB struct {
	mu      sync.Mutex
	log     []string
	failSet bool
}

func (f *fakeDB) record(s string) {
	f.mu.Lock()
	f.log = append(f.log, s)
	f.mu.Unlock()
}

func (f *fakeDB) entries() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.log...)
}

type fakeConnector struct{ db *fakeDB }

func (c fakeConnector) Connect(context.Context) (driver.Conn, error) {
	return &fakeConn{db: c.db, session: map[string]string{}}, nil
}
func (c fakeConnector) Driver() driver.Driver { return nil }

type fakeConn struct {
	db       *fakeDB
	session  map[string]string
	snapshot map[string]string // session at BEGIN, restored on rollback
}

func (c *fakeConn) Prepare(q string) (driver.Stmt, error) { return &fakeStmt{c: c, q: q}, nil }
func (c *fakeConn) Close() error                          { return nil }
func (c *fakeConn) Begin() (driver.Tx, error) {
	return c.BeginTx(context.Background(), driver.TxOptions{})
}

func (c *fakeConn) BeginTx(context.Context, driver.TxOptions) (driver.Tx, error) {
	c.snapshot = map[string]string{}
	for k, v := range c.session {
		c.snapshot[k] = v
	}
	c.db.record("BEGIN")
	return &fakeTx{c: c}, nil
}

func (c *fakeConn) ExecContext(_ context.Context, q string, args []driver.NamedValue) (driver.Result, error) {
	if q == setUTCSQL {
		return driver.RowsAffected(0), nil
	}
	if q == setScopeSQL {
		if c.db.failSet {
			return nil, errors.New("connection reset")
		}
		c.session["tenant"], c.session["bypass"] = args[0].Value.(string), args[1].Value.(string)
		c.db.record("SCOPE tenant=" + c.session["tenant"] + " bypass=" + c.session["bypass"])
		return driver.RowsAffected(0), nil
	}
	c.db.record(q + " @" + c.session["tenant"] + c.session["bypass"])
	return driver.RowsAffected(1), nil
}

func (c *fakeConn) QueryContext(_ context.Context, q string, _ []driver.NamedValue) (driver.Rows, error) {
	c.db.record(q + " @" + c.session["tenant"] + c.session["bypass"])
	return &fakeRows{}, nil
}

type fakeTx struct{ c *fakeConn }

func (t *fakeTx) Commit() error { t.c.db.record("COMMIT"); return nil }
func (t *fakeTx) Rollback() error {
	t.c.session = t.c.snapshot
	t.c.db.record("ROLLBACK")
	return nil
}

type fakeStmt struct {
	c *fakeConn
	q string
}

func (s *fakeStmt) Close() error  { return nil }
func (s *fakeStmt) NumInput() int { return -1 }
func (s *fakeStmt) Exec([]driver.Value) (driver.Result, error) {
	return s.c.ExecContext(context.Background(), s.q, nil)
}
func (s *fakeStmt) Query([]driver.Value) (driver.Rows, error) {
	return s.c.QueryContext(context.Background(), s.q, nil)
}

type fakeRows struct{}

func (fakeRows) Columns() []string         { return []string{"x"} }
func (fakeRows) Close() error              { return nil }
func (fakeRows) Next([]driver.Value) error { return io.EOF }

func openFake(t *testing.T) (*sql.DB, *fakeDB) {
	t.Helper()
	f := &fakeDB{}
	db := sql.OpenDB(NewScopedConnector(fakeConnector{db: f}))
	db.SetMaxOpenConns(1) // one connection, so scope carries over between calls
	t.Cleanup(func() { db.Close() })
	return db, f
}

func TestScopeFollowsTheRequestContext(t *testing.T) {
	db, f := openFake(t)
	a, b := uuid.New(), uuid.New()
	ctxA := WithTenantScope(context.Background(), a)
	ctxB := WithTenantScope(context.Background(), b)

	mustExec(t, db, ctxA, "q1")
	mustExec(t, db, ctxA, "q2") // same scope: no extra round trip
	mustExec(t, db, ctxB, "q3")
	mustExec(t, db, WithSystemScope(context.Background()), "q4")
	mustExec(t, db, context.Background(), "q5")

	want := []string{
		"SCOPE tenant=" + a.String() + " bypass=",
		"q1 @" + a.String(),
		"q2 @" + a.String(),
		"SCOPE tenant=" + b.String() + " bypass=",
		"q3 @" + b.String(),
		"SCOPE tenant= bypass=on",
		"q4 @on",
		"SCOPE tenant= bypass=",
		"q5 @",
	}
	if got := f.entries(); strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Fatalf("statements:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}

func TestScopeIsSetBeforeBeginAndSurvivesRollback(t *testing.T) {
	db, f := openFake(t)
	a, b := uuid.New(), uuid.New()
	ctxA := WithTenantScope(context.Background(), a)

	tx, err := db.BeginTx(ctxA, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tx.ExecContext(ctxA, "in-tx"); err != nil {
		t.Fatal(err)
	}
	// A different scope inside the transaction is undone by the rollback...
	if _, err := tx.ExecContext(WithTenantScope(context.Background(), b), "other"); err != nil {
		t.Fatal(err)
	}
	_ = tx.Rollback()
	// ...so the next statement must set the scope again, not trust the cache.
	mustExec(t, db, WithTenantScope(context.Background(), b), "after")

	got := f.entries()
	if got[0] != "SCOPE tenant="+a.String()+" bypass=" || got[1] != "BEGIN" {
		t.Fatalf("scope not set before BEGIN: %v", got)
	}
	last := got[len(got)-1]
	if last != "after @"+b.String() {
		t.Fatalf("statement after rollback ran with the wrong scope: %v", got)
	}
}

func TestScopeFailsClosed(t *testing.T) {
	db, f := openFake(t)
	f.failSet = true
	_, err := db.ExecContext(WithTenantScope(context.Background(), uuid.New()), "secret")
	if err == nil {
		t.Fatal("statement ran although the scope could not be set")
	}
	for _, e := range f.entries() {
		if strings.HasPrefix(e, "secret") {
			t.Fatal("statement reached the server unscoped")
		}
	}
}

func TestPreparedStatementsUseTheExecutionScope(t *testing.T) {
	db, f := openFake(t)
	st, err := db.PrepareContext(context.Background(), "stmt")
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	a := uuid.New()
	if _, err := st.ExecContext(WithTenantScope(context.Background(), a)); err != nil {
		t.Fatal(err)
	}
	got := f.entries()
	if got[len(got)-1] != "stmt @"+a.String() {
		t.Fatalf("prepared statement ran with the wrong scope: %v", got)
	}
}

func TestUnscopedStatementsAreCounted(t *testing.T) {
	db, _ := openFake(t)
	before := UnscopedStatements()
	mustExec(t, db, context.Background(), "q")
	mustExec(t, db, WithTenantScope(context.Background(), uuid.New()), "q")
	if UnscopedStatements()-before != 1 {
		t.Fatalf("unscoped count moved by %d, want 1", UnscopedStatements()-before)
	}
	if id, ok := TenantScopeOf(WithTenantScope(context.Background(), uuid.Nil)); ok {
		t.Fatalf("nil tenant produced a scope %s", id)
	}
}

func mustExec(t *testing.T, db *sql.DB, ctx context.Context, q string) {
	t.Helper()
	if _, err := db.ExecContext(ctx, q); err != nil {
		t.Fatal(err)
	}
}
