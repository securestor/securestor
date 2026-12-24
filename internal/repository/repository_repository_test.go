package repository

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
)

type repositoryTestConnector struct {
	repositoryID uuid.UUID
	tenantID     uuid.UUID
}

func (c *repositoryTestConnector) Connect(context.Context) (driver.Conn, error) {
	return &repositoryTestConn{repositoryTestConnector: c}, nil
}

func (c *repositoryTestConnector) Driver() driver.Driver { return repositoryTestDriver{} }

type repositoryTestDriver struct{}

func (repositoryTestDriver) Open(string) (driver.Conn, error) {
	panic("use connector")
}

type repositoryTestConn struct{ *repositoryTestConnector }

func (*repositoryTestConn) Prepare(string) (driver.Stmt, error) { panic("unexpected prepare") }
func (*repositoryTestConn) Close() error                        { return nil }
func (*repositoryTestConn) Begin() (driver.Tx, error)           { panic("unexpected transaction") }

func (c *repositoryTestConn) QueryContext(_ context.Context, query string, args []driver.NamedValue) (driver.Rows, error) {
	if len(args) != 1 || args[0].Value != c.repositoryID.String() {
		return &repositoryTestRows{}, nil
	}
	columns := []string{"repository_id"}
	values := []driver.Value{c.repositoryID.String()}
	projection := strings.SplitN(query, "FROM repositories", 2)[0]
	if strings.Contains(projection, "tenant_id") {
		columns = append(columns, "tenant_id")
		values = append(values, c.tenantID.String())
	}
	columns = append(columns, "name", "type", "description", "public_access", "enable_indexing", "remote_url")
	values = append(values, "example", "generic", "", false, true, "")
	if strings.Contains(projection, "repository_type") {
		columns = append(columns, "repository_type")
		values = append(values, "local")
	}
	columns = append(columns, "created_at", "updated_at")
	values = append(values, time.Time{}, time.Time{})
	return &repositoryTestRows{columns: columns, values: values}, nil
}

type repositoryTestRows struct {
	columns []string
	values  []driver.Value
}

func (r *repositoryTestRows) Columns() []string { return r.columns }
func (*repositoryTestRows) Close() error        { return nil }
func (r *repositoryTestRows) Next(dest []driver.Value) error {
	if r.values == nil {
		return io.EOF
	}
	copy(dest, r.values)
	r.values = nil
	return nil
}

func TestGetByIDLoadsTenantID(t *testing.T) {
	repositoryID, tenantID := uuid.New(), uuid.New()
	db := sql.OpenDB(&repositoryTestConnector{repositoryID: repositoryID, tenantID: tenantID})
	defer db.Close()

	repo, err := NewRepositoryRepository(db).GetByID(repositoryID)
	if err != nil {
		t.Fatal(err)
	}
	if repo.ID != repositoryID || repo.TenantID != tenantID || repo.RepositoryType != "local" {
		t.Fatalf("got repository %s (%s) with tenant %s, want local repository %s with tenant %s", repo.ID, repo.RepositoryType, repo.TenantID, repositoryID, tenantID)
	}
}

// ListByTenant once selected repository_type without scanning it, so every
// call failed (and with it the native registries' repository lookup).
func TestListByTenantLoadsRepositoryType(t *testing.T) {
	tenantID := uuid.New()
	// The fake answers queries whose only argument is repositoryID
	db := sql.OpenDB(&repositoryTestConnector{repositoryID: tenantID, tenantID: tenantID})
	defer db.Close()

	repos, err := NewRepositoryRepository(db).ListByTenant(tenantID)
	if err != nil {
		t.Fatal(err)
	}
	if len(repos) != 1 || repos[0].TenantID != tenantID || repos[0].RepositoryType != "local" {
		t.Fatalf("got %+v", repos)
	}
}
