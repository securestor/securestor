package database

import (
	"database/sql"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/lib/pq"
)

// RequestScopeEnabled reports whether connections follow the tenant scope of
// the request context (see scope.go). On by default; TENANT_RLS_SCOPE=false
// turns it off, for example behind PgBouncer in transaction mode.
func RequestScopeEnabled() bool {
	return !strings.EqualFold(strings.TrimSpace(os.Getenv("TENANT_RLS_SCOPE")), "false")
}

// Open returns a database whose sessions run in UTC, whatever the time zone of
// the PostgreSQL server or of this process. Many columns are TIMESTAMP without
// time zone and are filled both by CURRENT_TIMESTAMP and from Go; the two agree
// only when both are in UTC. Open does not connect yet.
func Open(databaseURL string) (*sql.DB, error) {
	connector, err := pq.NewConnector(databaseURL)
	if err != nil {
		return nil, fmt.Errorf("error opening database: %w", err)
	}
	return sql.OpenDB(&scopedConnector{base: connector, noScope: !RequestScopeEnabled()}), nil
}

// NewPostgresDB opens the database, checks the connection and sizes the pool.
func NewPostgresDB(databaseURL string) (*sql.DB, error) {
	db, err := Open(databaseURL)
	if err != nil {
		return nil, err
	}

	if err := db.Ping(); err != nil {
		db.Close()
		return nil, fmt.Errorf("error connecting to database: %w", err)
	}

	// Configure connection pool
	db.SetMaxOpenConns(25)
	db.SetMaxIdleConns(5)
	db.SetConnMaxLifetime(5 * time.Minute)

	return db, nil
}
