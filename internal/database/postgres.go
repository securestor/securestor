package database

import (
	"database/sql"
	"fmt"
	"os"
	"strconv"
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

const (
	defaultMaxOpenConns = 25
	defaultMaxIdleConns = 5
	// Each job of internal/leader keeps a connection for as long as it leads,
	// about a dozen on a single server. A lower limit would leave too few for
	// requests, or none at all.
	minMaxOpenConns = 20
)

// NewPostgresDB opens the database, checks the connection and sizes the pool:
// DB_MAX_OPEN_CONNS connections at most, of which DB_MAX_IDLE_CONNS stay open
// while nobody uses them. The open limits of all processes together must stay
// below max_connections of PostgreSQL.
func NewPostgresDB(databaseURL string) (*sql.DB, error) {
	maxOpen, err := connLimit("DB_MAX_OPEN_CONNS", defaultMaxOpenConns, minMaxOpenConns)
	if err != nil {
		return nil, err
	}
	maxIdle, err := connLimit("DB_MAX_IDLE_CONNS", defaultMaxIdleConns, 1)
	if err != nil {
		return nil, err
	}

	db, err := Open(databaseURL)
	if err != nil {
		return nil, err
	}

	if err := db.Ping(); err != nil {
		db.Close()
		return nil, fmt.Errorf("error connecting to database: %w", err)
	}

	// database/sql lowers the idle limit to the open limit if it is higher
	db.SetMaxOpenConns(maxOpen)
	db.SetMaxIdleConns(maxIdle)
	db.SetConnMaxLifetime(5 * time.Minute)

	return db, nil
}

// connLimit reads a connection limit of at least lowest.
func connLimit(name string, fallback, lowest int) (int, error) {
	v := strings.TrimSpace(os.Getenv(name))
	if v == "" {
		return fallback, nil
	}
	n, err := strconv.Atoi(v)
	if err != nil || n < lowest {
		return 0, fmt.Errorf("%s must be a whole number of %d or more", name, lowest)
	}
	return n, nil
}
