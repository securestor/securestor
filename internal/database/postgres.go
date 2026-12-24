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

func NewPostgresDB(databaseURL string) (*sql.DB, error) {
	var db *sql.DB
	if RequestScopeEnabled() {
		connector, err := pq.NewConnector(databaseURL)
		if err != nil {
			return nil, fmt.Errorf("error opening database: %w", err)
		}
		db = sql.OpenDB(NewScopedConnector(connector))
	} else {
		var err error
		db, err = sql.Open("postgres", databaseURL)
		if err != nil {
			return nil, fmt.Errorf("error opening database: %w", err)
		}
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
