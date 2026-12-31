package database

import (
	"context"
	"database/sql"
	"os"
	"testing"
	"time"
)

func TestConnectionLimitIntegration(t *testing.T) {
	raw := os.Getenv("TEST_DATABASE_URL")
	if raw == "" {
		t.Skip("TEST_DATABASE_URL not set")
	}
	t.Setenv("DB_MAX_OPEN_CONNS", "20")
	t.Setenv("DB_MAX_IDLE_CONNS", "2")
	db, err := NewPostgresDB(raw)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	var conns []*sql.Conn
	for range 20 {
		c, err := db.Conn(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		conns = append(conns, c)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 100*time.Millisecond)
	defer cancel()
	if c, err := db.Conn(ctx); err == nil {
		c.Close()
		t.Fatal("got a 21st connection, want at most 20")
	}
	for _, c := range conns {
		c.Close()
	}
	if s := db.Stats(); s.MaxOpenConnections != 20 || s.Idle != 2 {
		t.Fatalf("limit %d with %d idle connections, want 20 with 2", s.MaxOpenConnections, s.Idle)
	}
}
