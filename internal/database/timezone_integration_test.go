package database

import (
	"context"
	"database/sql"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"
)

// Times from Go and from CURRENT_TIMESTAMP must agree in TIMESTAMP columns,
// whatever the time zone of the database or of the server. A database ahead of
// the server once refused every OIDC sign-in (expires_at > created_at).
func TestSessionsUseUTC(t *testing.T) {
	raw := os.Getenv("TEST_DATABASE_URL")
	if raw == "" {
		t.Skip("TEST_DATABASE_URL not set")
	}
	u, err := url.Parse(raw)
	if err != nil || !strings.Contains(strings.ToLower(u.Path), "test") {
		t.Fatal(`refusing to run: database name in TEST_DATABASE_URL must contain "test"`)
	}
	ctx := context.Background()

	for _, scoped := range []string{"true", "false"} {
		for _, zone := range []string{"Europe/Vienna", "America/New_York", "UTC"} {
			t.Run("scope="+scoped+"/"+zone, func(t *testing.T) {
				t.Setenv("TENANT_RLS_SCOPE", scoped)
				q := u.Query()
				q.Set("timezone", zone) // stands in for the database's own setting
				zoned := *u
				zoned.RawQuery = q.Encode()
				db, err := NewPostgresDB(zoned.String())
				if err != nil {
					t.Fatal(err)
				}
				defer db.Close()
				db.SetMaxOpenConns(1) // the temporary table belongs to one session

				var session string
				if err := db.QueryRow(`SHOW timezone`).Scan(&session); err != nil || session != "UTC" {
					t.Fatalf("session time zone %q, err %v", session, err)
				}
				if _, err := db.Exec(`CREATE TEMP TABLE clocks (
					at TIMESTAMP NOT NULL, db_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP)`); err != nil {
					t.Fatal(err)
				}

				loc, err := time.LoadLocation(zone)
				if err != nil {
					t.Fatal(err)
				}
				now := time.Now().In(loc) // a server running in that zone
				const insert = `INSERT INTO clocks (at) VALUES ($1)`
				for _, arg := range []any{now, &now, sql.NullTime{Time: now, Valid: true}} {
					if _, err := db.ExecContext(ctx, insert, arg); err != nil {
						t.Fatal(err)
					}
				}
				st, err := db.PrepareContext(ctx, insert)
				if err != nil {
					t.Fatal(err)
				}
				defer st.Close()
				if _, err := st.ExecContext(ctx, now); err != nil {
					t.Fatal(err)
				}

				rows, err := db.QueryContext(ctx, `SELECT at, db_at FROM clocks`)
				if err != nil {
					t.Fatal(err)
				}
				defer rows.Close()
				n := 0
				for ; rows.Next(); n++ {
					var at, dbAt time.Time
					if err := rows.Scan(&at, &dbAt); err != nil {
						t.Fatal(err)
					}
					if d := at.Sub(now).Abs(); d > time.Millisecond {
						t.Errorf("row %d: stored time is off by %v", n, d)
					}
					// Generous: the database may be on another machine
					if d := dbAt.Sub(now).Abs(); d > 10*time.Minute {
						t.Errorf("row %d: database clock is off by %v", n, d)
					}
				}
				if err := rows.Err(); err != nil || n != 4 {
					t.Fatalf("%d rows, err %v", n, err)
				}
			})
		}
	}
}
