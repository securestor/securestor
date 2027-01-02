package products

import (
	"context"
	"errors"
	"net/url"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/securestor/securestor/internal/database"
	"github.com/securestor/securestor/internal/notify"
)

func TestIntegrationSupportEndMessages(t *testing.T) {
	raw := os.Getenv("TEST_DATABASE_URL")
	if raw == "" {
		t.Skip("TEST_DATABASE_URL not set")
	}
	if u, err := url.Parse(raw); err != nil || !strings.Contains(strings.ToLower(u.Path), "test") {
		t.Fatal(`refusing to run: database name in TEST_DATABASE_URL must contain "test"`)
	}
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	db, err := database.Open(raw)
	must(err)
	defer db.Close()
	must(database.RunMigrations(db))
	id := func(q string, args ...any) (id uuid.UUID) {
		t.Helper()
		must(db.QueryRow(q, args...).Scan(&id))
		return id
	}
	slug := "support-" + uuid.NewString()[:8]
	tenant := id(`INSERT INTO tenants (name, slug) VALUES ($1, $1) RETURNING tenant_id`, slug)
	defer func() { _, _ = db.Exec(`DELETE FROM tenants WHERE tenant_id = $1`, tenant) }()
	product := id(`INSERT INTO products (tenant_id, name) VALUES ($1, 'Gateway') RETURNING product_id`, tenant)
	release := func(version, status, until string) uuid.UUID {
		t.Helper()
		return id(`INSERT INTO product_releases (tenant_id, product_id, version, status, released_at, support_until)
			VALUES ($1, $2, $3, $4, '2030-01-01', $5::date) RETURNING release_id`, tenant, product, version, status, until)
	}
	first := release("1.0", "released", "2035-06-30")
	release("1.1", "released", "2035-06-30")
	release("2.0", "planned", "2035-06-30")
	release("0.9", "withdrawn", "2035-06-30")

	// Other tests use the same database, so only this tenant counts
	var mu sync.Mutex
	var got []string
	var fail error
	server := func(today string) *SupportMessages {
		now, err := time.Parse(time.DateOnly, today)
		must(err)
		return &SupportMessages{DB: db, Now: func() time.Time { return now.Add(13 * time.Hour) }, Deliver: func(_ context.Context, ev notify.Event) error {
			mu.Lock()
			defer mu.Unlock()
			if ev.TenantID != tenant {
				return errors.New("of another test")
			}
			if fail != nil {
				return fail
			}
			got = append(got, ev.Title)
			return nil
		}}
	}
	check := func(today string, want ...string) {
		t.Helper()
		got = nil
		var wg sync.WaitGroup
		for range 3 { // several servers at the same time
			wg.Go(func() { _ = server(today).Check(context.Background()) })
		}
		wg.Wait()
		if strings.Join(got, "|") != strings.Join(want, "|") {
			t.Errorf("%s: %q, want %q", today, got, want)
		}
	}
	check("2035-03-31")
	check("2035-04-01", "Support for 2 versions of Gateway ends in 90 days")
	check("2035-04-02")
	fail = errors.New("the database is busy")
	check("2035-05-31")
	fail = nil
	check("2035-06-01", "Support for 2 versions of Gateway ends in 29 days") // a day late
	check("2035-06-23", "Support for 2 versions of Gateway ends in 7 days")

	// A date that moves starts again, for that version only
	_, err = db.Exec(`UPDATE product_releases SET support_until = '2035-09-30' WHERE release_id = $1`, first)
	must(err)
	check("2035-06-30", "Support for Gateway 1.1 ends today")
	check("2035-07-02", "Support for Gateway 1.0 ends in 90 days")
	check("2035-09-30", "Support for Gateway 1.0 ends today") // what was missed is left out
	check("2035-10-01")

	// Nothing for a suspended organization
	release("3.0", "released", "2036-01-31")
	_, err = db.Exec(`UPDATE tenants SET status = 'suspended' WHERE tenant_id = $1`, tenant)
	must(err)
	check("2036-01-31")
	_, err = db.Exec(`UPDATE tenants SET status = 'active' WHERE tenant_id = $1`, tenant)
	must(err)
	check("2036-02-01", "Support for Gateway 3.0 has ended")
}
