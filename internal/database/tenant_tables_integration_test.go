package database

import (
	"net/url"
	"os"
	"slices"
	"strings"
	"testing"
)

// Tables that name a tenant and have no tenant isolation, with the reason.
var notIsolated = map[string]string{
	"tenants": "the list of tenants itself",
	// Never used by any code; created by the frozen baseline
	"proxy_alert_incidents":            "unused",
	"proxy_alert_rules":                "unused",
	"proxy_compliance_audits":          "unused",
	"proxy_security_policies":          "unused",
	"proxy_vulnerability_remediations": "unused",
	"proxy_vulnerability_waivers":      "unused",
}

// Every table that names a tenant is isolated in the database, whatever its
// column is called. Only a column "tenant_id UUID" gets it automatically: a
// new table that fails here needs one.
func TestIntegrationEveryTenantTableIsIsolated(t *testing.T) {
	raw := os.Getenv("TEST_DATABASE_URL")
	if raw == "" {
		t.Skip("TEST_DATABASE_URL not set")
	}
	u, err := url.Parse(raw)
	if err != nil || !strings.Contains(strings.ToLower(u.Path), "test") {
		t.Fatal(`refusing to run: database name in TEST_DATABASE_URL must contain "test"`)
	}
	db, err := NewPostgresDB(raw)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if err := RunMigrations(db); err != nil {
		t.Fatal(err)
	}
	rows, err := db.Query(`
		SELECT c.relname, c.relrowsecurity AND c.relforcerowsecurity AND EXISTS (
		         SELECT 1 FROM pg_policy p WHERE p.polrelid = c.oid AND p.polname = 'tenant_isolation')
		FROM pg_class c
		WHERE c.relkind IN ('r', 'p') AND c.relnamespace = current_schema()::regnamespace
		  AND (c.relname = 'tenants' OR EXISTS (SELECT 1 FROM pg_attribute a WHERE a.attrelid = c.oid
		       AND a.attnum > 0 AND NOT a.attisdropped AND a.attname ~ '(^|_)tenant(_id|_uuid)?$'))`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	isolated := []string{}
	for rows.Next() {
		var table string
		var ok bool
		if err := rows.Scan(&table, &ok); err != nil {
			t.Fatal(err)
		}
		if ok {
			isolated = append(isolated, table)
		}
		if _, exception := notIsolated[table]; !ok && !exception {
			t.Errorf("%s names a tenant but has no tenant isolation: give it a tenant_id UUID column", table)
		}
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	for _, table := range []string{"artifacts", "air_gapped_bundles", "air_gapped_imports"} {
		if !slices.Contains(isolated, table) {
			t.Errorf("%s is not isolated", table)
		}
	}
	t.Logf("%d tables isolated", len(isolated))
}
