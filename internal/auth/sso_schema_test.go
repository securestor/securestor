package auth

import (
	"os"
	"regexp"
	"strings"
	"testing"
)

// The provider queries must only name columns that exist in sso_providers
// (they once used saml_sso_service_url, saml_x509_certificate and
// ldap_server_url, which made every provider query fail).
func TestSSOProviderQueriesMatchSchema(t *testing.T) {
	mig, err := os.ReadFile("../database/migrations.go")
	if err != nil {
		t.Fatal(err)
	}
	m := string(mig)
	start := strings.Index(m, "CREATE TABLE IF NOT EXISTS sso_providers (")
	if start < 0 {
		t.Fatal("sso_providers table not found")
	}
	end := strings.Index(m[start:], "\n\t\t)`")
	if end < 0 {
		end = strings.Index(m[start:], ")`")
	}
	table := m[start : start+end]
	columns := map[string]bool{}
	for _, c := range regexp.MustCompile(`(?m)^\s+([a-z_0-9]+)\s+[A-Z]`).FindAllStringSubmatch(table, -1) {
		columns[c[1]] = true
	}
	if !columns["saml_certificate"] || !columns["provider_id"] {
		t.Fatalf("could not parse table definition: %v", columns)
	}

	src, err := os.ReadFile("sso_service.go")
	if err != nil {
		t.Fatal(err)
	}
	ident := regexp.MustCompile(`\b(oidc|saml|ldap)_[a-z_0-9]+\b`)
	queries := regexp.MustCompile("(?s)`[^`]*`").FindAllString(string(src), -1)
	queries = append(queries, providerColumns)
	for _, q := range queries {
		if !strings.Contains(q, "sso_providers") && q != providerColumns && !strings.Contains(q, "provider_id") {
			continue
		}
		for _, col := range ident.FindAllString(q, -1) {
			if !columns[col] {
				t.Errorf("query uses column %q, which sso_providers does not have", col)
			}
		}
	}
}
