package service

import (
	"regexp"
	"testing"
)

// sort_by comes from the query string. Only allowlisted names may reach the
// SQL; anything else, injected SQL included, gets the default order.
func TestSortClauseRefusesAnythingOutsideAllowlist(t *testing.T) {
	const fallback = "ORDER BY created_at DESC"
	for _, sortBy := range []string{
		"",
		"password_hash",
		"(CASE WHEN (SELECT 1)=1 THEN username ELSE email END)",
		"username; DROP TABLE users; --",
		"username,(SELECT set_config('app.bypass_rls','on',true))",
		"1",
		"created_at DESC, (SELECT pg_sleep(5))",
	} {
		if got := sortClause(sortBy, "desc", userSortColumns, fallback); got != fallback {
			t.Errorf("sort_by %q: got %q, want the default order", sortBy, got)
		}
	}
}

func TestSortClauseUsesAllowlistedColumn(t *testing.T) {
	cases := []struct{ sortBy, order, want string }{
		{"username", "", "ORDER BY username ASC"},
		{"Username", "DESC", "ORDER BY username DESC"},
		{" email ", "desc ", "ORDER BY email DESC"},
		{"email", "sideways", "ORDER BY email ASC"},
	}
	for _, c := range cases {
		if got := sortClause(c.sortBy, c.order, userSortColumns, "x"); got != c.want {
			t.Errorf("sortClause(%q, %q) = %q, want %q", c.sortBy, c.order, got, c.want)
		}
	}
	if got := sortClause("name", "asc", apiKeySortColumns, "x"); got != "ORDER BY ak.name ASC" {
		t.Errorf("api keys: got %q", got)
	}
}

// Every allowlisted value is put into SQL as is, so it must be a plain
// (optionally table-qualified) column name.
func TestSortColumnsArePlainIdentifiers(t *testing.T) {
	ident := regexp.MustCompile(`^([a-z]+\.)?[a-z_]+$`)
	for name, columns := range map[string]map[string]string{
		"users": userSortColumns, "tenants": tenantSortColumns, "roles": roleSortColumns,
		"permissions": permissionSortColumns, "api keys": apiKeySortColumns,
	} {
		for key, column := range columns {
			if !ident.MatchString(column) || !ident.MatchString(key) {
				t.Errorf("%s: %q -> %q is not a plain column name", name, key, column)
			}
		}
	}
}
