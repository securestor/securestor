package middleware

import "testing"

func TestQuotaRuleFor(t *testing.T) {
	cases := []struct {
		method, path, want string
	}{
		{"POST", "/api/v1/users", "users"},
		{"POST", "/api/v1/repositories", "repositories"},
		{"GET", "/api/v1/users", ""},
		{"POST", "/api/v1/users/invite", ""},
		{"POST", "/api/v1/repositories/:id/x", ""},
	}
	for _, c := range cases {
		r := quotaRuleFor(c.method, c.path)
		got := ""
		if r != nil {
			got = r.resource
		}
		if got != c.want {
			t.Errorf("%s %s: got %q want %q", c.method, c.path, got, c.want)
		}
	}
}
