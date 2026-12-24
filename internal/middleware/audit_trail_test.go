package middleware

import "testing"

func TestAuditableRequests(t *testing.T) {
	cases := map[string]bool{
		"POST /api/v1/repositories":                 true,
		"DELETE /api/v1/artifacts/:id":              true,
		"PATCH /api/v1/users/:id":                   true,
		"POST /api/v1/keys":                         true,
		"POST /api/v1/license/activate":             true,
		"POST /api/v1/artifacts/search":             false,
		"POST /api/v1/license/features/:code/check": false,
		"GET /api/v1/repositories":                  false,
		"POST ":                                     false,
	}
	for req, want := range cases {
		var method, path string
		for i := range req {
			if req[i] == ' ' {
				method, path = req[:i], req[i+1:]
				break
			}
		}
		if got := auditable(method, path); got != want {
			t.Errorf("%s: auditable = %v, want %v", req, got, want)
		}
	}
	if resourceOf("/repositories/:id") != "repositories" || resourceOf("/") != "api" {
		t.Error("resourceOf")
	}
}
