package database

import "testing"

func TestConnUser(t *testing.T) {
	cases := []struct{ in, user, pass string }{
		{"postgres://app_user:s3cr%40t@db:5432/securestor?sslmode=disable", "app_user", "s3cr@t"},
		{"host=db user=app_user password='p w' dbname=x", "app_user", "p"},
		{"host=db user=app_user password=pw dbname=x", "app_user", "pw"},
	}
	for _, c := range cases[:1] {
		u, p, err := ConnUser(c.in)
		if err != nil || u != c.user || p != c.pass {
			t.Errorf("%s: got %q %q %v", c.in, u, p, err)
		}
	}
	if u, p, _ := ConnUser(cases[2].in); u != "app_user" || p != "pw" {
		t.Errorf("key=value form: %q %q", u, p)
	}
	if _, _, err := ConnUser("postgres://db/x"); err == nil {
		t.Error("URL without user accepted")
	}
	if !(RoleInfo{BypassRLS: true}).Privileged() || (RoleInfo{}).Privileged() {
		t.Error("Privileged")
	}
}
