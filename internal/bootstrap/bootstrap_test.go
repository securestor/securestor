package bootstrap

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/securestor/securestor/internal/service"
)

func env(m map[string]string) func(string) string {
	return func(k string) string { return m[k] }
}

func TestGeneratePasswordMeetsPolicy(t *testing.T) {
	ps := service.NewPasswordService()
	seen := map[string]bool{}
	for i := 0; i < 200; i++ {
		pw, err := GeneratePassword()
		if err != nil {
			t.Fatal(err)
		}
		if len(pw) != generatedLen {
			t.Fatalf("length %d, want %d", len(pw), generatedLen)
		}
		if err := ps.ValidatePassword(pw); err != nil {
			t.Fatalf("generated password %q rejected by policy: %v", pw, err)
		}
		if seen[pw] {
			t.Fatal("duplicate generated password")
		}
		seen[pw] = true
	}
}

func TestConfigDefaults(t *testing.T) {
	cfg, err := configFrom(env(nil), os.ReadFile)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.TenantSlug != "admin" || cfg.AdminUsername != "admin" || cfg.AdminPassword != "" || cfg.SuperAdminUsername != "" {
		t.Fatalf("unexpected defaults: %+v", cfg)
	}
}

func TestConfigReadsSecretFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "pw")
	if err := os.WriteFile(path, []byte("Str0ng!Passw0rd\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := configFrom(env(map[string]string{"BOOTSTRAP_ADMIN_PASSWORD_FILE": path}), os.ReadFile)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.AdminPassword != "Str0ng!Passw0rd" {
		t.Fatalf("password %q: trailing newline not trimmed", cfg.AdminPassword)
	}
}

func TestConfigSecretFileProblems(t *testing.T) {
	if _, err := configFrom(env(map[string]string{"BOOTSTRAP_ADMIN_PASSWORD_FILE": "/does/not/exist"}), os.ReadFile); err == nil {
		t.Fatal("missing secret file must fail")
	}
	empty := filepath.Join(t.TempDir(), "empty")
	_ = os.WriteFile(empty, []byte("\n"), 0o600)
	if _, err := configFrom(env(map[string]string{"BOOTSTRAP_ADMIN_PASSWORD_FILE": empty}), os.ReadFile); err == nil {
		t.Fatal("empty secret file must fail")
	}
}

func TestConfigRejectsInsecureOrInvalid(t *testing.T) {
	cases := map[string]map[string]string{
		"legacy default":   {"BOOTSTRAP_ADMIN_PASSWORD": "admin123"},
		"weak":             {"BOOTSTRAP_ADMIN_PASSWORD": "password"},
		"bad slug":         {"BOOTSTRAP_TENANT_SLUG": "Bad Slug"},
		"bad email":        {"BOOTSTRAP_ADMIN_EMAIL": "nope"},
		"short username":   {"BOOTSTRAP_ADMIN_USERNAME": "ab"},
		"operator no mail": {"BOOTSTRAP_SUPER_ADMIN_USERNAME": "ops"},
		"operator is admin": {
			"BOOTSTRAP_SUPER_ADMIN_USERNAME": "admin", "BOOTSTRAP_SUPER_ADMIN_EMAIL": "a@b.io",
		},
		"operator weak pw": {
			"BOOTSTRAP_SUPER_ADMIN_USERNAME": "ops", "BOOTSTRAP_SUPER_ADMIN_EMAIL": "ops@b.io",
			"BOOTSTRAP_SUPER_ADMIN_PASSWORD": "short",
		},
	}
	for name, vars := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := configFrom(env(vars), os.ReadFile); err == nil {
				t.Fatal("expected validation error")
			}
		})
	}
}

func TestConfigAcceptsOperator(t *testing.T) {
	cfg, err := configFrom(env(map[string]string{
		"BOOTSTRAP_SUPER_ADMIN_USERNAME": "platform-ops",
		"BOOTSTRAP_SUPER_ADMIN_EMAIL":    "ops@example.com",
	}), os.ReadFile)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.SuperAdminUsername != "platform-ops" {
		t.Fatalf("operator not read: %+v", cfg)
	}
}

func TestProductionRequiresExplicitAdminIdentity(t *testing.T) {
	cases := []struct {
		name    string
		vars    map[string]string
		wantErr bool
	}{
		{"development uses defaults", map[string]string{"ENVIRONMENT": "development"}, false},
		{"unset environment uses defaults", nil, false},
		{"production without identity", map[string]string{"ENVIRONMENT": "production"}, true},
		{"production username only", map[string]string{"ENVIRONMENT": "production", "BOOTSTRAP_ADMIN_USERNAME": "it-admin"}, true},
		{"production email only", map[string]string{"ENVIRONMENT": "production", "BOOTSTRAP_ADMIN_EMAIL": "it@corp.example"}, true},
		{"production vendor default email", map[string]string{
			"ENVIRONMENT": "production", "BOOTSTRAP_ADMIN_USERNAME": "it-admin", "BOOTSTRAP_ADMIN_EMAIL": "Admin@SecureStor.io",
		}, true},
		{"production explicit identity", map[string]string{
			"ENVIRONMENT": "Production", "BOOTSTRAP_ADMIN_USERNAME": "it-admin", "BOOTSTRAP_ADMIN_EMAIL": "it@corp.example",
		}, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg, err := configFrom(env(tc.vars), os.ReadFile)
			if err != nil {
				t.Fatalf("config must stay loadable so upgrades of existing installs work: %v", err)
			}
			if got := cfg.requireExplicitAdminIdentity(); (got != nil) != tc.wantErr {
				t.Fatalf("requireExplicitAdminIdentity() = %v, wantErr %v", got, tc.wantErr)
			}
		})
	}
}

func TestSeedDefinitionsAreConsistent(t *testing.T) {
	perms := map[string]bool{}
	resAction := map[string]bool{}
	for _, p := range defaultPermissions {
		if perms[p.Name] {
			t.Errorf("duplicate permission %s", p.Name)
		}
		perms[p.Name] = true
		if want := p.Resource + ":" + p.Action; p.Name != want {
			t.Errorf("permission %s should be named %s", p.Name, want)
		}
		key := p.Resource + "/" + p.Action
		if resAction[key] {
			t.Errorf("duplicate resource/action %s", key)
		}
		resAction[key] = true
	}

	roles := map[string]bool{}
	for _, r := range defaultRoles {
		if roles[r.Name] {
			t.Errorf("duplicate role %s", r.Name)
		}
		roles[r.Name] = true
	}
	if !roles[AdminRole] {
		t.Fatal("admin role missing")
	}
	for role, list := range rolePermissions {
		if !roles[role] {
			t.Errorf("rolePermissions references unknown role %s", role)
		}
		for _, p := range list {
			if !perms[p] {
				t.Errorf("role %s references unknown permission %s", role, p)
			}
		}
	}

	scopes := map[string]bool{}
	for _, s := range defaultScopes {
		if scopes[s.Name] {
			t.Errorf("duplicate scope %s", s.Name)
		}
		scopes[s.Name] = true
		if len(s.Actions) == 0 || strings.TrimSpace(s.Resource) == "" {
			t.Errorf("scope %s is incomplete", s.Name)
		}
	}
	// Scopes the retired populate_scopes.sh created must still exist.
	for _, name := range []string{"read", "write", "admin", "artifacts:read", "repositories:write", "compliance:write"} {
		if !scopes[name] {
			t.Errorf("legacy scope %s missing", name)
		}
	}
}
