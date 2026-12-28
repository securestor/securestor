package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// TestMain lets a test run the command itself, in a process of its own.
func TestMain(m *testing.M) {
	if os.Getenv("MIGRATE_TEST_RUN_MAIN") == "1" {
		os.Args = []string{"migrate", "up"}
		main()
		os.Exit(0)
	}
	os.Exit(m.Run())
}

// The URLs cannot be parsed, so the command names the one it uses in its error
// and stops before it connects.
func TestDatabaseURLComesFromDotEnv(t *testing.T) {
	for _, tc := range []struct{ name, dotEnv, shell, want string }{
		{"only in .env", "DATABASE_URL=postgres://%zz-dotenv\n", "", "zz-dotenv"},
		{"the shell wins", "DATABASE_URL=postgres://%zz-dotenv\n", "postgres://%zz-shell", "zz-shell"},
		{"nowhere", "PORT=8080\n", "", "no database: pass -db or set DATABASE_URL"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			if err := os.WriteFile(filepath.Join(dir, ".env"), []byte(tc.dotEnv), 0o600); err != nil {
				t.Fatal(err)
			}
			cmd := exec.Command(os.Args[0])
			cmd.Dir = dir
			cmd.Env = []string{"MIGRATE_TEST_RUN_MAIN=1"}
			if tc.shell != "" {
				cmd.Env = append(cmd.Env, "DATABASE_URL="+tc.shell)
			}
			out, err := cmd.CombinedOutput()
			if err == nil || !strings.Contains(string(out), tc.want) {
				t.Fatalf("want an error with %q, got err %v:\n%s", tc.want, err, out)
			}
		})
	}
}

func TestCreateNumbersAfterTheHighestVersion(t *testing.T) {
	dir := t.TempDir()
	for _, f := range []string{"0002_a.up.sql", "0007_b.up.sql", "0007_b.down.sql", "README.md"} {
		if err := os.WriteFile(filepath.Join(dir, f), []byte("--"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	up, down, err := create(dir, "add_owner")
	if err != nil {
		t.Fatal(err)
	}
	if filepath.Base(up) != "0008_add_owner.up.sql" || filepath.Base(down) != "0008_add_owner.down.sql" {
		t.Fatalf("created %s, %s", up, down)
	}
	if _, _, err := create(dir, "Bad-Name"); err == nil {
		t.Fatal("invalid name accepted")
	}
}

func TestCreateStartsAfterBaseline(t *testing.T) {
	up, _, err := create(t.TempDir(), "first")
	if err != nil || filepath.Base(up) != "0002_first.up.sql" {
		t.Fatalf("got %s err %v", up, err)
	}
}

func TestRedactHidesPassword(t *testing.T) {
	if got := redact("postgres://u:secret@h/db"); got == "" || strings.Contains(got, "secret") {
		t.Fatalf("redact: %s", got)
	}
}
