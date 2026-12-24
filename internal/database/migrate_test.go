package database

import (
	"strings"
	"testing"
	"testing/fstest"
	"time"
)

// frozenBaseline is the checksum of schema version 1. Existing databases
// recorded it when they applied the baseline, and refuse to start against a
// build whose baseline differs. Do not update this constant: put the schema
// change in a new file under schema/ instead (see schema/README.md).
const frozenBaseline = "a41d8ec2c25f1a77c949c5bdd7319a7743792afab176cc4c8c1ada844177a68a"

func TestBaselineIsFrozen(t *testing.T) {
	if got := BaselineChecksum(); got != frozenBaseline {
		t.Fatalf("the schema baseline in migrations.go changed (checksum %s).\n"+
			"Databases that applied version 1 will refuse it. Revert the edit and add\n"+
			"internal/database/schema/NNNN_name.up.sql (go run ./cmd/migrate create name).", got)
	}
}

func TestSplitBaselineKeepsPoliciesRepeatable(t *testing.T) {
	baseline, repeatable := splitBaseline()
	if len(baseline) == 0 || len(repeatable) == 0 {
		t.Fatalf("baseline %d, repeatable %d statements", len(baseline), len(repeatable))
	}
	if !strings.Contains(repeatable[0], "app_rls_allows") {
		t.Fatalf("repeatable step must start with the RLS helper, got: %.80s", repeatable[0])
	}
	joined := strings.Join(repeatable, "\n")
	for _, want := range []string{"CREATE POLICY tenant_isolation", "securestor_app", "audit_logs", "schema_migrations"} {
		if !strings.Contains(joined, want) {
			t.Errorf("repeatable step does not mention %q", want)
		}
	}
	for _, s := range baseline {
		if strings.Contains(s, "CREATE POLICY tenant_isolation") {
			t.Fatal("tenant policies must be applied after every run, not only in the baseline")
		}
	}
}

func TestEmbeddedSchemaLoads(t *testing.T) {
	if _, err := NewMigrator(nil).Load(); err != nil {
		t.Fatalf("schema/: %v", err)
	}
}

func load(t *testing.T, files fstest.MapFS) ([]Migration, error) {
	t.Helper()
	return (&Migrator{Source: files}).Load()
}

func TestLoadOrdersAndPairsFiles(t *testing.T) {
	migs, err := load(t, fstest.MapFS{
		"0003_add_b.up.sql":   {Data: []byte("-- migrate:no-transaction\nCREATE INDEX CONCURRENTLY b ON t(b);")},
		"0002_add_a.up.sql":   {Data: []byte("ALTER TABLE t ADD COLUMN a int;")},
		"0002_add_a.down.sql": {Data: []byte("ALTER TABLE t DROP COLUMN a;")},
		"README.md":           {Data: []byte("ignored")},
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(migs) != 2 || migs[0].Version != 2 || migs[1].Version != 3 {
		t.Fatalf("order: %+v", migs)
	}
	if migs[0].Down == "" || migs[0].NoTx || !migs[1].NoTx || migs[0].Checksum == "" {
		t.Fatalf("parsed: %+v", migs)
	}
}

func TestLoadRejectsBadSets(t *testing.T) {
	cases := map[string]fstest.MapFS{
		"colliding numbers": {
			"0002_a.up.sql": {Data: []byte("SELECT 1;")},
			"0002_b.up.sql": {Data: []byte("SELECT 1;")},
		},
		"baseline number": {"0001_a.up.sql": {Data: []byte("SELECT 1;")}},
		"bad name":        {"2_Add-Thing.up.sql": {Data: []byte("SELECT 1;")}},
		"down only":       {"0002_a.down.sql": {Data: []byte("SELECT 1;")}},
		"empty up":        {"0002_a.up.sql": {Data: []byte("  \n")}},
	}
	for name, files := range cases {
		if _, err := load(t, files); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestValidateHistory(t *testing.T) {
	migs := []Migration{
		{Version: 2, Name: "a", Checksum: "sum-a"},
		{Version: 3, Name: "b", Checksum: "sum-b"},
	}
	row := func(sum string) appliedRow { return appliedRow{checksum: sum, at: time.Now()} }

	pending, err := validate(map[int64]appliedRow{1: row("base"), 2: row("sum-a")}, "base", migs)
	if err != nil || len(pending) != 1 || pending[0].Version != 3 {
		t.Fatalf("pending: %+v err %v", pending, err)
	}
	if _, err := validate(map[int64]appliedRow{1: row("other")}, "base", migs); err == nil {
		t.Error("a changed baseline must be refused")
	}
	if _, err := validate(map[int64]appliedRow{1: row("base"), 2: row("edited")}, "base", migs); err == nil {
		t.Error("an edited applied migration must be refused")
	}
	if _, err := validate(map[int64]appliedRow{1: row("base"), 3: row("sum-b")}, "base", migs); err == nil {
		t.Error("a version older than the newest applied one must be refused")
	}
	// A database migrated by a newer release only warns (rolling deploys).
	if _, err := validate(map[int64]appliedRow{1: row("base"), 2: row("sum-a"), 3: row("sum-b"), 9: row("x")}, "base", migs); err != nil {
		t.Errorf("unknown newer version: %v", err)
	}
}
