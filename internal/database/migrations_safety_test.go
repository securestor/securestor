package database

import (
	"os"
	"regexp"
	"testing"
)

// Migrations run on every start. A DROP TABLE among them erases that table's
// data on each restart (it once wiped legal holds and erasure certificates),
// so the migration list must never contain one. Remove obsolete tables with a
// one-off, guarded step instead.
func TestMigrationsNeverDropTables(t *testing.T) {
	src, err := os.ReadFile("migrations.go")
	if err != nil {
		t.Fatal(err)
	}
	live := regexp.MustCompile("(?m)^\\s*`\\s*DROP\\s+TABLE")
	if loc := live.FindIndex(src); loc != nil {
		line := 1
		for _, b := range src[:loc[0]] {
			if b == '\n' {
				line++
			}
		}
		t.Fatalf("migrations.go:%d runs DROP TABLE on every start", line)
	}
	unguarded := regexp.MustCompile("`CREATE TABLE (?i:(?:[a-z_]+)) \\(")
	if m := unguarded.Find(src); m != nil {
		t.Fatalf("CREATE TABLE without IF NOT EXISTS cannot run twice: %s", m)
	}
}
