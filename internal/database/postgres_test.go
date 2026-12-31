package database

import (
	"strings"
	"testing"
)

func TestConnLimit(t *testing.T) {
	const name = "DB_MAX_OPEN_CONNS"
	for value, want := range map[string]int{"": 25, "  ": 25, "50": 50, " 20 ": 20} {
		t.Setenv(name, value)
		if got, err := connLimit(name, 25, 20); err != nil || got != want {
			t.Errorf("%q: got %d, %v, want %d", value, got, err, want)
		}
	}
	for _, value := range []string{"0", "-1", "19", "many", "20.5"} {
		t.Setenv(name, value)
		if _, err := connLimit(name, 25, 20); err == nil || !strings.Contains(err.Error(), name) {
			t.Errorf("%q: got error %v, want one that names the setting", value, err)
		}
	}
}

// A wrong limit is reported before the database is contacted.
func TestNewPostgresDBRefusesWrongLimits(t *testing.T) {
	for _, name := range []string{"DB_MAX_OPEN_CONNS", "DB_MAX_IDLE_CONNS"} {
		t.Run(name, func(t *testing.T) {
			t.Setenv(name, "0")
			db, err := NewPostgresDB("postgres://nobody@127.0.0.1:1/none?sslmode=disable")
			if err == nil {
				db.Close()
			}
			if err == nil || !strings.Contains(err.Error(), name) {
				t.Fatalf("got error %v, want one that names the setting", err)
			}
		})
	}
}
