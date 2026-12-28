// Command migrate manages the SecureStor database schema.
//
//	migrate [-db URL] up               apply the baseline and every pending version
//	migrate [-db URL] status           list versions and whether each is applied
//	migrate [-db URL] pending          exit 1 when versions are pending (for CI and probes)
//	migrate [-db URL] down [-steps N]  roll back the newest N versions (default 1)
//	migrate create <name>              add the next NNNN_name.up.sql / .down.sql pair
//
// The database URL comes from -db or DATABASE_URL, which may be set in .env as
// for the server; a variable that is already set wins. Run it as a role that may
// change the schema; the server can then run with MIGRATE_ON_START=false and
// a role without DDL rights.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io/fs"
	"log/slog"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"text/tabwriter"
	"time"

	_ "github.com/lib/pq"

	"github.com/securestor/securestor/internal/config"
	"github.com/securestor/securestor/internal/database"
	"github.com/securestor/securestor/internal/logger"
)

const schemaDir = "internal/database/schema"

func main() {
	logger.SetupFromEnv("migrate")
	config.LoadEnvOnce() // before the flags: -db defaults to DATABASE_URL
	dbURL := flag.String("db", os.Getenv("DATABASE_URL"), "PostgreSQL URL (default $DATABASE_URL)")
	timeout := flag.Duration("timeout", 30*time.Minute, "give up after this long")
	flag.Usage = func() {
		fmt.Fprintf(flag.CommandLine.Output(), "usage: migrate [-db URL] [-timeout D] up|status|pending|down [-steps N]|create NAME\n")
		flag.PrintDefaults()
	}
	flag.Parse()
	if flag.NArg() == 0 {
		flag.Usage()
		os.Exit(2)
	}
	cmd, args := flag.Arg(0), flag.Args()[1:]

	if cmd == "create" {
		if len(args) != 1 {
			fmt.Fprintln(os.Stderr, "usage: migrate create NAME (lowercase letters, digits and _)")
			os.Exit(2)
		}
		up, down, err := create(schemaDir, args[0])
		if err != nil {
			fatal("failed to create migration", err)
		}
		fmt.Printf("created %s\ncreated %s\n", up, down)
		return
	}

	if *dbURL == "" {
		slog.Error("no database: pass -db or set DATABASE_URL")
		os.Exit(2)
	}
	if _, err := url.Parse(*dbURL); err != nil {
		fatal("invalid database URL", err)
	}
	db, err := database.Open(*dbURL)
	if err != nil {
		fatal("failed to open database", err)
	}
	defer db.Close()
	ctx, cancel := context.WithTimeout(context.Background(), *timeout)
	defer cancel()
	if err := db.PingContext(ctx); err != nil {
		slog.Error("cannot reach the database", "db_host", dbHost(*dbURL), "error", err)
		os.Exit(1)
	}

	m := database.NewMigrator(db)
	switch cmd {
	case "up":
		done, err := m.Up(ctx)
		if err != nil {
			fatal("migrate up failed", err)
		}
		if len(done) == 0 {
			fmt.Println("schema is up to date")
		}
	case "status":
		if err := printStatus(ctx, m); err != nil {
			fatal("migrate status failed", err)
		}
	case "pending":
		pending, err := m.Pending(ctx)
		if err != nil {
			fatal("pending check failed", err)
		}
		if len(pending) > 0 {
			fmt.Printf("pending: %v\n", pending)
			os.Exit(1)
		}
		fmt.Println("no pending versions")
	case "down":
		fs := flag.NewFlagSet("down", flag.ExitOnError)
		steps := fs.Int("steps", 1, "how many versions to roll back")
		_ = fs.Parse(args)
		done, err := m.Down(ctx, *steps)
		if err != nil {
			fatal("migrate down failed", err)
		}
		fmt.Printf("rolled back %v\n", done)
	default:
		flag.Usage()
		os.Exit(2)
	}
}

func printStatus(ctx context.Context, m *database.Migrator) error {
	status, err := m.Status(ctx)
	if err != nil {
		return err
	}
	w := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
	fmt.Fprintln(w, "VERSION\tNAME\tSTATE\tAPPLIED AT")
	for _, s := range status {
		state, at := "pending", ""
		if s.Applied {
			state = "applied"
			at = s.AppliedAt.Format(time.RFC3339)
		}
		if s.Changed {
			state = "CHANGED SINCE APPLIED"
		}
		if s.Unknown {
			state = "applied by a newer release"
		}
		fmt.Fprintf(w, "%04d\t%s\t%s\t%s\n", s.Version, s.Name, state, at)
	}
	return w.Flush()
}

var validName = regexp.MustCompile(`^[a-z0-9_]+$`)
var versionPrefix = regexp.MustCompile(`^(\d{4,})_`)

// create writes an empty up/down pair numbered one above the highest
// existing version in dir.
func create(dir, name string) (string, string, error) {
	if !validName.MatchString(name) {
		return "", "", errors.New("name must be lowercase letters, digits and _")
	}
	next := database.BaselineVersion + 1
	err := filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		if m := versionPrefix.FindStringSubmatch(d.Name()); m != nil {
			if v, _ := strconv.ParseInt(m[1], 10, 64); v >= next {
				next = v + 1
			}
		}
		return nil
	})
	if err != nil {
		return "", "", fmt.Errorf("%s: %w (run from the repository root)", dir, err)
	}
	base := filepath.Join(dir, fmt.Sprintf("%04d_%s", next, name))
	up, down := base+".up.sql", base+".down.sql"
	if err := os.WriteFile(up, []byte("-- "+strings.ReplaceAll(name, "_", " ")+"\n"), 0o644); err != nil {
		return "", "", err
	}
	if err := os.WriteFile(down, []byte("-- undo "+strings.ReplaceAll(name, "_", " ")+"\n"), 0o644); err != nil {
		return "", "", err
	}
	return up, down, nil
}

func redact(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return "(unparseable URL)"
	}
	return u.Redacted()
}

// dbHost returns only the host:port of a database URL, for logs.
func dbHost(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return "(unparseable URL)"
	}
	return u.Host
}

// fatal logs err and exits.
func fatal(msg string, err error) {
	slog.Error(msg, "error", err)
	os.Exit(1)
}
