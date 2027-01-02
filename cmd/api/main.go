package main

import (
	"context"
	"database/sql"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/securestor/securestor/internal/api"
	"github.com/securestor/securestor/internal/backup"
	"github.com/securestor/securestor/internal/bootstrap"
	"github.com/securestor/securestor/internal/config"
	"github.com/securestor/securestor/internal/database"
	"github.com/securestor/securestor/internal/logger"
	"github.com/securestor/securestor/internal/storage"
	"github.com/securestor/securestor/internal/toolenv"
	"github.com/securestor/securestor/internal/zones"
)

const usage = `Usage:
  main                          Run migrations, bootstrap, then serve the API (default)
  main bootstrap                Run migrations and first-time setup, then exit (for init Jobs)
  main admin status             Show setup state
  main admin reset-password     --username U [--tenant admin] [--password-file F]
  main admin grant-super-admin  --username U [--tenant admin]
  main admin revoke-super-admin --username U [--tenant admin]
  main admin allow-passwords    --username U [--tenant admin]
                                Stop enforcing single sign-on in the tenant (its identity
                                provider is down). U is the user who asked for it
  main backup create            Make an encrypted backup of the database and blob store now
  main backup list              List completed backups, newest first
  main backup verify  --id ID   Decrypt and check a backup end to end
  main backup restore --id ID [--database-url URL] [--no-database] [--no-blobs] --yes
                                Restore with the application stopped. Replaces the
                                database contents (default target: BACKUP_DATABASE_URL)
`

func main() {
	// Structured JSON logs (LOG_FORMAT, LOG_LEVEL) before anything else logs
	logger.SetupFromEnv("securestor-api")
	// Scanners run as the same user: keep them out of this process's memory
	if err := toolenv.ProtectProcess(); err != nil {
		slog.Warn("scanner programs may be able to read the server's environment", "error", err)
	}
	args := os.Args[1:]
	if len(args) == 0 || args[0] == "serve" {
		serve()
		return
	}
	switch args[0] {
	case "bootstrap":
		cfg := loadConfig()
		db := ownerDB(cfg)
		defer db.Close()
		prepare(db)
		provisionRuntimeRole(cfg, db)
	case "admin":
		runAdmin(args[1:])
	case "backup":
		runBackup(args[1:])
	case "help", "-h", "--help":
		fmt.Print(usage)
	default:
		fmt.Fprintf(os.Stderr, "unknown command %q\n\n%s", args[0], usage)
		os.Exit(2)
	}
}

func loadConfig() *config.Config {
	cfg, err := config.Load()
	if err != nil {
		fatal("failed to load configuration", err)
	}
	if err := cfg.ValidateProduction(); err != nil {
		fatal("refusing to start with an insecure configuration", err)
	}
	for _, w := range cfg.Warnings() {
		slog.Warn("insecure configuration", "warning", w)
	}
	return cfg
}

// ownerDB connects as the schema owner: DATABASE_MIGRATION_URL when set
// (recommended), otherwise DATABASE_URL (single-role installs).
func ownerDB(cfg *config.Config) *sql.DB {
	conn := os.Getenv("DATABASE_MIGRATION_URL")
	if conn == "" {
		conn = cfg.DatabaseURL
	}
	db, err := database.NewPostgresDB(conn)
	if err != nil {
		if strings.Contains(err.Error(), "password authentication failed") {
			// PostgreSQL sets the owner password only when its data volume is
			// first created; a regenerated .env does not change it.
			slog.Error("the database password does not match the one the database volume was created with. " +
				"If .env was regenerated (for example by a fresh ./init.sh) while the old volume was kept, " +
				"restore the old POSTGRES_PASSWORD, reset it in the database, or remove the volume if its data is disposable " +
				"(see Troubleshooting in the deployment README)")
		}
		fatal("failed to connect to database as schema owner", err)
	}
	return db
}

// provisionRuntimeRole makes the DATABASE_URL user a least-privilege role
// (see internal/database/roles.go). Only with a separate owner connection.
func provisionRuntimeRole(cfg *config.Config, owner *sql.DB) {
	if os.Getenv("DATABASE_MIGRATION_URL") == "" {
		return
	}
	user, err := database.EnsureRuntimeRole(context.Background(), owner, cfg.DatabaseURL)
	if err != nil {
		fatal("failed to set up the application database role", err)
	}
	slog.Info("application connects as least-privilege database role", "db_role", user)
}

// checkRuntimeRole refuses, in production, a connection that could get
// around row-level security or the append-only audit log, unless
// DATABASE_ALLOW_PRIVILEGED_ROLE=true.
func checkRuntimeRole(cfg *config.Config, db *sql.DB) {
	role, err := database.CurrentRole(context.Background(), db)
	if err != nil {
		fatal("failed to inspect the database role", err)
	}
	if !role.Privileged() {
		return
	}
	msg := fmt.Sprintf("the application connects to the database as %q, which is a superuser, bypasses row-level security or owns the schema: "+
		"a compromise of the application could rewrite the audit log and read every tenant. Set DATABASE_MIGRATION_URL to the owner and "+
		"DATABASE_URL to a separate application user (see docs/production-hardening.md)", role.Name)
	if strings.EqualFold(strings.TrimSpace(cfg.Environment), "production") &&
		!strings.EqualFold(os.Getenv("DATABASE_ALLOW_PRIVILEGED_ROLE"), "true") {
		slog.Error("refusing to start with a privileged database role; to accept this risk set DATABASE_ALLOW_PRIVILEGED_ROLE=true", "db_role", role.Name, "detail", msg)
		os.Exit(1)
	}
	slog.Warn("application connects with a privileged database role", "db_role", role.Name, "detail", msg)
}

// prepare brings an empty or existing database to a usable state: schema, then
// reference data and the initial identity. Both steps are idempotent.
func prepare(db *sql.DB) {
	ctx := context.Background()

	// Migrations and seeding run unscoped, so strict row-level security is lifted until they finish.
	// The table may not exist yet on first boot.
	_ = database.SetRLSStrict(ctx, db, false)

	// Migrations run here by default. With MIGRATE_ON_START=false they run as
	// a separate step (`migrate up`, a Kubernetes Job or init container) and
	// the server only checks that the schema is current, so it can connect
	// with a role that has no DDL rights.
	if strings.EqualFold(os.Getenv("MIGRATE_ON_START"), "false") {
		pending, err := database.NewMigrator(db).Pending(ctx)
		if err != nil {
			fatal("schema check failed", err)
		}
		if len(pending) > 0 {
			slog.Error("schema versions are not applied; run `migrate up` first (MIGRATE_ON_START=false)", "pending_versions", pending)
			os.Exit(1)
		}
		slog.Info("schema is current; migrations run separately", "migrate_on_start", false)
	} else if err := database.RunMigrations(db); err != nil {
		fatal("failed to run migrations", err)
	}

	if strings.EqualFold(os.Getenv("BOOTSTRAP_ENABLED"), "false") {
		slog.Info("bootstrap disabled by BOOTSTRAP_ENABLED=false")
		return
	}

	bcfg, err := bootstrap.ConfigFromEnv()
	if err != nil {
		fatal("invalid bootstrap configuration", err)
	}
	res, err := bootstrap.Run(ctx, db, bcfg)
	if err != nil {
		fatal("bootstrap failed", err)
	}
	printCredentials(res)
}

func serve() {
	cfg := loadConfig()

	// Schema changes run as the owner; requests are served by a separate,
	// least-privilege connection when DATABASE_MIGRATION_URL is set.
	owner := ownerDB(cfg)
	prepare(owner)
	provisionRuntimeRole(cfg, owner)

	// TENANT_RLS_STRICT=true denies unscoped access to tenant-owned tables.
	if os.Getenv("TENANT_RLS_STRICT") == "true" {
		if err := database.SetRLSStrict(context.Background(), owner, true); err != nil {
			fatal("failed to enable strict row-level security", err)
		}
		slog.Info("row-level security enabled", "mode", "strict")
	}

	var db *sql.DB
	if os.Getenv("DATABASE_MIGRATION_URL") == "" {
		db = owner
	} else {
		owner.Close()
		var err error
		db, err = database.NewPostgresDB(cfg.DatabaseURL)
		if err != nil {
			fatal("failed to connect to database as the application role", err)
		}
	}
	defer db.Close()
	checkRuntimeRole(cfg, db)

	server := api.NewServer(cfg, db, modules...)

	slog.Info("server starting", "port", cfg.Port)
	if err := server.Start(); err != nil {
		fatal("server failed to start", err)
	}
}

// printCredentials shows generated passwords once. They are not stored anywhere
// in clear text; if this output is lost, use `main admin reset-password`.
func printCredentials(res *bootstrap.Result) {
	if res.AdminPassword == "" && res.SuperAdminPassword == "" {
		return
	}
	bar := strings.Repeat("=", 64)
	fmt.Println(bar)
	fmt.Println(" INITIAL CREDENTIALS - shown once, change at first login")
	fmt.Println(bar)
	if res.AdminPassword != "" {
		fmt.Printf(" Tenant admin:      %s  (tenant: %s)\n", res.AdminUsername, res.TenantSlug)
		fmt.Printf(" Password:          %s\n", res.AdminPassword)
	}
	if res.SuperAdminPassword != "" {
		fmt.Printf(" Platform operator: %s  (tenant: %s)\n", res.SuperAdminUsername, res.TenantSlug)
		fmt.Printf(" Password:          %s\n", res.SuperAdminPassword)
	}
	fmt.Println(" Lost it? Run: ./main admin reset-password --username <user>")
	fmt.Println(bar)
}

func runAdmin(args []string) {
	if len(args) == 0 {
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}
	sub, rest := args[0], args[1:]

	fs := flag.NewFlagSet("admin "+sub, flag.ExitOnError)
	tenant := fs.String("tenant", "admin", "tenant slug")
	username := fs.String("username", "", "username")
	passwordFile := fs.String("password-file", "", "file containing the new password (reset-password only)")
	_ = fs.Parse(rest)

	if sub != "status" && *username == "" {
		fmt.Fprintln(os.Stderr, "--username is required")
		os.Exit(2)
	}

	db := ownerDB(loadConfig())
	defer db.Close()
	ctx := context.Background()
	_ = database.SetRLSStrict(ctx, db, false)

	switch sub {
	case "status":
		st, err := bootstrap.GetStatus(ctx, db)
		exitOn(err)
		state := st.State
		if state == "" {
			state = "NOT BOOTSTRAPPED"
		}
		fmt.Printf("state=%s seed_version=%d tenants=%d platform_operators=%d\n", state, st.SeedVersion, st.Tenants, st.PlatformAdmins)
	case "reset-password":
		var pw string
		if *passwordFile != "" {
			b, err := os.ReadFile(*passwordFile)
			exitOn(err)
			pw = strings.TrimRight(string(b), "\r\n")
		}
		generated, err := bootstrap.ResetPassword(ctx, db, *tenant, *username, pw)
		exitOn(err)
		fmt.Printf("Password reset for %s/%s\n", *tenant, *username)
		if generated != "" {
			fmt.Printf("New password (shown once, must be changed at login): %s\n", generated)
		}
	case "grant-super-admin", "revoke-super-admin":
		exitOn(bootstrap.SetSuperAdmin(ctx, db, *tenant, *username, sub == "grant-super-admin"))
		fmt.Printf("%s: %s/%s\n", sub, *tenant, *username)
	case "allow-passwords":
		exitOn(bootstrap.AllowPasswords(ctx, db, *tenant, *username))
		fmt.Printf("Passwords work again in tenant %s: \"Enforce SSO\" is off\n", *tenant)
	default:
		fmt.Fprintf(os.Stderr, "unknown admin command %q\n\n%s", sub, usage)
		os.Exit(2)
	}
}

// fatal logs err and exits: the startup path cannot continue.
func fatal(msg string, err error) {
	slog.Error(msg, "error", err)
	os.Exit(1)
}

func exitOn(err error) {
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}

// blobsInObjectStore reports whether artifacts are in an object store. A
// database that cannot be read, as before a restore, counts as "not connected
// in the Storage page".
func blobsInObjectStore(ctx context.Context, cfg *config.Config) bool {
	if storage.ObjectStoreConfigFromEnv().Enabled() {
		return true
	}
	db, err := database.NewPostgresDB(cfg.DatabaseURL)
	if err != nil {
		slog.Warn("could not read whether artifacts are in an object store; using the local storage", "component", "backup", "error", err)
		return false
	}
	defer db.Close()
	connected, err := zones.InUse(ctx, db)
	if err != nil {
		slog.Warn("could not read whether artifacts are in an object store; using the local storage", "component", "backup", "error", err)
	}
	return connected
}

func runBackup(args []string) {
	if len(args) == 0 {
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}
	sub, rest := args[0], args[1:]
	fs := flag.NewFlagSet("backup "+sub, flag.ExitOnError)
	id := fs.String("id", "", "backup ID")
	target := fs.String("database-url", "", "database to restore into (default: BACKUP_DATABASE_URL)")
	noDB := fs.Bool("no-database", false, "do not restore the database")
	noBlobs := fs.Bool("no-blobs", false, "do not restore the blob store")
	yes := fs.Bool("yes", false, "confirm that the restore replaces current data")
	_ = fs.Parse(rest)

	cfg := loadConfig()
	ctx := context.Background()
	kms, err := api.NewKMSClient(ctx, cfg)
	exitOn(err)
	bc := api.BackupConfig(cfg, kms, blobsInObjectStore(ctx, cfg))
	engine, err := backup.New(bc)
	exitOn(err)

	parseID := func() uuid.UUID {
		u, err := uuid.Parse(*id)
		if err != nil {
			fmt.Fprintln(os.Stderr, "--id must be a backup ID (see `main backup list`)")
			os.Exit(2)
		}
		return u
	}

	switch sub {
	case "create":
		m, err := engine.Create(ctx)
		exitOn(err)
		fmt.Printf("backup %s created (%d bytes)\n", m.ID, m.Size())
	case "list":
		all, err := engine.List()
		exitOn(err)
		for _, m := range all {
			parts := []string{}
			for _, p := range m.Parts {
				parts = append(parts, p.Name)
			}
			fmt.Printf("%s  %s  %12d bytes  %s\n", m.ID, m.CreatedAt.Format(time.RFC3339), m.Size(), strings.Join(parts, "+"))
		}
	case "verify":
		rep, err := engine.Verify(ctx, parseID())
		exitOn(err)
		fmt.Printf("backup %s verified: %s, %d database objects, %d blob files\n", rep.ID, strings.Join(rep.Parts, "+"), rep.DBObjects, rep.BlobFiles)
	case "restore":
		backupID := parseID()
		if !*yes {
			fmt.Fprintln(os.Stderr, "restore replaces the database contents and overwrites blob files: stop the application, then add --yes")
			os.Exit(2)
		}
		opt := backup.RestoreOptions{Blobs: !*noBlobs}
		if !*noDB {
			opt.DatabaseURL = *target
			if opt.DatabaseURL == "" {
				opt.DatabaseURL = bc.DatabaseURL
			}
		}
		exitOn(engine.Restore(ctx, backupID, opt))
		if opt.DatabaseURL != "" {
			// A plain connection: the schema may be that of an older version
			db, err := sql.Open("postgres", opt.DatabaseURL)
			exitOn(err)
			err = zones.AfterRestore(ctx, db)
			db.Close()
			if err != nil {
				exitOn(fmt.Errorf("the backup is restored, but the copies in other storage zones could not be marked to be checked: %w", err))
			}
		}
		fmt.Printf("backup %s restored; start the application to run migrations\n", backupID)
	default:
		fmt.Fprintf(os.Stderr, "unknown backup command %q\n\n%s", sub, usage)
		os.Exit(2)
	}
}
