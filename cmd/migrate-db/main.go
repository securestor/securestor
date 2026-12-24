package main

import (
	"context"
	"database/sql"
	"flag"
	"fmt"
	"log/slog"
	"net/url"
	"os"
	"time"

	_ "github.com/lib/pq"
	"github.com/securestor/securestor/internal/database"
	"github.com/securestor/securestor/internal/logger"
)

func main() {
	logger.SetupFromEnv("migrate-db")

	// Command line flags
	dbURL := flag.String("db", "", "Database URL (required). Example: postgres://user:pass@localhost:5432/dbname?sslmode=require")
	dryRun := flag.Bool("dry-run", false, "Show what would be executed without making changes")
	verify := flag.Bool("verify", false, "Verify database schema without running migrations")
	timeout := flag.Duration("timeout", 5*time.Minute, "Migration execution timeout")

	flag.Parse()

	// Validate database URL
	if *dbURL == "" {
		slog.Error("database URL is required; use the -db flag")
		os.Exit(1)
	}

	// Parse and validate the connection URL
	if err := validateDatabaseURL(*dbURL); err != nil {
		fatal("invalid database URL", err)
	}

	// Connect to database
	db, err := sql.Open("postgres", *dbURL)
	if err != nil {
		fatal("failed to open database", err)
	}
	defer db.Close()

	// Test connection with timeout
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	if err := db.PingContext(ctx); err != nil {
		cancel()
		fatal("failed to connect to database", err)
	}
	cancel()

	// Get database info
	printDatabaseInfo(db)

	// Handle dry-run
	if *dryRun {
		fmt.Println("\n📋 DRY RUN MODE: No changes will be made")
		fmt.Println("\nMigration would execute with these settings:")
		fmt.Printf("  Database: %s\n", maskPassword(*dbURL))
		fmt.Printf("  Timeout: %v\n", timeout)
		return
	}

	// Handle verify-only mode
	if *verify {
		fmt.Println("\n🔍 VERIFY MODE: Checking schema...")
		if err := verifySchema(db); err != nil {
			fatal("schema verification failed", err)
		}
		fmt.Println("✅ Schema verification successful!")
		return
	}

	// Execute migrations
	fmt.Println("\n🚀 Starting database migration execution...")
	fmt.Printf("⏱️  Timeout: %v\n", *timeout)

	if err := database.RunMigrations(db); err != nil {
		fatal("migration failed", err)
	}

	fmt.Println("\n✅ Database migration completed successfully!")
	fmt.Println("\n📊 Post-migration verification...")
	if err := verifySchema(db); err != nil {
		fatal("post-migration verification failed", err)
	}
	fmt.Println("✅ Schema verification passed!")

	// Print statistics
	if stats, err := getMigrationStats(db); err == nil {
		fmt.Println("\n📈 Migration Statistics:")
		for key, value := range stats {
			fmt.Printf("  %s: %v\n", key, value)
		}
	}
}

// fatal logs err and exits.
func fatal(msg string, err error) {
	slog.Error(msg, "error", err)
	os.Exit(1)
}

// validateDatabaseURL validates the database connection URL
func validateDatabaseURL(dbURL string) error {
	u, err := url.Parse(dbURL)
	if err != nil {
		return fmt.Errorf("failed to parse URL: %w", err)
	}

	if u.Scheme != "postgres" && u.Scheme != "postgresql" {
		return fmt.Errorf("invalid scheme: expected 'postgres' or 'postgresql', got '%s'", u.Scheme)
	}

	if u.Host == "" {
		return fmt.Errorf("missing host in database URL")
	}

	return nil
}

// maskPassword masks the password in the database URL for display
func maskPassword(dbURL string) string {
	u, err := url.Parse(dbURL)
	if err != nil {
		return dbURL
	}
	if u.User != nil {
		if _, ok := u.User.Password(); ok {
			u.User = url.UserPassword(u.User.Username(), "***")
		} else {
			u.User = url.User(u.User.Username())
		}
	}
	return u.String()
}

// printDatabaseInfo prints database connection information
func printDatabaseInfo(db *sql.DB) {
	var dbName, version string
	var uptime int64

	// Get database name
	if err := db.QueryRow("SELECT current_database()").Scan(&dbName); err != nil {
		slog.Warn("could not get database name", "error", err)
		return
	}

	// Get PostgreSQL version
	if err := db.QueryRow("SELECT version()").Scan(&version); err != nil {
		slog.Warn("could not get database version", "error", err)
		return
	}

	// Get uptime
	if err := db.QueryRow("SELECT EXTRACT(EPOCH FROM now() - pg_postmaster_start_time())").Scan(&uptime); err != nil {
		slog.Warn("could not get database uptime", "error", err)
		return
	}

	fmt.Println("\n📊 Database Information:")
	fmt.Printf("  Database: %s\n", dbName)
	fmt.Printf("  Version: %s\n", version)
	fmt.Printf("  Uptime: %d seconds\n", uptime)
}

// verifySchema verifies that all required tables exist
func verifySchema(db *sql.DB) error {
	requiredTables := []string{
		"tenants", "users", "repositories", "artifacts",
		"remote_repositories", "proxied_artifacts", "proxy_metrics",
		"security_scans", "roles_uuid", "permissions_uuid",
	}

	for _, table := range requiredTables {
		var count int
		err := db.QueryRow(`
			SELECT COUNT(*) FROM information_schema.tables 
			WHERE table_schema = 'public' AND table_name = $1
		`, table).Scan(&count)
		if err != nil || count == 0 {
			return fmt.Errorf("required table '%s' not found", table)
		}
	}

	return nil
}

// getMigrationStats returns statistics about migrations
func getMigrationStats(db *sql.DB) (map[string]interface{}, error) {
	stats := make(map[string]interface{})

	// Count tables
	var tableCount int
	if err := db.QueryRow(`
		SELECT COUNT(*) FROM information_schema.tables 
		WHERE table_schema = 'public'
	`).Scan(&tableCount); err != nil {
		return nil, err
	}
	stats["tables"] = tableCount

	// Count indexes
	var indexCount int
	if err := db.QueryRow(`
		SELECT COUNT(*) FROM pg_indexes 
		WHERE schemaname = 'public'
	`).Scan(&indexCount); err != nil {
		return nil, err
	}
	stats["indexes"] = indexCount

	// Get database size
	var dbSize string
	if err := db.QueryRow(`
		SELECT pg_size_pretty(pg_database_size(current_database()))
	`).Scan(&dbSize); err != nil {
		return nil, err
	}
	stats["size"] = dbSize

	return stats, nil
}
