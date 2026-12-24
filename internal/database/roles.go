package database

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"strings"

	"github.com/lib/pq"
)

// Least privilege for the database connection.
//
// The schema owner (DATABASE_MIGRATION_URL) runs migrations and bootstrap;
// the application serves requests through a separate login role
// (DATABASE_URL) that is a member of securestor_app: it can read and write
// rows, but it cannot change the schema, bypass row-level security, disable
// triggers, or modify or delete audit records (UPDATE, DELETE and TRUNCATE on
// the audit tables are revoked from securestor_app).

// RoleInfo describes the role a connection runs as.
type RoleInfo struct {
	Name       string
	Superuser  bool
	BypassRLS  bool
	CreateRole bool
	OwnsTables bool
}

// Privileged reports whether the role can get around the database-level
// protections (row-level security, the append-only audit triggers).
func (r RoleInfo) Privileged() bool {
	return r.Superuser || r.BypassRLS || r.OwnsTables
}

// CurrentRole inspects the role db connects as.
func CurrentRole(ctx context.Context, db *sql.DB) (RoleInfo, error) {
	var r RoleInfo
	err := db.QueryRowContext(ctx, `
		SELECT current_user, rolsuper, rolbypassrls, rolcreaterole,
		       EXISTS (SELECT 1 FROM pg_tables WHERE schemaname = 'public' AND tableowner = current_user)
		FROM pg_roles WHERE rolname = current_user`).
		Scan(&r.Name, &r.Superuser, &r.BypassRLS, &r.CreateRole, &r.OwnsTables)
	return r, err
}

var roleNameRe = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]{0,62}$`)

// ConnUser returns the user and password of a connection string (URL or
// key=value form).
func ConnUser(conn string) (user, password string, err error) {
	if strings.HasPrefix(conn, "postgres://") || strings.HasPrefix(conn, "postgresql://") {
		u, perr := url.Parse(conn)
		if perr != nil {
			return "", "", errors.New("invalid database URL")
		}
		if u.User == nil {
			return "", "", errors.New("database URL has no user")
		}
		password, _ = u.User.Password()
		return u.User.Username(), password, nil
	}
	for _, field := range strings.Fields(conn) {
		k, v, ok := strings.Cut(field, "=")
		if !ok {
			continue
		}
		v = strings.Trim(v, "'")
		switch k {
		case "user":
			user = v
		case "password":
			password = v
		}
	}
	if user == "" {
		return "", "", errors.New("database connection string has no user")
	}
	return user, password, nil
}

// EnsureRuntimeRole makes the user of runtimeConn a least-privilege login
// role: created if missing (with the password from runtimeConn), its
// password kept in step, stripped of SUPERUSER, BYPASSRLS, CREATEDB and
// CREATEROLE, and made a member of securestor_app. owner must be the schema
// owner (or a superuser); run it after migrations.
func EnsureRuntimeRole(ctx context.Context, owner *sql.DB, runtimeConn string) (string, error) {
	user, password, err := ConnUser(runtimeConn)
	if err != nil {
		return "", err
	}
	if !roleNameRe.MatchString(user) {
		return "", fmt.Errorf("database user %q: use letters, digits and underscores only", user)
	}
	if password == "" {
		return "", errors.New("DATABASE_URL must include a password for the application role")
	}
	var ownerName string
	if err := owner.QueryRowContext(ctx, `SELECT current_user`).Scan(&ownerName); err != nil {
		return "", err
	}
	if user == ownerName {
		return "", fmt.Errorf("DATABASE_URL and DATABASE_MIGRATION_URL use the same user %q; give the application its own user", user)
	}
	ident := pq.QuoteIdentifier(user)
	lit := pq.QuoteLiteral(password)
	stmts := []string{
		fmt.Sprintf(`DO $$ BEGIN
			IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = %s) THEN
				CREATE ROLE %s LOGIN;
			END IF;
		END $$`, pq.QuoteLiteral(user), ident),
		fmt.Sprintf(`ALTER ROLE %s WITH LOGIN NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE NOREPLICATION PASSWORD %s`, ident, lit),
		fmt.Sprintf(`GRANT securestor_app TO %s`, ident),
		fmt.Sprintf(`GRANT CONNECT ON DATABASE %s TO %s`, pq.QuoteIdentifier(currentDB(ctx, owner)), ident),
		// Tables and sequences created by later migrations are granted too
		`ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO securestor_app`,
		`ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT USAGE, SELECT ON SEQUENCES TO securestor_app`,
		// Nobody but the owner may create objects in the schema
		`REVOKE CREATE ON SCHEMA public FROM PUBLIC`,
	}
	for _, stmt := range stmts {
		if _, err := owner.ExecContext(ctx, stmt); err != nil {
			// Never echo the statement: it may hold the password
			return "", fmt.Errorf("setting up application role %q: %v", user, scrub(err, password))
		}
	}
	return user, nil
}

func currentDB(ctx context.Context, db *sql.DB) string {
	var name string
	_ = db.QueryRowContext(ctx, `SELECT current_database()`).Scan(&name)
	return name
}

func scrub(err error, secret string) string {
	msg := err.Error()
	if secret != "" {
		msg = strings.ReplaceAll(msg, secret, "***")
	}
	return msg
}
