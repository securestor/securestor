#!/bin/bash
# PostgreSQL Primary setup for HA
# This script configures the primary database for replication

set -euo pipefail

echo "Setting up PostgreSQL primary for replication..."

# Update pg_hba.conf BEFORE PostgreSQL starts (in initdb phase)
# This ensures replication connections are allowed from the start
PGDATA=${PGDATA:-/var/lib/postgresql/data}
: "${POSTGRES_USER:?POSTGRES_USER is required}"
: "${POSTGRES_DB:?POSTGRES_DB is required}"
: "${POSTGRES_REPLICATION_USER:?POSTGRES_REPLICATION_USER is required}"
: "${POSTGRES_REPLICATION_PASSWORD:?POSTGRES_REPLICATION_PASSWORD is required}"
if [[ ! "$POSTGRES_REPLICATION_USER" =~ ^[A-Za-z_][A-Za-z0-9_]{0,62}$ ]]; then
    echo "POSTGRES_REPLICATION_USER must be a valid PostgreSQL identifier" >&2
    exit 1
fi

# Add replication entries to pg_hba.conf if they don't exist
if [ -f "$PGDATA/pg_hba.conf" ]; then
    if ! grep -q "replication $POSTGRES_REPLICATION_USER" "$PGDATA/pg_hba.conf"; then
        echo "" >> "$PGDATA/pg_hba.conf"
        echo "# Replication connections from standby servers" >> "$PGDATA/pg_hba.conf"
        echo "host    replication     $POSTGRES_REPLICATION_USER    0.0.0.0/0               scram-sha-256" >> "$PGDATA/pg_hba.conf"
        echo "host    replication     $POSTGRES_REPLICATION_USER    ::/0                    scram-sha-256" >> "$PGDATA/pg_hba.conf"
        echo "# Allow all connections for application" >> "$PGDATA/pg_hba.conf"
        echo "host    all             all                 0.0.0.0/0               scram-sha-256" >> "$PGDATA/pg_hba.conf"
        echo "host    all             all                 ::/0                    scram-sha-256" >> "$PGDATA/pg_hba.conf"
        echo "Added replication entries to pg_hba.conf"
    fi
fi

# Create replication user
psql -v ON_ERROR_STOP=1 -U "$POSTGRES_USER" -d "$POSTGRES_DB" <<'EOSQL'
\set QUIET 1
\getenv replication_user POSTGRES_REPLICATION_USER
\getenv replication_password POSTGRES_REPLICATION_PASSWORD
\getenv database_name POSTGRES_DB
SELECT set_config('securestor.replication_user', :'replication_user', false) AS configured_user,
       set_config('securestor.replication_password', :'replication_password', false) AS configured_password,
       set_config('securestor.database_name', :'database_name', false) AS configured_database
\gset
DO $$
DECLARE
    replication_user text := current_setting('securestor.replication_user');
    replication_password text := current_setting('securestor.replication_password');
BEGIN
    IF EXISTS (SELECT FROM pg_catalog.pg_roles WHERE rolname = replication_user) THEN
        EXECUTE format('ALTER ROLE %I WITH REPLICATION LOGIN ENCRYPTED PASSWORD %L', replication_user, replication_password);
    ELSE
        EXECUTE format('CREATE ROLE %I WITH REPLICATION LOGIN ENCRYPTED PASSWORD %L', replication_user, replication_password);
    END IF;
END
$$;
SELECT format('GRANT CONNECT ON DATABASE %I TO %I', current_setting('securestor.database_name'), current_setting('securestor.replication_user')) \gexec
EOSQL

# Reload PostgreSQL configuration to apply pg_hba.conf changes
psql -v ON_ERROR_STOP=1 --username "$POSTGRES_USER" --dbname "$POSTGRES_DB" -c "SELECT pg_reload_conf();"

echo "PostgreSQL Primary setup complete:"
echo "  - Replication user created"
echo "  - pg_hba.conf configured for replication"
echo "  - Configuration reloaded"
