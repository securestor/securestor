# Test Data Scripts for SecureStore

This directory contains scripts for inserting test data into the SecureStore database for development and testing purposes.

## Files

- `insert_test_data.sh` - Bash script that automatically inserts test data
- `test_data.sql` - Raw SQL file with test data insertions
- `README_test_data.md` - This documentation file

## Usage

### Option 1: Using the Bash Script (Recommended)

The bash script provides automatic database connection testing and colored output:

```bash
# Using default connection parameters
./scripts/insert_test_data.sh

# Using custom database parameters
DB_HOST=localhost DB_PORT=5432 DB_USER=postgres DB_PASS=mypassword DB_NAME=securestor_dev ./scripts/insert_test_data.sh
```

### Option 2: Using psql directly

```bash
psql -h localhost -U postgres -d securestor_dev -f scripts/test_data.sql
```

### Option 3: Using Docker Compose database

If you're using the Docker Compose setup:

```bash
# Copy the script into the running postgres container
docker compose cp scripts/test_data.sql postgres:/tmp/

# Execute the script
docker compose exec postgres psql -U postgres -d securestor -f /tmp/test_data.sql
```

## Test Data Overview

The scripts insert the following test data:

### Tenants
- **Acme Corporation** - Sample organization with contact email

### Users
- **admin** (admin@acme.com) - System Administrator
- **developer** (dev@acme.com) - Developer user
- **security_officer** (security@acme.com) - Security Officer

### Repositories
- **maven-central-mirror** - Maven Central Repository Mirror
- **npm-registry-mirror** - NPM Registry Mirror  
- **docker-hub-mirror** - Docker Hub Mirror
- **private-releases** - Private Maven repository

### Artifacts
- **commons-collections 3.2.1** - Known vulnerable JAR for security testing
- **log4j-core 2.14.1** - Another vulnerable JAR for testing
- **express 4.18.2** - NPM package
- **nginx latest** - Docker image
- **acme-internal-api 1.0.0** - Private application JAR

## Security Considerations

⚠️ **WARNING**: This test data is for development and testing environments only!

- All password hashes are dummy values
- UUIDs are predictable for testing purposes  
- Do NOT use this data in production environments
- The artifacts include intentionally vulnerable packages for security testing

## Environment Variables

The bash script supports these environment variables:

- `DB_HOST` - Database host (default: localhost)
- `DB_PORT` - Database port (default: 5432)
- `DB_USER` - Database username (default: postgres)
- `DB_PASS` - Database password (default: password)
- `DB_NAME` - Database name (default: securestor_test)

## Prerequisites

- PostgreSQL client tools (`psql`)
- Database with SecureStore schema already created (run migrations first)
- Appropriate database access permissions

## Troubleshooting

1. **Connection errors**: Verify database connection parameters and ensure the database is running
2. **Permission errors**: Ensure the database user has INSERT permissions on all tables
3. **Constraint errors**: Make sure the database schema is up to date by running migrations first

## Usage in CI/CD

For automated testing environments:

```bash
# Run migrations first
go run cmd/api/main.go migrate

# Insert test data
./scripts/insert_test_data.sh

# Run tests
go test ./...
```