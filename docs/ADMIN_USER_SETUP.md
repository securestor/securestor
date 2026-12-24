# Admin User Setup Guide

> **Note:** `setup_admin.sh` and `populate_scopes.sh` were removed. The API now bootstraps the first tenant, admin, roles and scopes automatically on startup; see the README section "Initial Setup". Use `./main admin ...` for password resets and super-admin changes. Any script references below are obsolete.


This guide explains how to set up the admin user for SecureStore using various methods including scripts and manual database operations.

## Quick Setup Methods

### Method 1: Using Docker Compose (Recommended)

The admin user is automatically created when you start the application with Docker Compose:

```bash
cd /path/to/securestor
docker-compose up -d
```

**Default Admin Credentials:**
- Username: `admin`
- Password: `admin123`
- Email: `admin@localhost`

### Method 2: Using SQL Script

Create an admin user directly in the PostgreSQL database:

```bash
# Connect to the PostgreSQL container
docker exec -it securestor-postgres-1 psql -U securestor -d securestor

# Or if running locally
psql -h localhost -p 5432 -U securestor -d securestor
```

Then run this SQL script:

```sql
-- Create admin user with hashed password
INSERT INTO users (
    username, 
    email, 
    first_name, 
    last_name, 
    password_hash, 
    is_active, 
    is_email_verified, 
    created_at, 
    updated_at
) VALUES (
    'admin',
    'admin@localhost',
    'Admin',
    'User',
    '$2a$10$8K1p/a0dqbeCyBAXFqO8POdxNiB8XfS8w3VW9F/Qr8.1Y5F5h5DBu', -- admin123
    true,
    true,
    NOW(),
    NOW()
) ON CONFLICT (username) DO NOTHING;

-- Create admin role if it doesn't exist
INSERT INTO roles (name, description, created_at, updated_at) 
VALUES ('admin', 'Administrator role with full access', NOW(), NOW())
ON CONFLICT (name) DO NOTHING;

-- Assign admin role to admin user
INSERT INTO user_roles (user_id, role_id, created_at)
SELECT u.id, r.id, NOW()
FROM users u, roles r
WHERE u.username = 'admin' AND r.name = 'admin'
ON CONFLICT (user_id, role_id) DO NOTHING;
```

### Method 3: Using Setup Script

Create a setup script for automated admin user creation:

```bash
# Create the script
cat > scripts/setup_admin.sh << 'EOF'
#!/bin/bash

# SecureStore Admin User Setup Script
# This script creates the default admin user in the database

set -e

# Configuration
DB_HOST="${DB_HOST:-localhost}"
DB_PORT="${DB_PORT:-5432}"
DB_NAME="${DB_NAME:-securestor}"
DB_USER="${DB_USER:-securestor}"
DB_PASSWORD="${DB_PASSWORD:-securestor}"

ADMIN_USERNAME="${ADMIN_USERNAME:-admin}"
ADMIN_PASSWORD="${ADMIN_PASSWORD:-admin123}"
ADMIN_EMAIL="${ADMIN_EMAIL:-admin@localhost}"
ADMIN_FIRST_NAME="${ADMIN_FIRST_NAME:-Admin}"
ADMIN_LAST_NAME="${ADMIN_LAST_NAME:-User}"

# Generate password hash (requires bcrypt or use pre-generated hash)
ADMIN_PASSWORD_HASH='$2a$10$8K1p/a0dqbeCyBAXFqO8POdxNiB8XfS8w3VW9F/Qr8.1Y5F5h5DBu'

echo "Setting up admin user in SecureStore..."
echo "Database: $DB_HOST:$DB_PORT/$DB_NAME"
echo "Admin Username: $ADMIN_USERNAME"
echo "Admin Email: $ADMIN_EMAIL"

# SQL commands
PGPASSWORD="$DB_PASSWORD" psql -h "$DB_HOST" -p "$DB_PORT" -U "$DB_USER" -d "$DB_NAME" << EOF
-- Create admin user
INSERT INTO users (
    username, 
    email, 
    first_name, 
    last_name, 
    password_hash, 
    is_active, 
    is_email_verified, 
    created_at, 
    updated_at
) VALUES (
    '$ADMIN_USERNAME',
    '$ADMIN_EMAIL',
    '$ADMIN_FIRST_NAME',
    '$ADMIN_LAST_NAME',
    '$ADMIN_PASSWORD_HASH',
    true,
    true,
    NOW(),
    NOW()
) ON CONFLICT (username) DO UPDATE SET
    email = EXCLUDED.email,
    first_name = EXCLUDED.first_name,
    last_name = EXCLUDED.last_name,
    password_hash = EXCLUDED.password_hash,
    updated_at = NOW();

-- Create admin role
INSERT INTO roles (name, description, created_at, updated_at) 
VALUES ('admin', 'Administrator role with full access', NOW(), NOW())
ON CONFLICT (name) DO NOTHING;

-- Create additional roles
INSERT INTO roles (name, description, created_at, updated_at) VALUES
    ('developer', 'Developer role with artifact management access', NOW(), NOW()),
    ('auditor', 'Auditor role with read-only compliance access', NOW(), NOW()),
    ('user', 'Basic user role with limited access', NOW(), NOW())
ON CONFLICT (name) DO NOTHING;

-- Assign admin role to admin user
INSERT INTO user_roles (user_id, role_id, created_at)
SELECT u.id, r.id, NOW()
FROM users u, roles r
WHERE u.username = '$ADMIN_USERNAME' AND r.name = 'admin'
ON CONFLICT (user_id, role_id) DO NOTHING;

-- Create permissions if they don't exist
INSERT INTO permissions (name, description, created_at, updated_at) VALUES
    ('artifacts:read', 'Read artifact information', NOW(), NOW()),
    ('artifacts:write', 'Create and update artifacts', NOW(), NOW()),
    ('artifacts:delete', 'Delete artifacts', NOW(), NOW()),
    ('scans:read', 'Read scan results', NOW(), NOW()),
    ('scans:write', 'Create and run scans', NOW(), NOW()),
    ('compliance:read', 'Read compliance reports', NOW(), NOW()),
    ('compliance:write', 'Create and update compliance reports', NOW(), NOW()),
    ('admin:users', 'Manage users', NOW(), NOW()),
    ('admin:roles', 'Manage roles and permissions', NOW(), NOW())
ON CONFLICT (name) DO NOTHING;

-- Assign all permissions to admin role
INSERT INTO role_permissions (role_id, permission_id, created_at)
SELECT r.id, p.id, NOW()
FROM roles r, permissions p
WHERE r.name = 'admin'
ON CONFLICT (role_id, permission_id) DO NOTHING;

EOF

echo "✅ Admin user setup completed successfully!"
echo ""
echo "Login Credentials:"
echo "  Username: $ADMIN_USERNAME"
echo "  Password: $ADMIN_PASSWORD"
echo "  Email: $ADMIN_EMAIL"
echo ""
echo "You can now access the SecureStore web interface at:"
echo "  http://localhost:3000"
echo ""
echo "API endpoints are available at:"
echo "  http://localhost:8080/api"
EOF

# Make script executable
chmod +x scripts/setup_admin.sh
```

Run the setup script:

```bash
# Using default values
./scripts/setup_admin.sh

# Using custom values
ADMIN_USERNAME=myadmin ADMIN_PASSWORD=mypassword ./scripts/setup_admin.sh

# For Docker environment
DB_HOST=localhost DB_PORT=5432 ./scripts/setup_admin.sh
```

### Method 4: Using Docker One-liner

Create admin user using docker exec:

```bash
docker exec -i securestor-postgres-1 psql -U securestor -d securestor << 'EOF'
INSERT INTO users (username, email, first_name, last_name, password_hash, is_active, is_email_verified, created_at, updated_at) 
VALUES ('admin', 'admin@localhost', 'Admin', 'User', '$2a$10$8K1p/a0dqbeCyBAXFqO8POdxNiB8XfS8w3VW9F/Qr8.1Y5F5h5DBu', true, true, NOW(), NOW()) 
ON CONFLICT (username) DO NOTHING;

INSERT INTO roles (name, description, created_at, updated_at) 
VALUES ('admin', 'Administrator role', NOW(), NOW()) 
ON CONFLICT (name) DO NOTHING;

INSERT INTO user_roles (user_id, role_id, created_at) 
SELECT u.id, r.id, NOW() FROM users u, roles r 
WHERE u.username = 'admin' AND r.name = 'admin' 
ON CONFLICT (user_id, role_role_id) DO NOTHING;
EOF
```

## Environment Variables

You can customize the admin user creation by setting these environment variables:

```bash
# Database connection
export DB_HOST=localhost
export DB_PORT=5432
export DB_NAME=securestor
export DB_USER=securestor
export DB_PASSWORD=securestor

# Admin user details
export ADMIN_USERNAME=admin
export ADMIN_PASSWORD=admin123
export ADMIN_EMAIL=admin@localhost
export ADMIN_FIRST_NAME=Admin
export ADMIN_LAST_NAME=User
```

## Verification

After setting up the admin user, verify the setup:

### 1. Test Login via API

```bash
curl -X POST http://localhost:8080/api/auth/login \
  -H "Content-Type: application/json" \
  -d '{"username": "admin", "password": "admin123"}'
```

Expected response should include a JWT token:
```json
{
  "token": "eyJhbGciOiJIUzI1NiIs...",
  "user": {
    "id": 1,
    "username": "admin",
    "email": "admin@localhost",
    "is_active": true
  },
  "expires_at": 1234567890
}
```

### 2. Test Web Interface

1. Open browser to `http://localhost:3000`
2. Login with credentials:
   - Username: `admin`
   - Password: `admin123`
3. Navigate to Profile Settings → API Keys to test functionality

### 3. Verify Database Records

```sql
-- Check user exists
SELECT id, username, email, is_active FROM users WHERE username = 'admin';

-- Check role assignment
SELECT u.username, r.name as role_name 
FROM users u 
JOIN user_roles ur ON u.id = ur.user_id 
JOIN roles r ON ur.role_id = r.id 
WHERE u.username = 'admin';
```

## Troubleshooting

### Issue: Password doesn't work
- Ensure password hash is correctly generated with bcrypt
- Default hash `$2a$10$8K1p/a0dqbeCyBAXFqO8POdxNiB8XfS8w3VW9F/Qr8.1Y5F5h5DBu` = `admin123`

### Issue: Database connection fails
- Check Docker containers are running: `docker-compose ps`
- Verify database credentials in environment variables
- Check network connectivity to database

### Issue: User exists but can't login
- Verify `is_active` is set to `true`
- Check if user has proper role assignments
- Ensure JWT_SECRET environment variable is set

### Issue: API returns 401 Unauthorized
- Verify JWT token is valid and not expired
- Check if admin role has necessary permissions
- Ensure JWT_SECRET matches between requests

## Security Notes

1. **Change Default Password**: Always change the default password in production
2. **Use Strong Passwords**: Generate secure passwords for production environments
3. **Environment Variables**: Use secure methods to pass sensitive configuration
4. **Database Access**: Restrict database access to authorized users only
5. **JWT Secret**: Use a strong, unique JWT_SECRET in production

## Production Recommendations

1. Use environment-specific configuration files
2. Implement proper secret management (HashiCorp Vault, AWS Secrets Manager)
3. Enable audit logging for admin operations
4. Set up monitoring and alerting for admin account usage
5. Implement multi-factor authentication for admin accounts
6. Regular password rotation policy
7. Use HTTPS in production environments

---

For more information, see the main [README.md](../README.md) and [authentication guide](AUTHENTICATION_GUIDE.md).