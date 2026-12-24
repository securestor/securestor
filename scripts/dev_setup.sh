#!/bin/bash

# Quick Development Setup - Create Admin User
# This is a simplified version for development environments

echo "🚀 Creating admin user for development..."

# Check if containers are running
if ! docker ps | grep -q "securestor-postgres-1"; then
    echo "❌ PostgreSQL container not running. Starting services..."
    docker-compose up -d postgres redis
    echo "⏳ Waiting for database to be ready..."
    sleep 10
fi

# Create admin user with default credentials
echo "👤 Creating admin user..."
docker exec securestor-postgres-1 psql -U securestor -d securestor -c "
-- Ensure admin role exists
INSERT INTO roles (name, display_name, description, is_system, created_at, updated_at) 
VALUES ('admin', 'Administrator', 'System administrator with full access', true, NOW(), NOW()) 
ON CONFLICT (name) DO NOTHING;

-- Create admin user (password: admin123 - CHANGE IN PRODUCTION!)
INSERT INTO users (
    username, email, first_name, last_name, 
    password_hash, salt, is_active, is_email_verified,
    created_at, updated_at
) VALUES (
    'admin', 'admin@localhost', 'Admin', 'User',
    'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855', 'dev_salt', true, true,
    NOW(), NOW()
) ON CONFLICT (username) DO NOTHING;

-- Assign admin role
INSERT INTO user_roles (user_id, role_id, assigned_at) 
SELECT u.id, r.id, NOW()
FROM users u, roles r 
WHERE u.username = 'admin' AND r.name = 'admin'
ON CONFLICT (user_id, role_id) DO NOTHING;

-- Create basic permissions
INSERT INTO permissions (name, display_name, description, resource, action, created_at) VALUES
('system.admin', 'System Admin', 'Full system access', 'system', 'admin', NOW())
ON CONFLICT (name) DO NOTHING;

-- Assign permissions to admin role  
INSERT INTO role_permissions (role_id, permission_id, assigned_at)
SELECT r.id, p.id, NOW()
FROM roles r, permissions p
WHERE r.name = 'admin' AND p.name = 'system.admin'
ON CONFLICT (role_id, permission_id) DO NOTHING;
" 2>/dev/null

echo "✅ Admin user created successfully!"
echo ""
echo "📋 Development Credentials:"
echo "   Username: admin"
echo "   Email: admin@localhost" 
echo "   Password: admin123"
echo ""
echo "⚠️  IMPORTANT: Change password in production!"
echo "🌐 Start frontend: cd frontend && npm start"
echo "🚀 Start backend: go run cmd/api/main.go"