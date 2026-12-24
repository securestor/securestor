-- Migration 033: Create Admin User for Production
-- This migration creates the initial admin user with proper tenant mapping
-- Password hash should be provided via environment variable for security

-- Helper function to safely get environment settings (reuse from 032 if exists)
CREATE OR REPLACE FUNCTION get_env_setting(setting_name TEXT, default_value TEXT DEFAULT NULL)
RETURNS TEXT AS $$
BEGIN
    BEGIN
        RETURN current_setting('app.' || setting_name);
    EXCEPTION
        WHEN undefined_object THEN
            RETURN default_value;
    END;
END;
$$ LANGUAGE plpgsql STABLE;

-- Create admin user with environment-aware configuration
DO $$
DECLARE
    v_admin_tenant_id UUID;
    v_admin_user_id UUID;
    v_admin_username TEXT;
    v_admin_email TEXT;
    v_admin_password_hash TEXT;
    v_admin_first_name TEXT;
    v_admin_last_name TEXT;
    v_environment TEXT;
    v_existing_user_count INTEGER;
    v_admin_role_id UUID;
BEGIN
    -- Get environment settings
    v_environment := get_env_setting('environment', 'production');
    v_admin_username := get_env_setting('admin_username', 'admin');
    v_admin_email := get_env_setting('admin_email', 'admin@securestor.io');
    v_admin_password_hash := get_env_setting('admin_password_hash', NULL);
    v_admin_first_name := get_env_setting('admin_first_name', 'Admin');
    v_admin_last_name := get_env_setting('admin_last_name', 'User');
    
    RAISE NOTICE '═══════════════════════════════════════════════════════';
    RAISE NOTICE 'Admin User Creation';
    RAISE NOTICE '═══════════════════════════════════════════════════════';
    RAISE NOTICE 'Environment: %', v_environment;
    RAISE NOTICE 'Username: %', v_admin_username;
    RAISE NOTICE 'Email: %', v_admin_email;
    
    -- Validate password hash is provided
    IF v_admin_password_hash IS NULL OR LENGTH(v_admin_password_hash) != 60 THEN
        RAISE EXCEPTION 'Valid bcrypt password hash (60 chars) must be provided via app.admin_password_hash';
    END IF;
    
    -- Get admin tenant (must exist from migration 032)
    SELECT tenant_id INTO v_admin_tenant_id 
    FROM tenants 
    WHERE slug = 'admin'
    LIMIT 1;
    
    IF v_admin_tenant_id IS NULL THEN
        RAISE EXCEPTION 'Admin tenant not found. Run migration 032 first.';
    END IF;
    
    RAISE NOTICE 'Using admin tenant: %', v_admin_tenant_id;
    
    -- Check if admin user already exists
    SELECT user_id INTO v_admin_user_id 
    FROM users 
    WHERE username = v_admin_username AND tenant_id = v_admin_tenant_id;
    
    IF v_admin_user_id IS NULL THEN
        -- Create new admin user
        v_admin_user_id := gen_random_uuid();
        INSERT INTO users (
            user_id,
            tenant_id,
            username, 
            email, 
            first_name, 
            last_name, 
            password_hash, 
            is_active, 
            is_email_verified,
            email_verified_at,
            created_at, 
            updated_at
        ) VALUES (
            v_admin_user_id,
            v_admin_tenant_id,
            v_admin_username,
            v_admin_email,
            v_admin_first_name,
            v_admin_last_name,
            v_admin_password_hash,
            true,
            true,
            NOW(),
            NOW(),
            NOW()
        );
        
        RAISE NOTICE '✓ Created admin user: % (ID: %)', v_admin_username, LEFT(v_admin_user_id::text, 8);
    ELSE
        -- Update existing admin user
        UPDATE users SET
            email = v_admin_email,
            first_name = v_admin_first_name,
            last_name = v_admin_last_name,
            password_hash = v_admin_password_hash,
            is_active = true,
            is_email_verified = true,
            email_verified_at = COALESCE(email_verified_at, NOW()),
            updated_at = NOW()
        WHERE user_id = v_admin_user_id;
        
        RAISE NOTICE '✓ Updated existing admin user: % (ID: %)', v_admin_username, LEFT(v_admin_user_id::text, 8);
    END IF;
    
    -- Create admin role if doesn't exist
    SELECT role_id INTO v_admin_role_id
    FROM roles
    WHERE tenant_id = v_admin_tenant_id AND name = 'admin'
    LIMIT 1;
    
    IF v_admin_role_id IS NULL THEN
        v_admin_role_id := gen_random_uuid();
        INSERT INTO roles (role_id, tenant_id, name, display_name, description, created_at, updated_at)
        VALUES (
            v_admin_role_id,
            v_admin_tenant_id,
            'admin',
            'System Administrator',
            'Full administrative access to all system functions',
            NOW(),
            NOW()
        )
        ON CONFLICT DO NOTHING;
        
        RAISE NOTICE '✓ Created admin role';
    END IF;
    
    -- Assign admin role to user
    INSERT INTO user_roles (user_id, role_id, tenant_id, created_at)
    VALUES (v_admin_user_id, v_admin_role_id, v_admin_tenant_id, NOW())
    ON CONFLICT (user_id, role_id, tenant_id) DO NOTHING;
    
    RAISE NOTICE '✓ Assigned admin role to user';
    
    -- Create core permissions if they don't exist
    INSERT INTO permissions (permission_id, name, display_name, description, resource, action, created_at, updated_at)
    VALUES 
        (gen_random_uuid(), 'admin:all', 'Full Admin Access', 'Complete administrative access', '*', '*', NOW(), NOW()),
        (gen_random_uuid(), 'users:read', 'Read Users', 'View user information', 'users', 'read', NOW(), NOW()),
        (gen_random_uuid(), 'users:write', 'Write Users', 'Create and update users', 'users', 'write', NOW(), NOW()),
        (gen_random_uuid(), 'users:delete', 'Delete Users', 'Remove users', 'users', 'delete', NOW(), NOW()),
        (gen_random_uuid(), 'tenants:read', 'Read Tenants', 'View tenant information', 'tenants', 'read', NOW(), NOW()),
        (gen_random_uuid(), 'tenants:write', 'Write Tenants', 'Create and update tenants', 'tenants', 'write', NOW(), NOW()),
        (gen_random_uuid(), 'artifacts:read', 'Read Artifacts', 'View artifacts', 'artifacts', 'read', NOW(), NOW()),
        (gen_random_uuid(), 'artifacts:write', 'Write Artifacts', 'Upload artifacts', 'artifacts', 'write', NOW(), NOW()),
        (gen_random_uuid(), 'artifacts:delete', 'Delete Artifacts', 'Remove artifacts', 'artifacts', 'delete', NOW(), NOW()),
        (gen_random_uuid(), 'policies:read', 'Read Policies', 'View policies', 'policies', 'read', NOW(), NOW()),
        (gen_random_uuid(), 'policies:write', 'Write Policies', 'Create and update policies', 'policies', 'write', NOW(), NOW())
    ON CONFLICT (name) DO NOTHING;
    
    RAISE NOTICE '✓ Created core permissions';
    
    -- Assign all permissions to admin role
    INSERT INTO role_permissions (role_id, permission_id, created_at)
    SELECT v_admin_role_id, p.permission_id, NOW()
    FROM permissions p
    WHERE NOT EXISTS (
        SELECT 1 FROM role_permissions rp 
        WHERE rp.role_id = v_admin_role_id AND rp.permission_id = p.permission_id
    );
    
    RAISE NOTICE '✓ Assigned permissions to admin role';
    
    -- Verify setup
    SELECT COUNT(*) INTO v_existing_user_count
    FROM users 
    WHERE username = v_admin_username 
      AND tenant_id = v_admin_tenant_id 
      AND password_hash IS NOT NULL 
      AND LENGTH(password_hash) = 60
      AND is_active = true;
    
    IF v_existing_user_count = 0 THEN
        RAISE EXCEPTION 'Admin user verification failed';
    END IF;
    
    RAISE NOTICE '═══════════════════════════════════════════════════════';
    RAISE NOTICE 'Admin user setup completed successfully';
    RAISE NOTICE 'Username: %', v_admin_username;
    RAISE NOTICE 'Email: %', v_admin_email;
    RAISE NOTICE 'Tenant: %', v_admin_tenant_id;
    RAISE NOTICE '═══════════════════════════════════════════════════════';
END $$;

-- Clean up helper function (optional - keep it if other migrations use it)
-- DROP FUNCTION IF EXISTS get_env_setting(TEXT, TEXT);
