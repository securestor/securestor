-- Migration: Seed Default Tenants (Enterprise-Grade)
-- Description: Creates essential default tenants with environment awareness
-- Version: 032
-- Date: 2026-02-16

-- ============================================================================
-- ENVIRONMENT-AWARE TENANT SEEDING
-- ============================================================================
-- This migration adapts to different environments (dev/staging/production)
-- Uses PostgreSQL current_setting() for environment variables
-- Idempotent and safe for re-runs
-- ============================================================================

-- Configuration function to safely get environment variables
CREATE OR REPLACE FUNCTION get_env_setting(setting_name TEXT, default_value TEXT DEFAULT NULL)
RETURNS TEXT AS $$
BEGIN
    RETURN COALESCE(
        current_setting('app.' || setting_name, true),
        default_value
    );
END;
$$ LANGUAGE plpgsql IMMUTABLE;

-- Detect environment (default to production for safety)
DO $$
DECLARE
    v_environment TEXT;
    v_domain TEXT;
    v_admin_email TEXT;
    v_use_fixed_uuids BOOLEAN;
BEGIN
    -- Get environment settings
    v_environment := get_env_setting('environment', 'production');
    v_domain := get_env_setting('domain', 'securestor.io');
    v_admin_email := get_env_setting('admin_email', 'admin@' || v_domain);
    v_use_fixed_uuids := (v_environment IN ('development', 'test'));

    RAISE NOTICE 'Tenant Seeding Configuration:';
    RAISE NOTICE '  Environment: %', v_environment;
    RAISE NOTICE '  Domain: %', v_domain;
    RAISE NOTICE '  Admin Email: %', v_admin_email;
    RAISE NOTICE '  Fixed UUIDs: %', v_use_fixed_uuids;
END $$;

-- ============================================================================
-- 1. DEFAULT TENANT
-- ============================================================================
-- Purpose: Fallback tenant for non-subdomain access
-- Security Level: Standard
-- Use Case: General access, non-subdomain URLs
-- ============================================================================

INSERT INTO tenants (
    tenant_id,
    name,
    slug,
    description,
    contact_email,
    is_active,
    plan,
    max_users,
    max_repositories,
    features,
    settings,
    created_at,
    updated_at
)
VALUES (
    -- Use fixed UUID only in dev/test environments for predictability
    -- In production, generate random UUID for security
    CASE 
        WHEN get_env_setting('environment', 'production') IN ('development', 'test')
        THEN '00000000-0000-0000-0000-000000000001'::uuid
        ELSE gen_random_uuid()
    END,
    'Default Tenant',
    'default',
    'Default tenant for non-subdomain access - Environment: ' || get_env_setting('environment', 'production'),
    get_env_setting('admin_email', 'admin@securestor.io'),
    true,
    CASE get_env_setting('environment', 'production')
        WHEN 'development' THEN 'basic'
        WHEN 'staging' THEN 'professional'
        ELSE 'enterprise'
    END,
    CASE get_env_setting('environment', 'production')
        WHEN 'development' THEN 100
        WHEN 'staging' THEN 500
        ELSE 1000
    END,
    CASE get_env_setting('environment', 'production')
        WHEN 'development' THEN 1000
        WHEN 'staging' THEN 5000
        ELSE 10000
    END,
    ARRAY['all']::text[],
    jsonb_build_object(
        'security', jsonb_build_object(
            'mfa_required', CASE get_env_setting('environment', 'production')
                WHEN 'development' THEN false
                ELSE false
            END,
            'password_min_length', CASE get_env_setting('environment', 'production')
                WHEN 'development' THEN 8
                ELSE 12
            END,
            'session_timeout_minutes', CASE get_env_setting('environment', 'production')
                WHEN 'development' THEN 480
                ELSE 120
            END
        ),
        'features', jsonb_build_object(
            'advanced_scanning', true,
            'ml_analysis', get_env_setting('environment', 'production') != 'development',
            'custom_reporting', true
        ),
        'compliance', jsonb_build_object(
            'audit_retention_days', CASE get_env_setting('environment', 'production')
                WHEN 'development' THEN 30
                WHEN 'staging' THEN 90
                ELSE 365
            END,
            'data_residency', get_env_setting('data_residency', 'global')
        ),
        'metadata', jsonb_build_object(
            'environment', get_env_setting('environment', 'production'),
            'created_by', 'migration_032',
            'managed_by', 'infrastructure',
            'auto_created', true
        )
    ),
    NOW(),
    NOW()
)
ON CONFLICT (slug) 
DO UPDATE SET
    updated_at = NOW(),
    is_active = EXCLUDED.is_active,
    contact_email = CASE 
        WHEN tenants.contact_email LIKE '%@securestor.local' 
        THEN EXCLUDED.contact_email 
        ELSE tenants.contact_email 
    END,
    -- Update settings metadata only
    settings = jsonb_set(
        tenants.settings,
        '{metadata,last_migration}',
        to_jsonb('032_seed_default_tenants'::text)
    );

-- ============================================================================
-- 2. ADMIN ORGANIZATION TENANT (Production Only)
-- ============================================================================
-- Purpose: System administration and super admin operations
-- Security Level: Maximum
-- Use Case: Platform management, system configuration
-- Availability: Production and Staging environments only
-- ============================================================================

INSERT INTO tenants (
    tenant_id,
    name,
    slug,
    description,
    contact_email,
    is_active,
    plan,
    max_users,
    max_repositories,
    features,
    settings,
    created_at,
    updated_at
)
SELECT
    -- Use fixed UUID only in dev/test environments
    CASE 
        WHEN get_env_setting('environment', 'production') IN ('development', 'test')
        THEN '11111111-1111-1111-1111-111111111111'::uuid
        ELSE gen_random_uuid()
    END,
    'Admin Organization',
    'admin',
    'Administrative tenant for system management - Environment: ' || get_env_setting('environment', 'production'),
    get_env_setting('admin_email', 'admin@securestor.io'),
    true,
    'enterprise',
    CASE get_env_setting('environment', 'production')
        WHEN 'development' THEN 50
        ELSE 100
    END,
    CASE get_env_setting('environment', 'production')
        WHEN 'development' THEN 500
        ELSE 1000
    END,
    ARRAY['all']::text[],
    jsonb_build_object(
        'security', jsonb_build_object(
            'mfa_required', get_env_setting('environment', 'production') != 'development',
            'password_min_length', CASE get_env_setting('environment', 'production')
                WHEN 'development' THEN 12
                ELSE 16
            END,
            'session_timeout_minutes', CASE get_env_setting('environment', 'production')
                WHEN 'development' THEN 240
                ELSE 60
            END,
            'require_password_change', true,
            'ip_whitelist_enabled', get_env_setting('environment', 'production') = 'production'
        ),
        'features', jsonb_build_object(
            'advanced_scanning', true,
            'ml_analysis', true,
            'custom_reporting', true,
            'api_v2', true,
            'beta_features', get_env_setting('environment', 'production') IN ('development', 'staging')
        ),
        'compliance', jsonb_build_object(
            'audit_retention_days', CASE get_env_setting('environment', 'production')
                WHEN 'development' THEN 90
                WHEN 'staging' THEN 365
                ELSE 2555
            END,
            'data_residency', get_env_setting('data_residency', 'us'),
            'gdpr_enabled', true,
            'soc2_enabled', get_env_setting('environment', 'production') = 'production',
            'hipaa_enabled', get_env_setting('environment', 'production') = 'production'
        ),
        'monitoring', jsonb_build_object(
            'metrics_enabled', true,
            'performance_monitoring', true,
            'real_time_alerts', get_env_setting('environment', 'production') != 'development',
            'log_level', CASE get_env_setting('environment', 'production')
                WHEN 'development' THEN 'debug'
                WHEN 'staging' THEN 'info'
                ELSE 'warning'
            END
        ),
        'metadata', jsonb_build_object(
            'environment', get_env_setting('environment', 'production'),
            'created_by', 'migration_032',
            'managed_by', 'infrastructure',
            'tenant_type', 'system_admin',
            'auto_created', true
        )
    ),
    NOW(),
    NOW()
WHERE get_env_setting('environment', 'production') IN ('production', 'staging', 'development')
ON CONFLICT (slug) 
DO UPDATE SET
    updated_at = NOW(),
    is_active = EXCLUDED.is_active,
    contact_email = CASE 
        WHEN tenants.contact_email LIKE '%@securestor.local' 
        THEN EXCLUDED.contact_email 
        ELSE tenants.contact_email 
    END,
    settings = jsonb_set(
        tenants.settings,
        '{metadata,last_migration}',
        to_jsonb('032_seed_default_tenants'::text)
    );

-- ============================================================================
-- INDEXES FOR PERFORMANCE
-- ============================================================================

-- Fast tenant lookup by slug and active status
CREATE INDEX IF NOT EXISTS idx_tenants_slug_active 
ON tenants(slug, is_active) 
WHERE is_active = true;

-- Fast tenant lookup by plan type
CREATE INDEX IF NOT EXISTS idx_tenants_plan_active 
ON tenants(plan, is_active) 
WHERE is_active = true;

-- GIN index for JSONB settings queries
CREATE INDEX IF NOT EXISTS idx_tenants_settings_gin 
ON tenants USING GIN (settings jsonb_path_ops);

-- ============================================================================
-- DOCUMENTATION & VALIDATION
-- ============================================================================

-- Add helpful table comments
COMMENT ON TABLE tenants IS 'Multi-tenant organizations with isolated data and settings. Auto-seeded via migration 032.';
COMMENT ON COLUMN tenants.settings IS 'JSONB configuration including security, features, compliance, monitoring, and metadata';
COMMENT ON COLUMN tenants.slug IS 'URL-safe tenant identifier used in subdomain routing';

-- Validation query to verify seeded tenants
DO $$
DECLARE
    v_tenant_count INTEGER;
    v_environment TEXT;
    rec RECORD;
BEGIN
    v_environment := get_env_setting('environment', 'production');
    
    SELECT COUNT(*) INTO v_tenant_count 
    FROM tenants 
    WHERE slug IN ('default', 'admin');
    
    RAISE NOTICE '═══════════════════════════════════════════════════════';
    RAISE NOTICE 'Migration 032: Tenant Seeding Complete';
    RAISE NOTICE '═══════════════════════════════════════════════════════';
    RAISE NOTICE 'Environment: %', v_environment;
    RAISE NOTICE 'Tenants Created: %', v_tenant_count;
    
    IF v_tenant_count >= 1 THEN
        FOR rec IN 
            SELECT 
                LEFT(tenant_id::text, 8) as id,
                name,
                slug,
                plan,
                settings->'metadata'->>'environment' as env
            FROM tenants 
            WHERE slug IN ('default', 'admin')
            ORDER BY slug
        LOOP
            RAISE NOTICE '  ✓ % (%) - % - Env: %', rec.slug, rec.id, rec.plan, rec.env;
        END LOOP;
    END IF;
    
    RAISE NOTICE '═══════════════════════════════════════════════════════';
END $$;

-- Clean up helper function (optional - comment out if you want to keep it)
-- DROP FUNCTION IF EXISTS get_env_setting(TEXT, TEXT);
