-- Add Global Replication Configuration Schema
-- This script adds tables to support tenant-level replication defaults

-- Enable UUID extension if not already enabled
CREATE EXTENSION IF NOT EXISTS "uuid-ossp";

-- Tenant-level replication configuration defaults
CREATE TABLE IF NOT EXISTS tenant_replication_config (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    tenant_id UUID NOT NULL UNIQUE,
    enable_replication_default BOOLEAN DEFAULT true,
    default_quorum_size INT DEFAULT 2,
    sync_frequency_default VARCHAR(50) DEFAULT 'realtime',
    node_health_check_interval INT DEFAULT 30,
    failover_timeout INT DEFAULT 20,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT tenant_replication_config_fk_tenant 
        FOREIGN KEY (tenant_id) REFERENCES tenants(id) ON DELETE CASCADE,
    CONSTRAINT valid_quorum_size CHECK (default_quorum_size >= 1 AND default_quorum_size <= 5),
    CONSTRAINT valid_health_check_interval CHECK (node_health_check_interval >= 10 AND node_health_check_interval <= 300),
    CONSTRAINT valid_failover_timeout CHECK (failover_timeout >= 5 AND failover_timeout <= 300)
);

-- Global replication nodes registry
CREATE TABLE IF NOT EXISTS replication_nodes (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    tenant_id UUID NOT NULL,
    node_name VARCHAR(255) NOT NULL,
    node_path VARCHAR(1024) NOT NULL,
    priority INT DEFAULT 1,
    is_active BOOLEAN DEFAULT true,
    last_health_check TIMESTAMP,
    is_healthy BOOLEAN DEFAULT true,
    health_status VARCHAR(50) DEFAULT 'unknown',
    storage_available_gb BIGINT,
    storage_total_gb BIGINT,
    error_count INT DEFAULT 0,
    response_time_ms INT DEFAULT 0,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT replication_nodes_fk_tenant 
        FOREIGN KEY (tenant_id) REFERENCES tenants(id) ON DELETE CASCADE,
    CONSTRAINT replication_nodes_unique_name 
        UNIQUE(tenant_id, node_name),
    CONSTRAINT valid_priority CHECK (priority >= 1 AND priority <= 100)
);

-- Audit trail for replication configuration changes
CREATE TABLE IF NOT EXISTS replication_config_history (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    tenant_id UUID NOT NULL,
    repository_id UUID,
    entity_type VARCHAR(50) NOT NULL,           -- 'GLOBAL_CONFIG', 'REPO_CONFIG', 'NODE_CONFIG'
    change_type VARCHAR(50) NOT NULL,           -- 'CREATE', 'UPDATE', 'DELETE'
    old_value JSONB,
    new_value JSONB,
    changed_by VARCHAR(255),
    ip_address VARCHAR(45),
    changed_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT replication_config_history_fk_tenant 
        FOREIGN KEY (tenant_id) REFERENCES tenants(id) ON DELETE CASCADE,
    CONSTRAINT replication_config_history_fk_repo 
        FOREIGN KEY (repository_id) REFERENCES repositories(id) ON DELETE SET NULL,
    CONSTRAINT valid_entity_type CHECK (entity_type IN ('GLOBAL_CONFIG', 'REPO_CONFIG', 'NODE_CONFIG')),
    CONSTRAINT valid_change_type CHECK (change_type IN ('CREATE', 'UPDATE', 'DELETE'))
);

-- Update repositories table to add replication settings
ALTER TABLE repositories ADD COLUMN IF NOT EXISTS (
    enable_replication BOOLEAN DEFAULT true,
    replication_node_ids UUID[] DEFAULT NULL,
    sync_frequency VARCHAR(50) DEFAULT 'realtime',
    override_global_replication BOOLEAN DEFAULT false,
    custom_quorum_size INT,
    last_replication_sync TIMESTAMP,
    replication_status VARCHAR(50) DEFAULT 'not_configured'
);

-- Add constraints to repositories if not exists
DO $$ BEGIN
    IF NOT EXISTS (
        SELECT constraint_name FROM information_schema.table_constraints 
        WHERE table_name = 'repositories' AND constraint_name = 'valid_sync_frequency'
    ) THEN
        ALTER TABLE repositories ADD CONSTRAINT valid_sync_frequency 
            CHECK (sync_frequency IN ('realtime', 'hourly', 'daily', 'weekly'));
    END IF;
    
    IF NOT EXISTS (
        SELECT constraint_name FROM information_schema.table_constraints 
        WHERE table_name = 'repositories' AND constraint_name = 'valid_replication_status'
    ) THEN
        ALTER TABLE repositories ADD CONSTRAINT valid_replication_status 
            CHECK (replication_status IN ('not_configured', 'healthy', 'degraded', 'unhealthy', 'syncing'));
    END IF;
END $$;

-- Create indexes for performance
CREATE INDEX IF NOT EXISTS idx_tenant_replication_config_tenant 
    ON tenant_replication_config(tenant_id);

CREATE INDEX IF NOT EXISTS idx_replication_nodes_tenant 
    ON replication_nodes(tenant_id);

CREATE INDEX IF NOT EXISTS idx_replication_nodes_is_active 
    ON replication_nodes(tenant_id, is_active);

CREATE INDEX IF NOT EXISTS idx_replication_config_history_tenant 
    ON replication_config_history(tenant_id);

CREATE INDEX IF NOT EXISTS idx_replication_config_history_repo 
    ON replication_config_history(repository_id);

CREATE INDEX IF NOT EXISTS idx_replication_config_history_changed_at 
    ON replication_config_history(changed_at DESC);

CREATE INDEX IF NOT EXISTS idx_repositories_enable_replication 
    ON repositories(tenant_id, enable_replication);

-- Create function to update updated_at timestamp
CREATE OR REPLACE FUNCTION update_replication_config_updated_at()
RETURNS TRIGGER AS $$
BEGIN
    NEW.updated_at = CURRENT_TIMESTAMP;
    RETURN NEW;
END;
$$ LANGUAGE plpgsql;

-- Create trigger for tenant_replication_config
DROP TRIGGER IF EXISTS trigger_update_tenant_replication_config_updated_at ON tenant_replication_config;
CREATE TRIGGER trigger_update_tenant_replication_config_updated_at
BEFORE UPDATE ON tenant_replication_config
FOR EACH ROW
EXECUTE FUNCTION update_replication_config_updated_at();

-- Create trigger for replication_nodes
DROP TRIGGER IF EXISTS trigger_update_replication_nodes_updated_at ON replication_nodes;
CREATE TRIGGER trigger_update_replication_nodes_updated_at
BEFORE UPDATE ON replication_nodes
FOR EACH ROW
EXECUTE FUNCTION update_replication_config_updated_at();

-- Insert default replication config for existing tenants (if they don't have one)
INSERT INTO tenant_replication_config (tenant_id, enable_replication_default, default_quorum_size, sync_frequency_default)
SELECT id, true, 2, 'realtime'
FROM tenants
WHERE id NOT IN (SELECT DISTINCT tenant_id FROM tenant_replication_config)
ON CONFLICT DO NOTHING;

-- Insert default replication nodes for existing tenants (if they don't have nodes)
INSERT INTO replication_nodes (tenant_id, node_name, node_path, priority, is_active, is_healthy)
SELECT t.id, 'node1', '/storage/ssd1/securestor', 1, true, true
FROM tenants t
WHERE t.id NOT IN (SELECT DISTINCT tenant_id FROM replication_nodes)
ON CONFLICT DO NOTHING;

INSERT INTO replication_nodes (tenant_id, node_name, node_path, priority, is_active, is_healthy)
SELECT t.id, 'node2', '/storage/ssd2/securestor', 2, true, true
FROM tenants t
WHERE t.id NOT IN (SELECT DISTINCT tenant_id FROM replication_nodes WHERE node_name = 'node2')
ON CONFLICT DO NOTHING;

INSERT INTO replication_nodes (tenant_id, node_name, node_path, priority, is_active, is_healthy)
SELECT t.id, 'node3', '/storage/ssd3/securestor', 3, true, true
FROM tenants t
WHERE t.id NOT IN (SELECT DISTINCT tenant_id FROM replication_nodes WHERE node_name = 'node3')
ON CONFLICT DO NOTHING;

-- Log completion
DO $$ BEGIN
    RAISE NOTICE 'Replication settings schema migration completed successfully';
END $$;
