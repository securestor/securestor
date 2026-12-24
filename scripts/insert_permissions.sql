-- Insert default permissions
INSERT INTO permissions (permission_id, tenant_id, name, resource, action, description)
VALUES
	-- Artifact permissions
	('20000000-0000-0000-0000-000000000001', '00000000-0000-0000-0000-000000000001', 'artifacts:read', 'artifacts', 'read', 'View artifacts'),
	('20000000-0000-0000-0000-000000000002', '00000000-0000-0000-0000-000000000001', 'artifacts:write', 'artifacts', 'write', 'Upload and modify artifacts'),
	('20000000-0000-0000-0000-000000000003', '00000000-0000-0000-0000-000000000001', 'artifacts:delete', 'artifacts', 'delete', 'Delete artifacts'),
	('20000000-0000-0000-0000-000000000004', '00000000-0000-0000-0000-000000000001', 'artifacts:admin', 'artifacts', 'admin', 'Full artifact administration'),
	
	-- Repository permissions
	('20000000-0000-0000-0000-000000000011', '00000000-0000-0000-0000-000000000001', 'repositories:read', 'repositories', 'read', 'View repositories'),
	('20000000-0000-0000-0000-000000000012', '00000000-0000-0000-0000-000000000001', 'repositories:write', 'repositories', 'write', 'Create and modify repositories'),
	('20000000-0000-0000-0000-000000000013', '00000000-0000-0000-0000-000000000001', 'repositories:delete', 'repositories', 'delete', 'Delete repositories'),
	('20000000-0000-0000-0000-000000000014', '00000000-0000-0000-0000-000000000001', 'repositories:admin', 'repositories', 'admin', 'Full repository administration'),
	
	-- Scan permissions
	('20000000-0000-0000-0000-000000000021', '00000000-0000-0000-0000-000000000001', 'scans:read', 'scans', 'read', 'View security scan results'),
	('20000000-0000-0000-0000-000000000022', '00000000-0000-0000-0000-000000000001', 'scans:write', 'scans', 'write', 'Execute security scans'),
	('20000000-0000-0000-0000-000000000023', '00000000-0000-0000-0000-000000000001', 'scans:delete', 'scans', 'delete', 'Delete scan results'),
	('20000000-0000-0000-0000-000000000024', '00000000-0000-0000-0000-000000000001', 'scans:admin', 'scans', 'admin', 'Full scan administration'),
	
	-- Policy permissions
	('20000000-0000-0000-0000-000000000031', '00000000-0000-0000-0000-000000000001', 'policies:read', 'policies', 'read', 'View security policies'),
	('20000000-0000-0000-0000-000000000032', '00000000-0000-0000-0000-000000000001', 'policies:write', 'policies', 'write', 'Create and modify policies'),
	('20000000-0000-0000-0000-000000000033', '00000000-0000-0000-0000-000000000001', 'policies:delete', 'policies', 'delete', 'Delete policies'),
	('20000000-0000-0000-0000-000000000034', '00000000-0000-0000-0000-000000000001', 'policies:admin', 'policies', 'admin', 'Full policy administration'),
	
	-- Compliance permissions
	('20000000-0000-0000-0000-000000000041', '00000000-0000-0000-0000-000000000001', 'compliance:read', 'compliance', 'read', 'View compliance reports'),
	('20000000-0000-0000-0000-000000000042', '00000000-0000-0000-0000-000000000001', 'compliance:write', 'compliance', 'write', 'Create compliance reports'),
	('20000000-0000-0000-0000-000000000043', '00000000-0000-0000-0000-000000000001', 'compliance:audit', 'compliance', 'audit', 'Audit compliance activities'),
	('20000000-0000-0000-0000-000000000044', '00000000-0000-0000-0000-000000000001', 'compliance:admin', 'compliance', 'admin', 'Full compliance administration'),
	
	-- User management permissions
	('20000000-0000-0000-0000-000000000051', '00000000-0000-0000-0000-000000000001', 'users:read', 'users', 'read', 'View users'),
	('20000000-0000-0000-0000-000000000052', '00000000-0000-0000-0000-000000000001', 'users:write', 'users', 'write', 'Create and modify users'),
	('20000000-0000-0000-0000-000000000053', '00000000-0000-0000-0000-000000000001', 'users:delete', 'users', 'delete', 'Delete users'),
	('20000000-0000-0000-0000-000000000054', '00000000-0000-0000-0000-000000000001', 'users:admin', 'users', 'admin', 'Full user administration'),
	
	-- Role management permissions
	('20000000-0000-0000-0000-000000000061', '00000000-0000-0000-0000-000000000001', 'roles:read', 'roles', 'read', 'View roles'),
	('20000000-0000-0000-0000-000000000062', '00000000-0000-0000-0000-000000000001', 'roles:write', 'roles', 'write', 'Create and modify roles'),
	('20000000-0000-0000-0000-000000000063', '00000000-0000-0000-0000-000000000001', 'roles:delete', 'roles', 'delete', 'Delete roles'),
	('20000000-0000-0000-0000-000000000064', '00000000-0000-0000-0000-000000000001', 'roles:admin', 'roles', 'admin', 'Full role administration'),
	
	-- Audit log permissions
	('20000000-0000-0000-0000-000000000071', '00000000-0000-0000-0000-000000000001', 'audit:read', 'audit', 'read', 'View audit logs'),
	('20000000-0000-0000-0000-000000000072', '00000000-0000-0000-0000-000000000001', 'audit:write', 'audit', 'write', 'Create audit entries'),
	('20000000-0000-0000-0000-000000000073', '00000000-0000-0000-0000-000000000001', 'audit:admin', 'audit', 'admin', 'Full audit administration'),
	
	-- System settings permissions
	('20000000-0000-0000-0000-000000000081', '00000000-0000-0000-0000-000000000001', 'system:read', 'system', 'read', 'View system settings'),
	('20000000-0000-0000-0000-000000000082', '00000000-0000-0000-0000-000000000001', 'system:write', 'system', 'write', 'Modify system settings'),
	('20000000-0000-0000-0000-000000000083', '00000000-0000-0000-0000-000000000001', 'system:admin', 'system', 'admin', 'Full system administration')
ON CONFLICT (tenant_id, resource, action) DO NOTHING;

-- Map permissions to admin role (all permissions)
INSERT INTO role_permissions (tenant_id, role_id, permission_id)
SELECT 
	'00000000-0000-0000-0000-000000000001',
	'10000000-0000-0000-0000-000000000001',
	permission_id
FROM permissions
WHERE tenant_id = '00000000-0000-0000-0000-000000000001'
ON CONFLICT (tenant_id, role_id, permission_id) DO NOTHING;

-- Map permissions to developer role
INSERT INTO role_permissions (tenant_id, role_id, permission_id)
SELECT 
	'00000000-0000-0000-0000-000000000001',
	'10000000-0000-0000-0000-000000000002',
	permission_id
FROM permissions
WHERE tenant_id = '00000000-0000-0000-0000-000000000001'
  AND resource IN ('artifacts', 'repositories', 'scans')
  AND action IN ('read', 'write')
ON CONFLICT (tenant_id, role_id, permission_id) DO NOTHING;

-- Map permissions to auditor role
INSERT INTO role_permissions (tenant_id, role_id, permission_id)
SELECT 
	'00000000-0000-0000-0000-000000000001',
	'10000000-0000-0000-0000-000000000003',
	permission_id
FROM permissions
WHERE tenant_id = '00000000-0000-0000-0000-000000000001'
  AND action IN ('read', 'audit')
ON CONFLICT (tenant_id, role_id, permission_id) DO NOTHING;

-- Map permissions to viewer role
INSERT INTO role_permissions (tenant_id, role_id, permission_id)
SELECT 
	'00000000-0000-0000-0000-000000000001',
	'10000000-0000-0000-0000-000000000004',
	permission_id
FROM permissions
WHERE tenant_id = '00000000-0000-0000-0000-000000000001'
  AND action = 'read'
ON CONFLICT (tenant_id, role_id, permission_id) DO NOTHING;

-- Map permissions to security_admin role
INSERT INTO role_permissions (tenant_id, role_id, permission_id)
SELECT 
	'00000000-0000-0000-0000-000000000001',
	'10000000-0000-0000-0000-000000000005',
	permission_id
FROM permissions
WHERE tenant_id = '00000000-0000-0000-0000-000000000001'
  AND resource IN ('policies', 'compliance', 'scans', 'audit')
ON CONFLICT (tenant_id, role_id, permission_id) DO NOTHING;

-- Map permissions to artifact_admin role
INSERT INTO role_permissions (tenant_id, role_id, permission_id)
SELECT 
	'00000000-0000-0000-0000-000000000001',
	'10000000-0000-0000-0000-000000000006',
	permission_id
FROM permissions
WHERE tenant_id = '00000000-0000-0000-0000-000000000001'
  AND resource IN ('artifacts', 'repositories')
ON CONFLICT (tenant_id, role_id, permission_id) DO NOTHING;

-- Verify inserts
SELECT COUNT(*) as permission_count FROM permissions WHERE tenant_id = '00000000-0000-0000-0000-000000000001';
SELECT COUNT(*) as role_permission_count FROM role_permissions WHERE tenant_id = '00000000-0000-0000-0000-000000000001';
