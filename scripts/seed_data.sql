-- Seed repositories
INSERT INTO repositories (name, type, repository_type, description, public_access, enable_indexing) VALUES
('docker-local', 'docker', 'local', 'Local Docker registry', true, true),
('npm-remote', 'npm', 'remote', 'NPM remote registry', true, true),
('maven-central', 'maven', 'remote', 'Maven Central repository', true, true),
('pypi-virtual', 'pypi', 'virtual', 'PyPI virtual repository', true, true),
('helm-local', 'helm', 'local', 'Helm charts repository', false, true),
('generic-local', 'generic', 'local', 'Generic binary repository', false, true)
ON CONFLICT (name) DO NOTHING;

-- Seed artifacts
INSERT INTO artifacts (name, version, type, repository_id, size, checksum, uploaded_by, license, metadata) VALUES
('myapp', '2.3.1', 'docker', 1, 257425152, 'sha256:a3f5d8c2e1b9f4a7d6c8e5b2a9f3d7c1', 'john.doe', 'Apache-2.0', 
 '{"author": "John Doe", "description": "Main application container", "buildNumber": "1234", "commitHash": "abc123def456"}'),
('react', '18.2.0', 'npm', 2, 3355443, 'sha1:b4e6c9a3f8d2e1c7b5a9d4f6e2c8a1b7', 'jane.smith', 'MIT',
 '{"author": "React Team", "description": "React JavaScript library", "homepage": "https://react.dev"}'),
('spring-boot-starter', '3.1.0', 'maven', 3, 19398656, 'md5:c7d8e9f1a2b3c4d5e6f7a8b9c0d1e2f3', 'build-bot', 'Apache-2.0',
 '{"groupId": "org.springframework.boot", "artifactId": "spring-boot-starter", "packaging": "jar"}'),
('pandas', '2.0.1', 'pypi', 4, 12685312, 'sha256:d9e1f2a3b4c5d6e7f8a9b0c1d2e3f4a5', 'ml-team', 'BSD-3-Clause',
 '{"author": "Pandas Development Team", "requires_python": ">=3.8"}'),
('nginx-ingress', '4.5.2', 'helm', 5, 46080, 'sha256:e1f2a3b4c5d6e7f8a9b0c1d2e3f4a5b6', 'devops', 'Apache-2.0',
 '{"maintainer": "NGINX Inc", "appVersion": "1.24.0"}')
ON CONFLICT (name, version, repository_id) DO NOTHING;

-- Seed artifact tags
INSERT INTO artifact_tags (artifact_id, tag) VALUES
(1, 'production'), (1, 'stable'), (1, 'v2'),
(2, 'frontend'), (2, 'library'), (2, 'ui'),
(3, 'backend'), (3, 'framework'), (3, 'spring'),
(4, 'ml'), (4, 'data-science'), (4, 'analytics'),
(5, 'kubernetes'), (5, 'ingress'), (5, 'nginx')
ON CONFLICT (artifact_id, tag) DO NOTHING;

-- Seed compliance audits
INSERT INTO compliance_audits (artifact_id, status, score, auditor, license_compliance, security_scan, code_quality, data_privacy) VALUES
(1, 'compliant', 95, 'compliance-bot', 'passed', 'passed', 'passed', 'passed'),
(2, 'compliant', 100, 'compliance-bot', 'passed', 'passed', 'passed', 'passed'),
(3, 'review', 78, 'compliance-bot', 'passed', 'warning', 'passed', 'review'),
(4, 'non-compliant', 45, 'compliance-bot', 'passed', 'failed', 'warning', 'failed'),
(5, 'compliant', 92, 'security-team', 'passed', 'passed', 'passed', 'passed')
ON CONFLICT (artifact_id) DO UPDATE SET
    status = EXCLUDED.status,
    score = EXCLUDED.score,
    auditor = EXCLUDED.auditor,
    license_compliance = EXCLUDED.license_compliance,
    security_scan = EXCLUDED.security_scan,
    code_quality = EXCLUDED.code_quality,
    data_privacy = EXCLUDED.data_privacy;

-- Seed vulnerabilities
INSERT INTO vulnerabilities (artifact_id, critical, high, medium, low, total) VALUES
(1, 0, 1, 3, 5, 9),
(2, 0, 0, 0, 0, 0),
(3, 1, 2, 4, 8, 15),
(4, 2, 3, 5, 10, 20),
(5, 0, 0, 2, 3, 5)
ON CONFLICT (artifact_id) DO UPDATE SET
    critical = EXCLUDED.critical,
    high = EXCLUDED.high,
    medium = EXCLUDED.medium,
    low = EXCLUDED.low,
    total = EXCLUDED.total;

-- Seed artifact indexing
INSERT INTO artifact_indexing (artifact_id, indexed, searchable, full_text_search, indexed_at) VALUES
(1, true, true, true, CURRENT_TIMESTAMP),
(2, true, true, true, CURRENT_TIMESTAMP),
(3, true, true, true, CURRENT_TIMESTAMP),
(4, true, true, true, CURRENT_TIMESTAMP),
(5, true, true, true, CURRENT_TIMESTAMP)
ON CONFLICT (artifact_id) DO UPDATE SET
    indexed = EXCLUDED.indexed,
    searchable = EXCLUDED.searchable,
    full_text_search = EXCLUDED.full_text_search,
    indexed_at = EXCLUDED.indexed_at;