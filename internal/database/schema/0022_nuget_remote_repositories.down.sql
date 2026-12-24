-- Remote NuGet repositories cannot exist under the old check; remove them
-- for every tenant (LOCAL: this transaction only).
SET LOCAL app.bypass_rls = 'on';
DELETE FROM remote_repositories WHERE type = 'nuget';

ALTER TABLE remote_repositories DROP CONSTRAINT IF EXISTS remote_repositories_type_check;
ALTER TABLE remote_repositories ADD CONSTRAINT remote_repositories_type_check
    CHECK (type IN ('maven', 'docker', 'pypi', 'helm', 'npm'));
