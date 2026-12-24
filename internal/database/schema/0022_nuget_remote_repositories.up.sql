-- NuGet: remote repositories can proxy nuget.org.
--
-- The type check on remote_repositories was declared inline in the baseline,
-- so find it by what it checks and replace it with one that allows 'nuget'.
DO $$
DECLARE c record;
BEGIN
    FOR c IN
        SELECT con.conname FROM pg_constraint con
        JOIN pg_class rel ON rel.oid = con.conrelid
        WHERE rel.relname = 'remote_repositories' AND con.contype = 'c'
          AND pg_get_constraintdef(con.oid) LIKE '%type%'
          AND pg_get_constraintdef(con.oid) NOT LIKE '%auth_type%'
    LOOP
        EXECUTE format('ALTER TABLE remote_repositories DROP CONSTRAINT %I', c.conname);
    END LOOP;
END $$;

ALTER TABLE remote_repositories ADD CONSTRAINT remote_repositories_type_check
    CHECK (type IN ('maven', 'docker', 'pypi', 'helm', 'npm', 'nuget'));
