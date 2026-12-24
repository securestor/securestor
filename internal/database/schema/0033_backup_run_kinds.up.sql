-- backup_runs records checks of a backup too, and what a check found.
ALTER TABLE backup_runs
    ADD COLUMN kind VARCHAR(16) NOT NULL DEFAULT 'backup' CHECK (kind IN ('backup', 'check')),
    ADD COLUMN db_objects INTEGER,
    ADD COLUMN blob_files INTEGER;
