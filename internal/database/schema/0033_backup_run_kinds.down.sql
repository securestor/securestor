DELETE FROM backup_runs WHERE kind <> 'backup';
ALTER TABLE backup_runs
    DROP COLUMN blob_files,
    DROP COLUMN db_objects,
    DROP COLUMN kind;
