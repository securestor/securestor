-- The change history of storage nodes held their S3 secret keys in plain text.
UPDATE replication_config_history
SET old_value = old_value - 's3_secret_key',
    new_value = new_value - 's3_secret_key'
WHERE (jsonb_typeof(old_value) = 'object' AND old_value ? 's3_secret_key')
   OR (jsonb_typeof(new_value) = 'object' AND new_value ? 's3_secret_key');
