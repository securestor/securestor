-- The trigger update_user_totp_secrets_updated_at sets updated_at, which the
-- table never had: every update failed, so two-step verification could not be
-- turned on.
ALTER TABLE user_totp_secrets ADD COLUMN IF NOT EXISTS updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP;
