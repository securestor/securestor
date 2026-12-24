DROP TABLE IF EXISTS build_artifacts;
DROP TABLE IF EXISTS builds;
DROP TABLE IF EXISTS ci_token_exchanges;
DROP TABLE IF EXISTS ci_trust_policies;
DELETE FROM users WHERE is_service_account;
ALTER TABLE users DROP CONSTRAINT IF EXISTS users_service_account_no_password;
ALTER TABLE users DROP COLUMN IF EXISTS is_service_account;
