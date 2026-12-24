# SecureStor Operational Scripts

Run scripts from the repository root unless the script explicitly says otherwise.

## Validation and release gates

- `./scripts/agent-check.sh` - focused or full backend/frontend validation
- `./scripts/check-sensitive-git-paths.sh` - reject tracked secrets and private key material
- `./scripts/purge-sensitive-git-history.sh` - dry-run or execute a Git-history purge
- `./scripts/production-hardening-checklist.sh` - inspect deployment hardening state

## Setup and operations

- `init-secrets.sh` - generate protected first-run bootstrap credentials
- `setup.sh` / `dev_setup.sh` - local environment setup
- `deploy_production.sh` - production deployment entry point
- `setup-backup.sh`, `rotate-tmk.sh` - backup and encryption key operations
- `setup-monitoring.sh`, `setup-glitchtip.sh` - monitoring setup
- `postgres_setup.sh`, `postgres_standby_setup.sh`, `sentinel-start.sh`, `sentinel-dynamic.sh` - infrastructure setup

## Tests and diagnostics

Test scripts use development or disposable environments only. Do not point integration tests at shared or production databases.

- `test_*.sh` - subsystem and workflow tests
- `test/sso/*.sh` - Keycloak and enterprise SSO tests
- `validate_vulnerability_detection.py` - vulnerability scanner validation
- `schema_comparison.py` - database schema comparison

## Data and fixtures

SQL seed and schema helpers, test data, environment fixtures, and generated package fixtures are kept alongside scripts for maintainers. Secret-bearing runtime files must never be committed.

See [testing documentation](../docs/testing/) and [Secret handling](../docs/SECRET_HANDLING_AND_HISTORY_PURGE.md).
