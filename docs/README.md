# SecureStor Documentation

## Start here

- [Platform overview](../README.md)
- [Docker deployment](docker-deployment.md)
- [Kubernetes deployment](kubernetes-deployment.md)
- [Container images: contents, sources and provenance](IMAGES.md)
- [Production hardening](production-hardening.md)
- [Secret handling and Git history purge](SECRET_HANDLING_AND_HISTORY_PURGE.md)
- [Security policy](../SECURITY.md)
- [Contributing](../CONTRIBUTING.md)
- [Add a scanner](ADDING_A_SCANNER.md)
- [Third-party software and its licenses](THIRD_PARTY_SOFTWARE.md)

## Architecture and implementation

- [API reference](API_REFERENCE.md)
- [Authentication](AUTHENTICATION_GUIDE.md)
- [OIDC integration](OIDC_INTEGRATION.md)
- [Encryption architecture](ENCRYPTION_ARCHITECTURE.md)
- [Encryption implementation](ENCRYPTION_IMPLEMENTATION.md)
- [License architecture](LICENSE_ARCHITECTURE.md)
- [Artifact signing and verification](SIGNING_INTEGRITY.md)
- [Tenant settings (enforced organization policies)](TENANT_SETTINGS.md)
- [Compliance Dashboard and evidence bundles](COMPLIANCE_DASHBOARD.md)
- [Remote proxy architecture](REMOTE_PROXY_ARCHITECTURE.md)
- [Remote proxy diagrams](REMOTE_PROXY_DIAGRAMS.md)
- [Proxy shared cache (object-storage tier)](PROXY_SHARED_CACHE.md)
- [Embedded repository](EMBEDDED_REPOSITORY.md)
- [PyPI workflow integration](PYPI_WORKFLOW_INTEGRATION.md)
- [What a scan finds in an archive](SCANNING_ARCHIVES.md)
- [Scan workers: scanners in a separate, sandboxed container](SCAN_WORKERS.md)
- [SecureStor's own vulnerability database (trial)](VULNERABILITY_DATABASE.md)
- [Malicious and brand-new packages](MALICIOUS_PACKAGES.md)
- [Design: updatable and extensible scanners (proposal)](design/SCANNER_PLATFORM_ARCHITECTURE.md)

## Cyber Resilience Act

- [CI/CD security gate, CLI and provenance](CI_CD_INTEGRATION.md)
- [Command line tools: download and install](TOOLS.md)
- [Testing build promotion with the CLI and CI systems](PROMOTION_TESTING_GUIDE.md)
- [Testing AI model and dataset repositories](AI_MODEL_TESTING.md)
- [Products, VEX, CSAF and the technical file](CRA_PRODUCTS_AND_TECHNICAL_FILE.md)
- [Post-release monitoring](POST_RELEASE_MONITORING.md)

## Operations

- [Initial administrator setup](ADMIN_USER_SETUP.md)
- [API key usage](API_KEY_USAGE_GUIDE.md)
- [Kubernetes local setup](kubernetes-local-setup.md)
- [Testing data and fixtures](testing/TEST_DATA.md)
- [Privacy test workflow](testing/PRIVACY_TESTS.md)
