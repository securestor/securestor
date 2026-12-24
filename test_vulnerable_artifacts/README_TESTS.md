# Enterprise-Grade Vulnerability Testing - Quick Start

## 📋 Overview

This directory contains comprehensive vulnerable test artifacts designed to validate SecureStor's enterprise-grade vulnerability scanning across multiple package ecosystems.

## 🎯 Test Artifacts Created

### Maven (Java) - 2 artifacts
1. **critical-vulnerabilities-maven-1.0.pom** - 10 CRITICAL CVEs
   - CVE-2021-44228 (Log4Shell) - CVSS 10.0
   - CVE-2022-22965 (Spring4Shell) - CVSS 9.8  
   - CVE-2022-42889 (Text4Shell) - CVSS 9.8
   - And 7 more critical/high severity vulnerabilities

2. **high-severity-maven-2.0.pom** - 8 HIGH severity CVEs
   - Jackson deserialization vulnerabilities
   - Commons Collections RCE
   - SnakeYAML unsafe deserialization
   - And more

### NPM (JavaScript/Node.js) - 1 artifact
3. **critical-npm-package.json** - 14+ vulnerable packages
   - lodash (CVE-2021-23337) - Prototype pollution
   - minimist (CVE-2021-44906) - Prototype pollution CVSS 9.8
   - protobufjs (CVE-2022-25878) - Prototype pollution CVSS 9.8
   - And 11+ more vulnerabilities

### Python (PyPI) - 1 artifact
4. **critical-python-requirements.txt.sample** - 20 vulnerable packages
   - CVE-2022-40897 (setuptools) - CVSS 9.8
   - CVE-2023-5752 (pip) - CVSS 8.8
   - CVE-2021-25292 (Pillow) - CVSS 9.8
   - CVE-2022-34749 (PyYAML) - CVSS 9.8
   - And 16+ more critical/high vulnerabilities

### Go - 1 artifact
5. **vulnerable-go.mod** - 13 vulnerable Go modules
   - CVE-2022-27664 (golang.org/x/net) - HTTP/2 DoS
   - CVE-2020-15114 (etcd) - Auth bypass CVSS 9.8
   - CVE-2021-3121 (protobuf) - CVSS 8.6
   - And 10+ more vulnerabilities

### Ruby - 1 artifact
6. **vulnerable-ruby-Gemfile** - 20+ vulnerable gems
   - CVE-2022-32224 (Rails) - Path traversal CVSS 9.8
   - CVE-2022-30123 (Rack) - RCE CVSS 10.0
   - CVE-2021-22942 (ActiveRecord) - SQL injection CVSS 9.8
   - And 17+ more critical vulnerabilities

### Secrets - 1 artifact
7. **leaked-secrets-sample.env** - 30+ hardcoded secrets
   - AWS access keys & secret keys
   - GitHub personal access tokens
   - Slack bot tokens & webhooks
   - Stripe API keys
   - Database credentials
   - JWT secrets
   - And 24+ more secret types

### Docker - 2 artifacts
8. **vulnerable-dockerfile** - Multiple security issues
   - Outdated Ubuntu 18.04 base image
   - Hardcoded credentials in ENV
   - Vulnerable packages (OpenSSL, curl, Python, npm)
   - Running as root
   - Wide open file permissions

9. **docker-compose-vulnerable-test.yml** - 6 vulnerable containers
   - Ubuntu 18.04, Alpine 3.12, Nginx 1.19, Redis 5.0, Postgres 11.7, Node 12.16

## 🔍 Expected Scan Results

| Artifact | CVE Count | Critical | High | Scanners |
|----------|-----------|----------|------|----------|
| critical-vulnerabilities-maven-1.0.pom | 10+ | 6+ | 4+ | Syft, Grype, OSV |
| high-severity-maven-2.0.pom | 8+ | 3+ | 5+ | Syft, Grype, OSV |
| critical-npm-package.json | 14+ | 3+ | 11+ | npm-audit, OSV |
| critical-python-requirements.txt.sample | 20+ | 8+ | 12+ | DepScan, pip-audit |
| vulnerable-go.mod | 13+ | 2+ | 11+ | OSV, Nancy |
| vulnerable-ruby-Gemfile | 20+ | 8+ | 12+ | bundler-audit, OSV |
| leaked-secrets-sample.env | 30+ | N/A | N/A | TruffleHog |
| vulnerable-dockerfile | 50+ | 10+ | 20+ | Trivy, Grype |

## 🚀 Quick Test

### Option 1: Standalone Scanner Test (Fast)
```bash
# Test TruffleHog secret detection
trufflehog filesystem --json --no-update test_vulnerable_artifacts/leaked-secrets-sample.env

# Test OSV-Scanner on npm
osv-scanner --format=json test_vulnerable_artifacts/critical-npm-package.json

# Test Syft/Grype on Maven
syft test_vulnerable_artifacts/critical-vulnerabilities-maven-1.0.pom -o json | grype --quiet -o json

# Run comprehensive validation
python3 scripts/validate_vulnerability_detection.py
```

### Option 2: Full SecureStor Integration Test
```bash
# Set environment variables
export API_URL="http://localhost:8080"
export TOKEN="your-api-token-here"

# Run full integration test
./scripts/test_vulnerability_scanning.sh
```

### Option 3: Manual Upload via UI
1. Login to SecureStor UI (http://localhost:3000)
2. Navigate to Artifacts → Upload
3. Upload any test artifact from `test_vulnerable_artifacts/`
4. Trigger full scan
5. View results - should show vulnerabilities matching expectations above

## ✅ Success Criteria

Enterprise-grade scanning should demonstrate:

1. **Accuracy**: Detect all known CVEs with zero false negatives
2. **Speed**: Complete scans within 5 seconds per artifact
3. **Metadata**: Provide CVE IDs, CVSS scores, fix versions
4. **Graceful Degradation**: Handle binary artifacts without crashing
5. **Secret Detection**: Identify all 30+ secret patterns
6. **Multi-Ecosystem**: Work across Maven, NPM, Python, Go, Ruby, Docker

## 📊 Expected Performance

| Scanner | Artifact Type | Expected Time | Expected Detection |
|---------|---------------|---------------|-------------------|
| TruffleHog | Secrets | < 2s | 30+ secrets |
| OSV-Scanner | NPM | < 1s | 14+ CVEs |
| Syft/Grype | Maven | < 3s | 10+ CVEs |
| DepScan | Python | < 2s | 20+ CVEs |

## 🔧 Troubleshooting

### Issue: "No vulnerabilities detected"
**Solution**: Ensure you're using the correct test artifacts with `-maven-1.0.pom` or `-python-requirements.txt` suffixes, not the old test files.

### Issue: "Scanner timeout"
**Solution**: Increase timeout in scanner configuration to 60 seconds for first-time scans (database population).

### Issue: "Binary artifact skipped"
**Expected behavior**: OSV-Scanner and DepScan should gracefully skip binary files with `skipped: true` metadata.

## 📝 Test Coverage

Total test artifacts: **9**
Total CVEs represented: **100+**
Total secrets: **30+**
Package ecosystems: **6** (Maven, NPM, Python, Go, Ruby, Docker)
Scanner types: **4** (Vulnerability, Secret, SBOM, Container)

## 🎓 Educational Value

These artifacts demonstrate real-world vulnerabilities from:
- Log4j incident (Log4Shell CVE-2021-44228)
- Spring Framework RCE (Spring4Shell CVE-2022-22965)  
- NPM supply chain attacks (prototype pollution)
- Python deserialization issues
- Container image vulnerabilities
- Credential leakage patterns

## 📄 License

Test artifacts are for security research and validation only.
Do NOT deploy these vulnerable packages in production.
