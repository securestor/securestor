# Enterprise-Grade Vulnerability Testing Guide

## Overview
This directory contains comprehensive vulnerable test artifacts designed to validate SecureStor's scanning capabilities across multiple ecosystems and vulnerability types.

## Test Artifacts

### 1. Maven (Java)
- **critical-vulnerabilities-maven-1.0.pom** - Critical CVEs (Log4Shell, Spring4Shell, etc.)
- **high-severity-maven-2.0.pom** - High severity deserialization & RCE vulnerabilities
- **supply-chain-attack-maven-1.0.pom** - Dependency confusion & typosquatting simulation

### 2. NPM (JavaScript/Node.js)
- **critical-npm-package.json** - Critical CVEs in popular packages
- **prototype-pollution-npm.json** - Prototype pollution vulnerabilities
- **malicious-scripts-npm.json** - Packages with malicious install scripts

### 3. PyPI (Python)
- **critical-python-requirements.txt.sample** - Critical Python vulnerabilities
- **insecure-deserialization-python.txt** - Pickle/YAML deserialization issues
- **backdoor-python-setup.py** - Supply chain attack simulation

### 4. Docker
- **vulnerable-dockerfile** - Images with known CVEs and misconfigurations
- **exposed-secrets-dockerfile** - Hardcoded credentials and API keys

### 5. Secrets & Credentials
- **leaked-secrets-sample.env** - AWS keys, GitHub tokens, API keys
- **embedded-credentials.yaml** - Configuration files with sensitive data

## Expected Scan Results

Each artifact should trigger specific vulnerability detections:

| Artifact | Expected CVEs | Severity | Scanner |
|----------|---------------|----------|---------|
| critical-vulnerabilities-maven-1.0.pom | CVE-2021-44228, CVE-2022-22965 | CRITICAL | Syft/Grype, OSV |
| critical-npm-package.json | CVE-2021-23337, CVE-2022-24434 | CRITICAL | npm-audit, OSV |
| critical-python-requirements.txt.sample | CVE-2022-40897, CVE-2023-5752 | CRITICAL | DepScan, Bandit |
| leaked-secrets-sample.env | AWS, GitHub, Slack tokens | HIGH | TruffleHog |
| vulnerable-dockerfile | Base image CVEs | HIGH | Trivy, Grype |

## Testing Workflow

1. **Upload artifacts** via API or UI
2. **Trigger full scan** with all scan types enabled
3. **Verify detection** - each artifact should be flagged
4. **Check metadata** - CVE IDs, CVSS scores, fix versions
5. **Validate policies** - OPA should block/quarantine based on risk

## Success Criteria

✅ All critical CVEs detected within 5 seconds
✅ Accurate CVSS scoring and severity classification
✅ Fix versions identified for patchable vulnerabilities
✅ Secrets detected with correct detector type
✅ Zero false negatives on known vulnerabilities
✅ Policy engine blocks artifacts with CRITICAL severity

## False Positive Validation

Test artifacts should NOT trigger on:
- Test code markers
- Example/dummy credentials
- Documentation references to CVEs
- Vendored/forked code with patches

## Regeneration

To update test artifacts with latest CVEs:
```bash
./scripts/generate_vulnerable_tests.sh
```
