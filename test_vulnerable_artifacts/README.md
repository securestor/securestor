# Vulnerable Test Artifacts for SecureStor Threat Intelligence Validation

> These files name old, vulnerable packages on purpose, to test scanners. SecureStor does not use them.
> Files that GitHub would read as this project's own dependencies end in `.sample`, because it reported
> hundreds of vulnerabilities for them. Upload them under their real name, as the examples below do.

This directory contains **intentionally vulnerable** artifacts for testing SecureStor's threat intelligence integration with:
- **NIST NVD** (National Vulnerability Database)
- **CISA KEV** (Known Exploited Vulnerabilities Catalog)
- **MITRE ATT&CK** Framework

## ⚠️ WARNING: DO NOT USE IN PRODUCTION

These packages contain known security vulnerabilities and are intended **ONLY** for testing and validation purposes.

## Test Artifacts

### 1. Maven/Java - `pom.xml.sample`
**Critical Vulnerabilities:**
- ✅ **CVE-2022-22965** (Spring4Shell) - Spring Core 5.3.17
  - CWE-94: Code Injection
  - MITRE: T1190 (Exploit Public-Facing), T1059 (Command Execution)
  - Kill Chain: initial-access → execution

- ✅ **CVE-2021-44228** (Log4Shell) - Log4j 2.14.1
  - CWE-502: Deserialization of Untrusted Data
  - MITRE: T1203 (Exploitation), T1059 (Command Execution)
  - Kill Chain: execution → persistence

- ✅ **CVE-2020-36518** - Jackson Databind 2.9.8
  - CWE-502: Deserialization
  - MITRE: T1203 (Exploitation for Client Execution)

- ✅ **CVE-2017-5638** - Apache Struts 2.3.32
  - CWE-20: Improper Input Validation
  - MITRE: T1190 (Exploit Public-Facing Application)

- ✅ **CVE-2022-23221** - H2 Database 1.4.199
  - CWE-94: Code Injection
  - MITRE: T1190, T1059

**Total Maven Dependencies:** 10 vulnerable packages

### 2. Python - `requirements.txt.sample`
**Critical Vulnerabilities:**
- ✅ **CVE-2022-34265** - Django 2.2.0 (SQL Injection)
  - CWE-89: SQL Injection
  - MITRE: T1190, T1213 (Data from Repositories)
  - Kill Chain: initial-access → collection

- ✅ **CVE-2020-14343** - PyYAML 5.3.1 (Arbitrary Code Execution)
  - CWE-502: Deserialization
  - MITRE: T1203 (Exploitation for Client Execution)
  - Kill Chain: execution → persistence

- ✅ **CVE-2022-22817** - Pillow 8.0.0 (RCE)
  - CWE-94: Code Injection
  - MITRE: T1059, T1203
  - Kill Chain: execution

- ✅ **CVE-2020-28493** - Jinja2 2.11.2 (Template Injection RCE)
  - CWE-94: Code Injection
  - MITRE: T1059, T1190
  - Kill Chain: initial-access → execution

- ✅ **CVE-2019-18874** - psutil 5.6.6 (Privilege Escalation)
  - CWE-269: Improper Privilege Management
  - MITRE: T1068 (Exploitation for Privilege Escalation)
  - Kill Chain: privilege-escalation

**Total Python Packages:** 20 vulnerable dependencies

### 3. Node.js/NPM - `package.json.sample`
**Critical Vulnerabilities:**
- ✅ **CVE-2021-23337** - Lodash 4.17.19 (Command Injection)
  - CWE-78: OS Command Injection
  - MITRE: T1059 (Command Execution)
  - Kill Chain: execution

- ✅ **CVE-2021-44906** - minimist 1.2.5 (Prototype Pollution)
  - CWE-1321: Prototype Pollution
  - MITRE: T1203 (Exploitation)
  - Kill Chain: execution

- ✅ **CVE-2023-28154** - webpack 4.46.0 (Code Injection via loader-utils)
  - CWE-94: Code Injection
  - MITRE: T1059, T1203
  - Kill Chain: execution

- ✅ **CVE-2020-11023** - jQuery 3.4.1 (XSS)
  - CWE-79: Cross-Site Scripting
  - MITRE: T1189 (Drive-by Compromise)
  - Kill Chain: initial-access

- ✅ **CVE-2021-37701** - tar 4.4.10 (Arbitrary File Creation)
  - CWE-22: Path Traversal
  - MITRE: T1083 (File and Directory Discovery)
  - Kill Chain: discovery

**Total NPM Packages:** 18 vulnerable dependencies

## Expected Test Results

### MITRE ATT&CK Technique Distribution
```
T1190 (Exploit Public-Facing Application):
  - Spring4Shell, Struts, H2, Django, Jinja2

T1059 (Command and Scripting Interpreter):
  - Log4Shell, Spring4Shell, Pillow, Jinja2, Lodash, webpack, H2

T1203 (Exploitation for Client Execution):
  - Log4Shell, Jackson, PyYAML, Pillow, minimist, webpack

T1189 (Drive-by Compromise):
  - jQuery XSS

T1213 (Data from Repositories):
  - Django SQL Injection

T1068 (Exploitation for Privilege Escalation):
  - psutil

T1083 (File and Directory Discovery):
  - tar

T1040 (Network Sniffing):
  - requests
```

### Kill Chain Phase Distribution
```
initial-access:
  - Spring4Shell, Struts, Django, Jinja2, jQuery, H2

execution:
  - Log4Shell, Pillow, PyYAML, Lodash, minimist, webpack

persistence:
  - Log4Shell, PyYAML

collection:
  - Django SQL Injection

privilege-escalation:
  - psutil

discovery:
  - tar
```

### CWE Category Distribution
```
CWE-94 (Code Injection): 6 vulnerabilities
CWE-502 (Deserialization): 4 vulnerabilities
CWE-78 (OS Command Injection): 2 vulnerabilities
CWE-89 (SQL Injection): 2 vulnerabilities
CWE-1321 (Prototype Pollution): 4 vulnerabilities
CWE-79 (XSS): 1 vulnerability
CWE-22 (Path Traversal): 1 vulnerability
CWE-400 (DoS/ReDoS): 8 vulnerabilities
```

## Testing Instructions

### 1. Upload Artifacts to SecureStor
```bash
# Upload Maven pom.xml
curl -X POST "$API_URL/api/v1/artifacts/upload" \
  -H "Authorization: Bearer $TOKEN" \
  -F "file=@pom.xml.sample;filename=pom.xml" \
  -F "type=maven"

# Upload Python requirements.txt
curl -X POST "$API_URL/api/v1/artifacts/upload" \
  -H "Authorization: Bearer $TOKEN" \
  -F "file=@requirements.txt.sample;filename=requirements.txt" \
  -F "type=pypi"

# Upload NPM package.json
curl -X POST "$API_URL/api/v1/artifacts/upload" \
  -H "Authorization: Bearer $TOKEN" \
  -F "file=@package.json.sample;filename=package.json" \
  -F "type=npm"
```

### 2. Trigger Threat Intelligence Sync
```bash
# Sync NIST NVD data
curl -X POST "$API_URL/api/v1/threat-intel/sync/nvd" \
  -H "Authorization: Bearer $TOKEN"

# Sync CISA KEV data
curl -X POST "$API_URL/api/v1/threat-intel/sync/cisa" \
  -H "Authorization: Bearer $TOKEN"

# Sync MITRE ATT&CK data
curl -X POST "$API_URL/api/v1/threat-intel/sync/mitre" \
  -H "Authorization: Bearer $TOKEN"
```

### 3. Run Validation Script
```bash
cd securestor
./scripts/test-threat-intelligence.sh
```

### 4. Verify Database Correlations
```sql
-- Check CVE correlations
SELECT cve_id, artifact_name, risk_level 
FROM threat_intelligence_correlations 
ORDER BY risk_level DESC 
LIMIT 20;

-- Check MITRE ATT&CK mappings
SELECT 
  cve_id,
  kill_chain_phase,
  attack_techniques::jsonb
FROM threat_intelligence_correlations 
WHERE attack_techniques IS NOT NULL 
LIMIT 10;

-- View attack surface by phase
SELECT * FROM attack_surface_by_phase;

-- View technique coverage
SELECT * FROM technique_coverage 
ORDER BY active_correlations DESC 
LIMIT 15;

-- Check CWE → ATT&CK mappings
SELECT cwe_id, technique_id, technique_name, confidence 
FROM cwe_to_attack_mapping 
WHERE cwe_id IN ('CWE-78', 'CWE-89', 'CWE-94', 'CWE-502') 
ORDER BY confidence DESC;
```

### 5. Verify UI Dashboards
```
Frontend Components:
1. /vulnerability-intelligence - View CVE details, MITRE mappings, kill chain phases
2. /cra-compliance - View compliance dashboard with KEV exposure, risk trends
```

## Validation Checklist

### NVD Integration
- [ ] Spring4Shell (CVE-2022-22965) detected and correlated
- [ ] Log4Shell (CVE-2021-44228) detected and correlated
- [ ] CVSS scores populated (v3.1, v3.0, v2.0)
- [ ] CWE IDs extracted and stored

### CISA KEV Integration
- [ ] KEV vulnerabilities flagged with `is_kev = true`
- [ ] Exploit status set to `actively_exploited`
- [ ] Severity elevated for KEV vulnerabilities
- [ ] KEV statistics API returns correct counts

### MITRE ATT&CK Integration
- [ ] Techniques mapped via CWE → ATT&CK mappings
- [ ] Kill chain phases assigned (initial-access, execution, etc.)
- [ ] Attack path analysis groups by phase
- [ ] Technique coverage calculated correctly
- [ ] Attack tactics populated (TA0001, TA0002, etc.)

### CRA Compliance
- [ ] Art. 20.4 (Continuous Monitoring) - NVD sync every 6 hours
- [ ] Art. 23 (Post-Market Surveillance) - Risk drift detection
- [ ] Art. 21 (Incident Response) - KEV prioritization
- [ ] Art. 20.5 (Audit Trail) - MTTR tracking

## Sample Expected Results

### Attack Path Analysis Response
```json
{
  "total_vulnerabilities": 48,
  "unique_techniques": 12,
  "phases": [
    {
      "phase": "initial-access",
      "vulnerability_count": 15,
      "critical_count": 8,
      "techniques": ["T1190", "T1189"]
    },
    {
      "phase": "execution",
      "vulnerability_count": 20,
      "critical_count": 12,
      "techniques": ["T1059", "T1203"]
    },
    {
      "phase": "persistence",
      "vulnerability_count": 5,
      "critical_count": 3,
      "techniques": ["T1203"]
    }
  ]
}
```

### KEV Statistics Response
```json
{
  "total_kev_correlations": 8,
  "critical_count": 6,
  "high_count": 2,
  "exposed_artifacts": 3,
  "latest_kev_cve": "CVE-2022-22965",
  "kev_by_severity": {
    "CRITICAL": 6,
    "HIGH": 2
  }
}
```

## Files Included

1. **pom.xml.sample** - Maven project with 10 vulnerable Java dependencies
2. **VulnerableController.java** - Sample Spring controller demonstrating vulnerabilities
3. **requirements.txt.sample** - Python dependencies with 20 vulnerable packages
4. **package.json.sample** - NPM dependencies with 18 vulnerable packages
5. **index.js** - Node.js Express app demonstrating vulnerabilities
6. **README.md** - This file

## License

These test artifacts are provided for testing purposes only under the MIT License.

## Contact

For questions about threat intelligence integration, refer to:
- `/docs/REMOTE_PROXY_ARCHITECTURE.md`
- `/MITRE_ATTACK_INTEGRATION.md`
- `/NIST_NVD_INTEGRATION_GUIDE.md`
- `/CVE_INTELLIGENCE_SUMMARY.md`
