# SecureStore Data Privacy & Policy Enforcement Test Suite

## Overview

This comprehensive test suite validates the end-to-end functionality of SecureStore's Data Privacy & Policy Enforcement system, ensuring compliance with regulations like GDPR, data retention policies, and organizational privacy requirements.

## Features Tested

### 🏛️ **Compliance Policy Management**
- ✅ GDPR policy creation and enforcement
- ✅ Data retention policy configuration
- ✅ Data locality requirements
- ✅ Policy lifecycle management (create, read, update, delete)
- ✅ Multi-region policy support

### ⚖️ **Legal Hold Management**
- ✅ Legal hold creation and activation
- ✅ Legal hold release and expiration
- ✅ Legal hold conflict resolution with retention policies
- ✅ Case number tracking and audit trail

### 🌍 **Data Locality & Sovereignty**
- ✅ Regional data storage requirements
- ✅ Cross-border data transfer restrictions
- ✅ Data locality compliance verification
- ✅ Multi-region deployment support

### 🗑️ **Data Erasure (Right to be Forgotten)**
- ✅ GDPR Article 17 compliance
- ✅ Automated erasure request processing
- ✅ Legal hold conflict detection
- ✅ Secure deletion verification

### 📅 **Automated Retention Enforcement**
- ✅ Time-based retention policy enforcement
- ✅ Artifact type-based retention rules
- ✅ Grace period and notification handling
- ✅ Scheduler integration

### 📊 **Compliance Audit & Reporting**
- ✅ Complete audit trail maintenance
- ✅ Compliance report generation
- ✅ Policy violation detection and alerting
- ✅ Export capabilities for regulatory requirements

### 🔄 **Scheduler Integration**
- ✅ Automated compliance job execution
- ✅ Retention policy enforcement scheduling
- ✅ Audit cleanup automation
- ✅ Manual job triggering

### 🔒 **Security Integration**
- ✅ Vulnerability scanning with compliance checks
- ✅ Security policy enforcement
- ✅ Risk assessment integration
- ✅ Compliance score calculation

### 📤 **Data Portability**
- ✅ GDPR Article 20 compliance
- ✅ Structured data export
- ✅ Multiple export formats
- ✅ Metadata and audit trail inclusion

## Prerequisites

### System Requirements
- SecureStore server running on `localhost:8080`
- PostgreSQL database with compliance tables
- Redis for caching and job queuing
- Docker (for container artifact testing)

### Required Tools
```bash
# Install required command-line tools
curl --version    # HTTP client for API testing
jq --version      # JSON processor for response parsing
```

### Server Configuration
Ensure the following features are enabled in your SecureStore configuration:
```yaml
compliance:
  enabled: true
  policies:
    gdpr: true
    data_retention: true
    data_locality: true
  scheduler:
    enabled: true
    retention_interval: "24h"
    audit_cleanup_interval: "7d"
```

## Quick Start

### 1. Start SecureStore Server
```bash
cd /path/to/securestor
go run cmd/api/main.go
```

### 2. Run Complete Test Suite
```bash
./scripts/test_data_privacy_policy_enforcement.sh
```

### 3. Run Specific Test Categories
```bash
# Test only policy management
./scripts/test_data_privacy_policy_enforcement.sh --section policy_management

# Test only GDPR features  
./scripts/test_data_privacy_policy_enforcement.sh --section gdpr

# Test only retention policies
./scripts/test_data_privacy_policy_enforcement.sh --section retention
```

## Test Structure

### Test Categories

| Test # | Category | Description | Duration |
|--------|----------|-------------|----------|
| 1 | Policy Management | CRUD operations for compliance policies | ~30s |
| 2 | Legal Hold | Legal hold lifecycle and enforcement | ~20s |
| 3 | Data Locality | Regional compliance and data sovereignty | ~15s |
| 4 | Data Erasure | GDPR right to erasure implementation | ~25s |
| 5 | Retention Enforcement | Automated retention policy execution | ~40s |
| 6 | Audit Trail | Compliance logging and reporting | ~20s |
| 7 | Policy Violations | Violation detection and alerting | ~15s |
| 8 | Scheduler Integration | Automated compliance job execution | ~30s |
| 9 | Security Integration | Security-compliance integration | ~35s |
| 10 | Data Portability | GDPR data export capabilities | ~20s |

### Test Data Flow

```mermaid
graph TD
    A[Setup Test Environment] --> B[Create Test Repository]
    B --> C[Upload Test Artifact]
    C --> D[Create Compliance Policies]
    D --> E[Test Policy Enforcement]
    E --> F[Create Legal Hold]
    F --> G[Test Conflict Resolution]
    G --> H[Release Legal Hold]
    H --> I[Test Data Erasure]
    I --> J[Verify Audit Trail]
    J --> K[Cleanup Test Data]
```

## Expected Test Results

### Success Criteria
- ✅ All API endpoints respond with 2xx status codes
- ✅ Policy creation returns valid policy IDs
- ✅ Legal holds prevent unauthorized data deletion
- ✅ Retention policies correctly identify expired artifacts
- ✅ Data erasure requests are processed according to legal holds
- ✅ Audit logs capture all compliance activities
- ✅ Scheduler jobs execute without errors
- ✅ Security scans integrate with compliance checks

### Performance Benchmarks
| Operation | Expected Max Time |
|-----------|------------------|
| Policy Creation | < 1 second |
| Legal Hold Creation | < 500ms |
| Retention Enforcement | < 30 seconds |
| Compliance Check | < 5 seconds |
| Audit Log Query | < 2 seconds |

## Test Output Format

### Console Output
```
==========================================
   SecureStore Privacy & Policy Test
==========================================

📋 Test 1: Compliance Policy Management
-------------------------------------------
[TEST] Create GDPR Policy
[PASS] Create GDPR Policy
[TEST] Create Data Retention Policy  
[PASS] Create Data Retention Policy
[INFO] Testing policy enforcement...

📋 Test Results Summary
-------------------------------------------
Total Tests Run: 45
Tests Passed: 45
Tests Failed: 0

🎉 All tests passed! Data Privacy & Policy Enforcement is working correctly.
```

### Generated Test Data
The script creates the following test entities:
- Test repository: `privacy-test-repo`
- Test artifact: `test-privacy-artifact:1.0.0`
- GDPR policy with EU region scope
- 30-day retention policy for testing
- Legal hold case: `TEST-CASE-2025-001`
- Data erasure request
- Compliance audit logs

## Troubleshooting

### Common Issues

#### ❌ Server Not Running
```
[FAIL] SecureStore server is not running at http://localhost:8080/api/v1
```
**Solution:** Start the SecureStore server: `go run cmd/api/main.go`

#### ❌ Database Connection Error
```
[FAIL] Failed to create compliance policy: database connection error
```
**Solution:** Ensure PostgreSQL is running and migrations are applied

#### ❌ Missing Dependencies
```
[FAIL] jq is required but not installed
```
**Solution:** Install required tools: `brew install jq` (macOS) or `apt-get install jq` (Ubuntu)

#### ❌ Permission Denied
```
[FAIL] Failed to create legal hold: permission denied
```
**Solution:** Ensure the test user has appropriate permissions or run as admin

### Debug Mode

Run with verbose output for debugging:
```bash
DEBUG=true ./scripts/test_data_privacy_policy_enforcement.sh
```

### Manual Verification

After running tests, you can manually verify results:

1. **Check created policies:**
   ```bash
   curl -s http://localhost:8080/api/v1/compliance/policies | jq '.'
   ```

2. **Verify audit logs:**
   ```bash  
   curl -s "http://localhost:8080/api/v1/compliance/audit-logs?limit=20" | jq '.'
   ```

3. **Check compliance status:**
   ```bash
   curl -s http://localhost:8080/api/v1/compliance/stats | jq '.'
   ```

## Configuration

### Environment Variables
You can customize test behavior with environment variables:

```bash
export API_URL="https://your-securestor.com/api/v1"
export USER_ID="your-test-user"
export TEST_REPOSITORY_NAME="custom-test-repo"
export ARTIFACT_VERSION="2.0.0"

./scripts/test_data_privacy_policy_enforcement.sh
```

### Custom Test Configuration
Modify `scripts/test_privacy_config.env` for:
- Custom policy configurations
- Different test data sets
- Performance expectations
- Validation rules

## Integration with CI/CD

### GitHub Actions Example
```yaml
name: Privacy & Policy Enforcement Tests

on: [push, pull_request]

jobs:
  privacy-tests:
    runs-on: ubuntu-latest
    services:
      postgres:
        image: postgres:13
        env:
          POSTGRES_PASSWORD: postgres
        options: >-
          --health-cmd pg_isready
          --health-interval 10s
          --health-timeout 5s
          --health-retries 5
    
    steps:
    - uses: actions/checkout@v2
    
    - name: Setup Go
      uses: actions/setup-go@v2
      with:
        go-version: 1.21
    
    - name: Start SecureStore
      run: |
        go run cmd/api/main.go &
        sleep 10
    
    - name: Run Privacy & Policy Tests
      run: ./scripts/test_data_privacy_policy_enforcement.sh
```

## Contributing

### Adding New Tests
1. Create test function following naming convention: `test_new_feature()`
2. Use `run_test` helper function for consistent output
3. Add cleanup logic in `cleanup_test_data()`
4. Update this README with new test description

### Test Function Template
```bash
test_new_feature() {
    print_section "Test X: New Feature Description"
    
    run_test "Test Case Name" \
        'curl -s "$API_URL/endpoint" | jq -r ".field"' \
        'expected_pattern'
}
```

## License

This test suite is part of the SecureStore project and follows the same license terms.

## Support

For issues related to privacy and policy enforcement testing:
1. Check the troubleshooting section above
2. Review server logs for detailed error messages
3. Verify database migrations are current
4. Ensure all required services are running

---

**Security Note:** This test suite creates real compliance policies and audit trails. In production environments, ensure test data is properly isolated and cleaned up.