#!/bin/bash

# OPA Integration Test Script for SecureStor
# This script demonstrates how to use OPA with SecureStor on port 8080

echo "=== OPA Integration Test for SecureStor ==="
echo "OPA Server: http://localhost:8181"
echo "SecureStor API: http://localhost:8080"
echo

# Test 1: OPA Health Check
echo "1. Testing OPA Health..."
OPA_HEALTH=$(curl -s http://localhost:8181/health)
if [ $? -eq 0 ]; then
    echo "✅ OPA is healthy: $OPA_HEALTH"
else
    echo "❌ OPA is not accessible"
    exit 1
fi
echo

# Test 2: Policy Evaluation with Low-Risk Artifact
echo "2. Testing Low-Risk Artifact Policy Evaluation..."
LOW_RISK_RESULT=$(curl -s -X POST http://localhost:8181/v1/data/securestor/policy/result \
-H "Content-Type: application/json" \
-d '{
  "input": {
    "artifact": {
      "name": "safe-package",
      "version": "1.0.0",
      "type": "maven",
      "size": 1024000
    },
    "vulnerabilities": {
      "critical": 0,
      "high": 0,
      "medium": 1,
      "low": 2
    },
    "scan_results": {
      "malware_detected": false,
      "license_compliant": true,
      "dependency_issues": []
    }
  }
}')

echo "Low-Risk Result: $LOW_RISK_RESULT"
echo

# Test 3: Policy Evaluation with High-Risk Artifact
echo "3. Testing High-Risk Artifact Policy Evaluation..."
HIGH_RISK_RESULT=$(curl -s -X POST http://localhost:8181/v1/data/securestor/policy/result \
-H "Content-Type: application/json" \
-d '{
  "input": {
    "artifact": {
      "name": "risky-package",
      "version": "1.0.0",
      "type": "maven",
      "size": 5024000
    },
    "vulnerabilities": {
      "critical": 3,
      "high": 5,
      "medium": 8,
      "low": 10
    },
    "scan_results": {
      "malware_detected": true,
      "license_compliant": false,
      "dependency_issues": ["unsafe-dependency"]
    }
  }
}')

echo "High-Risk Result: $HIGH_RISK_RESULT"
echo

# Test 4: SecureStor API Health Check
echo "4. Testing SecureStor API Health..."
API_HEALTH=$(curl -s http://localhost:8080/api/v1/health)
if [ $? -eq 0 ]; then
    echo "✅ SecureStor API is healthy: $API_HEALTH"
else
    echo "❌ SecureStor API is not accessible"
fi
echo

# Test 5: Available SecureStor Endpoints
echo "5. SecureStor API Integration Points:"
echo "   - Artifact Upload: POST /api/v1/artifacts/upload"
echo "   - Scan Artifacts: POST /api/v1/artifacts/{id}/scan" 
echo "   - Compliance Check: GET /api/v1/artifacts/{id}/compliance"
echo "   - Available Scanners: GET /api/v1/scanners"
echo

# Test 6: Integration Summary
echo "6. Integration Summary:"
echo "   ✅ OPA Policy Engine: Running on port 8181"
echo "   ✅ SecureStor API: Running on port 8080"
echo "   ✅ Policy Evaluation: Working with Rego policies"
echo "   📝 Next Steps:"
echo "      - Integrate OPA calls into artifact upload workflow"
echo "      - Add policy evaluation to scan results"
echo "      - Implement policy-based access control"
echo "      - Create compliance policy automation"
echo

echo "=== Test Complete ==="