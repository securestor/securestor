#!/bin/bash

# Tenant Isolation Audit Script
# Checks if handlers are properly filtering by tenant_id

echo "========================================="
echo "   Multi-Tenant Isolation Audit"
echo "========================================="
echo ""

echo "Checking handlers for tenant context usage..."
echo ""

# Check artifact handlers
echo "=== Artifact Handlers ==="
grep -n "handleListArtifacts\|handleGetArtifact\|handleDeleteArtifact" internal/api/artifact_handler.go | head -5
grep -n "tenant.GetTenantID" internal/api/artifact_handler.go | head -5 || echo "❌ NO tenant context in artifact_handler.go"
echo ""

# Check compliance handlers  
echo "=== Compliance Handlers ==="
grep -n "handleListCompliance\|handleGetCompliance" internal/api/compliance_handler.go 2>/dev/null | head -5 || echo "File not found"
grep -n "tenant.GetTenantID" internal/api/compliance_handler.go 2>/dev/null | head -5 || echo "❌ NO tenant context in compliance_handler.go"
echo ""

# Check API key handlers
echo "=== API Key Handlers ==="
grep -n "ListAPIKeys\|CreateAPIKey" internal/handlers/api_key_handler.go 2>/dev/null | head -5 || echo "File not found"
grep -n "tenant.GetTenantID\|tenantID" internal/handlers/api_key_handler.go 2>/dev/null | head -5 || echo "❌ NO tenant context"
echo ""

# Check scan handlers
echo "=== Security Scan Handlers ==="
grep -n "handleListScans\|handleScanArtifact" internal/api/*.go 2>/dev/null | grep -i scan | head -5
grep -n "tenant.GetTenantID" internal/api/scan_handler.go 2>/dev/null | head -5 || echo "❌ NO tenant context in scan handlers"
echo ""

# Check repository service (should have tenant methods)
echo "=== Repository Service Methods ==="
grep "func.*Tenant" internal/service/repository_service.go | head -10
echo ""

echo "========================================="
echo "   Audit Complete"
echo "========================================="
