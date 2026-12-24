#!/bin/bash

# Multi-Tenant Isolation: Comprehensive Module Audit
# This script checks which handlers are extracting tenant context properly

echo "========================================="
echo "  TENANT ISOLATION AUDIT - DETAILED"
echo "========================================="
echo ""

echo "📊 Checking all handler files for tenant.GetTenantID() usage..."
echo ""

echo "=== ARTIFACTS (internal/api/artifact_handler.go) ==="
if grep -q "tenant.GetTenantID" internal/api/artifact_handler.go; then
    echo "✅ GOOD - Uses tenant.GetTenantID()"
    grep -n "tenant.GetTenantID" internal/api/artifact_handler.go | head -3
else
    echo "❌ BAD - Missing tenant.GetTenantID()"
fi
echo ""

echo "=== SECURITY SCANS (internal/api/scan_handler.go) ==="
if grep -q "tenant.GetTenantID" internal/api/scan_handler.go; then
    echo "✅ GOOD - Uses tenant.GetTenantID()"
    grep -n "tenant.GetTenantID" internal/api/scan_handler.go | head -3
else
    echo "❌ BAD - Missing tenant.GetTenantID()"
    echo "Handlers needing fixes:"
    grep -n "func (s \*Server) handle.*Scan" internal/api/scan_handler.go | head -5
fi
echo ""

echo "=== COMPLIANCE (internal/api/compliance_handler.go) ==="
if grep -q "tenant.GetTenantID" internal/api/compliance_handler.go; then
    echo "✅ GOOD - Uses tenant.GetTenantID()"
    grep -n "tenant.GetTenantID" internal/api/compliance_handler.go | head -3
else
    echo "❌ BAD - Missing tenant.GetTenantID()"
    echo "Handlers needing fixes:"
    grep -n "func (s \*Server) handle.*Compliance" internal/api/compliance_handler.go | head -5
fi
echo ""

echo "=== API KEYS (internal/handlers/api_key_management_handler.go) ==="
if grep -q "tenant.GetTenantID\|tenantID" internal/handlers/api_key_management_handler.go; then
    echo "✅ GOOD - Uses tenant context"
    grep -n "tenant.GetTenantID\|tenantID" internal/handlers/api_key_management_handler.go | head -5
else
    echo "❌ BAD - Missing tenant context"
    echo "Handlers needing fixes:"
    grep -n "func (h \*.*Handler).*API" internal/handlers/api_key_management_handler.go | head -5
fi
echo ""

echo "=== REPOSITORIES (internal/api/repository_handler.go) ==="
if grep -q "tenant.GetTenantID" internal/api/repository_handler.go; then
    echo "✅ GOOD - Uses tenant.GetTenantID() ✓ ALREADY FIXED"
    grep -n "tenant.GetTenantID" internal/api/repository_handler.go | head -3
else
    echo "❌ BAD - Missing tenant.GetTenantID()"
fi
echo ""

echo "=== CACHED ARTIFACTS (internal/api/cache_handler.go) ==="
if [ -f internal/api/cache_handler.go ]; then
    if grep -q "tenant.GetTenantID" internal/api/cache_handler.go; then
        echo "✅ GOOD - Uses tenant.GetTenantID()"
        grep -n "tenant.GetTenantID" internal/api/cache_handler.go | head -3
    else
        echo "❌ BAD - Missing tenant.GetTenantID()"
    fi
else
    echo "⚠️  File not found: internal/api/cache_handler.go"
fi
echo ""

echo "========================================="
echo "  MODULE STATUS SUMMARY"
echo "========================================="
echo ""

# Count modules
TOTAL_MODULES=6
FIXED_MODULES=0

if grep -q "tenant.GetTenantID" internal/api/artifact_handler.go; then
    ((FIXED_MODULES++))
    echo "✅ Artifacts"
else
    echo "❌ Artifacts"
fi

if grep -q "tenant.GetTenantID" internal/api/repository_handler.go; then
    ((FIXED_MODULES++))
    echo "✅ Repositories"
else
    echo "❌ Repositories"
fi

if grep -q "tenant.GetTenantID" internal/api/scan_handler.go; then
    ((FIXED_MODULES++))
    echo "✅ Security Scans"
else
    echo "❌ Security Scans"
fi

if grep -q "tenant.GetTenantID" internal/api/compliance_handler.go; then
    ((FIXED_MODULES++))
    echo "✅ Compliance"
else
    echo "❌ Compliance"
fi

if grep -q "tenant.GetTenantID\|tenantID" internal/handlers/api_key_management_handler.go; then
    ((FIXED_MODULES++))
    echo "✅ API Keys"
else
    echo "❌ API Keys"
fi

if [ -f internal/api/cache_handler.go ] && grep -q "tenant.GetTenantID" internal/api/cache_handler.go; then
    ((FIXED_MODULES++))
    echo "✅ Cached Artifacts"
else
    echo "⚠️  Cached Artifacts"
fi

echo ""
echo "Progress: $FIXED_MODULES/$TOTAL_MODULES modules with tenant isolation"
PERCENT=$((FIXED_MODULES * 100 / TOTAL_MODULES))
echo "Completion: $PERCENT%"
echo ""

if [ $FIXED_MODULES -eq $TOTAL_MODULES ]; then
    echo "🎉 ALL MODULES HAVE TENANT ISOLATION!"
else
    REMAINING=$((TOTAL_MODULES - FIXED_MODULES))
    echo "⚠️  $REMAINING modules still need fixes"
fi

echo ""
echo "========================================="
