#!/bin/bash

# Get JWT Token for SecureStore API
# Usage: ./get_token.sh [username] [password]

set -e

USERNAME="${1:-admin}"
PASSWORD="${2:-admin123}"

# Auto-detect API URL based on deployment mode
if docker-compose ps nginx-lb 2>/dev/null | grep -q "Up"; then
    API_BASE="${API_BASE:-http://localhost}"
    echo "ℹ Detected HA deployment (using port 80)"
else
    API_BASE="${API_BASE:-http://localhost:8080}"
    echo "ℹ Detected simple deployment (using port 8080)"
fi

AUTH_URL="${API_BASE}/api/auth"
API_URL="${API_BASE}/api/v1"

echo "Getting token for user: $USERNAME"
echo ""

RESPONSE=$(curl -s -X POST "${AUTH_URL}/login" \
  -H "Content-Type: application/json" \
  -d "{\"username\":\"$USERNAME\",\"password\":\"$PASSWORD\"}")

# Check if login succeeded
if echo "$RESPONSE" | grep -q "token"; then
    TOKEN=$(echo "$RESPONSE" | jq -r '.token' 2>/dev/null || echo "$RESPONSE" | grep -o '"token":"[^"]*"' | cut -d'"' -f4)
    
    if [ -z "$TOKEN" ] || [ "$TOKEN" = "null" ]; then
        echo "✗ Failed to extract token from response"
        echo "$RESPONSE"
        exit 1
    fi
    
    echo "✓ Login successful!"
    echo ""
    echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
    echo "Export this token to use in your terminal:"
    echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
    echo ""
    echo "export TOKEN=\"$TOKEN\""
    echo ""
    echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
    echo ""
    
    # Test the token
    echo "Testing token validity..."
    ME_RESPONSE=$(curl -s "${AUTH_URL}/me" \
      -H "Authorization: Bearer $TOKEN" 2>/dev/null)
    
    if echo "$ME_RESPONSE" | grep -q "username\|user_id"; then
        echo "✓ Token is valid!"
        echo ""
        if command -v jq &> /dev/null; then
            echo "User info:"
            echo "$ME_RESPONSE" | jq '.'
        else
            echo "$ME_RESPONSE"
        fi
    else
        echo "⚠ Token validation uncertain (this is okay if /auth/me endpoint doesn't exist)"
    fi
    
    echo ""
    echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
    echo "Quick test commands:"
    echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
    echo ""
    echo "# List legal holds"
    echo "curl -X GET \"${API_URL}/compliance/legal-holds\" \\"
    echo "  -H \"Authorization: Bearer \$TOKEN\" | jq '.'"
    echo ""
    echo "# Create a legal hold"
    echo "curl -X POST \"${API_URL}/compliance/legal-holds\" \\"
    echo "  -H \"Authorization: Bearer \$TOKEN\" \\"
    echo "  -H \"Content-Type: application/json\" \\"
    echo "  -d '{\"case_number\":\"TEST-001\",\"case_name\":\"Test\",\"legal_authority\":\"Test\",\"reason\":\"Testing\",\"scope_type\":\"tenant\",\"expected_duration_days\":30}' | jq '.'"
    echo ""
    
else
    echo "✗ Login failed!"
    echo ""
    
    if command -v jq &> /dev/null; then
        echo "$RESPONSE" | jq '.' 2>/dev/null || echo "$RESPONSE"
    else
        echo "$RESPONSE"
    fi
    
    echo ""
    echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
    echo "Troubleshooting:"
    echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
    echo ""
    echo "1. Check if admin user exists:"
    echo "   docker-compose exec postgres-primary psql -U securestor -d securestor \\"
    echo "     -c \"SELECT username, email FROM users WHERE username='admin';\""
    echo ""
    echo "2. Create admin user if missing:"
    echo "   docker-compose exec postgres-primary psql -U securestor -d securestor <<EOF"
    echo "   INSERT INTO users (user_id, username, email, password_hash, tenant_id, is_active, created_at, updated_at)"
    echo "   VALUES (gen_random_uuid(), 'admin', 'admin@localhost',"
    echo "   '\\\$2a\\\$10\\\$8K1p/a0dqbeCyBAXFqO8POdxNiB8XfS8w3VW9F/Qr8.1Y5F5h5DBu',"
    echo "   (SELECT tenant_id FROM tenants LIMIT 1), true, NOW(), NOW())"
    echo "   ON CONFLICT (username) DO NOTHING;"
    echo "   EOF"
    echo ""
    echo "3. Check API health:"
    echo "   curl ${API_URL%/api/v1}/api/v1/health/live"
    echo ""
    
    exit 1
fi
