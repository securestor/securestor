#!/bin/bash

# SSO Test Environment Setup Script
# Sets up Keycloak with test realm, client, and users

set -e

KEYCLOAK_URL="http://localhost:8080"
ADMIN_USER="admin"
ADMIN_PASS="admin123"
REALM_NAME="securestor-test"
CLIENT_ID="securestor-client"
CLIENT_SECRET="securestor-client-secret-123456"

echo "========================================="
echo "SecureStor SSO Test Environment Setup"
echo "========================================="

# Wait for Keycloak to be ready
echo ""
echo "⏳ Waiting for Keycloak to be ready..."
until curl -sf ${KEYCLOAK_URL}/health/ready > /dev/null; do
    echo "   Waiting for Keycloak..."
    sleep 5
done
echo "✅ Keycloak is ready"

# Get admin access token
echo ""
echo "🔑 Getting admin access token..."
ADMIN_TOKEN=$(curl -s -X POST "${KEYCLOAK_URL}/realms/master/protocol/openid-connect/token" \
  -H "Content-Type: application/x-www-form-urlencoded" \
  -d "username=${ADMIN_USER}" \
  -d "password=${ADMIN_PASS}" \
  -d "grant_type=password" \
  -d "client_id=admin-cli" \
  | jq -r '.access_token')

if [ -z "$ADMIN_TOKEN" ] || [ "$ADMIN_TOKEN" = "null" ]; then
    echo "❌ Failed to get admin token"
    exit 1
fi
echo "✅ Admin token obtained"

# Create realm
echo ""
echo "🏢 Creating test realm: ${REALM_NAME}"
curl -s -X POST "${KEYCLOAK_URL}/admin/realms" \
  -H "Authorization: Bearer ${ADMIN_TOKEN}" \
  -H "Content-Type: application/json" \
  -d '{
    "realm": "'${REALM_NAME}'",
    "enabled": true,
    "displayName": "SecureStor Test Realm",
    "sslRequired": "none",
    "registrationAllowed": false,
    "loginWithEmailAllowed": true,
    "duplicateEmailsAllowed": false,
    "resetPasswordAllowed": true,
    "editUsernameAllowed": false,
    "bruteForceProtected": true,
    "accessTokenLifespan": 300,
    "ssoSessionMaxLifespan": 36000
  }' > /dev/null 2>&1

if [ $? -eq 0 ]; then
    echo "✅ Realm created: ${REALM_NAME}"
else
    echo "⚠️  Realm may already exist (ignoring error)"
fi

# Create OIDC client
echo ""
echo "🔧 Creating OIDC client: ${CLIENT_ID}"
curl -s -X POST "${KEYCLOAK_URL}/admin/realms/${REALM_NAME}/clients" \
  -H "Authorization: Bearer ${ADMIN_TOKEN}" \
  -H "Content-Type: application/json" \
  -d '{
    "clientId": "'${CLIENT_ID}'",
    "name": "SecureStor Application",
    "description": "SecureStor SSO Client",
    "enabled": true,
    "protocol": "openid-connect",
    "publicClient": false,
    "secret": "'${CLIENT_SECRET}'",
    "standardFlowEnabled": true,
    "implicitFlowEnabled": false,
    "directAccessGrantsEnabled": true,
    "serviceAccountsEnabled": false,
    "redirectUris": [
      "http://localhost/api/v1/auth/sso/callback",
      "http://localhost:3000/auth/callback"
    ],
    "webOrigins": [
      "http://localhost",
      "http://localhost:3000"
    ],
    "attributes": {
      "pkce.code.challenge.method": "S256"
    },
    "defaultClientScopes": ["email", "profile", "roles"],
    "optionalClientScopes": ["address", "phone"]
  }' > /dev/null 2>&1

if [ $? -eq 0 ]; then
    echo "✅ Client created: ${CLIENT_ID}"
else
    echo "⚠️  Client may already exist (ignoring error)"
fi

# Create groups
echo ""
echo "👥 Creating groups..."

# Admin group
curl -s -X POST "${KEYCLOAK_URL}/admin/realms/${REALM_NAME}/groups" \
  -H "Authorization: Bearer ${ADMIN_TOKEN}" \
  -H "Content-Type: application/json" \
  -d '{
    "name": "securestor-admins",
    "attributes": {
      "description": ["Tenant Administrators"]
    }
  }' > /dev/null 2>&1
echo "   ✅ Group created: securestor-admins"

# Developer group
curl -s -X POST "${KEYCLOAK_URL}/admin/realms/${REALM_NAME}/groups" \
  -H "Authorization: Bearer ${ADMIN_TOKEN}" \
  -H "Content-Type: application/json" \
  -d '{
    "name": "securestor-devs",
    "attributes": {
      "description": ["Developers"]
    }
  }' > /dev/null 2>&1
echo "   ✅ Group created: securestor-devs"

# Create users
echo ""
echo "👤 Creating test users..."

# Get group IDs
ADMIN_GROUP_ID=$(curl -s "${KEYCLOAK_URL}/admin/realms/${REALM_NAME}/groups?search=securestor-admins" \
  -H "Authorization: Bearer ${ADMIN_TOKEN}" | jq -r '.[0].id')

DEV_GROUP_ID=$(curl -s "${KEYCLOAK_URL}/admin/realms/${REALM_NAME}/groups?search=securestor-devs" \
  -H "Authorization: Bearer ${ADMIN_TOKEN}" | jq -r '.[0].id')

# User 1: Admin
curl -s -X POST "${KEYCLOAK_URL}/admin/realms/${REALM_NAME}/users" \
  -H "Authorization: Bearer ${ADMIN_TOKEN}" \
  -H "Content-Type: application/json" \
  -d '{
    "username": "admin.user",
    "email": "admin@securestor.test",
    "firstName": "Admin",
    "lastName": "User",
    "enabled": true,
    "emailVerified": true,
    "credentials": [{
      "type": "password",
      "value": "admin123",
      "temporary": false
    }]
  }' > /dev/null 2>&1
echo "   ✅ User created: admin.user (password: admin123)"

# Add admin to admin group
ADMIN_USER_ID=$(curl -s "${KEYCLOAK_URL}/admin/realms/${REALM_NAME}/users?username=admin.user" \
  -H "Authorization: Bearer ${ADMIN_TOKEN}" | jq -r '.[0].id')

curl -s -X PUT "${KEYCLOAK_URL}/admin/realms/${REALM_NAME}/users/${ADMIN_USER_ID}/groups/${ADMIN_GROUP_ID}" \
  -H "Authorization: Bearer ${ADMIN_TOKEN}" > /dev/null 2>&1
echo "   ✅ admin.user added to securestor-admins group"

# User 2: Developer
curl -s -X POST "${KEYCLOAK_URL}/admin/realms/${REALM_NAME}/users" \
  -H "Authorization: Bearer ${ADMIN_TOKEN}" \
  -H "Content-Type: application/json" \
  -d '{
    "username": "dev.user",
    "email": "dev@securestor.test",
    "firstName": "Developer",
    "lastName": "User",
    "enabled": true,
    "emailVerified": true,
    "credentials": [{
      "type": "password",
      "value": "dev123",
      "temporary": false
    }]
  }' > /dev/null 2>&1
echo "   ✅ User created: dev.user (password: dev123)"

# Add dev to dev group
DEV_USER_ID=$(curl -s "${KEYCLOAK_URL}/admin/realms/${REALM_NAME}/users?username=dev.user" \
  -H "Authorization: Bearer ${ADMIN_TOKEN}" | jq -r '.[0].id')

curl -s -X PUT "${KEYCLOAK_URL}/admin/realms/${REALM_NAME}/users/${DEV_USER_ID}/groups/${DEV_GROUP_ID}" \
  -H "Authorization: Bearer ${ADMIN_TOKEN}" > /dev/null 2>&1
echo "   ✅ dev.user added to securestor-devs group"

# User 3: Disabled
curl -s -X POST "${KEYCLOAK_URL}/admin/realms/${REALM_NAME}/users" \
  -H "Authorization: Bearer ${ADMIN_TOKEN}" \
  -H "Content-Type: application/json" \
  -d '{
    "username": "disabled.user",
    "email": "disabled@securestor.test",
    "firstName": "Disabled",
    "lastName": "User",
    "enabled": false,
    "emailVerified": true,
    "credentials": [{
      "type": "password",
      "value": "disabled123",
      "temporary": false
    }]
  }' > /dev/null 2>&1
echo "   ✅ User created: disabled.user (DISABLED)"

# Configure group mapper for groups claim
echo ""
echo "🔧 Configuring group mapper..."
CLIENT_UUID=$(curl -s "${KEYCLOAK_URL}/admin/realms/${REALM_NAME}/clients?clientId=${CLIENT_ID}" \
  -H "Authorization: Bearer ${ADMIN_TOKEN}" | jq -r '.[0].id')

curl -s -X POST "${KEYCLOAK_URL}/admin/realms/${REALM_NAME}/clients/${CLIENT_UUID}/protocol-mappers/models" \
  -H "Authorization: Bearer ${ADMIN_TOKEN}" \
  -H "Content-Type: application/json" \
  -d '{
    "name": "groups",
    "protocol": "openid-connect",
    "protocolMapper": "oidc-group-membership-mapper",
    "consentRequired": false,
    "config": {
      "full.path": "false",
      "id.token.claim": "true",
      "access.token.claim": "true",
      "userinfo.token.claim": "true",
      "claim.name": "groups"
    }
  }' > /dev/null 2>&1
echo "✅ Group mapper configured"

# Print configuration summary
echo ""
echo "========================================="
echo "✅ SETUP COMPLETE"
echo "========================================="
echo ""
echo "Keycloak Admin Console:"
echo "  URL: ${KEYCLOAK_URL}"
echo "  Username: ${ADMIN_USER}"
echo "  Password: ${ADMIN_PASS}"
echo ""
echo "Test Realm: ${REALM_NAME}"
echo ""
echo "OIDC Configuration:"
echo "  Issuer URL: ${KEYCLOAK_URL}/realms/${REALM_NAME}"
echo "  Client ID: ${CLIENT_ID}"
echo "  Client Secret: ${CLIENT_SECRET}"
echo ""
echo "Test Users:"
echo "  1. admin.user / admin123 (Group: securestor-admins)"
echo "  2. dev.user / dev123 (Group: securestor-devs)"
echo "  3. disabled.user / disabled123 (DISABLED)"
echo ""
echo "Next Steps:"
echo "  1. Configure SSO provider in SecureStor:"
echo "     curl -X POST http://localhost/api/v1/tenants/{tenant-id}/sso/providers \\"
echo "       -H \"Authorization: Bearer \$TOKEN\" \\"
echo "       -H \"Content-Type: application/json\" \\"
echo "       -d '{
echo "         \"provider_name\": \"Keycloak Test\","
echo "         \"provider_type\": \"oidc\","
echo "         \"oidc_issuer_url\": \"${KEYCLOAK_URL}/realms/${REALM_NAME}\","
echo "         \"oidc_client_id\": \"${CLIENT_ID}\","
echo "         \"oidc_client_secret\": \"${CLIENT_SECRET}\","
echo "         \"oidc_scopes\": [\"openid\", \"profile\", \"email\", \"groups\"],"
echo "         \"is_enabled\": true,"
echo "         \"auto_provision_users\": true,"
echo "         \"role_mapping\": {"
echo "           \"securestor-admins\": \"TENANT_ADMIN\","
echo "           \"securestor-devs\": \"DEVELOPER\""
echo "         },"
echo "         \"default_role\": \"USER\""
echo "       }'"
echo ""
echo "  2. Run functional tests:"
echo "     ./test/sso/test_sso_flow.sh"
echo ""
echo "========================================="
