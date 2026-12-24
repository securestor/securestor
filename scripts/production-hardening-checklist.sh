#!/bin/bash

# SecureStor Production Hardening Checklist
# Run this script to verify and harden your production deployment

set -e

RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
NC='\033[0m' # No Color

echo -e "${BLUE}╔════════════════════════════════════════════════════════════╗${NC}"
echo -e "${BLUE}║   SecureStor Production Hardening Checklist               ║${NC}"
echo -e "${BLUE}╔════════════════════════════════════════════════════════════╗${NC}"
echo ""

# Track status
WARNINGS=0
ERRORS=0
PASSED=0

check() {
    local status=$1
    local message=$2
    local severity=${3:-WARNING}
    
    if [ "$status" = "PASS" ]; then
        echo -e "${GREEN}✓${NC} $message"
        ((PASSED++))
    elif [ "$severity" = "ERROR" ]; then
        echo -e "${RED}✗${NC} $message"
        ((ERRORS++))
    else
        echo -e "${YELLOW}⚠${NC} $message"
        ((WARNINGS++))
    fi
}

section() {
    echo ""
    echo -e "${BLUE}━━━ $1 ━━━${NC}"
    echo ""
}

# ============================================================================
section "1. Admin User Security"
# ============================================================================

# Check if admin user exists
ADMIN_EXISTS=$(docker exec securestor-postgres-primary-1 bash -c "PGPASSWORD=securestor123 psql -U securestor -d securestor -t -c \"SELECT COUNT(*) FROM users WHERE username = 'admin' AND is_active = true;\"" | tr -d ' ')

if [ "$ADMIN_EXISTS" = "1" ]; then
    check "PASS" "Admin user exists and is active"
    
    # Check if using default password
    echo -e "${YELLOW}⚠${NC} ACTION REQUIRED: Change default admin password (currently: admin123)"
    echo "   Run: curl -X POST http://localhost:8080/api/v1/auth/change-password \\
     -H 'Authorization: Bearer YOUR_TOKEN' \\
     -d '{\"old_password\":\"admin123\",\"new_password\":\"YourSecurePassword123!\"}'"
    ((WARNINGS++))
else
    check "FAIL" "Admin user not found or inactive" "ERROR"
fi

# ============================================================================
section "2. Database Security"
# ============================================================================

# Check PostgreSQL replication
REPLICATION_STATUS=$(docker exec securestor-postgres-primary-1 bash -c "PGPASSWORD=securestor123 psql -U securestor -d securestor -t -c \"SELECT COUNT(*) FROM pg_stat_replication WHERE state = 'streaming';\"" | tr -d ' ')

if [ "$REPLICATION_STATUS" -ge 1 ]; then
    check "PASS" "PostgreSQL replication is active ($REPLICATION_STATUS standby)"
else
    check "FAIL" "PostgreSQL replication not working" "ERROR"
fi

# Check database encryption
check "WARNING" "Database credentials using default password (securestor123)"
echo "   ACTION: Update POSTGRES_PASSWORD in production"

# ============================================================================
section "3. Redis Security"
# ============================================================================

# Check Redis Sentinel
SENTINEL_STATUS=$(docker exec securestor-redis-sentinel-1-1 redis-cli -p 26379 SENTINEL masters 2>/dev/null | grep -c "name" || echo "0")

if [ "$SENTINEL_STATUS" -ge 1 ]; then
    check "PASS" "Redis Sentinel is monitoring master"
else
    check "FAIL" "Redis Sentinel not monitoring" "WARNING"
fi

# Check Redis replication
REDIS_REPLICAS=$(docker exec securestor-redis-master-1 redis-cli INFO replication 2>/dev/null | grep "connected_slaves" | cut -d: -f2 | tr -d '\r' || echo "0")

if [ "$REDIS_REPLICAS" -ge 2 ]; then
    check "PASS" "Redis has $REDIS_REPLICAS replicas connected"
else
    check "WARNING" "Redis replication may not be optimal (replicas: $REDIS_REPLICAS)"
fi

# ============================================================================
section "4. API Service Health"
# ============================================================================

# Check API instances
API_COUNT=$(docker ps --filter "name=securestor-api-" --format "{{.Status}}" | grep -c "healthy" || echo "0")

if [ "$API_COUNT" -ge 3 ]; then
    check "PASS" "$API_COUNT API instances running and healthy"
else
    check "WARNING" "Only $API_COUNT API instances healthy (recommended: 3+)"
fi

# Check API health endpoint
API_HEALTH=$(curl -s -o /dev/null -w "%{http_code}" http://localhost:8080/api/v1/health 2>/dev/null || echo "000")

if [ "$API_HEALTH" = "200" ]; then
    check "PASS" "API health endpoint responding (HTTP 200)"
else
    check "FAIL" "API health endpoint not responding (HTTP $API_HEALTH)" "ERROR"
fi

# ============================================================================
section "5. SSL/TLS Configuration"
# ============================================================================

# Check if SSL is configured
check "WARNING" "SSL/TLS not configured (development mode)"
echo "   ACTION: Configure Let's Encrypt certificates for production"
echo "   See: docs/docker-deployment.md#ssltls-setup"

# ============================================================================
section "6. Backup Configuration"
# ============================================================================

# Check if backup script exists
if [ -f "/usr/local/bin/securestor-backup.sh" ]; then
    check "PASS" "Backup script exists"
    
    # Check if cron is configured
    CRON_BACKUP=$(crontab -l 2>/dev/null | grep -c "securestor-backup" || echo "0")
    if [ "$CRON_BACKUP" -ge 1 ]; then
        check "PASS" "Automated backups configured in cron"
    else
        check "WARNING" "Backup script exists but not scheduled in cron"
        echo "   ACTION: Add to crontab: 0 2 * * * /usr/local/bin/securestor-backup.sh"
    fi
else
    check "WARNING" "Backup script not installed"
    echo "   ACTION: Create backup script (see DOCKER_PRODUCTION_QUICK_START.md)"
fi

# Check backup directory
if [ -d "/backups/securestor" ]; then
    BACKUP_COUNT=$(ls -1 /backups/securestor/*.gz 2>/dev/null | wc -l || echo "0")
    check "PASS" "Backup directory exists with $BACKUP_COUNT backup(s)"
else
    check "WARNING" "Backup directory not found (/backups/securestor)"
    echo "   ACTION: mkdir -p /backups/securestor"
fi

# ============================================================================
section "7. Monitoring Configuration"
# ============================================================================

# Check if Prometheus is running
PROMETHEUS_RUNNING=$(docker ps --filter "name=prometheus" --format "{{.Status}}" | grep -c "Up" || echo "0")

if [ "$PROMETHEUS_RUNNING" -ge 1 ]; then
    check "PASS" "Prometheus is running"
else
    check "WARNING" "Prometheus not running"
    echo "   ACTION: Set up Prometheus monitoring"
fi

# Check if Grafana is running
GRAFANA_RUNNING=$(docker ps --filter "name=grafana" --format "{{.Status}}" | grep -c "Up" || echo "0")

if [ "$GRAFANA_RUNNING" -ge 1 ]; then
    check "PASS" "Grafana is running"
else
    check "WARNING" "Grafana not running"
    echo "   ACTION: Set up Grafana dashboards"
fi

# ============================================================================
section "8. Security Hardening"
# ============================================================================

# Check firewall
if command -v ufw &> /dev/null; then
    UFW_STATUS=$(sudo ufw status 2>/dev/null | grep -c "Status: active" || echo "0")
    if [ "$UFW_STATUS" -ge 1 ]; then
        check "PASS" "Firewall (ufw) is active"
    else
        check "WARNING" "Firewall (ufw) is installed but not active"
        echo "   ACTION: sudo ufw enable && sudo ufw allow 80/tcp && sudo ufw allow 443/tcp"
    fi
else
    check "WARNING" "Firewall (ufw) not installed"
    echo "   ACTION: Install and configure firewall"
fi

# Check for exposed ports
EXPOSED_POSTGRES=$(netstat -tuln 2>/dev/null | grep -c ":5432" || echo "0")
if [ "$EXPOSED_POSTGRES" -ge 1 ]; then
    check "WARNING" "PostgreSQL port 5432 is exposed to network"
    echo "   ACTION: Restrict PostgreSQL to internal network only"
fi

EXPOSED_REDIS=$(netstat -tuln 2>/dev/null | grep -c ":6379" || echo "0")
if [ "$EXPOSED_REDIS" -ge 1 ]; then
    check "WARNING" "Redis port 6379 is exposed to network"
    echo "   ACTION: Restrict Redis to internal network only"
fi

# ============================================================================
section "9. Compliance Settings"
# ============================================================================

# Check audit logging
check "WARNING" "Verify audit logging is enabled and configured"
echo "   ACTION: Check AUDIT_LOG_ENABLED=true in environment"

# Check data retention
check "WARNING" "Verify audit retention meets compliance (7 years = 2555 days)"
echo "   ACTION: Check AUDIT_RETENTION_DAYS=2555 in environment"

# ============================================================================
section "10. Performance & Scaling"
# ============================================================================

# Check load balancer
NGINX_RUNNING=$(docker ps --filter "name=nginx-lb" --format "{{.Status}}" | grep -c "healthy" || echo "0")

if [ "$NGINX_RUNNING" -ge 1 ]; then
    check "PASS" "Nginx load balancer is running and healthy"
else
    check "WARNING" "Nginx load balancer not healthy"
fi

# Check storage nodes
STORAGE_COUNT=$(docker ps --filter "name=securestor-storage-" --format "{{.Status}}" | grep -c "healthy" || echo "0")

if [ "$STORAGE_COUNT" -ge 3 ]; then
    check "PASS" "$STORAGE_COUNT storage nodes running (HA configured)"
else
    check "WARNING" "Only $STORAGE_COUNT storage nodes running"
fi

# ============================================================================
# Summary
# ============================================================================

echo ""
echo -e "${BLUE}╔════════════════════════════════════════════════════════════╗${NC}"
echo -e "${BLUE}║   Summary                                                  ║${NC}"
echo -e "${BLUE}╚════════════════════════════════════════════════════════════╝${NC}"
echo ""
echo -e "${GREEN}✓ Passed:${NC}    $PASSED"
echo -e "${YELLOW}⚠ Warnings:${NC}  $WARNINGS"
echo -e "${RED}✗ Errors:${NC}    $ERRORS"
echo ""

if [ $ERRORS -gt 0 ]; then
    echo -e "${RED}❌ CRITICAL: Fix errors before deploying to production${NC}"
    echo ""
    exit 1
elif [ $WARNINGS -gt 5 ]; then
    echo -e "${YELLOW}⚠ CAUTION: Address warnings before production deployment${NC}"
    echo ""
    exit 2
else
    echo -e "${GREEN}✅ System is ready for production (minor warnings to address)${NC}"
    echo ""
    exit 0
fi
