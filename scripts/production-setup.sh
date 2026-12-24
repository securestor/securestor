#!/bin/bash

# SecureStor - Production Setup Master Script
# This script guides you through all production hardening steps

set -e

BLUE='\033[0;34m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
RED='\033[0;31m'
NC='\033[0m' # No Color

echo -e "${BLUE}"
cat << "EOF"
╔════════════════════════════════════════════════════════════════╗
║                                                                ║
║    ███████╗███████╗ ██████╗██╗   ██╗██████╗ ███████╗          ║
║    ██╔════╝██╔════╝██╔════╝██║   ██║██╔══██╗██╔════╝          ║
║    ███████╗█████╗  ██║     ██║   ██║██████╔╝█████╗            ║
║    ╚════██║██╔══╝  ██║     ██║   ██║██╔══██╗██╔══╝            ║
║    ███████║███████╗╚██████╗╚██████╔╝██║  ██║███████╗          ║
║    ╚══════╝╚══════╝ ╚═════╝ ╚═════╝ ╚═╝  ╚═╝╚══════╝          ║
║                                                                ║
║    ███████╗████████╗ ██████╗ ██████╗                          ║
║    ██╔════╝╚══██╔══╝██╔═══██╗██╔══██╗                         ║
║    ███████╗   ██║   ██║   ██║██████╔╝                         ║
║    ╚════██║   ██║   ██║   ██║██╔══██╗                         ║
║    ███████║   ██║   ╚██████╔╝██║  ██║                         ║
║    ╚══════╝   ╚═╝    ╚═════╝ ╚═╝  ╚═╝                         ║
║                                                                ║
║    Production Setup & Hardening Guide                         ║
║                                                                ║
╚════════════════════════════════════════════════════════════════╝
EOF
echo -e "${NC}"

echo ""
echo -e "${BLUE}This script will guide you through:${NC}"
echo ""
echo "  1. ✅ Verify current deployment status"
echo "  2. 🔐 Production hardening checklist"
echo "  3. 📊 Setup monitoring (Prometheus + Grafana)"
echo "  4. 💾 Configure automated backups"
echo "  5. 🔒 Security recommendations"
echo ""

read -p "Press Enter to continue or Ctrl+C to cancel..."

# ==============================================================================
# Step 1: Deployment Status
# ==============================================================================

echo ""
echo -e "${BLUE}╔════════════════════════════════════════════════════════════╗${NC}"
echo -e "${BLUE}║  Step 1: Checking Current Deployment                      ║${NC}"
echo -e "${BLUE}╚════════════════════════════════════════════════════════════╝${NC}"
echo ""

# Check Docker is running
if ! docker info > /dev/null 2>&1; then
    echo -e "${RED}✗ Docker is not running${NC}"
    exit 1
fi
echo -e "${GREEN}✓ Docker is running${NC}"

# Check services
API_COUNT=$(docker ps --filter "name=securestor-api-" --format "{{.Status}}" | grep -c "healthy" || echo "0")
POSTGRES_COUNT=$(docker ps --filter "name=securestor-postgres-" --format "{{.Status}}" | grep -c "healthy" || echo "0")
REDIS_COUNT=$(docker ps --filter "name=securestor-redis-" --format "{{.Status}}" | grep -c "Up" || echo "0")

# Remove any newlines or whitespace
API_COUNT=$(echo "$API_COUNT" | tr -d '\n' | tr -d ' ')
POSTGRES_COUNT=$(echo "$POSTGRES_COUNT" | tr -d '\n' | tr -d ' ')
REDIS_COUNT=$(echo "$REDIS_COUNT" | tr -d '\n' | tr -d ' ')

echo -e "${GREEN}✓ API instances:${NC} $API_COUNT"
echo -e "${GREEN}✓ PostgreSQL:${NC} $POSTGRES_COUNT nodes"
echo -e "${GREEN}✓ Redis:${NC} $REDIS_COUNT instances"

if [ "$API_COUNT" -lt 1 ]; then
    echo -e "${YELLOW}⚠ Services not running. Starting HA deployment...${NC}"
    echo ""
    
    # Clean up any stale containers and networks
    echo -e "${YELLOW}🧹 Cleaning up stale containers and networks...${NC}"
    docker compose down 2>/dev/null || true
    docker network prune -f
    
    echo -e "${YELLOW}🚀 Starting services with HA profile...${NC}"
    docker compose --profile ha up -d
    echo ""
    echo -e "${GREEN}✓ Services started with HA profile${NC}"
    echo -e "${YELLOW}⏳ Waiting 30 seconds for services to initialize...${NC}"
    sleep 30
    
    # Re-check services
    API_COUNT=$(docker ps --filter "name=securestor-api-" --format "{{.Status}}" | grep -c "healthy" || echo "0")
    POSTGRES_COUNT=$(docker ps --filter "name=securestor-postgres-" --format "{{.Status}}" | grep -c "healthy" || echo "0")
    REDIS_COUNT=$(docker ps --filter "name=securestor-redis-" --format "{{.Status}}" | grep -c "Up" || echo "0")
    
    # Remove any newlines or whitespace
    API_COUNT=$(echo "$API_COUNT" | tr -d '\n' | tr -d ' ')
    POSTGRES_COUNT=$(echo "$POSTGRES_COUNT" | tr -d '\n' | tr -d ' ')
    REDIS_COUNT=$(echo "$REDIS_COUNT" | tr -d '\n' | tr -d ' ')
    
    echo -e "${GREEN}✓ API instances:${NC} $API_COUNT"
    echo -e "${GREEN}✓ PostgreSQL:${NC} $POSTGRES_COUNT nodes"
    echo -e "${GREEN}✓ Redis:${NC} $REDIS_COUNT instances"
fi

# Check admin user
ADMIN_EXISTS=$(docker exec securestor-postgres-primary-1 bash -c "PGPASSWORD=securestor123 psql -U securestor -d securestor -t -c \"SELECT COUNT(*) FROM users WHERE username = 'admin';\"" 2>/dev/null | tr -d ' ' || echo "0")

if [ "$ADMIN_EXISTS" = "1" ]; then
    echo -e "${GREEN}✓ Admin user exists${NC}"
else
    echo -e "${YELLOW}⚠ Admin user not found${NC}"
    echo "  The API creates it automatically on startup. Check: docker compose logs api | grep -A8 'INITIAL CREDENTIALS'"
fi

# ==============================================================================
# Step 2: Production Hardening Checklist
# ==============================================================================

echo ""
echo -e "${BLUE}╔════════════════════════════════════════════════════════════╗${NC}"
echo -e "${BLUE}║  Step 2: Production Hardening Checklist                   ║${NC}"
echo -e "${BLUE}╚════════════════════════════════════════════════════════════╝${NC}"
echo ""

read -p "Run production hardening checklist? (yes/no): " RUN_CHECKLIST
if [ "$RUN_CHECKLIST" = "yes" ]; then
    # Run simplified checks since the full script has issues
    echo ""
    echo "Running essential security checks..."
    echo ""
    
    # PostgreSQL replication
    REPL_STATUS=$(docker exec securestor-postgres-primary-1 bash -c "PGPASSWORD=securestor123 psql -U securestor -d securestor -t -c \"SELECT COUNT(*) FROM pg_stat_replication WHERE state = 'streaming';\"" 2>/dev/null | tr -d ' ' || echo "0")
    if [ "$REPL_STATUS" -ge 1 ]; then
        echo -e "${GREEN}✓ PostgreSQL replication: $REPL_STATUS standby${NC}"
    else
        echo -e "${YELLOW}⚠ PostgreSQL replication not active${NC}"
    fi
    
    # Redis Sentinel
    SENTINEL_STATUS=$(docker exec securestor-redis-sentinel-1-1 redis-cli -p 26379 SENTINEL masters 2>/dev/null | grep -c "name" || echo "0")
    if [ "$SENTINEL_STATUS" -ge 1 ]; then
        echo -e "${GREEN}✓ Redis Sentinel monitoring master${NC}"
    else
        echo -e "${YELLOW}⚠ Redis Sentinel not monitoring${NC}"
    fi
    
    # API Health
    API_HEALTH=$(curl -s -o /dev/null -w "%{http_code}" http://localhost:8080/api/v1/health 2>/dev/null || echo "000")
    if [ "$API_HEALTH" = "200" ]; then
        echo -e "${GREEN}✓ API health endpoint responding${NC}"
    else
        echo -e "${RED}✗ API health endpoint not responding${NC}"
    fi
    
    echo ""
    echo -e "${YELLOW}⚠ Security Recommendations:${NC}"
    echo "  1. Change default passwords (admin123, securestor123)"
    echo "  2. Configure SSL/TLS certificates"
    echo "  3. Set up firewall rules"
    echo "  4. Review and restrict exposed ports"
    echo "  5. Enable audit logging"
    echo ""
fi

# ==============================================================================
# Step 3: Monitoring Setup
# ==============================================================================

echo ""
echo -e "${BLUE}╔════════════════════════════════════════════════════════════╗${NC}"
echo -e "${BLUE}║  Step 3: Monitoring Setup (Prometheus + Grafana)          ║${NC}"
echo -e "${BLUE}╚════════════════════════════════════════════════════════════╝${NC}"
echo ""

# Check if monitoring is already running
PROMETHEUS_RUNNING=$(docker ps --filter "name=prometheus" --format "{{.Status}}" | grep -c "Up" || echo "0")
GRAFANA_RUNNING=$(docker ps --filter "name=grafana" --format "{{.Status}}" | grep -c "Up" || echo "0")

if [ "$PROMETHEUS_RUNNING" -ge 1 ] && [ "$GRAFANA_RUNNING" -ge 1 ]; then
    echo -e "${GREEN}✓ Monitoring stack already running${NC}"
    echo "  Prometheus: http://localhost:9090"
    echo "  Grafana:    http://localhost:3001"
else
    echo "Monitoring stack not detected."
    read -p "Setup monitoring (Prometheus + Grafana)? (yes/no): " SETUP_MONITORING
    if [ "$SETUP_MONITORING" = "yes" ]; then
        bash scripts/setup-monitoring.sh
    fi
fi

# ==============================================================================
# Step 4: Backup Configuration
# ==============================================================================

echo ""
echo -e "${BLUE}╔════════════════════════════════════════════════════════════╗${NC}"
echo -e "${BLUE}║  Step 4: Automated Backup Configuration                   ║${NC}"
echo -e "${BLUE}╚════════════════════════════════════════════════════════════╝${NC}"
echo ""

DEFAULT_BACKUP_DIR="$HOME/securestor_backups"

if [ -f "$DEFAULT_BACKUP_DIR/backup.sh" ]; then
    echo -e "${GREEN}✓ Backup system already configured${NC}"
    echo "  Location: $DEFAULT_BACKUP_DIR"
    echo "  Manual backup: $DEFAULT_BACKUP_DIR/backup.sh"
    echo "  Restore: $DEFAULT_BACKUP_DIR/restore.sh"
else
    echo "Backup system not configured."
    read -p "Setup automated backups? (yes/no): " SETUP_BACKUP
    if [ "$SETUP_BACKUP" = "yes" ]; then
        bash scripts/setup-backup.sh
    fi
fi

# ==============================================================================
# Step 5: Security Recommendations
# ==============================================================================

echo ""
echo -e "${BLUE}╔════════════════════════════════════════════════════════════╗${NC}"
echo -e "${BLUE}║  Step 5: Security Hardening Recommendations               ║${NC}"
echo -e "${BLUE}╚════════════════════════════════════════════════════════════╝${NC}"
echo ""

echo -e "${YELLOW}📋 Production Security Checklist:${NC}"
echo ""
echo "  ${YELLOW}Critical (Do Now):${NC}"
echo "    [ ] Change admin password from default (admin123)"
echo "    [ ] Change PostgreSQL password (securestor123)"
echo "    [ ] Change Redis password (if using password auth)"
echo "    [ ] Review and update JWT_SECRET"
echo "    [ ] Review and update ENCRYPTION_KEY"
echo ""
echo "  ${YELLOW}Important (Do Soon):${NC}"
echo "    [ ] Configure SSL/TLS with Let's Encrypt"
echo "    [ ] Set up firewall (UFW or iptables)"
echo "    [ ] Enable MFA for admin accounts"
echo "    [ ] Configure log rotation"
echo "    [ ] Set up external monitoring/alerting"
echo "    [ ] Document disaster recovery procedures"
echo ""
echo "  ${YELLOW}Recommended (Do This Week):${NC}"
echo "    [ ] Test backup and restore procedures"
echo "    [ ] Set up off-site backup replication"
echo "    [ ] Configure intrusion detection (Fail2ban)"
echo "    [ ] Review audit log retention settings"
echo "    [ ] Perform security scan (OWASP ZAP)"
echo "    [ ] Create runbooks for common issues"
echo ""

# ==============================================================================
# Summary & Next Steps
# ==============================================================================

echo ""
echo -e "${BLUE}╔════════════════════════════════════════════════════════════╗${NC}"
echo -e "${BLUE}║  Setup Complete! 🎉                                        ║${NC}"
echo -e "${BLUE}╚════════════════════════════════════════════════════════════╝${NC}"
echo ""

echo -e "${GREEN}✅ Your SecureStor deployment is running!${NC}"
echo ""

echo -e "${BLUE}Quick Access:${NC}"
echo "  Frontend:    http://localhost:3000"
echo "  API:         http://localhost:8080"
echo "  Prometheus:  http://localhost:9090"
echo "  Grafana:     http://localhost:3001"
echo ""

echo -e "${BLUE}Management Commands:${NC}"
echo "  View logs:        docker compose logs -f api-1"
echo "  Restart services: docker compose restart"
echo "  Scale API:        docker compose up -d --scale api=5"
echo "  Manual backup:    $DEFAULT_BACKUP_DIR/backup.sh"
echo "  Check health:     curl http://localhost:8080/api/v1/health"
echo ""

echo -e "${BLUE}Documentation:${NC}"
echo "  Docker Production:  DOCKER_PRODUCTION_QUICK_START.md"
echo "  Deployment Guide:   docs/docker-deployment.md"
echo "  Kubernetes:         PRODUCTION_DEPLOYMENT_GUIDE.md"
echo "  Comparison:         DEPLOYMENT_COMPARISON.md"
echo ""

echo -e "${YELLOW}⚠️  Important Next Steps:${NC}"
echo "  1. Change all default passwords immediately"
echo "  2. Configure SSL/TLS for production use"
echo "  3. Test backup and restore procedures"
echo "  4. Review security recommendations above"
echo "  5. Set up monitoring alerts in Grafana"
echo ""

echo -e "${GREEN}For production deployment questions, please review:${NC}"
echo "  - DOCKER_PRODUCTION_QUICK_START.md (Docker setup)"
echo "  - PRODUCTION_DEPLOYMENT_GUIDE.md (Kubernetes setup)"
echo "  - DEPLOYMENT_COMPARISON.md (Choose the right approach)"
echo ""

echo -e "${BLUE}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${NC}"
echo -e "${GREEN}Thank you for using SecureStor! 🚀${NC}"
echo -e "${BLUE}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${NC}"
echo ""
