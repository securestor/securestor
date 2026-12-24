#!/bin/bash
set -e

echo "🚀 SecureStor Production Deployment Script"
echo "=========================================="

# Colors for output
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
NC='\033[0m' # No Color

# Check if running as root
if [ "$EUID" -eq 0 ]; then 
    echo -e "${RED}❌ Please do not run as root${NC}"
    exit 1
fi

# Check prerequisites
echo "📋 Checking prerequisites..."

if ! command -v docker &> /dev/null; then
    echo -e "${RED}❌ Docker is not installed${NC}"
    exit 1
fi

if ! command -v docker-compose &> /dev/null; then
    echo -e "${RED}❌ Docker Compose is not installed${NC}"
    exit 1
fi

# Check for production environment file
if [ ! -f .env.production ]; then
    echo -e "${YELLOW}⚠️  .env.production not found. Creating from template...${NC}"
    cat > .env.production <<EOF
# Production Environment Configuration
# Generated on $(date)

# Database Configuration
POSTGRES_USER=securestor
POSTGRES_PASSWORD=$(openssl rand -base64 32)
POSTGRES_DB=securestor

# Redis Configuration
REDIS_PASSWORD=$(openssl rand -base64 32)

# Application Secrets
JWT_SECRET=$(openssl rand -base64 64)
ENCRYPTION_KEY=$(openssl rand -hex 32)
# Audit checkpoint signing key (required in production; keep it in your secret store)
AUDIT_CHAIN_SIGNING_KEY=$(openssl rand -base64 32)

# Environment
ENVIRONMENT=production
LOG_LEVEL=info

# Domain Configuration
BASE_DOMAIN=localhost
ENABLE_HTTPS=false

# Backup Configuration
BACKUP_RETENTION_DAYS=30
EOF
    echo -e "${GREEN}✅ Created .env.production with generated secrets${NC}"
    echo -e "${YELLOW}⚠️  Please review and update .env.production before continuing${NC}"
    echo -e "${YELLOW}⚠️  Especially update BASE_DOMAIN${NC}"
    exit 0
fi

# Load production environment
echo "📂 Loading production environment..."
source .env.production

# Validate required variables
required_vars=("POSTGRES_PASSWORD" "JWT_SECRET" "ENCRYPTION_KEY" "AUDIT_CHAIN_SIGNING_KEY")
for var in "${required_vars[@]}"; do
    if [ -z "${!var}" ]; then
        echo -e "${RED}❌ Required variable $var not set in .env.production${NC}"
        exit 1
    fi
done

echo -e "${GREEN}✅ Prerequisites check passed${NC}"

# Create necessary directories
echo "📁 Creating data directories..."
sudo mkdir -p /data/{postgres,redis,artifacts,backups,logs}
echo -e "${GREEN}✅ Data directories created${NC}"

# Stop existing services if running
echo "🛑 Stopping existing services..."
docker-compose -f docker-compose.yml --profile ha down 2>/dev/null || true

# Build production images
echo "📦 Building production images..."
docker-compose -f docker-compose.yml --profile ha build --no-cache

# Start services
echo "🚀 Starting services in HA mode..."
docker-compose -f docker-compose.yml --profile ha up -d

# Wait for services to be healthy
echo "⏳ Waiting for services to start (this may take 30-60 seconds)..."
sleep 30

# Check health
echo "🏥 Checking service health..."
max_attempts=10
attempt=0

while [ $attempt -lt $max_attempts ]; do
    if curl -f http://localhost/health &>/dev/null; then
        echo -e "${GREEN}✅ All services are healthy!${NC}"
        break
    fi
    attempt=$((attempt + 1))
    echo "   Attempt $attempt/$max_attempts..."
    sleep 5
done

if [ $attempt -eq $max_attempts ]; then
    echo -e "${RED}❌ Services failed to become healthy${NC}"
    echo "Checking logs..."
    docker-compose -f docker-compose.yml --profile ha logs --tail=50
    exit 1
fi

# Display service status
echo ""
echo "📊 Service Status:"
docker-compose -f docker-compose.yml --profile ha ps

echo ""
echo -e "${GREEN}✅ Production deployment complete!${NC}"
echo ""
echo "🎯 Next Steps (in order):"
echo "   1. Get admin credentials: docker compose logs api | grep -A8 'INITIAL CREDENTIALS'"
echo "      (admin, roles and scopes are bootstrapped automatically on first start)"
echo "   3. Configure SSL:         Update nginx config with SSL certificates"
echo "   4. Setup backups:         ./scripts/setup_backups.sh"
echo "   5. Configure monitoring:  ./scripts/setup_monitoring.sh"
echo ""
echo "📝 Important URLs:"
echo "   - Health Check: http://localhost/health"
echo "   - API Docs:     http://localhost/api/docs"
echo "   - Admin Panel:  http://localhost/"
echo ""
echo "🔐 Security Reminders:"
echo "   - Change default admin password after first login"
echo "   - Configure firewall rules"
echo "   - Enable HTTPS with proper certificates"
echo "   - Review and restrict network access"
echo ""
