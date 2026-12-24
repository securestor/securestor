# Enterprise On-Premise Deployment Guide

## Correct Deployment Order

### **Step-by-Step Production Deployment:**

1. ✅ **Start Services** - Deploy database and application containers  
2. ✅ **Database Migrations** - Automatic on first startup (creates schema)  
3. ✅ **Admin, roles, scopes** - Bootstrapped automatically on first start (see README "Initial Setup"; `setup_admin.sh`/`populate_scopes.sh` were removed)  
4. ✅ **Retrieve credentials** - `docker compose logs api | grep -A8 "INITIAL CREDENTIALS"` (or set `BOOTSTRAP_ADMIN_PASSWORD[_FILE]`)  
5. ❌ **Skip Demo Data** - Do NOT run `populate_demo_data.sh` in production  

### **What Each Script Does:**

| Script | Purpose | Production Use | When to Run |
|--------|---------|----------------|-------------|
| `populate_demo_data.sh` | Creates test tenants, users, repositories | ❌ **Skip** | Only for development/testing |

---

## Pre-Deployment Checklist

### 1. Security Configuration

#### Database Credentials
```bash
# Generate strong passwords
openssl rand -base64 32  # For PostgreSQL
openssl rand -base64 32  # For Keycloak DB
openssl rand -base64 32  # For Redis

# Store in environment variables or secrets manager
export POSTGRES_PASSWORD="<strong-password>"
export KEYCLOAK_DB_PASSWORD="<strong-password>"
export REDIS_PASSWORD="<strong-password>"
```

#### SSL/TLS Certificates
```bash
# Generate production certificates
mkdir -p certs/production
openssl req -x509 -nodes -days 365 -newkey rsa:4096 \
  -keyout certs/production/server.key \
  -out certs/production/server.crt \
  -subj "/CN=your-domain.com"
```

#### API Keys & Secrets
```bash
# Generate JWT secret
export JWT_SECRET=$(openssl rand -base64 64)

# Generate encryption keys
export ENCRYPTION_KEY=$(openssl rand -hex 32)
```

### 2. Configuration Files

#### Create Production docker-compose.override.yml
```yaml
version: '3.8'

services:
  postgres-primary:
    environment:
      POSTGRES_PASSWORD: ${POSTGRES_PASSWORD}
    volumes:
      - /data/postgres:/var/lib/postgresql/data
    restart: always

  api-1:
    environment:
      - JWT_SECRET=${JWT_SECRET}
      - ENCRYPTION_KEY=${ENCRYPTION_KEY}
      - LOG_LEVEL=info
      - ENVIRONMENT=production
    restart: always

  nginx-lb:
    volumes:
      - ./certs/production:/etc/nginx/certs:ro
    ports:
      - "443:443"
      - "80:80"
    restart: always
```

#### Update Environment Variables
Create `.env.production`:
```bash
# Database
POSTGRES_USER=securestor
POSTGRES_PASSWORD=<generate-strong-password>
POSTGRES_DB=securestor

# Redis
REDIS_PASSWORD=<generate-strong-password>

# Application
JWT_SECRET=<generate-jwt-secret>
ENCRYPTION_KEY=<generate-encryption-key>
ENVIRONMENT=production
LOG_LEVEL=info

# Domain Configuration
BASE_DOMAIN=your-company.com
ENABLE_HTTPS=true
```

### 3. Deployment Steps

#### Step 1: Prepare Infrastructure
```bash
# Create data directories with proper permissions
sudo mkdir -p /data/{postgres,redis,artifacts,backups}
sudo chown -R 999:999 /data/postgres
sudo chown -R 1001:1001 /data/redis

# Create log directories
sudo mkdir -p /var/log/securestor
sudo chmod 755 /var/log/securestor
```

#### Step 2: Build Production Images
```bash
# Build with production optimizations
docker-compose -f docker-compose.yml \
  --profile ha \
  build --no-cache

# Tag for production
docker tag securestor-api-1 securestor-api:production-v1.0.0
```

#### Step 3: Initialize Database (First Time Only)
```bash
# Start database only
docker-compose -f docker-compose.yml up -d postgres-primary

# Wait for database to be ready
sleep 10

# Run migrations (automatic on first API startup)
```

#### Step 4: Create Initial Admin User (One-Time)
```bash
# Method 1: Use the automated setup script (recommended)
./scripts/setup_admin.sh

# This will:
# - Create a default tenant (admin-org)
# - Create an admin user
# - Prompt for username, email, and password

# Method 2: Manual creation via SQL
docker exec -it securestor-postgres-primary-1 psql -U securestor -d securestor <<EOF
-- Create default tenant
INSERT INTO tenants (tenant_id, name, slug, is_active, plan)
VALUES (gen_random_uuid(), 'Production Org', 'production', true, 'enterprise');

-- Create admin user
INSERT INTO users (user_id, tenant_id, username, email, password_hash, is_active)
SELECT 
  gen_random_uuid(),
  tenant_id,
  'admin',
  'admin@your-company.com',
  crypt('CHANGE_THIS_PASSWORD', gen_salt('bf', 10)),
  true
FROM tenants WHERE slug = 'production';
EOF
```

#### Step 5: Populate OAuth2 Scopes (Required for API Keys)
```bash
# Run the scopes population script
./scripts/populate_scopes.sh

# This creates the following scopes:
# - read: Read access to resources
# - write: Write access to resources
# - admin: Administrative access
# - artifacts:read/write/delete: Artifact management
# - scans:read/write: Security scan access
# - compliance:read/write: Compliance management
# - repositories:read/write: Repository management

# Verify scopes were created
docker exec -it securestor-postgres-primary-1 psql -U securestor -d securestor \
  -c "SELECT name, resource, description FROM oauth2_scopes ORDER BY resource, name;"
```

#### Step 6: Start All Services
```bash
# Start with HA profile
docker-compose -f docker-compose.yml \
  -f docker-compose.override.yml \
  --profile ha \
  up -d

# Verify all services are healthy
docker-compose ps
```

#### Step 7: Verify Deployment
```bash
# Check API health
curl https://your-domain.com/health

# Check tenant validation
curl https://your-domain.com/api/v1/tenants/validate/production

# Test login
curl -X POST https://your-domain.com/api/v1/auth/login \
  -H "Content-Type: application/json" \
  -d '{"username":"admin","password":"CHANGE_THIS_PASSWORD"}'
```

### 4. Post-Deployment Configuration

#### Enable Monitoring
```bash
# Configure Prometheus/Grafana
docker-compose -f monitoring.yml up -d

# Configure alerts
cp configs/alerts.example.yml configs/alerts.yml
```

#### Configure Backups
```bash
# Setup automated backups
cat > /etc/cron.daily/securestor-backup <<'EOF'
#!/bin/bash
DATE=$(date +%Y%m%d_%H%M%S)
docker exec securestor-postgres-primary-1 \
  pg_dump -U securestor securestor > /data/backups/securestor_${DATE}.sql
gzip /data/backups/securestor_${DATE}.sql
# Keep only last 30 days
find /data/backups -name "*.sql.gz" -mtime +30 -delete
EOF
chmod +x /etc/cron.daily/securestor-backup
```

#### Configure Log Rotation
```bash
cat > /etc/logrotate.d/securestor <<EOF
/var/log/securestor/*.log {
    daily
    rotate 30
    compress
    delaycompress
    notifempty
    create 0644 root root
    sharedscripts
    postrotate
        docker-compose -f /opt/securestor/docker-compose.yml restart nginx-lb
    endscript
}
EOF
```

### 5. Security Hardening

#### Firewall Configuration
```bash
# Allow only necessary ports
sudo ufw allow 22/tcp   # SSH
sudo ufw allow 80/tcp   # HTTP
sudo ufw allow 443/tcp  # HTTPS
sudo ufw enable
```

#### Disable Demo/Test Features
```bash
# Remove demo data scripts from production
rm scripts/populate_demo_data.sh

# Disable debug endpoints in nginx
# Edit configs/nginx-ha.conf and remove /debug endpoints
```

#### Regular Security Updates
```bash
# Create update script
cat > /opt/securestor/update.sh <<'EOF'
#!/bin/bash
cd /opt/securestor
docker-compose pull
docker-compose -f docker-compose.yml --profile ha up -d
docker system prune -f
EOF
chmod +x /opt/securestor/update.sh
```

### 6. Things to AVOID in Production

❌ **DO NOT:**
- Run `populate_demo_data.sh` - creates test tenants and users
- Use default passwords from docker-compose.yml
- Expose database ports externally (5432, 6379)
- Run without SSL/TLS certificates
- Use `latest` tags for Docker images
- Skip backup configuration
- Deploy without monitoring
- Allow direct database access from internet

✅ **DO:**
- Use strong, randomly generated passwords
- Enable SSL/TLS for all connections
- Configure regular automated backups
- Set up monitoring and alerting
- Use specific version tags for images
- Implement proper log rotation
- Configure firewall rules
- Use secrets management (HashiCorp Vault, AWS Secrets Manager, etc.)
- Test disaster recovery procedures
- Document your specific configuration

### 7. Maintenance Procedures

#### Backup Verification (Weekly)
```bash
# Test backup restoration
docker exec securestor-postgres-primary-1 \
  psql -U securestor -d securestor_test < /data/backups/latest.sql
```

#### Security Patches (Monthly)
```bash
# Update base images
docker-compose pull
docker-compose -f docker-compose.yml --profile ha up -d
```

#### Database Maintenance (Monthly)
```bash
# Vacuum and analyze
docker exec securestor-postgres-primary-1 \
  psql -U securestor -d securestor -c "VACUUM ANALYZE;"
```

## Production Deployment Script

Create `scripts/deploy_production.sh`:
```bash
#!/bin/bash
set -e

echo "🚀 Starting SecureStor Production Deployment"

# Check prerequisites
if [ ! -f .env.production ]; then
    echo "❌ .env.production not found!"
    exit 1
fi

# Load production environment
source .env.production

# Validate required variables
required_vars=("POSTGRES_PASSWORD" "JWT_SECRET" "ENCRYPTION_KEY")
for var in "${required_vars[@]}"; do
    if [ -z "${!var}" ]; then
        echo "❌ Required variable $var not set!"
        exit 1
    fi
done

# Build and start services
echo "📦 Building production images..."
docker-compose -f docker-compose.yml --profile ha build --no-cache

echo "🚀 Starting services..."
docker-compose -f docker-compose.yml --profile ha up -d

echo "⏳ Waiting for services to be healthy..."
sleep 30

# Verify deployment
echo "✅ Verifying deployment..."
if curl -f http://localhost/health; then
    echo "✅ Deployment successful!"
else
    echo "❌ Health check failed!"
    exit 1
fi

echo "
✅ Production deployment complete!

Next steps:
1. Configure SSL certificates
2. Create admin user: ./scripts/setup_admin.sh
3. Configure backups
4. Set up monitoring
"
```

## Quick Start for Production

```bash
# 1. Clone and configure
git clone <repo> /opt/securestor
cd /opt/securestor

# 2. Create production config
cp .env.example .env.production
# Edit .env.production with strong passwords

# 3. Generate secrets
./scripts/generate_secrets.sh

# 4. Deploy
./scripts/deploy_production.sh

# 5. Create admin user (one-time)
./scripts/setup_admin.sh

# 6. Configure backups and monitoring
./scripts/setup_monitoring.sh
```
