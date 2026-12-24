#!/bin/bash

# SecureStor Community Edition Build Script
# Strips enterprise features and creates OSS-ready build

set -e

VERSION=${1:-"0.9.0-beta"}
BUILD_DIR="dist/community"
ENTERPRISE_DIR="dist/enterprise"

echo "=========================================="
echo "SecureStor Build System"
echo "Version: $VERSION"
echo "=========================================="

# Clean previous builds
echo "Cleaning previous builds..."
rm -rf dist/
mkdir -p $BUILD_DIR
mkdir -p $ENTERPRISE_DIR

# Build Community Edition (with build tags to exclude enterprise code)
echo ""
echo "Building Community Edition..."
echo "Features: Core artifact management, basic auth, single-tenant"

# Build binary with community tags
CGO_ENABLED=0 go build \
  -tags community \
  -ldflags="-X main.Version=$VERSION -X main.Edition=Community" \
  -o $BUILD_DIR/securestor \
  ./cmd/api

# Create stripped docker-compose for community
echo ""
echo "Creating Community docker-compose..."
cat > $BUILD_DIR/docker-compose.yml << 'EOF'
version: '3.8'

services:
  postgres-primary:
    image: postgres:15-alpine
    environment:
      POSTGRES_DB: securestor
      POSTGRES_USER: securestor
      POSTGRES_PASSWORD: ${DB_PASSWORD:-securestor123}
    volumes:
      - postgres-data:/var/lib/postgresql/data
    ports:
      - "5432:5432"
    healthcheck:
      test: ["CMD-SHELL", "pg_isready -U securestor"]
      interval: 10s
      timeout: 5s
      retries: 5

  redis-master:
    image: redis:7-alpine
    command: redis-server --appendonly yes
    volumes:
      - redis-data:/data
    ports:
      - "6379:6379"
    healthcheck:
      test: ["CMD", "redis-cli", "ping"]
      interval: 10s
      timeout: 5s
      retries: 5

  minio:
    image: minio/minio:latest
    command: server /data --console-address ":9001"
    environment:
      MINIO_ROOT_USER: ${MINIO_ROOT_USER:-minioadmin}
      MINIO_ROOT_PASSWORD: ${MINIO_ROOT_PASSWORD:-minioadmin}
    volumes:
      - minio-data:/data
    ports:
      - "9000:9000"
      - "9001:9001"
    healthcheck:
      test: ["CMD", "curl", "-f", "http://localhost:9000/minio/health/live"]
      interval: 30s
      timeout: 20s
      retries: 3

  api:
    build: .
    depends_on:
      postgres-primary:
        condition: service_healthy
      redis-master:
        condition: service_healthy
      minio:
        condition: service_healthy
    environment:
      DB_HOST: postgres-primary
      DB_PORT: 5432
      DB_USER: securestor
      DB_PASSWORD: ${DB_PASSWORD:-securestor123}
      DB_NAME: securestor
      REDIS_ADDR: redis-master:6379
      MINIO_ENDPOINT: minio:9000
      MINIO_ACCESS_KEY: ${MINIO_ROOT_USER:-minioadmin}
      MINIO_SECRET_KEY: ${MINIO_ROOT_PASSWORD:-minioadmin}
      JWT_SECRET: ${JWT_SECRET:-change-this-in-production}
      PORT: 8080
    ports:
      - "8080:8080"
    volumes:
      - ./data:/data
    healthcheck:
      test: ["CMD", "curl", "-f", "http://localhost:8080/api/v1/health"]
      interval: 30s
      timeout: 10s
      retries: 3

  frontend:
    build: ./frontend
    ports:
      - "3000:80"
    depends_on:
      - api
    environment:
      REACT_APP_API_URL: http://localhost:8080

volumes:
  postgres-data:
  redis-data:
  minio-data:
EOF

# Create community-specific .env.example
echo ""
echo "Creating Community .env.example..."
cat > $BUILD_DIR/.env.example << 'EOF'
# SecureStor Community Edition Configuration

# Database
DB_HOST=postgres-primary
DB_PORT=5432
DB_USER=securestor
DB_PASSWORD=securestor123
DB_NAME=securestor

# Redis Cache
REDIS_ADDR=redis-master:6379

# MinIO Storage
MINIO_ENDPOINT=minio:9000
MINIO_ACCESS_KEY=minioadmin
MINIO_SECRET_KEY=minioadmin
MINIO_USE_SSL=false

# API Configuration
PORT=8080
JWT_SECRET=change-this-in-production-please-use-a-strong-random-secret

# Features (Community Edition - do not change)
EDITION=community
ENABLE_SSO=false
ENABLE_SCANNING=false
ENABLE_REPLICATION=false
ENABLE_HA=false
EOF

# Create Community README
echo ""
echo "Creating Community README..."
cat > $BUILD_DIR/README.md << 'EOF'
# SecureStor Community Edition

Open-source artifact repository with multi-format support and proxy caching.

## Features

✅ Local repositories (npm, Maven, PyPI, Docker, Helm, generic)
✅ Remote proxy repositories with caching
✅ REST API + React UI
✅ Basic authentication (JWT)
✅ API key management
✅ Basic RBAC (admin, developer, viewer)
✅ Audit logging
✅ Docker Compose deployment
✅ MinIO backend storage

## Quick Start

```bash
# 1. Copy environment file
cp .env.example .env

# 2. Start services
docker-compose up -d

# 3. Access UI
open http://localhost:3000

# Default credentials
Username: admin
Password: admin123
```

## Upgrading to Enterprise

Need vulnerability scanning, SSO, HA, or compliance features?

Check out [SecureStor Enterprise](https://securestor.io/enterprise) for:
- Automated vulnerability scanning (Trivy, Grype, Snyk)
- SSO/OIDC integration (Okta, Azure AD, Google)
- High availability deployment (multi-node)
- Geo-replication (multi-region)
- Advanced compliance policies (NIST, PCI-DSS, SOC2)
- 24/7 support + SLA

[Compare Editions](https://securestor.io/pricing)

## Documentation

- [Installation Guide](https://docs.securestor.io/installation)
- [API Reference](https://docs.securestor.io/api)
- [Migration Guide](https://docs.securestor.io/migration)

## Community

- [GitHub](https://github.com/securestor/securestor)
- [Discord](https://discord.gg/securestor)
- [Documentation](https://docs.securestor.io)

## License

Apache 2.0 - See [LICENSE](LICENSE) file.
EOF

# Build Enterprise Edition (full featured)
echo ""
echo "Building Enterprise Edition..."
echo "Features: All community features + scanning, SSO, HA, replication"

CGO_ENABLED=0 go build \
  -tags enterprise \
  -ldflags="-X main.Version=$VERSION -X main.Edition=Enterprise" \
  -o $ENTERPRISE_DIR/securestor \
  ./cmd/api

# Copy full docker-compose for enterprise
echo ""
echo "Creating Enterprise deployment files..."
cp docker-compose.yml $ENTERPRISE_DIR/
cp -r configs/ $ENTERPRISE_DIR/

# Create license validation example
cat > $ENTERPRISE_DIR/enterprise.lic.example << 'EOF'
# SecureStor Enterprise License
# Contact: sales@securestor.io

LICENSE_KEY=XXXX-XXXX-XXXX-XXXX
CUSTOMER_NAME=Your Company
TIER=enterprise
MAX_NODES=3
EXPIRES=2026-12-31
FEATURES=scanning,sso,ha,replication,compliance
EOF

# Package Community Edition
echo ""
echo "Packaging Community Edition..."
cd $BUILD_DIR
tar -czf ../securestor-community-$VERSION.tar.gz ./*
cd ../../

# Package Enterprise Edition  
echo ""
echo "Packaging Enterprise Edition..."
cd $ENTERPRISE_DIR
tar -czf ../securestor-enterprise-$VERSION.tar.gz ./*
cd ../../

# Create checksums
echo ""
echo "Creating checksums..."
cd dist
sha256sum securestor-community-$VERSION.tar.gz > securestor-community-$VERSION.sha256
sha256sum securestor-enterprise-$VERSION.tar.gz > securestor-enterprise-$VERSION.sha256
cd ..

# Build summary
echo ""
echo "=========================================="
echo "Build Complete!"
echo "=========================================="
echo ""
echo "Community Edition:"
echo "  Binary: $BUILD_DIR/securestor"
echo "  Package: dist/securestor-community-$VERSION.tar.gz"
echo "  SHA256: dist/securestor-community-$VERSION.sha256"
echo ""
echo "Enterprise Edition:"
echo "  Binary: $ENTERPRISE_DIR/securestor"
echo "  Package: dist/securestor-enterprise-$VERSION.tar.gz"
echo "  SHA256: dist/securestor-enterprise-$VERSION.sha256"
echo ""
echo "Next steps:"
echo "1. Test community build: cd $BUILD_DIR && docker-compose up"
echo "2. Test enterprise build: cd $ENTERPRISE_DIR && docker-compose up"
echo "3. Push to Docker Hub: docker push securestor/securestor:$VERSION-community"
echo "4. Create GitHub release: gh release create v$VERSION"
echo ""
