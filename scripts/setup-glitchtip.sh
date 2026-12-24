#!/bin/bash
# GlitchTip Quick Start Script
# Deploys open-source error tracking (Sentry alternative)

set -e

echo "🚀 GlitchTip - Open Source Error Tracking Setup"
echo "================================================"
echo ""

# Check if Docker is running
if ! docker info > /dev/null 2>&1; then
    echo "❌ Error: Docker is not running. Please start Docker and try again."
    exit 1
fi

# Secrets, created once (PostgreSQL keeps the password of its first start)
if [ ! -f .env.glitchtip ]; then
    if docker volume ls -q | grep -q 'glitchtip-postgres-data$'; then
        echo "A GlitchTip database exists already. Create .env.glitchtip with its GLITCHTIP_DB_PASSWORD"
        echo "(earlier versions used: glitchtip_password) and a random GLITCHTIP_SECRET_KEY."
        exit 1
    fi
    (umask 077; printf 'GLITCHTIP_DB_PASSWORD=%s\nGLITCHTIP_SECRET_KEY=%s\n' "$(openssl rand -hex 24)" "$(openssl rand -hex 32)" > .env.glitchtip)
fi

# Start GlitchTip services
echo "📦 Starting GlitchTip services..."
docker-compose --env-file .env.glitchtip -f docker-compose.glitchtip.yml up -d

echo ""
echo "⏳ Waiting for services to be ready..."
sleep 10

# Run migrations
echo "🔄 Running database migrations..."
docker exec glitchtip-web ./manage.py migrate

echo ""
echo "✅ GlitchTip is now running!"
echo ""
echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
echo "  Next Steps:"
echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
echo ""
echo "1. Create admin user:"
echo "   docker exec -it glitchtip-web ./manage.py createsuperuser"
echo ""
echo "2. Access GlitchTip UI:"
echo "   http://localhost:8000"
echo ""
echo "3. Login → Create Organization → Create Project → Copy DSN"
echo ""
echo "4. Update frontend/.env:"
echo "   REACT_APP_SENTRY_DSN=http://[key]@localhost:8000/[project]"
echo ""
echo "5. No code changes needed! The existing Sentry SDK works with GlitchTip."
echo ""
echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
echo ""
echo "📚 Documentation:"
echo "   - Full Guide: docs/ERROR_TRACKING_ALTERNATIVES.md"
echo "   - GlitchTip Docs: https://glitchtip.com/documentation"
echo ""
echo "🛠️  Management Commands:"
echo "   - Stop:   docker-compose --env-file .env.glitchtip -f docker-compose.glitchtip.yml stop"
echo "   - Logs:   docker-compose --env-file .env.glitchtip -f docker-compose.glitchtip.yml logs -f"
echo "   - Delete: docker-compose --env-file .env.glitchtip -f docker-compose.glitchtip.yml down -v"
echo ""
echo "💰 Cost: FREE forever (self-hosted, unlimited errors)"
echo "   vs Sentry: $26-$80/month"
echo ""
