#!/bin/bash

# Function to display usage
usage() {
    echo "Usage: $0 [COMMAND]"
    echo ""
    echo "Commands:"
    echo "  setup       Run initial setup (default)"
    echo "  run         Run the API server"
    echo "  dev         Run with hot reload (requires air)"
    echo "  docker-up   Start Docker containers"
    echo "  docker-down Stop Docker containers"
    echo "  logs        View application logs"
    echo "  help        Show this help message"
    echo ""
    exit 1
}

# Parse command
COMMAND=${1:-setup}

case "$COMMAND" in
    run)
        echo "🚀 Starting SecureStor API..."
        cd "$(dirname "$0")/.." || exit 1
        go run cmd/api/main.go
        exit 0
        ;;
    dev)
        echo "🔥 Starting SecureStor API with hot reload..."
        cd "$(dirname "$0")/.." || exit 1
        if ! command -v air &> /dev/null; then
            echo "❌ air is not installed. Installing..."
            go install github.com/cosmtrek/air@latest
        fi
        air
        exit 0
        ;;
    docker-up)
        echo "🐳 Starting Docker containers..."
        cd "$(dirname "$0")/.." || exit 1
        docker compose up -d
        exit 0
        ;;
    docker-down)
        echo "🛑 Stopping Docker containers..."
        cd "$(dirname "$0")/.." || exit 1
        docker compose down
        exit 0
        ;;
    logs)
        echo "📋 Viewing Docker logs..."
        cd "$(dirname "$0")/.." || exit 1
        docker compose logs -f
        exit 0
        ;;
    help)
        usage
        ;;
    setup)
        # Continue with setup
        ;;
    *)
        echo "❌ Unknown command: $COMMAND"
        usage
        ;;
esac

echo "🚀 Setting up SecureStor Backend..."

# Check if Go is installed
if ! command -v go &> /dev/null; then
    echo "❌ Go is not installed. Please install Go 1.26 or later."
    exit 1
fi

# Check if Docker is installed
if ! command -v docker &> /dev/null; then
    echo "❌ Docker is not installed. Please install Docker."
    exit 1
fi

# Check if Docker Compose is installed
if ! command -v docker-compose &> /dev/null; then
    echo "❌ Docker Compose is not installed. Please install Docker Compose."
    exit 1
fi

echo "✅ Prerequisites check passed"

# Create .env file if it doesn't exist
if [ ! -f .env ]; then
    echo "📝 Creating .env file from .env.example..."
    cp .env.example .env
    echo "✅ .env file created"
else
    echo "ℹ️  .env file already exists"
fi

# Create storage directory
echo "📁 Creating storage directory..."
mkdir -p storage
echo "✅ Storage directory created"

# Download Go dependencies
echo "📦 Downloading Go dependencies..."
go mod download
echo "✅ Dependencies downloaded"

# Start Docker containers
echo "🐳 Starting Docker containers..."
./scripts/init-secrets.sh
sudo docker-compose --env-file .env.compose up -d
echo "✅ Docker containers started"

# Wait for PostgreSQL to be ready
echo "⏳ Waiting for PostgreSQL to be ready..."
sleep 10

# Note: Migrations run automatically when the Docker container starts
echo "✅ Docker containers are running and migrations will run automatically"

# Seed data (optional)
echo "🌱 Do you want to seed the database with sample data? (y/n)"
read -r response
if [[ "$response" =~ ^([yY][eE][sS]|[yY])$ ]]; then
    echo "Seeding database..."
    if [ -f scripts/seed_data.sql ]; then
        sudo docker-compose --env-file .env.compose exec -T postgres sh -c 'psql -U "$POSTGRES_USER" -d securestor' < scripts/seed_data.sql
        echo "✅ Database seeded"
    else
        echo "⚠️  seed_data.sql not found, skipping seeding"
    fi
fi

echo ""
echo "🎉 Setup complete!"
echo ""
echo "📝 Next steps:"
echo "1. Start the API: ./scripts/setup.sh run"
echo "   (or use: make run if you have make installed)"
echo "2. Use hot reload: ./scripts/setup.sh dev"
echo "   (or use: make dev)"
echo "3. API will be available at: http://localhost:8080"
echo "4. Health check: http://localhost:8080/api/v1/health"
echo ""
echo "🔧 Useful commands:"
echo "  - View logs: ./scripts/setup.sh logs"
echo "  - Stop services: ./scripts/setup.sh docker-down"
echo "  - Run tests: go test ./..."
echo ""
echo "💡 Tip: Run './scripts/setup.sh help' to see all available commands"
echo ""
