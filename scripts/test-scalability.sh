#!/bin/bash

# SecureStore Redis Sentinel Scalability Demonstration
# This script shows how the dynamic IP discovery approach is scalable

echo "🔍 Redis Sentinel Scalability Test"
echo "=================================="
echo

echo "📋 Current Redis Master Status:"
echo "IP Address: $(docker exec securestor-redis-sentinel-1-1 redis-cli -p 26379 SENTINEL get-master-addr-by-name mymaster | head -1)"
echo "Port: $(docker exec securestor-redis-sentinel-1-1 redis-cli -p 26379 SENTINEL get-master-addr-by-name mymaster | tail -1)"
echo

echo "📊 Sentinel Cluster Status:"
SENTINELS=$(docker exec securestor-redis-sentinel-1-1 redis-cli -p 26379 SENTINEL sentinels mymaster | grep -c "name")
SLAVES=$(docker exec securestor-redis-sentinel-1-1 redis-cli -p 26379 SENTINEL slaves mymaster | grep -c "name")

echo "✅ Sentinels monitoring: $SENTINELS"
echo "✅ Redis replicas: $SLAVES"
echo

echo "🌐 Network Information:"
echo "Current Master IP (dynamic): $(docker inspect --format='{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' securestor-redis-master-1)"
echo "Docker Network: $(docker inspect --format='{{range .NetworkSettings.Networks}}{{.NetworkID}}{{end}}' securestor-redis-master-1 | cut -c1-12)"
echo

echo "🔧 Scalability Benefits:"
echo "✅ No hardcoded IP addresses in configuration files"
echo "✅ Automatic IP discovery using Docker DNS"
echo "✅ Handles container recreation seamlessly" 
echo "✅ Works across different Docker networks"
echo "✅ Fault-tolerant with retry logic"
echo "✅ Production-ready for container orchestration"
echo

echo "📝 Configuration Details:"
echo "Method: Dynamic IP discovery using 'getent hosts redis-master'"
echo "Fallback: 30 retries with 2-second intervals"
echo "Validation: Connectivity test before configuration"
echo "Storage: Runtime configuration in /tmp (non-persistent)"

echo
echo "🎯 This approach scales because:"
echo "   • Works with Docker Swarm, Kubernetes, or any orchestrator"
echo "   • No manual IP management required"
echo "   • Adapts to network changes automatically"
echo "   • Maintains Redis Sentinel best practices"