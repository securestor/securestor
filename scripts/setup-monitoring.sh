#!/bin/bash

# SecureStor - Quick Setup: Monitoring (Prometheus + Grafana)

set -e

echo "╔════════════════════════════════════════════════════════════╗"
echo "║   SecureStor Monitoring Setup (Prometheus + Grafana)      ║"
echo "╚════════════════════════════════════════════════════════════╝"
echo ""

# Create monitoring directory
mkdir -p monitoring/prometheus
mkdir -p monitoring/grafana/dashboards
mkdir -p monitoring/grafana/provisioning/datasources
mkdir -p monitoring/grafana/provisioning/dashboards

echo "📁 Created monitoring directories"

# ==============================================================================
# Prometheus Configuration
# ==============================================================================

cat > monitoring/prometheus/prometheus.yml <<'EOF'
global:
  scrape_interval: 15s
  evaluation_interval: 15s
  external_labels:
    cluster: 'securestor-production'
    replica: '1'

# Alertmanager configuration (optional)
# alerting:
#   alertmanagers:
#     - static_configs:
#         - targets: ['alertmanager:9093']

# Rule files (for alerting)
rule_files:
  - '/etc/prometheus/alerts/*.yml'

# Scrape configurations
scrape_configs:
  # Prometheus itself
  - job_name: 'prometheus'
    static_configs:
      - targets: ['localhost:9090']

  # SecureStor API instances
  - job_name: 'securestor-api'
    static_configs:
      - targets:
          - 'securestor-api-1-1:8080'
          - 'securestor-api-2-1:8080'
          - 'securestor-api-3-1:8080'
    metrics_path: '/metrics'
    scrape_interval: 10s

  # PostgreSQL Exporter
  - job_name: 'postgresql'
    static_configs:
      - targets: ['postgres-exporter:9187']
    scrape_interval: 30s

  # Redis Exporter
  - job_name: 'redis'
    static_configs:
      - targets: ['redis-exporter:9121']
    scrape_interval: 30s

  # Node Exporter (if available)
  - job_name: 'node'
    static_configs:
      - targets: ['node-exporter:9100']
    scrape_interval: 30s

  # Nginx Exporter
  - job_name: 'nginx'
    static_configs:
      - targets: ['nginx-exporter:9113']
    scrape_interval: 30s
EOF

echo "✓ Created Prometheus configuration"

# ==============================================================================
# Prometheus Alerts
# ==============================================================================

mkdir -p monitoring/prometheus/alerts

cat > monitoring/prometheus/alerts/securestor-alerts.yml <<'EOF'
groups:
  - name: securestor_api
    interval: 30s
    rules:
      # API Health
      - alert: APIDown
        expr: up{job="securestor-api"} == 0
        for: 1m
        labels:
          severity: critical
        annotations:
          summary: "SecureStor API instance down"
          description: "{{ $labels.instance }} has been down for more than 1 minute"

      # High Error Rate
      - alert: HighErrorRate
        expr: rate(http_requests_total{status=~"5.."}[5m]) > 0.05
        for: 5m
        labels:
          severity: warning
        annotations:
          summary: "High HTTP 5xx error rate"
          description: "Error rate is {{ $value }} errors/sec"

      # High Response Time
      - alert: HighResponseTime
        expr: histogram_quantile(0.95, rate(http_request_duration_seconds_bucket[5m])) > 2
        for: 10m
        labels:
          severity: warning
        annotations:
          summary: "High API response time"
          description: "95th percentile response time is {{ $value }}s"

  - name: database
    interval: 1m
    rules:
      # PostgreSQL Down
      - alert: PostgreSQLDown
        expr: up{job="postgresql"} == 0
        for: 1m
        labels:
          severity: critical
        annotations:
          summary: "PostgreSQL is down"

      # High Connection Usage
      - alert: HighDatabaseConnections
        expr: (pg_stat_database_numbackends / pg_settings_max_connections) > 0.8
        for: 5m
        labels:
          severity: warning
        annotations:
          summary: "PostgreSQL connection usage > 80%"

      # Replication Lag
      - alert: PostgreSQLReplicationLag
        expr: pg_replication_lag_seconds > 60
        for: 5m
        labels:
          severity: warning
        annotations:
          summary: "PostgreSQL replication lag > 60s"

  - name: redis
    interval: 1m
    rules:
      # Redis Down
      - alert: RedisDown
        expr: up{job="redis"} == 0
        for: 1m
        labels:
          severity: critical
        annotations:
          summary: "Redis is down"

      # High Memory Usage
      - alert: RedisHighMemoryUsage
        expr: (redis_memory_used_bytes / redis_memory_max_bytes) > 0.9
        for: 5m
        labels:
          severity: warning
        annotations:
          summary: "Redis memory usage > 90%"

      # Too Many Connections
      - alert: RedisTooManyConnections
        expr: redis_connected_clients > 1000
        for: 5m
        labels:
          severity: warning
        annotations:
          summary: "Redis has > 1000 connections"
EOF

echo "✓ Created Prometheus alert rules"

# ==============================================================================
# Grafana Datasource Configuration
# ==============================================================================

cat > monitoring/grafana/provisioning/datasources/prometheus.yml <<'EOF'
apiVersion: 1

datasources:
  - name: Prometheus
    type: prometheus
    access: proxy
    url: http://prometheus:9090
    isDefault: true
    editable: false
    jsonData:
      timeInterval: 15s
EOF

echo "✓ Created Grafana datasource configuration"

# ==============================================================================
# Grafana Dashboard Provisioning
# ==============================================================================

cat > monitoring/grafana/provisioning/dashboards/dashboards.yml <<'EOF'
apiVersion: 1

providers:
  - name: 'SecureStor Dashboards'
    orgId: 1
    folder: ''
    type: file
    disableDeletion: false
    updateIntervalSeconds: 10
    allowUiUpdates: true
    options:
      path: /var/lib/grafana/dashboards
EOF

echo "✓ Created Grafana dashboard provisioning"

# ==============================================================================
# Docker Compose for Monitoring Stack
# ==============================================================================

cat > monitoring/docker-compose.monitoring.yml <<'EOF'
version: '3.8'

networks:
  securestor:
    external: true
    name: securestor_securestor

services:
  prometheus:
    image: prom/prometheus:latest
    container_name: securestor-prometheus
    restart: unless-stopped
    command:
      - '--config.file=/etc/prometheus/prometheus.yml'
      - '--storage.tsdb.path=/prometheus'
      - '--web.console.libraries=/usr/share/prometheus/console_libraries'
      - '--web.console.templates=/usr/share/prometheus/consoles'
      - '--storage.tsdb.retention.time=30d'
      - '--web.enable-lifecycle'
    volumes:
      - ./prometheus/prometheus.yml:/etc/prometheus/prometheus.yml:ro
      - ./prometheus/alerts:/etc/prometheus/alerts:ro
      - prometheus_data:/prometheus
    ports:
      - "9090:9090"
    networks:
      - securestor
    healthcheck:
      test: ["CMD", "wget", "--quiet", "--tries=1", "--spider", "http://localhost:9090/-/healthy"]
      interval: 30s
      timeout: 10s
      retries: 3

  grafana:
    image: grafana/grafana:latest
    container_name: securestor-grafana
    restart: unless-stopped
    environment:
      - GF_SECURITY_ADMIN_USER=admin
      - GF_SECURITY_ADMIN_PASSWORD=admin
      - GF_USERS_ALLOW_SIGN_UP=false
      - GF_SERVER_ROOT_URL=http://localhost:3001
      - GF_INSTALL_PLUGINS=grafana-piechart-panel
    volumes:
      - grafana_data:/var/lib/grafana
      - ./grafana/provisioning:/etc/grafana/provisioning:ro
      - ./grafana/dashboards:/var/lib/grafana/dashboards:ro
    ports:
      - "3001:3000"
    networks:
      - securestor
    depends_on:
      - prometheus
    healthcheck:
      test: ["CMD", "wget", "--quiet", "--tries=1", "--spider", "http://localhost:3000/api/health"]
      interval: 30s
      timeout: 10s
      retries: 3

  # PostgreSQL Exporter
  postgres-exporter:
    image: prometheuscommunity/postgres-exporter:latest
    container_name: securestor-postgres-exporter
    restart: unless-stopped
    environment:
      DATA_SOURCE_NAME: "postgresql://securestor:securestor123@securestor-postgres-primary-1:5432/securestor?sslmode=disable"
    ports:
      - "9187:9187"
    networks:
      - securestor

  # Redis Exporter
  redis-exporter:
    image: oliver006/redis_exporter:latest
    container_name: securestor-redis-exporter
    restart: unless-stopped
    environment:
      REDIS_ADDR: "securestor-redis-master-1:6379"
    ports:
      - "9121:9121"
    networks:
      - securestor

  # Node Exporter (for host metrics)
  node-exporter:
    image: prom/node-exporter:latest
    container_name: securestor-node-exporter
    restart: unless-stopped
    command:
      - '--path.rootfs=/host'
    volumes:
      - '/:/host:ro,rslave'
    ports:
      - "9100:9100"
    networks:
      - securestor

volumes:
  prometheus_data:
    driver: local
  grafana_data:
    driver: local
EOF

echo "✓ Created monitoring Docker Compose file"

# ==============================================================================
# Start Monitoring Stack
# ==============================================================================

echo ""
echo "📊 Starting monitoring stack..."
echo ""

cd monitoring
docker compose -f docker-compose.monitoring.yml up -d

echo ""
echo "✅ Monitoring stack deployed successfully!"
echo ""
echo "╔════════════════════════════════════════════════════════════╗"
echo "║   Access URLs                                              ║"
echo "╚════════════════════════════════════════════════════════════╝"
echo ""
echo "  Prometheus:  http://localhost:9090"
echo "  Grafana:     http://localhost:3001"
echo "               (Login: admin / admin - CHANGE ON FIRST LOGIN)"
echo ""
echo "╔════════════════════════════════════════════════════════════╗"
echo "║   Next Steps                                               ║"
echo "╚════════════════════════════════════════════════════════════╝"
echo ""
echo "  1. Open Grafana: http://localhost:3001"
echo "  2. Login with admin/admin and change password"
echo "  3. Import dashboards:"
echo "     - PostgreSQL: Dashboard ID 9628"
echo "     - Redis: Dashboard ID 11835"
echo "     - Node Exporter: Dashboard ID 1860"
echo "  4. View metrics in Prometheus: http://localhost:9090"
echo "  5. Check alerts: http://localhost:9090/alerts"
echo ""
echo "  Add custom SecureStor dashboard: monitoring/grafana/dashboards/"
echo ""
