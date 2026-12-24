#!/bin/bash

# SecureStor - Quick Setup: Automated Backups

set -e

echo "╔════════════════════════════════════════════════════════════╗"
echo "║   SecureStor Backup Configuration                         ║"
echo "╚════════════════════════════════════════════════════════════╝"
echo ""

# Configuration
BACKUP_DIR="${1:-$HOME/securestor_backups}"
RETENTION_DAYS="${2:-30}"

# ==============================================================================
# Create Backup Directory
# ==============================================================================

echo "📁 Creating backup directory: $BACKUP_DIR"
mkdir -p "$BACKUP_DIR"
chmod 700 "$BACKUP_DIR"

echo "✓ Backup directory created"

# ==============================================================================
# Create Backup Script
# ==============================================================================

cat > "$BACKUP_DIR/backup.sh" <<'BACKUP_SCRIPT'
#!/bin/bash

# SecureStor Automated Backup Script
# Created by setup-backup.sh

set -e

# Configuration
BACKUP_DIR="__BACKUP_DIR__"
RETENTION_DAYS=__RETENTION_DAYS__
DATE=$(date +%Y%m%d_%H%M%S)
LOG_FILE="$BACKUP_DIR/backup.log"

# Logging function
log() {
    echo "[$(date '+%Y-%m-%d %H:%M:%S')] $1" | tee -a "$LOG_FILE"
}

log "=========================================="
log "SecureStor Backup Started"
log "=========================================="

# ==============================================================================
# Database Backup
# ==============================================================================

log "Backing up PostgreSQL database..."

docker exec securestor-postgres-primary-1 bash -c "
    PGPASSWORD=securestor123 pg_dump -U securestor -d securestor \
        --format=custom \
        --compress=9 \
        --verbose
" > "$BACKUP_DIR/db_${DATE}.dump" 2>> "$LOG_FILE"

if [ $? -eq 0 ]; then
    DB_SIZE=$(du -h "$BACKUP_DIR/db_${DATE}.dump" | cut -f1)
    log "✓ Database backup completed: db_${DATE}.dump ($DB_SIZE)"
else
    log "✗ Database backup failed!"
    exit 1
fi

# ==============================================================================
# Artifact Storage Backup
# ==============================================================================

log "Backing up artifact storage..."

docker run --rm \
    -v securestor_artifact_data:/data:ro \
    -v "$BACKUP_DIR":/backup \
    alpine tar czf "/backup/artifacts_${DATE}.tar.gz" -C /data . 2>> "$LOG_FILE"

if [ $? -eq 0 ]; then
    ARTIFACTS_SIZE=$(du -h "$BACKUP_DIR/artifacts_${DATE}.tar.gz" | cut -f1)
    log "✓ Artifacts backup completed: artifacts_${DATE}.tar.gz ($ARTIFACTS_SIZE)"
else
    log "✗ Artifacts backup failed!"
    exit 1
fi

# ==============================================================================
# Configuration Backup
# ==============================================================================

log "Backing up configuration files..."

# Backup docker-compose files
mkdir -p "$BACKUP_DIR/config_${DATE}"
cp -r ${SECURESTOR_DIR:-.}/docker-compose*.yml "$BACKUP_DIR/config_${DATE}/" 2>/dev/null || true
cp ${SECURESTOR_DIR:-.}/.env* "$BACKUP_DIR/config_${DATE}/" 2>/dev/null || true

tar czf "$BACKUP_DIR/config_${DATE}.tar.gz" -C "$BACKUP_DIR" "config_${DATE}"
rm -rf "$BACKUP_DIR/config_${DATE}"

if [ $? -eq 0 ]; then
    CONFIG_SIZE=$(du -h "$BACKUP_DIR/config_${DATE}.tar.gz" | cut -f1)
    log "✓ Configuration backup completed: config_${DATE}.tar.gz ($CONFIG_SIZE)"
else
    log "⚠ Configuration backup failed (non-critical)"
fi

# ==============================================================================
# Cleanup Old Backups
# ==============================================================================

log "Cleaning up backups older than ${RETENTION_DAYS} days..."

find "$BACKUP_DIR" -name "db_*.dump" -mtime +${RETENTION_DAYS} -delete
find "$BACKUP_DIR" -name "artifacts_*.tar.gz" -mtime +${RETENTION_DAYS} -delete
find "$BACKUP_DIR" -name "config_*.tar.gz" -mtime +${RETENTION_DAYS} -delete

log "✓ Cleanup completed"

# ==============================================================================
# Verify Backups
# ==============================================================================

log "Verifying backup integrity..."

# Test database backup
docker run --rm \
    -v "$BACKUP_DIR":/backups:ro \
    postgres:15-alpine \
    pg_restore --list "/backups/db_${DATE}.dump" > /dev/null 2>&1

if [ $? -eq 0 ]; then
    log "✓ Database backup integrity verified"
else
    log "✗ Database backup integrity check failed!"
    exit 1
fi

# Test artifacts backup
tar tzf "$BACKUP_DIR/artifacts_${DATE}.tar.gz" > /dev/null 2>&1

if [ $? -eq 0 ]; then
    log "✓ Artifacts backup integrity verified"
else
    log "✗ Artifacts backup integrity check failed!"
    exit 1
fi

# ==============================================================================
# Summary
# ==============================================================================

TOTAL_SIZE=$(du -sh "$BACKUP_DIR" | cut -f1)

log "=========================================="
log "Backup Summary:"
log "  Date: $DATE"
log "  Location: $BACKUP_DIR"
log "  Total Size: $TOTAL_SIZE"
log "  Retention: $RETENTION_DAYS days"
log "=========================================="
log "✅ Backup completed successfully!"
log ""
BACKUP_SCRIPT

# Replace placeholders
sed -i.bak "s|__BACKUP_DIR__|$BACKUP_DIR|g" "$BACKUP_DIR/backup.sh"
sed -i.bak "s|__RETENTION_DAYS__|$RETENTION_DAYS|g" "$BACKUP_DIR/backup.sh"
rm "$BACKUP_DIR/backup.sh.bak"

chmod +x "$BACKUP_DIR/backup.sh"

echo "✓ Backup script created: $BACKUP_DIR/backup.sh"

# ==============================================================================
# Create Restore Script
# ==============================================================================

cat > "$BACKUP_DIR/restore.sh" <<'RESTORE_SCRIPT'
#!/bin/bash

# SecureStor Restore Script

set -e

BACKUP_DIR="__BACKUP_DIR__"

echo "╔════════════════════════════════════════════════════════════╗"
echo "║   SecureStor Restore                                       ║"
echo "╚════════════════════════════════════════════════════════════╝"
echo ""

# List available backups
echo "Available database backups:"
echo ""
ls -lhrt "$BACKUP_DIR"/db_*.dump | tail -10 | awk '{print NR") "$9" ("$5")"}'
echo ""

read -p "Select backup number to restore (or press Enter for latest): " BACKUP_NUM

if [ -z "$BACKUP_NUM" ]; then
    DB_BACKUP=$(ls -t "$BACKUP_DIR"/db_*.dump | head -1)
else
    DB_BACKUP=$(ls -t "$BACKUP_DIR"/db_*.dump | sed -n "${BACKUP_NUM}p")
fi

echo ""
echo "Selected backup: $(basename $DB_BACKUP)"
echo ""

read -p "⚠️  WARNING: This will OVERWRITE the current database. Continue? (yes/no): " CONFIRM

if [ "$CONFIRM" != "yes" ]; then
    echo "Restore cancelled."
    exit 1
fi

echo ""
echo "🔄 Restoring database..."

# Stop API containers to prevent connections
docker compose stop api-1 api-2 api-3

# Drop and recreate database
docker exec securestor-postgres-primary-1 bash -c "
    PGPASSWORD=securestor123 psql -U securestor -d postgres -c 'DROP DATABASE IF EXISTS securestor;'
    PGPASSWORD=securestor123 psql -U securestor -d postgres -c 'CREATE DATABASE securestor;'
"

# Restore database
docker exec -i securestor-postgres-primary-1 bash -c "
    PGPASSWORD=securestor123 pg_restore -U securestor -d securestor --verbose
" < "$DB_BACKUP"

echo "✓ Database restored"

# Find matching artifacts backup
BACKUP_DATE=$(basename "$DB_BACKUP" | sed 's/db_\(.*\)\.dump/\1/')
ARTIFACTS_BACKUP="$BACKUP_DIR/artifacts_${BACKUP_DATE}.tar.gz"

if [ -f "$ARTIFACTS_BACKUP" ]; then
    echo ""
    read -p "Restore artifacts from same backup? (yes/no): " RESTORE_ARTIFACTS
    
    if [ "$RESTORE_ARTIFACTS" = "yes" ]; then
        echo "🔄 Restoring artifacts..."
        
        docker run --rm \
            -v securestor_artifact_data:/data \
            -v "$BACKUP_DIR":/backup:ro \
            alpine sh -c "rm -rf /data/* && tar xzf /backup/artifacts_${BACKUP_DATE}.tar.gz -C /data"
        
        echo "✓ Artifacts restored"
    fi
fi

# Restart API containers
docker compose start api-1 api-2 api-3

echo ""
echo "✅ Restore completed successfully!"
echo ""
echo "Verify the restore:"
echo "  curl http://localhost:8080/api/v1/health"
echo ""
RESTORE_SCRIPT

sed -i.bak "s|__BACKUP_DIR__|$BACKUP_DIR|g" "$BACKUP_DIR/restore.sh"
rm "$BACKUP_DIR/restore.sh.bak"

chmod +x "$BACKUP_DIR/restore.sh"

echo "✓ Restore script created: $BACKUP_DIR/restore.sh"

# ==============================================================================
# Test Backup
# ==============================================================================

echo ""
echo "🧪 Running test backup..."
echo ""

bash "$BACKUP_DIR/backup.sh"

if [ $? -eq 0 ]; then
    echo ""
    echo "✅ Test backup successful!"
else
    echo ""
    echo "❌ Test backup failed. Please check the configuration."
    exit 1
fi

# ==============================================================================
# Setup Cron Job
# ==============================================================================

echo ""
echo "⏰ Setting up automated backups..."
echo ""

CRON_JOB="0 2 * * * $BACKUP_DIR/backup.sh >> $BACKUP_DIR/backup.log 2>&1"

# Check if cron job already exists
if crontab -l 2>/dev/null | grep -q "$BACKUP_DIR/backup.sh"; then
    echo "ℹ️  Backup cron job already exists"
else
    # Add cron job
    (crontab -l 2>/dev/null; echo "$CRON_JOB") | crontab -
    echo "✓ Automated backup scheduled (daily at 2:00 AM)"
fi

# ==============================================================================
# Summary
# ==============================================================================

echo ""
echo "╔════════════════════════════════════════════════════════════╗"
echo "║   Backup Setup Complete                                    ║"
echo "╚════════════════════════════════════════════════════════════╝"
echo ""
echo "  📁 Backup Location:  $BACKUP_DIR"
echo "  🔄 Retention Period: $RETENTION_DAYS days"
echo "  ⏰ Schedule:         Daily at 2:00 AM"
echo ""
echo "╔════════════════════════════════════════════════════════════╗"
echo "║   Available Commands                                       ║"
echo "╚════════════════════════════════════════════════════════════╝"
echo ""
echo "  Manual Backup:         $BACKUP_DIR/backup.sh"
echo "  Restore from Backup:   $BACKUP_DIR/restore.sh"
echo "  View Backup Log:       tail -f $BACKUP_DIR/backup.log"
echo "  List Backups:          ls -lh $BACKUP_DIR/*.dump"
echo ""
echo "╔════════════════════════════════════════════════════════════╗"
echo "║   Backup Monitoring                                         ║"
echo "╚════════════════════════════════════════════════════════════╝"
echo ""
echo "  Check crontab:         crontab -l | grep backup"
echo "  Test backup:           $BACKUP_DIR/backup.sh"
echo "  Verify backup:         ls -lhrt $BACKUP_DIR/"
echo ""
echo "⚠️  IMPORTANT:"
echo "  - Test restore procedure regularly"
echo "  - Consider off-site backup replication"
echo "  - Monitor backup.log for failures"
echo "  - Verify backup integrity weekly"
echo ""
