#!/bin/bash
# Sync artifacts from local storage to MinIO
# This is a temporary workaround until S3 replication is integrated into the replication service

set -e

MINIO_CONTAINER="unruffled_keller"
LOCAL_STORAGE="${SECURESTOR_DIR:-.}/data"
MINIO_BUCKET="replicate"

echo "🔄 Starting sync to MinIO..."

# Check if MinIO container is running
if ! docker ps | grep -q "$MINIO_CONTAINER"; then
    echo "❌ MinIO container '$MINIO_CONTAINER' is not running"
    exit 1
fi

# Find all files in local storage nodes
echo "📦 Finding artifacts in local storage..."
find "$LOCAL_STORAGE/node1" "$LOCAL_STORAGE/node2" "$LOCAL_STORAGE/node3" -type f 2>/dev/null | while read -r file; do
    # Get relative path from node directory
    for node in node1 node2 node3; do
        if [[ "$file" == *"/$node/"* ]]; then
            relative_path="${file#*/$node/}"
            minio_path="local/$MINIO_BUCKET/$relative_path"
            
            # Copy file to MinIO container's temp directory
            temp_file="/tmp/sync_$(basename "$file")"
            docker cp "$file" "$MINIO_CONTAINER:$temp_file"
            
            # Upload to MinIO using mc
            if docker exec "$MINIO_CONTAINER" mc cp "$temp_file" "$minio_path" 2>/dev/null; then
                echo "✅ Synced: $relative_path"
            else
                echo "⚠️  Failed: $relative_path"
            fi
            
            # Cleanup temp file
            docker exec "$MINIO_CONTAINER" rm -f "$temp_file" 2>/dev/null
            
            break
        fi
    done
done

echo ""
echo "📊 MinIO bucket contents:"
docker exec "$MINIO_CONTAINER" mc ls "$MINIO_BUCKET/" --recursive 2>/dev/null | head -20

echo ""
echo "✅ Sync complete!"
