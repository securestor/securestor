#!/bin/bash

# Production-ready console log removal script
# Removes console.log, console.debug, console.info from frontend
# Keeps console.error and console.warn for production error tracking

echo "🔒 Removing development console logs from frontend..."
echo "Note: console.error and console.warn will be kept for production monitoring"
echo ""

FILES_MODIFIED=0

# Find all JS/JSX files
while IFS= read -r -d '' file; do
    # Create temp file
    TMPFILE=$(mktemp)
    
    # Process file:
    # 1. Remove lines that only contain console.log/debug/info
    # 2. Keep console.error and console.warn
    sed -E '/^[[:space:]]*console\.(log|debug|info)\(/d' "$file" > "$TMPFILE"
    
    # Check if file changed
    if ! cmp -s "$file" "$TMPFILE"; then
        cp "$TMPFILE" "$file"
        echo "✓ Cleaned: $file"
        ((FILES_MODIFIED++))
    fi
    
    rm "$TMPFILE"
done < <(find frontend/src -type f \( -name "*.js" -o -name "*.jsx" \) -print0)

echo ""
echo "✅ Complete! Modified $FILES_MODIFIED files"
echo ""
echo "Summary:"
echo "  - Removed console.log statements"
echo "  - Removed console.debug statements"
echo "  - Removed console.info statements"
echo "  - Kept console.error (for error tracking)"
echo "  - Kept console.warn (for warnings)"
echo ""
echo "Application is now production-ready!"
