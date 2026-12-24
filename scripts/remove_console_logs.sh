#!/bin/bash

# Script to remove all console.log/debug/info/warn/error statements from frontend
# for production-ready enterprise-grade secure application

echo "Removing console statements from frontend..."

# Find all JS/JSX/TS/TSX files and remove console statements
find frontend/src -type f \( -name "*.js" -o -name "*.jsx" -o -name "*.ts" -o -name "*.tsx" \) -print0 | while IFS= read -r -d '' file; do
    # Create backup
    cp "$file" "$file.bak"
    
    # Remove console.log, console.debug, console.info statements (but keep console.error and console.warn in production)
    # Remove entire console.log lines
    sed -i '' '/^[[:space:]]*console\.log(/d' "$file"
    sed -i '' '/^[[:space:]]*console\.debug(/d' "$file"
    sed -i '' '/^[[:space:]]*console\.info(/d' "$file"
    
    # Remove inline console.log
    sed -i '' 's/console\.log([^;]*);*//g' "$file"
    sed -i '' 's/console\.debug([^;]*);*//g' "$file"
    sed -i '' 's/console\.info([^;]*);*//g' "$file"
    
    # Check if file changed
    if ! cmp -s "$file" "$file.bak"; then
        echo "Updated: $file"
    fi
    
    # Remove backup
    rm "$file.bak"
done

echo "Done! Console logs removed from frontend."
echo "Note: console.error and console.warn kept for production error tracking"
