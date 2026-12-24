#!/bin/bash

echo "=================================================="
echo "AI Model Repository Type Verification"
echo "=================================================="
echo ""

# Check if API is running
echo "→ Checking API health..."
HEALTH=$(curl -s http://localhost/health)
if [[ "$HEALTH" == *"alive"*"true"* ]]; then
    echo "✓ API is running"
else
    echo "✗ API is not responding"
    exit 1
fi

# Check if model type is in validation
echo ""
echo "→ Checking if 'model' type is in API binary..."
MODEL_CHECK=$(docker exec securestor-api-1-1 strings /root/main | grep "oneof=docker" | grep "model")
if [[ -n "$MODEL_CHECK" ]]; then
    echo "✓ Found validation: $MODEL_CHECK"
    echo "✓ 'model' repository type is supported"
else
    echo "✗ 'model' type not found in validation"
    exit 1
fi

# Check validation package
echo ""
echo "→ Checking validation package..."
VALID_TYPES=$(docker exec securestor-api-1-1 strings /root/main | grep "docker.*npm.*maven.*pypi.*helm.*generic" | head -1)
if [[ "$VALID_TYPES" == *"model"* ]]; then
    echo "✓ Validation includes: docker, npm, maven, pypi, helm, generic, model"
else
    echo "✗ Validation missing 'model' type"
    exit 1
fi

echo ""
echo "=================================================="
echo "Verification Complete!"
echo "=================================================="
echo ""
echo "✓ All checks passed"
echo "✓ API supports 'model' repository type"
echo ""
echo "Next steps:"
echo "  1. Open http://localhost:3000"
echo "  2. Login with admin/admin123"
echo "  3. Create Repository"
echo "  4. Select type: 'model'"
echo "  5. Fill in name (e.g., 'ml-models')"
echo "  6. Repository type: 'local'"
echo "  7. Click Create"
echo ""
echo "The 'invalid repository type' error should be resolved!"
echo ""
