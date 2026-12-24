#!/bin/bash

# Quick Remote Proxy Tester
# Simple interactive script to test NPM, Maven, and PyPI proxies

set -e

GREEN='\033[0;32m'
RED='\033[0;31m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
NC='\033[0m'

echo ""
echo "=========================================="
echo "🚀 Remote Proxy Quick Tester"
echo "=========================================="
echo ""

# Get auth token
if [ -z "$AUTH_TOKEN" ]; then
    echo "📋 First, get your auth token:"
    echo ""
    echo "  1. Open: http://default.localhost:3000"
    echo "  2. Login with your credentials"
    echo "  3. Open browser console (F12)"
    echo "  4. Run: localStorage.getItem('auth_token')"
    echo "  5. Copy the token value"
    echo ""
    read -p "🔑 Paste your auth token: " AUTH_TOKEN
    echo ""
    
    if [ -z "$AUTH_TOKEN" ]; then
        echo "${RED}❌ No token provided. Exiting.${NC}"
        exit 1
    fi
fi

export AUTH_TOKEN

echo "${GREEN}✅ Token set${NC}"
echo ""

# Function to test a proxy
test_proxy() {
    local name=$1
    local url=$2
    local description=$3
    
    echo "=========================================="
    echo "📦 Testing: $name"
    echo "📝 $description"
    echo "=========================================="
    echo ""
    
    # First request
    echo "⏱️  Request 1 (cache MISS - fetching from internet)..."
    START=$(perl -MTime::HiRes=time -e 'printf "%.0f\n", time * 1000')
    HTTP_CODE=$(curl -s -w "%{http_code}" -o /tmp/proxy_test1.txt \
        -H "Authorization: Bearer $AUTH_TOKEN" \
        "$url" 2>/dev/null || echo "000")
    END=$(perl -MTime::HiRes=time -e 'printf "%.0f\n", time * 1000')
    TIME1=$(( END - START ))
    
    if [ "$HTTP_CODE" = "200" ]; then
        SIZE1=$(wc -c < /tmp/proxy_test1.txt | tr -d ' ')
        echo "${GREEN}✅ Success${NC} - ${TIME1}ms - ${SIZE1} bytes"
    else
        echo "${RED}❌ Failed${NC} - HTTP $HTTP_CODE"
        cat /tmp/proxy_test1.txt
        return
    fi
    
    # Wait a bit
    sleep 1
    
    # Second request
    echo "⏱️  Request 2 (cache HIT - should be much faster)..."
    START=$(perl -MTime::HiRes=time -e 'printf "%.0f\n", time * 1000')
    HTTP_CODE=$(curl -s -w "%{http_code}" -o /tmp/proxy_test2.txt \
        -H "Authorization: Bearer $AUTH_TOKEN" \
        "$url" 2>/dev/null || echo "000")
    END=$(perl -MTime::HiRes=time -e 'printf "%.0f\n", time * 1000')
    TIME2=$(( END - START ))
    
    if [ "$HTTP_CODE" = "200" ]; then
        SIZE2=$(wc -c < /tmp/proxy_test2.txt | tr -d ' ')
        echo "${GREEN}✅ Success${NC} - ${TIME2}ms - ${SIZE2} bytes"
        
        # Calculate improvement
        if [ $TIME1 -gt 0 ] && [ $TIME2 -gt 0 ] && [ $TIME1 -gt $TIME2 ]; then
            IMPROVEMENT=$(( (TIME1 - TIME2) * 100 / TIME1 ))
            SPEEDUP=$(( TIME1 * 100 / TIME2 ))
            echo ""
            echo "${BLUE}📊 Performance:${NC}"
            echo "   First request:  ${TIME1}ms"
            echo "   Second request: ${TIME2}ms"
            echo "   ${GREEN}Improvement: ${IMPROVEMENT}% faster${NC}"
            echo "   ${GREEN}Speedup: ${SPEEDUP}% of original time${NC}"
        fi
        
        # Verify content
        if cmp -s /tmp/proxy_test1.txt /tmp/proxy_test2.txt; then
            echo "   ${GREEN}✅ Content identical${NC} - Cache working correctly"
        else
            echo "   ${YELLOW}⚠️  Content differs${NC}"
        fi
    else
        echo "${RED}❌ Failed${NC} - HTTP $HTTP_CODE"
        cat /tmp/proxy_test2.txt
    fi
    
    echo ""
}

# Menu
while true; do
    echo ""
    echo "=========================================="
    echo "📋 Select Proxy to Test"
    echo "=========================================="
    echo ""
    echo "1. 📦 NPM Proxy (Express.js package)"
    echo "2. ☕ Maven Proxy (JUnit library)"
    echo "3. 🐍 PyPI Proxy (Requests package)"
    echo "4. 🔄 Test All (recommended)"
    echo "5. 📊 View Cache Stats"
    echo "6. 🗑️  Clear Redis Cache"
    echo "7. 🚪 Exit"
    echo ""
    read -p "Enter choice (1-7): " CHOICE
    echo ""
    
    case $CHOICE in
        1)
            test_proxy "NPM Proxy" \
                "http://localhost/api/v1/proxy/npm/express" \
                "Fetching Express.js package metadata"
            ;;
        2)
            test_proxy "Maven Proxy" \
                "http://localhost/api/v1/proxy/maven/junit/junit/4.13.2/junit-4.13.2.pom" \
                "Fetching JUnit 4.13.2 POM file"
            ;;
        3)
            test_proxy "PyPI Proxy" \
                "http://localhost/api/v1/proxy/pypi/simple/requests/" \
                "Fetching Requests package index"
            ;;
        4)
            test_proxy "NPM Proxy" \
                "http://localhost/api/v1/proxy/npm/express" \
                "Fetching Express.js package"
            
            test_proxy "Maven Proxy" \
                "http://localhost/api/v1/proxy/maven/junit/junit/4.13.2/junit-4.13.2.pom" \
                "Fetching JUnit POM"
            
            test_proxy "PyPI Proxy" \
                "http://localhost/api/v1/proxy/pypi/simple/requests/" \
                "Fetching Requests package"
            
            echo ""
            echo "${GREEN}=========================================="
            echo "✅ All tests completed!"
            echo "==========================================${NC}"
            ;;
        5)
            echo "=========================================="
            echo "📊 Cache Statistics"
            echo "=========================================="
            echo ""
            
            echo "🔢 Total Redis keys:"
            TOTAL_KEYS=$(docker-compose exec -T redis-master redis-cli --no-auth-warning DBSIZE 2>/dev/null || echo "Error")
            echo "   $TOTAL_KEYS"
            echo ""
            
            echo "📦 NPM cache entries:"
            NPM_COUNT=$(docker-compose exec -T redis-master redis-cli --no-auth-warning KEYS "npm:*" 2>/dev/null | wc -l | tr -d ' ')
            echo "   $NPM_COUNT entries"
            docker-compose exec -T redis-master redis-cli --no-auth-warning KEYS "npm:*" 2>/dev/null | head -3
            echo ""
            
            echo "☕ Maven cache entries:"
            MAVEN_COUNT=$(docker-compose exec -T redis-master redis-cli --no-auth-warning KEYS "maven:*" 2>/dev/null | wc -l | tr -d ' ')
            echo "   $MAVEN_COUNT entries"
            docker-compose exec -T redis-master redis-cli --no-auth-warning KEYS "maven:*" 2>/dev/null | head -3
            echo ""
            
            echo "🐍 PyPI cache entries:"
            PYPI_COUNT=$(docker-compose exec -T redis-master redis-cli --no-auth-warning KEYS "pypi:*" 2>/dev/null | wc -l | tr -d ' ')
            echo "   $PYPI_COUNT entries"
            docker-compose exec -T redis-master redis-cli --no-auth-warning KEYS "pypi:*" 2>/dev/null | head -3
            echo ""
            
            echo "📈 API Cache Stats:"
            curl -s -H "Authorization: Bearer $AUTH_TOKEN" \
                "http://localhost/api/v1/proxy/cache/stats" | jq '.' 2>/dev/null || echo "Unable to fetch API stats"
            ;;
        6)
            echo "⚠️  This will clear ALL cache entries from Redis"
            read -p "Are you sure? (yes/no): " CONFIRM
            if [ "$CONFIRM" = "yes" ]; then
                docker-compose exec -T redis-master redis-cli --no-auth-warning FLUSHDB 2>/dev/null
                echo "${GREEN}✅ Cache cleared${NC}"
            else
                echo "Cancelled"
            fi
            ;;
        7)
            echo "👋 Goodbye!"
            exit 0
            ;;
        *)
            echo "${RED}Invalid choice${NC}"
            ;;
    esac
    
    read -p "Press Enter to continue..."
done
