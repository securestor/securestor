#!/bin/bash
# Enterprise-grade encryption performance benchmarks
# Tests encryption/decryption throughput with large files

set -e

BASE_URL="${BASE_URL:-http://localhost:8080}"
ADMIN_TOKEN="${ADMIN_TOKEN:-}"
TEST_DIR="$(cd "$(dirname "$0")" && pwd)"
RESULTS_DIR="$TEST_DIR/test-results/performance-$(date +%Y%m%d-%H%M%S)"

echo "🧪 SecureStor Encryption Performance Benchmarks"
echo "================================================"
echo ""
echo "Test Configuration:"
echo "  Base URL: $BASE_URL"
echo "  Results: $RESULTS_DIR"
echo ""

mkdir -p "$RESULTS_DIR"

# Color codes
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
CYAN='\033[0;36m'
NC='\033[0m' # No Color

TESTS_RUN=0
BENCHMARKS_COMPLETED=0

# Performance targets (enterprise-grade)
TARGET_THROUGHPUT_GBPS=1.0  # 1 GB/s minimum
TARGET_OVERHEAD_MS=1.0       # <1ms overhead per artifact

get_admin_token() {
    if [ -z "$ADMIN_TOKEN" ]; then
        echo "⚙️  Logging in as admin..."
        response=$(curl -s -X POST "$BASE_URL/api/v1/auth/login" \
            -H "Content-Type: application/json" \
            -d '{
                "username": "admin",
                "password": "admin123"
            }')
        
        ADMIN_TOKEN=$(echo "$response" | jq -r '.token // empty')
        
        if [ -z "$ADMIN_TOKEN" ]; then
            echo -e "${RED}Failed to get admin token${NC}"
            exit 1
        fi
        echo "✓ Obtained admin token"
    fi
}

# Generate test file of specified size
generate_test_file() {
    local size_mb=$1
    local filename=$2
    
    echo "  Generating ${size_mb}MB test file..."
    dd if=/dev/urandom of="$filename" bs=1M count=$size_mb status=none 2>/dev/null
    echo "  ✓ Generated: $filename"
}

# Calculate throughput
calculate_throughput() {
    local size_bytes=$1
    local duration_seconds=$2
    
    local size_mb=$(echo "scale=2; $size_bytes / 1024 / 1024" | bc)
    local throughput_mbps=$(echo "scale=2; $size_mb / $duration_seconds" | bc)
    local throughput_gbps=$(echo "scale=3; $throughput_mbps / 1024" | bc)
    
    echo "$throughput_gbps"
}

# Benchmark encryption for a specific file size
benchmark_encryption() {
    local size_mb=$1
    local test_name="$2"
    
    echo ""
    echo -e "${CYAN}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${NC}"
    echo -e "${CYAN}Benchmark: $test_name (${size_mb}MB)${NC}"
    echo -e "${CYAN}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${NC}"
    
    TESTS_RUN=$((TESTS_RUN + 1))
    
    local test_file="$RESULTS_DIR/test_${size_mb}mb.bin"
    generate_test_file $size_mb "$test_file"
    
    local size_bytes=$(stat -f%z "$test_file" 2>/dev/null || stat -c%s "$test_file" 2>/dev/null)
    
    # Measure upload time (includes encryption)
    echo "  📤 Testing upload (encryption)..."
    local start_time=$(date +%s.%N)
    
    response=$(curl -s -w "\n%{http_code}" -X POST \
        "$BASE_URL/api/v1/artifacts/upload" \
        -H "Authorization: Bearer $ADMIN_TOKEN" \
        -F "file=@$test_file" \
        -F "repository=perf-test-repo" \
        -F "artifact_type=binary")
    
    local end_time=$(date +%s.%N)
    local http_code=$(echo "$response" | tail -n1)
    local body=$(echo "$response" | head -n-1)
    
    if [ "$http_code" -eq 200 ] || [ "$http_code" -eq 201 ]; then
        local upload_duration=$(echo "$end_time - $start_time" | bc)
        local upload_throughput=$(calculate_throughput $size_bytes $upload_duration)
        
        echo "  ✓ Upload completed"
        echo "    Duration: ${upload_duration}s"
        echo "    Throughput: ${upload_throughput} GB/s"
        
        # Save artifact ID for download test
        local artifact_id=$(echo "$body" | jq -r '.artifact_id // .id // empty')
        
        if [ -n "$artifact_id" ]; then
            # Measure download time (includes decryption)
            echo "  📥 Testing download (decryption)..."
            local start_time=$(date +%s.%N)
            
            curl -s -o "$RESULTS_DIR/download_${size_mb}mb.bin" \
                -H "Authorization: Bearer $ADMIN_TOKEN" \
                "$BASE_URL/api/v1/artifacts/$artifact_id/download"
            
            local end_time=$(date +%s.%N)
            local download_duration=$(echo "$end_time - $start_time" | bc)
            local download_throughput=$(calculate_throughput $size_bytes $download_duration)
            
            echo "  ✓ Download completed"
            echo "    Duration: ${download_duration}s"
            echo "    Throughput: ${download_throughput} GB/s"
            
            # Verify integrity
            if cmp -s "$test_file" "$RESULTS_DIR/download_${size_mb}mb.bin"; then
                echo "  ✓ Integrity verified (checksum match)"
            else
                echo "  ✗ Integrity check failed!"
            fi
            
            # Calculate averages
            local avg_duration=$(echo "scale=3; ($upload_duration + $download_duration) / 2" | bc)
            local avg_throughput=$(echo "scale=3; ($upload_throughput + $download_throughput) / 2" | bc)
            
            # Store results
            cat >> "$RESULTS_DIR/benchmark_results.csv" <<EOF
$test_name,$size_mb,$size_bytes,$upload_duration,$upload_throughput,$download_duration,$download_throughput,$avg_throughput
EOF
            
            # Performance assessment
            echo ""
            echo -e "  ${BLUE}Performance Summary:${NC}"
            echo "    Avg Throughput: ${avg_throughput} GB/s"
            
            local meets_target=$(echo "$avg_throughput >= $TARGET_THROUGHPUT_GBPS" | bc)
            if [ "$meets_target" -eq 1 ]; then
                echo -e "    Status: ${GREEN}✓ EXCEEDS TARGET${NC} (>= ${TARGET_THROUGHPUT_GBPS} GB/s)"
            else
                echo -e "    Status: ${YELLOW}⚠ BELOW TARGET${NC} (< ${TARGET_THROUGHPUT_GBPS} GB/s)"
            fi
            
            BENCHMARKS_COMPLETED=$((BENCHMARKS_COMPLETED + 1))
        else
            echo "  ✗ No artifact ID returned, skipping download test"
        fi
    else
        echo "  ✗ Upload failed (HTTP $http_code)"
        echo "$body" > "$RESULTS_DIR/error_${size_mb}mb.txt"
    fi
    
    # Cleanup
    rm -f "$test_file" "$RESULTS_DIR/download_${size_mb}mb.bin"
}

# Benchmark re-wrap performance
benchmark_rewrap() {
    echo ""
    echo -e "${CYAN}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${NC}"
    echo -e "${CYAN}Benchmark: Re-wrap Performance${NC}"
    echo -e "${CYAN}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${NC}"
    
    # Get current TMK status
    response=$(curl -s -X GET \
        "$BASE_URL/api/v1/admin/encryption/tmk/status" \
        -H "Authorization: Bearer $ADMIN_TOKEN")
    
    current_version=$(echo "$response" | jq -r '.version // .tmk_version // 1')
    echo "  Current TMK version: $current_version"
    
    # Rotate TMK
    echo "  🔄 Rotating TMK..."
    local start_time=$(date +%s.%N)
    
    response=$(curl -s -X POST \
        "$BASE_URL/api/v1/admin/encryption/tmk/rotate" \
        -H "Authorization: Bearer $ADMIN_TOKEN" \
        -H "Content-Type: application/json" \
        -d '{}')
    
    local end_time=$(date +%s.%N)
    local rotation_duration=$(echo "$end_time - $start_time" | bc)
    
    new_version=$(echo "$response" | jq -r '.new_version // .version // 0')
    echo "  ✓ TMK rotated: v$current_version → v$new_version"
    echo "    Duration: ${rotation_duration}s"
    
    # Start re-wrap job
    echo "  🔄 Starting re-wrap job..."
    local start_time=$(date +%s.%N)
    
    response=$(curl -s -X POST \
        "$BASE_URL/api/v1/admin/encryption/rewrap/start" \
        -H "Authorization: Bearer $ADMIN_TOKEN" \
        -H "Content-Type: application/json" \
        -d "{
            \"old_tmk_version\": $current_version,
            \"new_tmk_version\": $new_version
        }")
    
    job_id=$(echo "$response" | jq -r '.job_id // empty')
    
    if [ -n "$job_id" ]; then
        echo "  ✓ Re-wrap job started (ID: $job_id)"
        
        # Poll for completion
        local max_wait=60
        local waited=0
        while [ $waited -lt $max_wait ]; do
            sleep 2
            waited=$((waited + 2))
            
            status_response=$(curl -s -X GET \
                "$BASE_URL/api/v1/admin/encryption/rewrap/status/$job_id" \
                -H "Authorization: Bearer $ADMIN_TOKEN")
            
            status=$(echo "$status_response" | jq -r '.status // "unknown"')
            
            if [ "$status" = "completed" ]; then
                local end_time=$(date +%s.%N)
                local rewrap_duration=$(echo "$end_time - $start_time" | bc)
                
                artifacts_processed=$(echo "$status_response" | jq -r '.artifacts_processed // 0')
                artifacts_per_min=$(echo "scale=0; $artifacts_processed / ($rewrap_duration / 60)" | bc)
                
                echo "  ✓ Re-wrap completed"
                echo "    Duration: ${rewrap_duration}s"
                echo "    Artifacts processed: $artifacts_processed"
                echo "    Rate: ~${artifacts_per_min} artifacts/min"
                
                # Performance assessment
                if [ "$artifacts_per_min" -ge 2000 ]; then
                    echo -e "    Status: ${GREEN}✓ EXCEEDS TARGET${NC} (>= 2000/min)"
                else
                    echo -e "    Status: ${YELLOW}⚠ BELOW TARGET${NC} (< 2000/min)"
                fi
                
                return 0
            elif [ "$status" = "failed" ]; then
                echo "  ✗ Re-wrap failed"
                return 1
            fi
            
            echo "    Status: $status (waited ${waited}s)"
        done
        
        echo "  ⏱ Re-wrap still running after ${max_wait}s (check status later)"
    else
        echo "  ⚠ Re-wrap job initiated (no job ID returned)"
    fi
}

# Generate performance report
generate_report() {
    echo ""
    echo "================================================"
    echo "📊 Performance Benchmark Report"
    echo "================================================"
    echo ""
    
    if [ ! -f "$RESULTS_DIR/benchmark_results.csv" ]; then
        echo "No benchmark results available"
        return
    fi
    
    echo "File Size | Upload (GB/s) | Download (GB/s) | Average (GB/s) | Status"
    echo "----------------------------------------------------------------------"
    
    while IFS=, read -r name size_mb size_bytes upload_dur upload_tput download_dur download_tput avg_tput; do
        if [ "$name" != "test_name" ]; then
            local status
            local meets_target=$(echo "$avg_tput >= $TARGET_THROUGHPUT_GBPS" | bc)
            if [ "$meets_target" -eq 1 ]; then
                status="${GREEN}PASS${NC}"
            else
                status="${YELLOW}WARN${NC}"
            fi
            
            printf "%7s MB | %13s | %15s | %14s | %b\n" \
                "$size_mb" "$upload_tput" "$download_tput" "$avg_tput" "$status"
        fi
    done < "$RESULTS_DIR/benchmark_results.csv"
    
    echo ""
    echo "Performance Targets:"
    echo "  Throughput: >= ${TARGET_THROUGHPUT_GBPS} GB/s"
    echo "  Overhead: <= ${TARGET_OVERHEAD_MS} ms/artifact"
    echo ""
}

# Main execution
main() {
    echo "🚀 Starting Performance Benchmarks..."
    echo ""
    
    get_admin_token
    
    # Initialize results CSV
    echo "test_name,size_mb,size_bytes,upload_duration,upload_throughput,download_duration,download_throughput,avg_throughput" > "$RESULTS_DIR/benchmark_results.csv"
    
    echo -e "${BLUE}=============================================="
    echo "Phase 1: Small Files (Overhead Test)"
    echo "===============================================${NC}"
    benchmark_encryption 1 "Small file (1MB)"
    benchmark_encryption 10 "Medium file (10MB)"
    
    echo -e "\n${BLUE}=============================================="
    echo "Phase 2: Large Files (Throughput Test)"
    echo "===============================================${NC}"
    benchmark_encryption 100 "Large file (100MB)"
    benchmark_encryption 1000 "Extra large file (1GB)"
    
    echo -e "\n${BLUE}=============================================="
    echo "Phase 3: Re-wrap Performance"
    echo "===============================================${NC}"
    benchmark_rewrap
    
    # Generate report
    generate_report
    
    # Summary
    echo "================================================"
    echo "📊 Summary"
    echo "================================================"
    echo ""
    echo "Benchmarks completed: $BENCHMARKS_COMPLETED"
    echo "Total tests run: $TESTS_RUN"
    echo ""
    echo "Detailed results saved to:"
    echo "  $RESULTS_DIR/"
    echo "  - benchmark_results.csv"
    echo "  - Individual test logs"
    echo ""
    
    if [ $BENCHMARKS_COMPLETED -gt 0 ]; then
        echo -e "${GREEN}🎉 Performance benchmarks completed!${NC}"
        echo ""
        echo "Next steps:"
        echo "  1. Review benchmark_results.csv for detailed metrics"
        echo "  2. Compare against enterprise performance targets"
        echo "  3. Identify any performance bottlenecks"
        echo "  4. Consider scaling if throughput targets not met"
    else
        echo -e "${RED}❌ No benchmarks completed!${NC}"
        exit 1
    fi
}

main "$@"
