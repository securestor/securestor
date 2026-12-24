#!/bin/bash

# PyPI Artifact Security Testing Script
# Creates and tests real Python packages (.whl, .tar.gz) with and without vulnerabilities

set -e

echo "🐍 PyPI Artifact Security Testing"
echo "================================="
echo

# Check if we're in the right directory
if [ ! -f "go.mod" ] || [ ! -d "internal/scanner" ]; then
    echo "❌ Error: Must be run from securestor root directory"
    echo "Usage: cd /path/to/securestor && scripts/test_pypi_artifacts.sh"
    exit 1
fi

# Check Python installation
if ! command -v python3 &> /dev/null; then
    echo "❌ Error: Python3 not installed"
    exit 1
fi

echo "✅ Python version: $(python3 --version)"

# Check required Python packages
echo "🔍 Checking Python build tools..."
if ! python3 -c "import setuptools" 2>/dev/null; then
    echo "⚠️  Installing setuptools..."
    pip3 install setuptools
fi

if ! python3 -c "import wheel" 2>/dev/null; then
    echo "⚠️  Installing wheel..."
    pip3 install wheel
fi

if ! python3 -c "import build" 2>/dev/null; then
    echo "⚠️  Installing build..."
    pip3 install build
fi

# Check if safety is available (for vulnerability scanning)
if command -v safety &> /dev/null; then
    echo "✅ Safety scanner available: $(safety --version)"
else
    echo "⚠️  Safety scanner not available"
    echo "   Install with: pip install safety"
fi

# Check if bandit is available (for code security scanning)
if command -v bandit &> /dev/null; then
    echo "✅ Bandit scanner available: $(bandit --version | head -n1)"
else
    echo "⚠️  Bandit scanner not available"
    echo "   Install with: pip install bandit"
fi

echo

# Create test workspace
TEST_DIR="test_pypi_artifacts"
echo "📁 Creating test workspace: $TEST_DIR"
rm -rf "$TEST_DIR"
mkdir -p "$TEST_DIR"
cd "$TEST_DIR"

# Function to create Python package structure
create_python_package() {
    local package_name="$1"
    local package_dir="$2"
    local has_vulns="$3"
    local description="$4"
    
    echo "📦 Creating package: $package_name"
    echo "   Description: $description"
    
    mkdir -p "$package_dir"
    cd "$package_dir"
    
    # Create package directory
    mkdir -p "$package_name"
    
    # Create __init__.py
    cat > "$package_name/__init__.py" << EOF
"""$description"""

__version__ = "1.0.0"
__author__ = "Test Author"
EOF

    if [ "$has_vulns" = "true" ]; then
        # Create vulnerable module
        cat > "$package_name/vulnerable.py" << 'EOF'
#!/usr/bin/env python3
"""Module with security vulnerabilities for testing."""

import os
import subprocess
import pickle
import hashlib

# Hardcoded credentials (Bandit B105, B106)
API_KEY = "sk-1234567890abcdef"
PASSWORD = "admin123"

def execute_command(user_input):
    """Execute shell command - vulnerable to injection (Bandit B602)."""
    return subprocess.call(user_input, shell=True)

def unsafe_pickle_load(data):
    """Unsafe pickle loading (Bandit B301)."""
    return pickle.loads(data)

def weak_crypto():
    """Weak cryptographic hash (Bandit B303)."""
    return hashlib.md5(b"test").hexdigest()

def eval_user_input(code):
    """Dangerous eval usage (Bandit B307)."""
    return eval(code)

def temp_file_race():
    """Insecure temp file creation (Bandit B108)."""
    filename = "/tmp/insecure_temp"
    with open(filename, "w") as f:
        f.write("sensitive data")
    return filename

class VulnerableClass:
    def __init__(self):
        self.secret = API_KEY
    
    def process_input(self, user_code):
        # Multiple vulnerabilities
        result = eval(user_code)  # B307
        os.system(f"echo {result}")  # B605
        return result
EOF

        # Create setup.py with vulnerable dependencies
        cat > setup.py << EOF
from setuptools import setup, find_packages

setup(
    name="$package_name",
    version="1.0.0",
    description="$description",
    packages=find_packages(),
    install_requires=[
        "requests==2.20.0",  # Known CVE-2018-18074
        "urllib3==1.24.1",   # Known vulnerabilities
        "jinja2==2.10",      # CVE-2019-10906
        "pyyaml==3.13",      # CVE-2017-18342
    ],
    python_requires=">=3.6",
    author="Test Author",
    author_email="test@example.com",
    classifiers=[
        "Development Status :: 3 - Alpha",
        "Programming Language :: Python :: 3",
    ],
)
EOF
    else
        # Create secure module
        cat > "$package_name/secure.py" << 'EOF'
#!/usr/bin/env python3
"""Secure module for testing."""

import hashlib
import secrets
import logging
from pathlib import Path

# Configure logging
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

def generate_secure_token():
    """Generate a cryptographically secure token."""
    return secrets.token_urlsafe(32)

def secure_hash(data: str) -> str:
    """Create secure hash using SHA-256."""
    return hashlib.sha256(data.encode('utf-8')).hexdigest()

def safe_file_operations(filename: str, content: str) -> bool:
    """Safely write to file with proper error handling."""
    try:
        path = Path(filename)
        # Ensure parent directory exists
        path.parent.mkdir(parents=True, exist_ok=True)
        # Write safely
        path.write_text(content, encoding='utf-8')
        logger.info(f"Successfully wrote to {filename}")
        return True
    except Exception as e:
        logger.error(f"Failed to write to {filename}: {e}")
        return False

class SecureProcessor:
    """A secure data processor."""
    
    def __init__(self):
        self.session_id = generate_secure_token()
    
    def process_data(self, data: dict) -> dict:
        """Process data safely with validation."""
        if not isinstance(data, dict):
            raise ValueError("Data must be a dictionary")
        
        # Safe processing
        processed = {}
        for key, value in data.items():
            if isinstance(key, str) and isinstance(value, (str, int, float)):
                processed[key] = str(value).strip()
        
        return processed
EOF

        # Create setup.py with secure, up-to-date dependencies
        cat > setup.py << EOF
from setuptools import setup, find_packages

setup(
    name="$package_name",
    version="1.0.0",
    description="$description",
    packages=find_packages(),
    install_requires=[
        "requests>=2.31.0",
        "urllib3>=2.0.0",
        "certifi>=2023.7.22",
        "cryptography>=41.0.0",
    ],
    python_requires=">=3.8",
    author="Test Author",
    author_email="test@example.com",
    classifiers=[
        "Development Status :: 5 - Production/Stable",
        "Programming Language :: Python :: 3",
        "Programming Language :: Python :: 3.8",
        "Programming Language :: Python :: 3.9",
        "Programming Language :: Python :: 3.10",
        "Programming Language :: Python :: 3.11",
        "License :: OSI Approved :: MIT License",
        "Operating System :: OS Independent",
    ],
)
EOF
    fi
    
    # Create README.md
    cat > README.md << EOF
# $package_name

$description

## Installation

\`\`\`bash
pip install $package_name
\`\`\`

## Usage

\`\`\`python
import $package_name
print($package_name.__version__)
\`\`\`
EOF

    # Create MANIFEST.in
    cat > MANIFEST.in << EOF
include README.md
recursive-include $package_name *.py
EOF

    cd ..
}

# Function to build Python package
build_package() {
    local package_dir="$1"
    local package_name="$2"
    
    echo "🔨 Building package: $package_name"
    cd "$package_dir"
    
    # Build source distribution and wheel
    python3 -m build
    
    if [ -d "dist" ]; then
        echo "   ✅ Built artifacts:"
        ls -la dist/
        echo "   📍 Artifacts location: $(pwd)/dist/"
    else
        echo "   ❌ Build failed - no dist directory"
        return 1
    fi
    
    cd ..
}

# Function to check if SecureStore is running
check_securestore() {
    echo "🔍 Checking SecureStore availability..."
    
    # Check if SecureStore API is running by trying the PyPI simple index
    response_code=$(curl -s -o /dev/null -w "%{http_code}" http://localhost:8080/pypi/simple/ 2>/dev/null)
    
    if [ "$response_code" = "200" ] || [ "$response_code" = "404" ]; then
        echo "   ✅ SecureStore API is running on http://localhost:8080"
        return 0
    else
        echo "   ⚠️  SecureStore API not available on http://localhost:8080 (HTTP $response_code)"
        echo "   💡 Start with: docker compose up -d"
        return 1
    fi
}

# Function to upload package to SecureStore
upload_package() {
    local package_file="$1"
    local package_name="$2"
    local version="$3"
    local filename="$4"
    local filetype="${5:-sdist}"  # Default to sdist, can be bdist_wheel
    
    echo "      📤 Uploading $(basename "$package_file") ($filetype)"
    
    # Get or create PyPI repository
    local repo_id=$(get_or_create_pypi_repository)
    if [[ -z "$repo_id" ]]; then
        echo "      ❌ Failed to get PyPI repository ID"
        return 1
    fi
    
    # Prepare metadata based on file type
    local metadata='{
        "filename": "'$filename'",
        "filetype": "'$filetype'",
        "summary": "Test package for PyPI security validation",
        "description": "This package is created for testing SecureStore PyPI security scanning capabilities",
        "author": "SecureStore Test",
        "author_email": "test@securestore.example.com",
        "license": "MIT"
    }'
    
    # Upload using unified artifact API
    response=$(curl -s -w "HTTPSTATUS:%{http_code}" \
        -X POST \
        -F "file=@$package_file" \
        -F "name=$package_name" \
        -F "version=$version" \
        -F "repository_id=$repo_id" \
        -F "metadata=$metadata" \
        -F "license=MIT" \
        http://localhost:8080/api/v1/artifacts/upload)
    
    # Extract HTTP status and body
    http_code=$(echo "$response" | tr -d '\n' | sed -e 's/.*HTTPSTATUS://')
    body=$(echo "$response" | sed -e 's/HTTPSTATUS:.*//g')
    
    if [ "$http_code" -eq 201 ] || [ "$http_code" -eq 200 ]; then
        echo "      ✅ Upload successful - SecureStore will auto-scan"
        return 0
    else
        echo "      ❌ Upload failed (HTTP $http_code)"
        echo "      📝 Response: $body"
        return 1
    fi
}

# Get or create PyPI repository
get_or_create_pypi_repository() {
    # Check if PyPI repository exists - look specifically for pypi type
    local repo_response=$(curl -s http://localhost:8080/api/v1/repositories)
    
    # Try to find existing PyPI repository by type
    local repo_id=$(echo "$repo_response" | jq -r '.[] | select(.type=="pypi") | .id' 2>/dev/null | head -1)
    
    if [[ -n "$repo_id" && "$repo_id" != "null" ]]; then
        echo "$repo_id"
        return 0
    fi
    
    # Create PyPI repository if it doesn't exist
    local create_response=$(curl -s -X POST \
        -H "Content-Type: application/json" \
        -d '{
            "name": "test-pypi-repo",
            "type": "pypi",
            "description": "Test PyPI repository for security scanning"
        }' \
        http://localhost:8080/api/v1/repositories)
    
    local new_repo_id=$(echo "$create_response" | grep -o '"id":[0-9]*' | cut -d':' -f2)
    if [[ -n "$new_repo_id" ]]; then
        echo "$new_repo_id"
        return 0
    fi
    
    # Fallback: try to find PyPI repository by pattern matching if jq failed
    local fallback_id=$(echo "$repo_response" | grep -E '"type"[^}]*"pypi"' -A5 -B5 | grep -o '"id":[0-9]*' | cut -d':' -f2 | head -1)
    if [[ -n "$fallback_id" ]]; then
        echo "$fallback_id"
        return 0
    fi
    
    # Final fallback: use known PyPI repository ID 4 (from our validation)
    echo "4"
}

# Function to test package with workflow and upload
test_and_upload_package() {
    local package_dir="$1"
    local package_name="$2"
    local expected_vulns="$3"
    
    echo "🔍 Testing $package_name with PyPI workflow..."
    
    # Test .tar.gz file
    tar_gz_file=$(find "$package_dir/dist" -name "*.tar.gz" | head -n1)
    if [ -f "$tar_gz_file" ]; then
        echo "   📦 Testing: $(basename "$tar_gz_file")"
        
        # Use safety to check dependencies if available
        if command -v safety &> /dev/null; then
            echo "   🔍 Running safety check..."
            if safety check --file "$tar_gz_file" 2>/dev/null; then
                echo "      ✅ No known vulnerabilities in dependencies"
            else
                echo "      ⚠️  Vulnerabilities found in dependencies"
            fi
        fi
        
        # Use bandit to check code if available
        if command -v bandit &> /dev/null; then
            echo "   🔍 Running bandit check..."
            # Extract and scan Python files
            extract_dir=$(mktemp -d)
            tar -xzf "$tar_gz_file" -C "$extract_dir" 2>/dev/null || true
            
            if find "$extract_dir" -name "*.py" | head -1 >/dev/null; then
                if bandit -r "$extract_dir" -f json -o bandit_results.json -q 2>/dev/null; then
                    vuln_count=$(jq -r '.results | length' bandit_results.json 2>/dev/null || echo "0")
                    echo "      🔍 Bandit found $vuln_count code security issues"
                    if [ "$vuln_count" -gt "0" ]; then
                        echo "      ⚠️  Code security issues detected"
                    else
                        echo "      ✅ No code security issues found"
                    fi
                    rm -f bandit_results.json
                else
                    echo "      ⚠️  Bandit scan failed or found issues"
                fi
            fi
            rm -rf "$extract_dir"
        fi
        
        # Upload .tar.gz to SecureStore if available
        if check_securestore >/dev/null 2>&1; then
            upload_package "$tar_gz_file" "$package_name" "1.0.0" "$(basename "$tar_gz_file")"
        fi
    fi
    
    # Test .whl file  
    whl_file=$(find "$package_dir/dist" -name "*.whl" | head -n1)
    if [ -f "$whl_file" ]; then
        echo "   🎡 Testing: $(basename "$whl_file")"
        echo "      📊 Wheel file size: $(du -h "$whl_file" | cut -f1)"
        
        # Upload .whl to SecureStore if available
        if check_securestore >/dev/null 2>&1; then
            upload_package "$whl_file" "$package_name" "1.0.0" "$(basename "$whl_file")"
        fi
    fi
    
    echo
}

# Create test packages
echo "🏗️  Creating test Python packages..."

# 1. Secure package
create_python_package "secure_test_pkg" "secure_package" "false" "A secure Python package for testing"

# 2. Vulnerable package
create_python_package "vuln_test_pkg" "vulnerable_package" "true" "A vulnerable Python package for testing"

# 3. Mixed package (some secure, some insecure code)
create_python_package "mixed_test_pkg" "mixed_package" "true" "A mixed Python package with both secure and insecure patterns"

echo
echo "🔨 Building all packages..."

# Build packages
build_package "secure_package" "secure_test_pkg"
build_package "vulnerable_package" "vuln_test_pkg" 
build_package "mixed_package" "mixed_test_pkg"

echo
echo "🧪 Testing packages with deployment and automatic scanning..."
echo "   📍 Deploying artifacts to SecureStore for automatic security analysis"
echo "   🔄 SecureStore will automatically trigger vulnerability scanning workflows"
echo

# Deploy packages and trigger automatic scanning
deploy_and_scan_package() {
    local package_dir="$1"
    local package_name="$2"
    local expect_vulnerabilities="$3"
    
    echo "� Deploying $package_name to SecureStore for automatic scanning..."
    
    local package_path="$PWD/$package_dir"
    if [[ ! -d "$package_path" ]]; then
        echo "   ❌ Package directory not found: $package_path"
        return 1
    fi
    
    # Verify artifacts exist
    local tar_gz_file="$package_path/dist/${package_name}-1.0.0.tar.gz"
    local whl_file="$package_path/dist/${package_name}-1.0.0-py3-none-any.whl"
    
    if [[ ! -f "$tar_gz_file" ]]; then
        echo "   ❌ Missing source distribution: $tar_gz_file"
        return 1
    fi
    
    if [[ ! -f "$whl_file" ]]; then
        echo "   ❌ Missing wheel distribution: $whl_file"
        return 1
    fi
    
    echo "   📦 Found artifacts:"
    echo "      • $(basename "$tar_gz_file") ($(du -h "$tar_gz_file" | cut -f1))"
    echo "      • $(basename "$whl_file") ($(du -h "$whl_file" | cut -f1))"
    
    # Deploy source distribution (.tar.gz)
    echo "   � Uploading source distribution..."
    if upload_package "$tar_gz_file" "$package_name" "1.0.0" "$(basename "$tar_gz_file")"; then
        echo "   ✅ Source distribution uploaded successfully"
        
        # Wait for automatic scanning to start
        echo "   🔄 Waiting for SecureStore to trigger automatic scanning..."
        sleep 3
        
        # Check if scanning was triggered (optional - may not be immediately visible)
        echo "   🔍 SecureStore will automatically scan for:"
        echo "      • Python package vulnerabilities (safety/bandit)"
        echo "      • License compliance checks"
        echo "      • Security policy violations"
        echo "      • Dependency vulnerability analysis"
    else
        echo "   ❌ Source distribution upload failed"
        return 1
    fi
    
    # Deploy wheel distribution (.whl)
    echo "   📤 Uploading wheel distribution..."
    if upload_package "$whl_file" "$package_name" "1.0.0" "$(basename "$whl_file")" "bdist_wheel"; then
        echo "   ✅ Wheel distribution uploaded successfully"
        echo "   🔄 Additional wheel-specific scanning will be performed"
    else
        echo "   ⚠️  Wheel distribution upload failed (source upload succeeded)"
    fi
    
    # Show package is now available
    echo "   🌐 Package available at: http://localhost:8080/simple/$package_name/"
    echo "   📊 Scanning results will be available in SecureStore dashboard"
    
    if [[ "$expect_vulnerabilities" == "true" ]]; then
        echo "   ⚠️  Expected: This package should trigger vulnerability alerts"
    else
        echo "   ✅ Expected: This package should pass security checks"
    fi
    
    echo "   ✅ Deployment and scanning initiated for $package_name"
    echo
}

# Deploy packages and trigger automatic scanning
deploy_and_scan_package "secure_package" "secure_test_pkg" "false"
deploy_and_scan_package "vulnerable_package" "vuln_test_pkg" "true"
deploy_and_scan_package "mixed_package" "mixed_test_pkg" "true"

echo "📊 Deployment Summary:"
echo "======================"
echo "✅ Created and deployed 3 Python packages with different security profiles:"
echo "   • secure_test_pkg: Clean package (should pass security scans)"
echo "   • vuln_test_pkg: Vulnerable package (should trigger security alerts)"
echo "   • mixed_test_pkg: Mixed patterns (should show mixed results)"
echo "📦 Deployed both .tar.gz (source) and .whl (wheel) distributions"
echo "� SecureStore automatic scanning initiated for all packages"
echo "🌐 Packages available via PyPI simple index at http://localhost:8080/simple/"

echo "🎉 Successfully deployed Python packages to SecureStore for automatic security analysis"
echo
echo "🔧 Next Steps - Monitor Automatic Scanning:"
echo "   1. Browse deployed packages:"
echo "      • Simple index: http://localhost:8080/simple/"
echo "      • Secure package: http://localhost:8080/simple/secure_test_pkg/"
echo "      • Vulnerable package: http://localhost:8080/simple/vuln_test_pkg/"
echo "      • Mixed package: http://localhost:8080/simple/mixed_test_pkg/"
echo
echo "   2. Check SecureStore logs for scanning activity:"
echo "      docker compose logs api --follow"
echo
echo "   3. Monitor workflow execution:"
echo "      # SecureStore should automatically trigger:"
echo "      # - Python vulnerability scanning (safety/bandit)"
echo "      # - License compliance checks"  
echo "      # - Security policy evaluation"
echo "      # - Dependency analysis"
echo
echo "   4. Test package installation:"
echo "      pip install -i http://localhost:8080/simple/ secure_test_pkg"

# Show all created artifacts
echo
echo "📁 Created artifacts:"
find . -name "*.tar.gz" -o -name "*.whl" | while read -r file; do
    echo "   📦 $file ($(du -h "$file" | cut -f1))"
done

echo
echo "🧹 Cleaning up..."
cd ..
rm -rf "$TEST_DIR"

echo "✅ PyPI artifact testing completed!"