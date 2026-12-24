#!/bin/bash

# Create vulnerable Python package for SecureStor testing
echo "=== Creating Vulnerable Test Package ==="

# Create package directory
PACKAGE_DIR="/tmp/vulnerable-test-package"
rm -rf $PACKAGE_DIR
mkdir -p $PACKAGE_DIR/vulnerable_package

echo "📦 Creating package structure..."

# Create setup.py with vulnerable dependencies
cat > $PACKAGE_DIR/setup.py << 'EOF'
from setuptools import setup, find_packages

setup(
    name="vulnerable-test-package",
    version="1.0.0",
    packages=find_packages(),
    install_requires=[
        "requests==2.20.0",  # CVE-2018-18074
        "flask==1.0.2",      # Multiple CVEs
        "pyyaml==3.13",      # CVE-2017-18342
        "django==1.11.0",    # Multiple CVEs
        "pillow==5.2.0",     # CVE-2019-16865
    ],
    author="SecureStor Test Team",
    author_email="test@securestor.io",
    description="Test package with known vulnerabilities for security scanning demonstration",
    long_description="This package intentionally contains vulnerable code and dependencies for testing SecureStor's security scanning capabilities.",
    url="https://github.com/securestor/vulnerable-test-package",
    classifiers=[
        "Development Status :: 3 - Alpha",
        "Intended Audience :: Developers",
        "License :: OSI Approved :: MIT License",
        "Programming Language :: Python :: 3",
        "Programming Language :: Python :: 3.8",
        "Programming Language :: Python :: 3.9",
        "Programming Language :: Python :: 3.10",
    ],
    python_requires=">=3.8",
)
EOF

# Create package __init__.py
cat > $PACKAGE_DIR/vulnerable_package/__init__.py << 'EOF'
"""
Vulnerable Test Package for SecureStor Security Scanner Testing

This package intentionally contains multiple security vulnerabilities
for testing and demonstrating SecureStor's scanning capabilities.

SECURITY VULNERABILITIES INCLUDED:
- Hardcoded secrets and passwords
- Weak cryptographic functions
- Unsafe deserialization
- SQL injection patterns
- Command injection vulnerabilities
- Insecure temporary file usage
- Weak random number generation
"""

from .main import VulnerableApp
from .crypto import WeakCrypto
from .database import UnsafeDatabase

__version__ = "1.0.0"
__all__ = ["VulnerableApp", "WeakCrypto", "UnsafeDatabase"]

# B105: Hardcoded password in package init
API_KEY = "super-secret-api-key-12345"
DEFAULT_PASSWORD = "admin123"
EOF

# Create main vulnerable module
cat > $PACKAGE_DIR/vulnerable_package/main.py << 'EOF'
"""
Main application module with security vulnerabilities.
This module demonstrates common Python security anti-patterns.
"""

import hashlib
import subprocess
import pickle
import os
import tempfile
import random

class VulnerableApp:
    """Main application class with multiple security vulnerabilities."""
    
    # B105: Hardcoded password
    SECRET_KEY = "super-secret-key-123456"
    DATABASE_PASSWORD = "db_password_2024"
    
    def __init__(self):
        # B108: Hardcoded temp file path
        self.temp_file = "/tmp/app_data.log"
        self.config_file = "/var/tmp/app.conf"
        
    def authenticate_user(self, username, password):
        """B324: Weak MD5 hash for password verification."""
        password_hash = hashlib.md5(password.encode()).hexdigest()
        stored_hash = hashlib.md5(self.DATABASE_PASSWORD.encode()).hexdigest()
        return password_hash == stored_hash
        
    def process_user_data(self, serialized_data):
        """B301: Unsafe pickle deserialization."""
        try:
            return pickle.loads(serialized_data)
        except Exception as e:
            # B110: Try/except/pass anti-pattern
            pass
            
    def execute_system_command(self, user_command):
        """B602: Subprocess with shell=True vulnerability."""
        command = f"ls -la {user_command}"
        return subprocess.call(command, shell=True)
        
    def generate_session_token(self):
        """B311: Weak random number generation."""
        return str(random.random() * 1000000)
        
    def create_temp_file(self, data):
        """B108: Insecure temp file creation."""
        with open("/tmp/user_data.txt", "w") as f:
            f.write(data)
        return "/tmp/user_data.txt"
        
    def unsafe_eval(self, user_input):
        """B307: Use of potentially dangerous eval()."""
        return eval(f"print('{user_input}')")
        
    def weak_ssl_context(self):
        """SSL/TLS security issue."""
        import ssl
        context = ssl.create_default_context()
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
        return context
EOF

# Create crypto module with vulnerabilities
cat > $PACKAGE_DIR/vulnerable_package/crypto.py << 'EOF'
"""
Cryptography module with security vulnerabilities.
"""

import hashlib
import random
import string

class WeakCrypto:
    """Cryptography class with weak implementations."""
    
    # B105: Hardcoded cryptographic key
    ENCRYPTION_KEY = "my-secret-encryption-key-2024"
    
    @staticmethod
    def weak_hash(data):
        """B324: MD5 hash usage."""
        return hashlib.md5(data.encode()).hexdigest()
        
    @staticmethod
    def generate_weak_password(length=8):
        """B311: Weak random generation for passwords."""
        chars = string.ascii_letters + string.digits
        return ''.join(random.choice(chars) for _ in range(length))
        
    @staticmethod
    def insecure_random_token():
        """B311: Insecure random number generation."""
        return str(random.randint(100000, 999999))
        
    @classmethod
    def encrypt_data(cls, data):
        """Weak encryption implementation."""
        # This is intentionally weak - XOR with hardcoded key
        key = cls.ENCRYPTION_KEY
        encrypted = ""
        for i, char in enumerate(data):
            key_char = key[i % len(key)]
            encrypted += chr(ord(char) ^ ord(key_char))
        return encrypted
EOF

# Create database module with SQL injection
cat > $PACKAGE_DIR/vulnerable_package/database.py << 'EOF'
"""
Database module with SQL injection vulnerabilities.
"""

import sqlite3

class UnsafeDatabase:
    """Database class with SQL injection vulnerabilities."""
    
    def __init__(self, db_path="/tmp/app.db"):
        # B108: Hardcoded temp file path
        self.db_path = db_path
        self.connection = None
        
    def connect(self):
        """Connect to database."""
        self.connection = sqlite3.connect(self.db_path)
        
    def get_user_by_id(self, user_id):
        """B608: SQL injection vulnerability."""
        if not self.connection:
            self.connect()
            
        # Vulnerable - direct string interpolation
        query = f"SELECT * FROM users WHERE id = {user_id}"
        cursor = self.connection.cursor()
        try:
            cursor.execute(query)
            return cursor.fetchall()
        except Exception as e:
            # B110: Try/except/pass
            pass
            
    def search_users(self, search_term):
        """B608: Another SQL injection example."""
        query = f"SELECT * FROM users WHERE name LIKE '%{search_term}%'"
        cursor = self.connection.cursor()
        cursor.execute(query)
        return cursor.fetchall()
        
    def update_user_password(self, user_id, new_password):
        """B608: SQL injection in UPDATE statement."""
        # Intentionally vulnerable
        query = f"UPDATE users SET password = '{new_password}' WHERE id = {user_id}"
        cursor = self.connection.cursor()
        cursor.execute(query)
        self.connection.commit()
EOF

# Create requirements.txt with vulnerable dependencies
cat > $PACKAGE_DIR/requirements.txt << 'EOF'
# Vulnerable dependencies for testing
requests==2.20.0    # CVE-2018-18074: Redirect vulnerability
flask==1.0.2        # Multiple CVEs in older Flask version
pyyaml==3.13        # CVE-2017-18342: Arbitrary code execution
django==1.11.0      # Multiple CVEs in older Django version
pillow==5.2.0       # CVE-2019-16865: Buffer overflow
jinja2==2.10        # CVE-2019-10906: Sandbox escape
werkzeug==0.14      # CVE-2019-14806: Insufficient input validation
sqlalchemy==1.2.0   # Potential security issues in older version
cryptography==2.1.4 # Older version with potential vulnerabilities
urllib3==1.24.0     # CVE-2019-11324: Certificate verification bypass
EOF

# Create MANIFEST.in
cat > $PACKAGE_DIR/MANIFEST.in << 'EOF'
include README.md
include requirements.txt
include LICENSE
recursive-include vulnerable_package *.py
EOF

# Create README.md
cat > $PACKAGE_DIR/README.md << 'EOF'
# Vulnerable Test Package

⚠️ **WARNING: This package contains intentional security vulnerabilities for testing purposes only!**

## Purpose

This package is designed for testing SecureStor's security scanning capabilities. It contains:

### Code Vulnerabilities (Bandit Detection)
- B105: Hardcoded passwords and API keys
- B108: Hardcoded temporary file paths
- B110: Try/except/pass anti-patterns
- B301: Unsafe pickle deserialization
- B307: Use of eval() function
- B311: Weak random number generation
- B324: MD5 hash usage
- B602: Subprocess with shell=True
- B608: SQL injection vulnerabilities

### Dependency Vulnerabilities
- requests==2.20.0 (CVE-2018-18074)
- flask==1.0.2 (Multiple CVEs)
- pyyaml==3.13 (CVE-2017-18342)
- django==1.11.0 (Multiple CVEs)
- pillow==5.2.0 (CVE-2019-16865)
- And more...

## Usage

**DO NOT USE IN PRODUCTION!**

This package is for security testing only. Install in a controlled environment:

```bash
pip install vulnerable-test-package-1.0.0.tar.gz
```

## Testing with SecureStor

1. Upload the package to SecureStor
2. Run security scans
3. Verify vulnerability detection
4. Check policy enforcement
5. Review notification systems

## Expected Results

SecureStor should detect:
- 15+ code vulnerabilities via Bandit
- 10+ dependency vulnerabilities via Trivy/OSV-Scanner
- High-risk security issues requiring attention
EOF

# Create LICENSE file
cat > $PACKAGE_DIR/LICENSE << 'EOF'
MIT License

Copyright (c) 2024 SecureStor Test Package

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
EOF

echo "✅ Package structure created"

# Build the package
cd $PACKAGE_DIR
echo "🔨 Building package..."

python3 setup.py sdist

echo "✅ Package built successfully!"
echo ""
echo "📦 Package details:"
echo "   Location: $PACKAGE_DIR/dist/vulnerable-test-package-1.0.0.tar.gz"
echo "   Size: $(du -h $PACKAGE_DIR/dist/vulnerable-test-package-1.0.0.tar.gz | cut -f1)"
echo ""
echo "🔍 Testing package with security scanners..."

# Test with bandit
echo "🐍 Bandit scan results:"
python3 -m bandit -r vulnerable_package/ -f json | python3 -c "
import json, sys
try:
    data = json.load(sys.stdin)
    results = data.get('results', [])
    print(f'   Found {len(results)} vulnerabilities')
    
    vuln_types = {}
    for result in results:
        test_id = result.get('test_id', 'Unknown')
        vuln_types[test_id] = vuln_types.get(test_id, 0) + 1
    
    for test_id, count in sorted(vuln_types.items()):
        print(f'   - {test_id}: {count} issues')
except:
    print('   Bandit scan completed (JSON parsing failed)')
"

echo ""
echo "🎯 Ready for SecureStor upload testing!"
echo "   Upload: $PACKAGE_DIR/dist/vulnerable-test-package-1.0.0.tar.gz"
echo "   Expected: 15+ vulnerabilities detected"