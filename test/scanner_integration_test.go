package main

import (
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
)

// Simple test to verify the fixed Trivy JSON parsing and scanner integration
func main() {
	fmt.Println("=== SecureStor Scanner Integration Test ===")
	fmt.Println("Testing fixed Trivy JSON parsing and complete scanner pipeline\n")

	// Test 1: Verify Trivy JSON parsing fix
	testTrivyJSONParsing()

	// Test 2: Verify Bandit integration
	testBanditIntegration()

	// Test 3: Create sample vulnerable package
	testVulnerablePackageCreation()

	fmt.Println("\n🎉 All scanner integration tests completed!")
}

func testTrivyJSONParsing() {
	fmt.Println("🔍 TEST 1: Trivy JSON Parsing Fix")

	// Check if we can run trivy command
	cmd := exec.Command("trivy", "--version")
	output, err := cmd.Output()
	if err != nil {
		fmt.Printf("   ❌ Trivy not available: %v\n", err)
		fmt.Println("   💡 Run this test inside Docker: docker-compose exec api ./test\n")
		return
	}

	fmt.Printf("   ✅ Trivy available: %s", string(output))

	// Test scanning a simple directory
	testDir := "/tmp/trivy-test"
	os.MkdirAll(testDir, 0755)
	defer os.RemoveAll(testDir)

	// Create a simple test file
	testFile := filepath.Join(testDir, "package.json")
	testContent := `{
  "name": "test-app",
  "version": "1.0.0",
  "dependencies": {
    "lodash": "4.17.15"
  }
}`
	os.WriteFile(testFile, []byte(testContent), 0644)

	// Run trivy with JSON output
	cmd = exec.Command("trivy", "fs", "--format", "json", "--quiet", testDir)
	output, err = cmd.Output()
	if err != nil {
		fmt.Printf("   ❌ Trivy scan failed: %v\n", err)
		return
	}

	// Test JSON parsing
	var trivyResult map[string]interface{}
	if err := json.Unmarshal(output, &trivyResult); err != nil {
		fmt.Printf("   ❌ JSON parsing failed: %v\n", err)
		fmt.Printf("   Raw output: %s\n", string(output))
		return
	}

	fmt.Printf("   ✅ JSON parsing successful\n")
	fmt.Printf("   ✅ Trivy schema version: %.0f\n", trivyResult["SchemaVersion"])
	fmt.Printf("   ✅ Artifact type: %s\n", trivyResult["ArtifactType"])

	// Check if vulnerabilities were found
	if results, ok := trivyResult["Results"].([]interface{}); ok && len(results) > 0 {
		fmt.Printf("   ✅ Found %d target results\n", len(results))
	} else {
		fmt.Printf("   ✅ No vulnerabilities found (clean scan)\n")
	}

	fmt.Println("")
}

func testBanditIntegration() {
	fmt.Println("🐍 TEST 2: Bandit Python Scanner Integration")

	// Check if bandit is available
	cmd := exec.Command("python3", "-m", "bandit", "--version")
	output, err := cmd.Output()
	if err != nil {
		fmt.Printf("   ❌ Bandit not available: %v\n", err)
		fmt.Println("   💡 Install with: pip install bandit\n")
		return
	}

	fmt.Printf("   ✅ Bandit available: %s", string(output))

	// Create a vulnerable Python file
	testDir := "/tmp/bandit-test"
	os.MkdirAll(testDir, 0755)
	defer os.RemoveAll(testDir)

	vulnFile := filepath.Join(testDir, "vulnerable.py")
	vulnContent := `import subprocess

# Vulnerable code for testing
PASSWORD = "hardcoded123"  # B105: hardcoded password

def run_command(cmd):
    # B602: subprocess with shell=True
    return subprocess.call(cmd, shell=True)

def weak_hash():
    import hashlib
    # B324: weak MD5 hash
    return hashlib.md5(b"test").hexdigest()
`
	os.WriteFile(vulnFile, []byte(vulnContent), 0644)

	// Run bandit with JSON output
	cmd = exec.Command("python3", "-m", "bandit", "-f", "json", vulnFile)
	output, err = cmd.Output()

	// Bandit returns exit code 1 when vulnerabilities are found
	if err != nil && len(output) == 0 {
		fmt.Printf("   ❌ Bandit scan failed: %v\n", err)
		return
	}

	// Parse JSON output
	var banditResult map[string]interface{}
	if err := json.Unmarshal(output, &banditResult); err != nil {
		fmt.Printf("   ❌ JSON parsing failed: %v\n", err)
		return
	}

	fmt.Printf("   ✅ JSON parsing successful\n")

	if results, ok := banditResult["results"].([]interface{}); ok {
		fmt.Printf("   ✅ Found %d vulnerabilities\n", len(results))

		// Show vulnerability types
		vulnTypes := make(map[string]int)
		for _, result := range results {
			if r, ok := result.(map[string]interface{}); ok {
				if testId, ok := r["test_id"].(string); ok {
					vulnTypes[testId]++
				}
			}
		}

		for testId, count := range vulnTypes {
			fmt.Printf("      - %s: %d issues\n", testId, count)
		}
	}

	fmt.Println("")
}

func testVulnerablePackageCreation() {
	fmt.Println("📦 TEST 3: Vulnerable Package Creation")

	// Create a test Python package with vulnerabilities
	packageDir := "/tmp/vulnerable-test-package"
	os.MkdirAll(packageDir, 0755)
	defer os.RemoveAll(packageDir)

	// Create package structure
	setupPy := filepath.Join(packageDir, "setup.py")
	setupContent := `from setuptools import setup, find_packages

setup(
    name="vulnerable-test-package",
    version="1.0.0",
    packages=find_packages(),
    install_requires=[
        "requests==2.20.0",  # Known vulnerabilities
        "flask==1.0.2",      # Older version with vulnerabilities
        "pyyaml==3.13",      # CVE-2017-18342
    ],
    author="SecureStor Test",
    description="Test package with known vulnerabilities for security scanning",
)
`
	os.WriteFile(setupPy, []byte(setupContent), 0644)

	// Create main module with vulnerable code
	os.MkdirAll(filepath.Join(packageDir, "vulnerable_package"), 0755)

	initPy := filepath.Join(packageDir, "vulnerable_package", "__init__.py")
	initContent := `"""Vulnerable test package for SecureStor scanner testing."""

from .main import VulnerableApp

__version__ = "1.0.0"
__all__ = ["VulnerableApp"]
`
	os.WriteFile(initPy, []byte(initContent), 0644)

	mainPy := filepath.Join(packageDir, "vulnerable_package", "main.py")
	mainContent := `import hashlib
import subprocess
import pickle
import yaml

class VulnerableApp:
    """Test class with multiple security vulnerabilities."""
    
    # B105: Hardcoded password
    SECRET_KEY = "super-secret-key-123"
    
    def __init__(self):
        # B108: Hardcoded temp file
        self.temp_file = "/tmp/app.log"
    
    def weak_hash(self, data):
        """B324: Weak MD5 hash function."""
        return hashlib.md5(data.encode()).hexdigest()
    
    def unsafe_deserialize(self, data):
        """B301: Unsafe pickle deserialization."""
        return pickle.loads(data)
    
    def run_shell_command(self, cmd):
        """B602: Subprocess with shell=True."""
        return subprocess.call(cmd, shell=True)
    
    def load_yaml_unsafe(self, yaml_content):
        """Unsafe YAML loading."""
        return yaml.load(yaml_content)  # Should use safe_load
    
    def sql_injection_risk(self, user_id):
        """SQL injection vulnerability."""
        query = f"SELECT * FROM users WHERE id = {user_id}"
        return query
`
	os.WriteFile(mainPy, []byte(mainContent), 0644)

	// Create requirements.txt with vulnerable dependencies
	reqFile := filepath.Join(packageDir, "requirements.txt")
	reqContent := `requests==2.20.0
flask==1.0.2
pyyaml==3.13
django==1.11.0
pillow==5.2.0
`
	os.WriteFile(reqFile, []byte(reqContent), 0644)

	fmt.Printf("   ✅ Created vulnerable test package at: %s\n", packageDir)
	fmt.Printf("   ✅ Package structure:\n")
	fmt.Printf("      - setup.py (with vulnerable dependencies)\n")
	fmt.Printf("      - requirements.txt (5 vulnerable packages)\n")
	fmt.Printf("      - vulnerable_package/main.py (7 code vulnerabilities)\n")

	// Test if we can scan it with bandit
	cmd := exec.Command("python3", "-m", "bandit", "-r", "-f", "json", packageDir)
	output, err := cmd.Output()

	if err == nil || len(output) > 0 {
		var banditResult map[string]interface{}
		if json.Unmarshal(output, &banditResult) == nil {
			if results, ok := banditResult["results"].([]interface{}); ok {
				fmt.Printf("   ✅ Bandit scan found %d vulnerabilities in package\n", len(results))
			}
		}
	}

	fmt.Printf("   ✅ Ready for upload to SecureStor for end-to-end testing\n")
	fmt.Println("")
}
