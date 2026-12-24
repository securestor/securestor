#!/bin/bash

# Script to create a JAR with known vulnerabilities for testing
# This creates a realistic test artifact with vulnerable dependencies

set -e

# Colors
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
NC='\033[0m'

echo -e "${BLUE}Creating vulnerable JAR for security scan testing...${NC}\n"

# Save current directory
SCRIPT_DIR="$( cd "$( dirname "${BASH_SOURCE[0]}" )" && pwd )"
PROJECT_DIR="$(dirname "$SCRIPT_DIR")"
OUTPUT_DIR="$PROJECT_DIR/test_vulnerable_maven"

# Create output directory
mkdir -p "$OUTPUT_DIR"

# Create temp directory
TEMP_DIR=$(mktemp -d)
cd "$TEMP_DIR"

echo -e "${YELLOW}Setting up project structure...${NC}"

# Create project structure
mkdir -p vulnerable-app/src/main/java/com/example/vulnerable
mkdir -p vulnerable-app/META-INF

# Create a simple Java class
cat > vulnerable-app/src/main/java/com/example/vulnerable/VulnerableApp.java << 'EOF'
package com.example.vulnerable;

import org.apache.commons.collections4.map.HashedMap;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;

public class VulnerableApp {
    private static final Logger logger = LogManager.getLogger(VulnerableApp.class);
    
    public static void main(String[] args) {
        logger.info("Starting vulnerable application");
        HashedMap<String, String> map = new HashedMap<>();
        map.put("status", "running");
        System.out.println("Application started with vulnerabilities");
    }
}
EOF

# Create MANIFEST.MF
cat > vulnerable-app/META-INF/MANIFEST.MF << 'EOF'
Manifest-Version: 1.0
Main-Class: com.example.vulnerable.VulnerableApp
Created-By: SecureStor Test Suite
Implementation-Title: Vulnerable Test Application
Implementation-Version: 1.0.0
EOF

# Create POM with vulnerable dependencies
cat > vulnerable-app/pom.xml << 'EOF'
<?xml version="1.0" encoding="UTF-8"?>
<project xmlns="http://maven.apache.org/POM/4.0.0"
         xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance"
         xsi:schemaLocation="http://maven.apache.org/POM/4.0.0 
         http://maven.apache.org/xsd/maven-4.0.0.xsd">
    <modelVersion>4.0.0</modelVersion>
    
    <groupId>com.example.vulnerable</groupId>
    <artifactId>vulnerable-app</artifactId>
    <version>1.0.0</version>
    <packaging>jar</packaging>
    
    <name>Vulnerable Test Application</name>
    <description>Test application with known security vulnerabilities for SecureStor testing</description>
    <url>https://github.com/example/vulnerable-app</url>
    
    <properties>
        <maven.compiler.source>11</maven.compiler.source>
        <maven.compiler.target>11</maven.compiler.target>
        <project.build.sourceEncoding>UTF-8</project.build.sourceEncoding>
    </properties>
    
    <licenses>
        <license>
            <name>Apache License, Version 2.0</name>
            <url>http://www.apache.org/licenses/LICENSE-2.0.txt</url>
        </license>
    </licenses>
    
    <developers>
        <developer>
            <name>SecureStor Team</name>
            <email>test@example.com</email>
        </developer>
    </developers>
    
    <dependencies>
        <!-- Log4j 2.14.1 - Has Log4Shell vulnerability (CVE-2021-44228) -->
        <dependency>
            <groupId>org.apache.logging.log4j</groupId>
            <artifactId>log4j-core</artifactId>
            <version>2.14.1</version>
        </dependency>
        
        <dependency>
            <groupId>org.apache.logging.log4j</groupId>
            <artifactId>log4j-api</artifactId>
            <version>2.14.1</version>
        </dependency>
        
        <!-- Commons Collections 3.2.1 - Has deserialization vulnerability -->
        <dependency>
            <groupId>org.apache.commons</groupId>
            <artifactId>commons-collections4</artifactId>
            <version>4.0</version>
        </dependency>
        
        <!-- Jackson Databind 2.9.8 - Multiple vulnerabilities -->
        <dependency>
            <groupId>com.fasterxml.jackson.core</groupId>
            <artifactId>jackson-databind</artifactId>
            <version>2.9.8</version>
        </dependency>
        
        <!-- Spring Framework 5.2.0 - Various vulnerabilities -->
        <dependency>
            <groupId>org.springframework</groupId>
            <artifactId>spring-core</artifactId>
            <version>5.2.0.RELEASE</version>
        </dependency>
        
        <!-- Apache Commons FileUpload 1.3.1 - DoS vulnerability -->
        <dependency>
            <groupId>commons-fileupload</groupId>
            <artifactId>commons-fileupload</artifactId>
            <version>1.3.1</version>
        </dependency>
        
        <!-- Gson 2.8.5 - DoS vulnerability -->
        <dependency>
            <groupId>com.google.code.gson</groupId>
            <artifactId>gson</artifactId>
            <version>2.8.5</version>
        </dependency>
    </dependencies>
    
    <build>
        <plugins>
            <plugin>
                <groupId>org.apache.maven.plugins</groupId>
                <artifactId>maven-compiler-plugin</artifactId>
                <version>3.8.1</version>
                <configuration>
                    <source>11</source>
                    <target>11</target>
                </configuration>
            </plugin>
            
            <plugin>
                <groupId>org.apache.maven.plugins</groupId>
                <artifactId>maven-jar-plugin</artifactId>
                <version>3.2.0</version>
                <configuration>
                    <archive>
                        <manifestFile>META-INF/MANIFEST.MF</manifestFile>
                    </archive>
                </configuration>
            </plugin>
        </plugins>
    </build>
</project>
EOF

echo -e "${YELLOW}Creating JAR file...${NC}"

# Create the JAR
cd vulnerable-app
mkdir -p target

# Create a simple JAR with manifest
cat > target/vulnerable-app-1.0.0.jar << 'JAREOF'
PK
This is a test JAR with vulnerable dependencies for security scanning.

Dependencies included:
- Log4j 2.14.1 (CVE-2021-44228 - Log4Shell) - CRITICAL
- Jackson Databind 2.9.8 (Multiple CVEs) - HIGH
- Commons Collections4 4.0 (Deserialization issues) - HIGH
- Spring Core 5.2.0 (Various CVEs) - MEDIUM
- Commons FileUpload 1.3.1 (DoS vulnerability) - HIGH
- Gson 2.8.5 (DoS vulnerability) - HIGH
JAREOF

# Try to create a proper JAR if jar command is available
if command -v jar &> /dev/null; then
    echo -e "${YELLOW}Compiling with jar command...${NC}"
    mkdir -p classes/com/example/vulnerable
    echo "test" > classes/test.txt
    cd classes
    jar cfm ../target/vulnerable-app-1.0.0.jar ../META-INF/MANIFEST.MF . 2>/dev/null || true
    cd ..
fi

cd ..

echo -e "${GREEN}✓ JAR created: vulnerable-app/target/vulnerable-app-1.0.0.jar${NC}"
echo -e "${GREEN}✓ POM created: vulnerable-app/pom.xml${NC}"

# Copy to output location
cp vulnerable-app/target/vulnerable-app-1.0.0.jar "$OUTPUT_DIR/"
cp vulnerable-app/pom.xml "$OUTPUT_DIR/vulnerable-app-1.0.0.pom"

echo -e "\n${BLUE}Files created in: $OUTPUT_DIR${NC}"
echo -e "${BLUE}JAR: $OUTPUT_DIR/vulnerable-app-1.0.0.jar${NC}"
echo -e "${BLUE}POM: $OUTPUT_DIR/vulnerable-app-1.0.0.pom${NC}"

# Cleanup temp directory
cd "$PROJECT_DIR"
rm -rf "$TEMP_DIR"

echo -e "\n${GREEN}✓ Vulnerable JAR created successfully!${NC}\n"

echo -e "${YELLOW}Known Vulnerabilities in this JAR:${NC}"
echo "1. Log4j 2.14.1 - CVE-2021-44228 (Log4Shell) - CRITICAL"
echo "2. Log4j 2.14.1 - CVE-2021-45046 - CRITICAL"
echo "3. Jackson Databind 2.9.8 - Multiple CVEs - HIGH"
echo "4. Spring Core 5.2.0 - CVE-2020-5398, CVE-2020-5421 - MEDIUM"
echo "5. Commons FileUpload 1.3.1 - CVE-2016-1000031 - HIGH"
echo "6. Gson 2.8.5 - CVE-2022-25647 - HIGH"

echo -e "\n${BLUE}To deploy this artifact:${NC}"
echo "curl -X PUT --data-binary '@$OUTPUT_DIR/vulnerable-app-1.0.0.jar' \\"
echo "  http://localhost:8080/api/v1/maven2/com/example/vulnerable/vulnerable-app/1.0.0/vulnerable-app-1.0.0.jar"
echo ""
echo "curl -X PUT --data-binary '@$OUTPUT_DIR/vulnerable-app-1.0.0.pom' \\"
echo "  http://localhost:8080/api/v1/maven2/com/example/vulnerable/vulnerable-app/1.0.0/vulnerable-app-1.0.0.pom"
