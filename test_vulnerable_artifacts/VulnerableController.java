package com.securestor.test;

import org.springframework.stereotype.Controller;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.ResponseBody;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;

/**
 * Vulnerable Spring Controller for Testing
 * 
 * INTENTIONAL VULNERABILITIES FOR TESTING:
 * 1. CVE-2022-22965 (Spring4Shell) - Spring Core 5.3.17
 * 2. CVE-2021-44228 (Log4Shell) - Log4j 2.14.1 used for logging
 * 3. Command injection via user input
 * 
 * CWE Mappings:
 * - CWE-94: Code Injection (Spring4Shell)
 * - CWE-502: Deserialization (Log4Shell)
 * - CWE-78: OS Command Injection
 * 
 * Expected MITRE ATT&CK Techniques:
 * - T1190: Exploit Public-Facing Application
 * - T1059: Command and Scripting Interpreter
 * - T1203: Exploitation for Client Execution
 * 
 * Expected Kill Chain Phases:
 * - initial-access (T1190)
 * - execution (T1059, T1203)
 */
@Controller
public class VulnerableController {
    
    private static final Logger logger = LogManager.getLogger(VulnerableController.class);
    
    @GetMapping("/")
    @ResponseBody
    public String home() {
        return "Vulnerable Test Application - DO NOT DEPLOY TO PRODUCTION";
    }
    
    /**
     * VULNERABLE: Logs user input which can trigger Log4Shell
     * CVE-2021-44228 - Log4j JNDI injection
     */
    @GetMapping("/log")
    @ResponseBody
    public String logUserInput(@RequestParam String message) {
        // VULNERABLE: User input logged directly - can exploit with ${jndi:ldap://...}
        logger.info("User message: {}", message);
        return "Message logged: " + message;
    }
    
    /**
     * VULNERABLE: Command injection example
     * CWE-78 - OS Command Injection
     */
    @GetMapping("/ping")
    @ResponseBody
    public String ping(@RequestParam String host) {
        try {
            // VULNERABLE: User input passed directly to command
            String command = "ping -c 1 " + host;
            Process process = Runtime.getRuntime().exec(command);
            return "Ping executed for: " + host;
        } catch (Exception e) {
            logger.error("Error executing ping", e);
            return "Error: " + e.getMessage();
        }
    }
}
