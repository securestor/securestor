package securestor.policy

import rego.v1

# The verdict shown on an artifact's page, from its latest scan. Every input
# has to end in exactly one action: SecureStor shows no verdict when this file
# gives none. Downloads are blocked elsewhere, by the download policy.

default malware := false

malware if input.scan_results.malware_detected == true

known if {
    every severity in ["critical", "high", "medium", "low"] {
        is_number(input.vulnerabilities[severity])
    }
}

critical := input.vulnerabilities.critical

high := input.vulnerabilities.high

verdict := ["block", "Malware detected"] if {
    malware
} else := ["block", "No readable scan result"] if {
    not known
} else := ["block", sprintf("Too many critical vulnerabilities: %d", [critical])] if {
    critical > 2
} else := ["quarantine", sprintf("Critical vulnerabilities detected: %d", [critical])] if {
    critical > 0
} else := ["block", sprintf("Too many high vulnerabilities: %d", [high])] if {
    high > 10
} else := ["warn", sprintf("High vulnerability count: %d", [high])] if {
    high > 5
} else := ["allow", "Artifact meets security requirements"]

action := verdict[0]

reason := verdict[1]

default allow := false

allow if action == "allow"

# Risk scoring
risk_score := 100 if {
    malware
} else := 100 if {
    not known
} else := ((critical * 10) + (high * 5)) + ((input.vulnerabilities.medium * 2) + input.vulnerabilities.low)

risk_level := "low" if {
    risk_score < 10
} else := "medium" if {
    risk_score < 50
} else := "high" if {
    risk_score < 100
} else := "critical"

# Result structure
result := {
    "allow": allow,
    "action": action,
    "risk_score": risk_score,
    "risk_level": risk_level,
    "reason": reason,
    "timestamp": time.now_ns()
}
