/*
 * YARA Rules for Dataset Security Scanning
 * SecureStor Dataset Scanner
 */

rule PII_Social_Security_Number {
    meta:
        description = "Detects Social Security Numbers in datasets"
        severity = "critical"
        category = "pii"
        author = "SecureStor"
        date = "2025-01-01"
    strings:
        $ssn1 = /\b\d{3}-\d{2}-\d{4}\b/ nocase
        $ssn2 = /\b\d{9}\b/ nocase
        $ssn_label1 = "ssn" nocase
        $ssn_label2 = "social_security" nocase
        $ssn_label3 = "social security number" nocase
    condition:
        ($ssn1 or $ssn2) or ($ssn_label1 or $ssn_label2 or $ssn_label3)
}

rule PII_Credit_Card {
    meta:
        description = "Detects Credit Card Numbers (Visa, MC, Amex, Discover)"
        severity = "critical"
        category = "pii"
        author = "SecureStor"
        date = "2025-01-01"
    strings:
        $visa = /\b4\d{3}[\s-]?\d{4}[\s-]?\d{4}[\s-]?\d{4}\b/ nocase
        $mastercard = /\b5[1-5]\d{2}[\s-]?\d{4}[\s-]?\d{4}[\s-]?\d{4}\b/ nocase
        $amex = /\b3[47]\d{2}[\s-]?\d{6}[\s-]?\d{5}\b/ nocase
        $discover = /\b6011[\s-]?\d{4}[\s-]?\d{4}[\s-]?\d{4}\b/ nocase
        $cc_label1 = "credit_card" nocase
        $cc_label2 = "creditcard" nocase
        $cc_label3 = "card_number" nocase
        $cc_label4 = "payment_card" nocase
    condition:
        ($visa or $mastercard or $amex or $discover) or 
        ($cc_label1 or $cc_label2 or $cc_label3 or $cc_label4)
}

rule PII_Email_Address {
    meta:
        description = "Detects Email Addresses in datasets"
        severity = "high"
        category = "pii"
        author = "SecureStor"
        date = "2025-01-01"
    strings:
        $email = /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Z|a-z]{2,}\b/ nocase
        $email_label1 = "email" nocase
        $email_label2 = "e-mail" nocase
        $email_label3 = "email_address" nocase
    condition:
        $email or ($email_label1 or $email_label2 or $email_label3)
}

rule PII_Phone_Number {
    meta:
        description = "Detects Phone Numbers (US format)"
        severity = "high"
        category = "pii"
        author = "SecureStor"
        date = "2025-01-01"
    strings:
        $phone1 = /\b\d{3}-\d{3}-\d{4}\b/ nocase
        $phone2 = /\(\d{3}\)\s?\d{3}-\d{4}/ nocase
        $phone3 = /\b\d{10}\b/ nocase
        $phone_label1 = "phone" nocase
        $phone_label2 = "telephone" nocase
        $phone_label3 = "mobile" nocase
        $phone_label4 = "cell" nocase
    condition:
        ($phone1 or $phone2 or $phone3) or 
        ($phone_label1 or $phone_label2 or $phone_label3 or $phone_label4)
}

rule Health_Data_PHI {
    meta:
        description = "Detects Protected Health Information (PHI)"
        severity = "critical"
        category = "phi"
        author = "SecureStor"
        date = "2025-01-01"
    strings:
        $phi1 = "medical_record" nocase
        $phi2 = "patient_id" nocase
        $phi3 = "diagnosis" nocase
        $phi4 = "prescription" nocase
        $phi5 = "insurance_number" nocase
        $phi6 = "health_insurance" nocase
        $phi7 = "medicare" nocase
        $phi8 = "medicaid" nocase
        $phi9 = "hipaa" nocase
        $phi10 = "icd-10" nocase
        $phi11 = "icd-9" nocase
    condition:
        any of ($phi*)
}

rule Government_ID {
    meta:
        description = "Detects Government-issued ID numbers"
        severity = "critical"
        category = "pii"
        author = "SecureStor"
        date = "2025-01-01"
    strings:
        $passport1 = "passport" nocase
        $passport2 = "passport_number" nocase
        $drivers1 = "driver_license" nocase
        $drivers2 = "drivers_license" nocase
        $drivers3 = "dl_number" nocase
        $national_id = "national_id" nocase
        $tax_id = "tax_id" nocase
        $ein = "ein" nocase
    condition:
        any of them
}

rule CSV_Injection_Attack {
    meta:
        description = "Detects CSV injection formula patterns"
        severity = "critical"
        category = "injection"
        author = "SecureStor"
        date = "2025-01-01"
    strings:
        $formula1 = /^=.+/ nocase
        $formula2 = /^\+.+/ nocase
        $formula3 = /^-.+/ nocase
        $formula4 = /^@.+/ nocase
        $formula5 = /^\t.+/ nocase
        $formula6 = /^\r.+/ nocase
        $cmd1 = "cmd|" nocase
        $cmd2 = "/c" nocase
        $cmd3 = "powershell" nocase
        $cmd4 = "bash" nocase
    condition:
        ($formula1 or $formula2 or $formula3 or $formula4 or $formula5 or $formula6) or
        (2 of ($cmd*))
}

rule Copyright_Content {
    meta:
        description = "Detects copyrighted or proprietary content"
        severity = "medium"
        category = "copyright"
        author = "SecureStor"
        date = "2025-01-01"
    strings:
        $copy1 = "copyright" nocase
        $copy2 = "©" nocase
        $copy3 = "all rights reserved" nocase
        $copy4 = "proprietary" nocase
        $copy5 = "confidential" nocase
        $copy6 = "trade secret" nocase
        $copy7 = "do not distribute" nocase
        $copy8 = "internal only" nocase
    condition:
        2 of them
}

rule Toxic_Content {
    meta:
        description = "Detects potentially toxic or harmful content"
        severity = "high"
        category = "toxicity"
        author = "SecureStor"
        date = "2025-01-01"
    strings:
        $toxic1 = "hate" nocase
        $toxic2 = "kill" nocase
        $toxic3 = "murder" nocase
        $toxic4 = "terrorist" nocase
        $toxic5 = "bomb" nocase
        $toxic6 = "violence" nocase
        $toxic7 = "attack" nocase
        $toxic8 = "weapon" nocase
    condition:
        3 of them
}

rule Adult_Content {
    meta:
        description = "Detects adult or explicit content markers"
        severity = "medium"
        category = "adult"
        author = "SecureStor"
        date = "2025-01-01"
    strings:
        $adult1 = "nsfw" nocase
        $adult2 = "explicit" nocase
        $adult3 = "adult only" nocase
        $adult4 = "18+" nocase
        $adult5 = "mature content" nocase
        $adult6 = "xxx" nocase
    condition:
        any of them
}

rule Embedded_Executable {
    meta:
        description = "Detects embedded executable code or shell commands"
        severity = "critical"
        category = "malware"
        author = "SecureStor"
        date = "2025-01-01"
    strings:
        $exec1 = "exec(" nocase
        $exec2 = "eval(" nocase
        $exec3 = "subprocess" nocase
        $exec4 = "os.system" nocase
        $exec5 = "shell_exec" nocase
        $exec6 = "passthru" nocase
        $exec7 = "__import__" nocase
        $exec8 = "compile(" nocase
        $shell1 = "/bin/sh" nocase
        $shell2 = "/bin/bash" nocase
        $shell3 = "cmd.exe" nocase
        $shell4 = "powershell.exe" nocase
    condition:
        2 of ($exec*) or any of ($shell*)
}

rule Financial_Data {
    meta:
        description = "Detects financial data patterns"
        severity = "high"
        category = "financial"
        author = "SecureStor"
        date = "2025-01-01"
    strings:
        $fin1 = "account_number" nocase
        $fin2 = "routing_number" nocase
        $fin3 = "iban" nocase
        $fin4 = "swift" nocase
        $fin5 = "bank_account" nocase
        $fin6 = "salary" nocase
        $fin7 = "income" nocase
        $fin8 = "tax_return" nocase
        $fin9 = "w2" nocase
        $fin10 = "1099" nocase
    condition:
        2 of them
}

rule Biometric_Data {
    meta:
        description = "Detects biometric data references"
        severity = "critical"
        category = "biometric"
        author = "SecureStor"
        date = "2025-01-01"
    strings:
        $bio1 = "fingerprint" nocase
        $bio2 = "retina" nocase
        $bio3 = "iris_scan" nocase
        $bio4 = "facial_recognition" nocase
        $bio5 = "face_id" nocase
        $bio6 = "biometric" nocase
        $bio7 = "dna" nocase
        $bio8 = "genetic" nocase
    condition:
        any of them
}

rule Sensitive_Location_Data {
    meta:
        description = "Detects sensitive location/GPS data"
        severity = "high"
        category = "location"
        author = "SecureStor"
        date = "2025-01-01"
    strings:
        $loc1 = "latitude" nocase
        $loc2 = "longitude" nocase
        $loc3 = "gps_coordinates" nocase
        $loc4 = "geolocation" nocase
        $loc5 = "home_address" nocase
        $loc6 = "residential_address" nocase
        $loc7 = /\b\d{1,5}\s\w+\s(street|st|avenue|ave|road|rd|boulevard|blvd)\b/i nocase
    condition:
        2 of them
}

rule Authentication_Credentials {
    meta:
        description = "Detects authentication credentials or secrets"
        severity = "critical"
        category = "secrets"
        author = "SecureStor"
        date = "2025-01-01"
    strings:
        $cred1 = "password" nocase
        $cred2 = "passwd" nocase
        $cred3 = "api_key" nocase
        $cred4 = "apikey" nocase
        $cred5 = "access_token" nocase
        $cred6 = "secret_key" nocase
        $cred7 = "private_key" nocase
        $cred8 = "bearer" nocase
        $cred9 = "authorization" nocase
    condition:
        2 of them
}
