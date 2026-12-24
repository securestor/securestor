const express = require('express');
const _ = require('lodash');
const axios = require('axios');

/**
 * Vulnerable Node.js Application for Testing
 * 
 * INTENTIONAL VULNERABILITIES FOR TESTING:
 * 1. CVE-2021-23337 (Lodash) - Command Injection via template
 * 2. CVE-2021-44906 (minimist) - Prototype Pollution
 * 3. CVE-2020-11023 (jQuery) - XSS
 * 4. CVE-2023-28154 (webpack/loader-utils) - Code Injection
 * 
 * CWE Mappings:
 * - CWE-78: OS Command Injection (Lodash)
 * - CWE-1321: Prototype Pollution (minimist, dot-prop, ini)
 * - CWE-79: XSS (jQuery)
 * - CWE-94: Code Injection (webpack)
 * - CWE-400: ReDoS (multiple packages)
 * 
 * Expected MITRE ATT&CK Techniques:
 * - T1059: Command and Scripting Interpreter
 * - T1203: Exploitation for Client Execution
 * - T1189: Drive-by Compromise (XSS)
 * - T1083: File and Directory Discovery (tar)
 * 
 * Expected Kill Chain Phases:
 * - initial-access (T1189 - XSS)
 * - execution (T1059, T1203)
 * - discovery (T1083 - tar)
 */

const app = express();
const PORT = process.env.PORT || 3000;

app.use(express.json());

app.get('/', (req, res) => {
    res.send('Vulnerable Test Application - DO NOT DEPLOY TO PRODUCTION');
});

/**
 * VULNERABLE: Lodash template injection
 * CVE-2021-23337 - Command injection via _.template
 */
app.post('/template', (req, res) => {
    try {
        const { template, data } = req.body;
        // VULNERABLE: User input passed to template
        const compiled = _.template(template);
        const result = compiled(data);
        res.json({ result });
    } catch (error) {
        res.status(500).json({ error: error.message });
    }
});

/**
 * VULNERABLE: Prototype pollution via lodash set
 */
app.post('/set-property', (req, res) => {
    try {
        const { path, value } = req.body;
        const obj = {};
        // VULNERABLE: User-controlled path can pollute prototype
        _.set(obj, path, value);
        res.json({ success: true, obj });
    } catch (error) {
        res.status(500).json({ error: error.message });
    }
});

/**
 * VULNERABLE: Axios request with potential SSRF
 */
app.get('/proxy', async (req, res) => {
    try {
        const { url } = req.query;
        // VULNERABLE: User-controlled URL
        const response = await axios.get(url);
        res.json({ data: response.data });
    } catch (error) {
        res.status(500).json({ error: error.message });
    }
});

app.listen(PORT, () => {
    console.log(`[TESTING ONLY] Vulnerable app listening on port ${PORT}`);
    console.log('WARNING: This application contains intentional vulnerabilities');
    console.log('DO NOT DEPLOY TO PRODUCTION');
});

module.exports = app;
