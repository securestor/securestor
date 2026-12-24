# Security policy

## Reporting a vulnerability

Do not open a public issue for a security problem. Report it privately on GitHub: [report a vulnerability](https://github.com/securestor/securestor/security/advisories/new).

Customers can also use the contact in `/.well-known/security.txt` on their SecureStor deployment (set with `SECURITY_CONTACT`, see `.env.example`).

Please include:

- the affected version or commit and the component (API, frontend, deployment manifests)
- steps to reproduce, or a proof of concept
- the impact you expect, and whether you know of active exploitation

Do not access data that is not yours, and do not degrade the service while testing.

## Supported versions

Security fixes are made on the latest release. Customers with a contract may have longer support periods.

## What happens next

Reports are triaged by severity. An actively exploited vulnerability, or a severe incident that affects the security of SecureStor, is also reported by the manufacturer to the competent CSIRT and ENISA as the EU Cyber Resilience Act requires. Fixed issues are published as security advisories with the affected and fixed versions.

## Operators

Operators of a deployment should set `SECURITY_CONTACT` so the file is served, and track their own reports in **Compliance → CRA Reporting**.
