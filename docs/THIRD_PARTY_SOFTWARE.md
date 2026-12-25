# Third-party software

SecureStor's own licenses ([LICENSE](../LICENSE) and, for paid features, the
commercial license) cover only SecureStor's own code. What others wrote keeps
its license, in every edition.

## Separate programs in the API image

SecureStor starts these as their own processes. They are not linked into it, and
they are not changed. The versions are pinned in the [Dockerfile](../Dockerfile).

| Program | Used for | License | Source |
|---|---|---|---|
| Syft | SBOMs | Apache-2.0 | https://github.com/anchore/syft |
| Grype | Vulnerabilities | Apache-2.0 | https://github.com/anchore/grype |
| Trivy | Vulnerabilities, licenses | Apache-2.0 | https://github.com/aquasecurity/trivy |
| OSV-Scanner | Vulnerabilities | Apache-2.0 | https://github.com/google/osv-scanner |
| Cosign | Signatures | Apache-2.0 | https://github.com/sigstore/cosign |
| cdxgen | SBOMs | Apache-2.0 | https://github.com/CycloneDX/cdxgen |
| OWASP dep-scan | Dependencies | MIT | https://github.com/owasp-dep-scan/dep-scan |
| Blint | Binaries | MIT | https://github.com/owasp-dep-scan/blint |
| Bandit | Python code | Apache-2.0 | https://github.com/PyCQA/bandit |
| Safety | Python packages | MIT | https://github.com/pyupio/safety |
| **TruffleHog** | Secrets | **AGPL-3.0** | https://github.com/trufflesecurity/trufflehog |
| **ClamAV** | Malware | **GPL-2.0** | https://github.com/Cisco-Talos/clamav |

The images are based on Alpine Linux, which adds its own packages (Python,
Node.js, the PostgreSQL client and, if chosen at build time, OpenJDK and Maven),
each under its own license. `syft <image>` lists every package with its license.

Whoever passes on the images also passes on these programs and has to follow
their licenses. For TruffleHog, ClamAV and other copyleft programs that includes giving access
to their source code. [Container images](IMAGES.md) describes how this project
does it for its own images.

## Libraries

- **Server**: the modules in [go.mod](../go.mod).
- **Frontend**: the packages in [frontend/package.json](../frontend/package.json).
- **Code copied into this repository**: version comparison from OSV-Scanner,
  Apache-2.0, in [internal/vulndb/semantic](../internal/vulndb/semantic) with its
  license file.
