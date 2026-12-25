# Embedded & IoT Repositories

SecureStor supports four embedded repository types: `firmware`, `sdk`, `fpga` and `ota`. They add
hardware metadata, [Cosign](https://docs.sigstore.dev/cosign/overview/) signature verification,
embedded-specific scanning and staged OTA rollouts on top of the normal artifact pipeline.

All paths below are under `/api/v1` and require a JWT (or API key). Policy writes, release creation
and rollout changes require an admin.

## Architecture

| Concern | Location |
|---|---|
| Type registry (single source of truth) | `internal/artifacttypes` |
| Metadata, trust policy, Cosign verification | `internal/embedded` (`service.go`, `cosign.go`) |
| OTA releases, rollout, device check-in | `internal/embedded/ota.go` |
| HTTP API | `internal/handlers/embedded_handler.go` |
| SBOM parsing and archive discovery | `internal/sbom` |
| SBOM storage, scan preparation | `internal/embedded/sbom.go` |
| Scanners | `internal/scanner/embedded_scanner.go`, `internal/scanner/firmware_sbom_scanner.go` |
| Tables | `embedded_artifact_metadata`, `embedded_trust_policies`, `ota_releases`, `ota_device_reports`, `artifact_sboms`, `artifact_sbom_components` |

Flow:

1. An artifact is uploaded to an embedded repository (stored encrypted, as usual).
2. The signature bundle travels with the upload (form field `signature_bundle`; `securestor upload --bundle`)
   or is attached later with `PUT /embedded/artifacts/:id/signature`. See [Artifact signing](SIGNING_INTEGRITY.md).
3. During the scan, the decrypted file is passed to the Cosign verifier (`cosign verify-blob`) using
   the repository trust policy. The result is stored as `signature_status`. In the same step the
   artifact's [SBOM](#sbom-and-the-cyber-resilience-act) is loaded or, for a zip, extracted and stored.
4. Downloads are gated: if the policy has `require_signature`, unverified artifacts return
   `403` with code `policy_violation`; the same applies to `require_sbom` and artifacts without an SBOM.
5. An admin creates an OTA release from a verified artifact and advances the rollout.
   Devices poll `ota/check`, download, and report results.

`signature_status` is one of `unsigned`, `verified`, `invalid`, `error`.

## Artifact types

| Type | Scanners (workflow) |
|---|---|
| `firmware` | Embedded Integrity, Firmware Analysis, Firmware SBOM, Syft/Grype, TruffleHog |
| `ota` | same as firmware |
| `sdk` | Embedded Integrity, Syft/Grype, OSV-Scanner, TruffleHog |
| `fpga` | Embedded Integrity, TruffleHog |

List the types: `GET /repository-types`.

Scanner checks:
- **Embedded Integrity**: SHA-256, empty or erased (all `0x00`/`0xFF`) images, FPGA bitstream header, truncated SDK archives.
- **Firmware Analysis**: format detection (U-Boot, FIT, SquashFS, ELF, gzip, zip, xz, UBI, PE), embedded PEM private keys (CRITICAL), shadow-style password hashes (HIGH), hard-coded credentials (MEDIUM), opaque high-entropy images (LOW). Images are read up to 256 MiB.
  A **zip** is inspected entry by entry, in memory (nothing is extracted to disk), so secrets inside compressed entries are found and the finding names the entry. Entries with unsafe names (`..`, absolute paths, backslashes) and symlinks are skipped. Limits: 10,000 entries, 64 MiB per entry, 256 MiB in total; anything beyond them is reported as `FIRMWARE-ARCHIVE-PARTIAL`. Nested archives and other container formats (tar, SquashFS, UBI) are not unpacked.
- **Firmware SBOM**: see [SBOM and the Cyber Resilience Act](#sbom-and-the-cyber-resilience-act).

Deep component analysis of other archive formats relies on Syft/Grype.

## Signing with Cosign

Key-based:

```bash
cosign generate-key-pair
cosign sign-blob --key cosign.key --bundle fw.bundle firmware-1.4.0.bin
```

Keyless (CI identity):

```bash
cosign sign-blob --bundle fw.bundle firmware-1.4.0.bin
```

Configure the repository trust policy (admin). Use **either** a public key **or** a keyless identity + issuer:

```bash
curl -X PUT $BASE/api/v1/embedded/repositories/$REPO/policy \
  -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' -d '{
    "require_signature": true,
    "certificate_identity": "https://github.com/acme/fw/.github/workflows/release.yml@refs/heads/main",
    "certificate_oidc_issuer": "https://token.actions.githubusercontent.com",
    "enforce_anti_downgrade": true,
    "auto_halt_failure_pct": 10,
    "auto_halt_min_reports": 5
  }'
```

Attach the signature and verify (a bundle, or `signature` + `certificate`; max 1 MiB):

```bash
curl -X PUT $BASE/api/v1/embedded/artifacts/$ART/signature \
  -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  -d "{\"bundle\": $(cat fw.bundle)}"

curl -X POST $BASE/api/v1/embedded/artifacts/$ART/verify -H "Authorization: Bearer $TOKEN"
```

Set `ignore_tlog: true` for air-gapped sites without access to the Rekor transparency log. This weakens
the guarantees, so use it only with key-based signing and tightly controlled keys.

The `cosign` binary must be on the server `PATH` (the Dockerfile installs it). Without it, verification
reports `error` and, if a signature is required, downloads stay blocked.

## SBOM and the Cyber Resilience Act

The EU Cyber Resilience Act (CRA, Annex I Part II) expects manufacturers to keep a machine-readable
SBOM for each product with digital elements and to handle vulnerabilities in its components. SecureStor
stores an SBOM per firmware, OTA, SDK or FPGA artifact, validates it, matches its components against
vulnerability data and lets you find every product that contains an affected component. It provides
evidence and tooling; conformity itself remains the manufacturer's responsibility.

Supported documents: **CycloneDX JSON 1.2+** and **SPDX JSON 2.x**, up to 20 MiB and 100,000 unique
components (duplicates are merged). Other formats (XML, SPDX 3) are rejected with an explanation.

### How an SBOM gets attached

1. **Upload it explicitly** (CI, or the artifact details panel in the UI). It replaces any previous SBOM:

   ```bash
   curl -X PUT $BASE/api/v1/embedded/artifacts/$ART/sbom \
     -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' --data-binary @sbom.cdx.json
   # or as a form upload:  -F file=@sbom.cdx.json
   ```

2. **Bundle it in a firmware zip.** During the first scan the archive is searched, without extracting it,
   for a file named `bom.json`, `sbom.json`, `*.cdx.json`, `*.spdx.json`, `*.sbom.json`, `*-sbom.json` or
   `*_sbom.json`. The shallowest valid one is stored with source `extracted`. An SBOM that was uploaded
   explicitly is never replaced by an extracted one, and re-scanning does not rewrite an unchanged SBOM.

Only zip archives are searched. For other packaging, upload the SBOM separately.

### What the scan reports (Firmware SBOM Scanner)

| Finding | Severity | Meaning |
|---|---|---|
| `SBOM-MISSING` | MEDIUM | No SBOM was uploaded or found in the archive |
| `SBOM-INVALID` | MEDIUM | An SBOM was found but is not a valid CycloneDX or SPDX document (the reason is included) |
| `SBOM-INCOMPLETE` | LOW | Components without a version cannot be matched against vulnerability data |
| CVE findings | per CVE | Components matched by Grype against its vulnerability database |

Matching needs the `grype` binary (the Dockerfile installs it). If it is missing or the scanner cannot be
given the SBOM, the scan reports a scanner failure instead of a clean result. The scanner only accepts the
SBOM copy that the scan itself staged, never a path taken from artifact metadata.

### Enforcing an SBOM

Set `require_sbom` in the repository trust policy (admin). Artifacts without an SBOM then cannot be
downloaded or released, and devices are not offered an existing release whose SBOM is gone:

```bash
curl -X PUT $BASE/api/v1/embedded/repositories/$REPO/policy -H "Authorization: Bearer $TOKEN" \
  -H 'Content-Type: application/json' -d '{"require_sbom": true, "enforce_anti_downgrade": true,
  "auto_halt_failure_pct": 10, "auto_halt_min_reports": 5}'
```

A policy write replaces the whole policy, so send every field you want to keep. Because a bundled SBOM is
extracted by the first scan, a download right after upload is refused until that scan finishes.

### API

All paths are under `/api/v1/embedded` and are tenant-scoped.

| Method and path | Purpose |
|---|---|
| `PUT /artifacts/:id/sbom` | Upload (raw JSON body or multipart `file`). `400` if invalid, `413` if too large |
| `GET /artifacts/:id/sbom` | Summary: format, spec version, source, SHA-256, component counts, timestamps |
| `GET /artifacts/:id/sbom/download` | The document exactly as stored (the SHA-256 matches the publisher's file) |
| `GET /artifacts/:id/sbom/components?q=&limit=&offset=` | Page through components, filter by name |
| `GET /components?name=openssl&version=3.0.13` | Which artifacts contain this component? Use it when a new CVE is published |

Uploads are recorded in the audit log (`event_type` `sbom`, action `sbom_upload`, with the SHA-256, format and
component count).

## Hardware metadata

```bash
curl -X PUT $BASE/api/v1/embedded/artifacts/$ART/metadata \
  -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  -d '{"hw_target":"esp32-s3","soc":"ESP32-S3","board":"devkit-c","hw_revision":"v1.1","min_version":"1.2.0"}'
```

`GET` the same path to read metadata and signature status.

## OTA rollout management

A [lifecycle stage](CI_CD_INTEGRATION.md#from-a-stage-to-products-and-devices) can make and start
rollouts for you. The API below does the same by hand.

Create a draft release (the artifact must be verified when a signature is required, and its version must
be higher than the current active release when anti-downgrade is on):

```bash
curl -X POST $BASE/api/v1/embedded/ota/releases -H "Authorization: Bearer $TOKEN" \
  -H 'Content-Type: application/json' -d '{
    "artifact_id":"'$ART'","channel":"stable","target_group":"all",
    "hw_target":"esp32-s3","min_version":"1.2.0","release_notes":"Fixes OTA retry"}'
```

Drive the rollout with `POST /embedded/ota/releases/:releaseId/rollout`:

| Action | Body | Effect |
|---|---|---|
| `start` | `{"action":"start","percentage":5}` | draft to rolling_out; supersedes the active release for the same `hw_target` (a release without one supersedes all) |
| `set_percentage` | `{"action":"set_percentage","percentage":50}` | increase only |
| `pause` / `resume` | `{"action":"pause"}` | halt or continue |
| `complete` | `{"action":"complete"}` | 100% |
| `rollback` | `{"action":"rollback"}` | terminal; devices stop being offered it |

States: `draft → rolling_out ⇄ paused → completed`; `rolling_out`, `paused` and `completed` can go to `rolled_back`.

Device check-in (devices must authenticate with an API key or token):

```bash
curl -X POST $BASE/api/v1/embedded/repositories/$REPO/ota/check -H "Authorization: Bearer $TOKEN" \
  -H 'Content-Type: application/json' \
  -d '{"device_id":"dev-0042","current_version":"1.3.0","hw_target":"esp32-s3","target_group":"all"}'
```

The response is an offer (`release_id`, `version`, `sha256`, `download_path`, `signature_status`) or
no update. A device is selected when `sha256(releaseID|deviceID) % 100 < rollout_pct`, so selection is
stable as the percentage grows. Devices are never offered an equal or older version, and `min_version`
enforces upgrade paths. Devices should verify the SHA-256 and signature before installing.

Report outcomes with `POST /embedded/ota/releases/:releaseId/report`:

```json
{"device_id":"dev-0042","status":"installed"}
```

Statuses: `downloaded`, `installed`, `failed`, `rolled_back`. When failures reach
`auto_halt_failure_pct` of reports and at least `auto_halt_min_reports` exist, the release is paused
automatically (`auto_halted: true` in the response). `GET /embedded/ota/releases/:releaseId` returns
counters.

## Security notes

- Public keys and identities are per repository; the private signing key never reaches SecureStor.
- Signature material is size-limited and written to a 0600 temp directory, with a 2-minute verification timeout.
- Verification runs on the decrypted artifact inside the scan pipeline, so a signature cannot be checked against different bytes than were stored.
- Release, rollout and policy changes are admin-only and tenant-scoped. An API key needs an `admin` or `*` scope for them. To start updates from CI, connect a lifecycle stage to the channel instead.

## Extending

- **New type**: call `artifacttypes.Register(...)` in `internal/artifacttypes/types.go`; validation and `/repository-types` pick it up. Add the name to the `oneof` tag in `internal/models/repository.go`.
- **New scanner**: implement the `Scanner` interface, register it in `scanner_manager.go`, add its name to a workflow in `registry.go`, and seed it in `security_tools` (the tool name must equal `Name()`).
- **Other verifiers**: implement `embedded.SignatureVerifier` and pass it to `embedded.NewService`.

## Deploying

Rebuild the image so `cosign` and `grype` are included and migrations create the new tables (the SBOM
tables and the `require_sbom` policy column are additive and are created on startup):

```bash
docker compose up -d --build
```
