# Products, VEX, CSAF and the technical file

The Cyber Resilience Act (Regulation (EU) 2024/2847) is about *products*: what a manufacturer places on the market. Each product has a declared support period, a category that decides how conformity is assessed, and technical documentation for every release. SecureStor already holds the evidence for the artifacts a release is built from: scans, SBOMs, signatures, provenance and accepted risks. Products tie that evidence to what you ship.

Screen: **Compliance → Products**.

## Products

| Field | Why |
|---|---|
| Name, description, intended purpose | Annex VII (1), and the declaration of conformity |
| Category | `default`, `important_class_i`, `important_class_ii` or `critical` (Annex III and IV). It sets the conformity assessment route shown in the screen, the technical file and the declaration. |
| Manufacturer, address | The declaration of conformity (Annex V) and CSAF publisher. Without a manufacturer the tenant's name is used. |
| Vulnerability reporting contact | Email address or URL (Art. 13(17)). The technical file marks it missing when empty. |
| Support period (months) | Art. 13(8). Defaults to 60. A shorter period needs a justification (the product's expected time in use). |

```
GET    /api/v1/products
POST   /api/v1/products
GET    /api/v1/products/:id                 product with its releases
PUT    /api/v1/products/:id
DELETE /api/v1/products/:id                 also deletes its releases; artifacts stay
PUT    /api/v1/products/:id/projects        {add, remove}: the projects it is made from
```

## Releases

A release has a version, a status (`planned`, `released`, `withdrawn`), a release date, a support end date and the artifacts it is built from. When the support end date is left empty it is the release date plus the product's support period. A release whose support end date has passed shows as *end of support*.

Releases can be made for you: list the product's **projects** (build names), and a build of one of them that enters a [lifecycle stage with product releases](CI_CD_INTEGRATION.md#from-a-stage-to-products-and-devices) makes the release of its version, or completes the one you planned.

```
POST   /api/v1/products/:id/releases                    {version, status, released_at, support_until, notes, artifact_ids}
GET    /api/v1/products/:id/releases/:releaseId         release, its artifacts with their policy decision, and the worst decision
PUT    /api/v1/products/:id/releases/:releaseId         artifact_ids, when present, replaces the list
DELETE /api/v1/products/:id/releases/:releaseId
GET    /api/v1/artifacts/:id/releases                   the releases an artifact belongs to
```

Dates are `YYYY-MM-DD`. Creating and changing products and releases needs the security admin role. Everyone can read them.

## How a finding becomes a VEX status

SecureStor takes each vulnerability from the latest completed scan of each artifact and decides its status from waivers:

| Situation | OpenVEX status | CSAF product status |
|---|---|---|
| Waived with a VEX justification | `not_affected` with the justification; the waiver's reason is the impact statement | `known_not_affected` with a flag |
| Waived without a justification (risk accepted) | `affected`; the action statement says until when and why | `known_affected` with a mitigation |
| Not waived | `under_investigation`: a scanner hit nobody has assessed yet | `under_investigation` |
| Release scanned, vulnerability absent, an earlier release had it | — | `fixed` |
| Release scanned, vulnerability absent, no earlier release had it | — | `known_not_affected` |

A waiver's VEX justification is one of the OpenVEX labels: `component_not_present`, `vulnerable_code_not_present`, `vulnerable_code_not_in_execute_path`, `vulnerable_code_cannot_be_controlled_by_adversary`, `inline_mitigations_already_exist`. Pick it in the waiver dialog ("Is the product affected?") or send `vex_justification` to `POST /api/v1/security/waivers`. Artifacts that were never scanned, or whose latest scan failed, get no statements.

## OpenVEX

```
GET /api/v1/artifacts/:id/vex                             one artifact (409 until it has a completed scan)
GET /api/v1/products/:id/releases/:releaseId/vex          every artifact of a release
```

Add `?download=true` to get a file. Products are identified by package URL with the artifact's SHA-256 (`pkg:npm/name@1.0.0?checksum=sha256:…`). The documents follow OpenVEX v0.2.0.

## CSAF advisories

```
GET /api/v1/products/:id/vulnerabilities                       each vulnerability and its status per release
GET /api/v1/products/:id/advisories/:vulnId/csaf[?status=draft|interim|final]
```

The advisory is a CSAF 2.0 `csaf_security_advisory` for one vulnerability of one product: a product tree with every non-planned release, the product status per release, a vendor fix pointing at the first fixed release, flags for "not affected" justifications, and the publisher (manufacturer, with the namespace taken from an https security contact or the server URL). The tracking status defaults to `interim`. Review the document, then publish it with your CSAF provider.

## The technical file

```
GET /api/v1/products/:id/releases/:releaseId/technical-file                 zip archive
GET /api/v1/products/:id/releases/:releaseId/technical-file?format=checklist the Annex VII checklist only
```

The archive contains:

| File | Content |
|---|---|
| `README.md` | Overview, the Annex VII checklist with what is included, partial, missing or for the manufacturer to add, and an artifact table with digests |
| `checklist.json` | The same checklist, machine-readable |
| `product.json`, `release.json` | Product, release and artifact data |
| `artifacts/<name-version>/sbom.<format>.json` | The SBOM as stored |
| `artifacts/<name-version>/vulnerabilities.json` | The assessed findings of the latest scan |
| `artifacts/<name-version>/policy-check.json` | The security policy decision |
| `artifacts/<name-version>/provenance-N.json` | Build provenance attestations; the README says how many have a verified signature and how many also a verified ML-DSA-65 co-signature |
| `artifacts/<name-version>/provenance-verification.json` | For each attestation: status, method (for example `cosign-key+ml-dsa-65`), signer, when it was checked, the error if any, and `post_quantum` |
| `vulnerabilities/openvex.json` | OpenVEX for the release |
| `vulnerabilities/csaf/<id>.json` | Draft CSAF advisories for vulnerabilities that affect or may affect the release |
| `vulnerabilities/accepted-risks.json` | Active waivers that apply to the release's artifacts |
| `incidents/cra-reports.json` | Art. 14 reports about the release's artifacts |
| `declaration-of-conformity-DRAFT.md` | A draft EU declaration of conformity (Annex V) with the product, manufacturer, artifact digests, category and support period filled in |
| `manifest.json` | SHA-256 of every other file |

Some Annex VII items can only come from the manufacturer: the design and architecture description, the cybersecurity risk assessment, the coordinated vulnerability disclosure policy, the harmonised standards applied and other test reports. The checklist marks them so. The declaration is a draft: it says so at the top and is not valid until completed, signed and dated.

## Licensing

Products, releases, the vulnerability view and OpenVEX are in every plan. The technical file and CSAF advisories are compliance documents and need the `compliance_reports` feature, like the CRA reports and evidence export.

## What is not covered

- CSAF documents are generated per request and not stored or versioned. Keep the published copy in your CSAF provider.
- The conformity assessment itself, CE marking and notified body procedures happen outside SecureStor.
