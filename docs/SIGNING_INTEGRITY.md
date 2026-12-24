# Artifact signing and verification

SecureStor checks that an artifact was signed by someone the repository trusts. The check runs on the file itself, with [cosign](https://docs.sigstore.dev/cosign/overview/). Repositories that require a signature refuse to serve artifacts whose signature has not verified.

Nobody pastes artifact IDs or signature text:

- **Signatures travel with the upload.**
- **The scan verifies them.**
- **The trust policy says who may sign.**

## How it works

1. **Trust policy.** A security admin sets the repository's policy under *Repository → Trust policy*. The policy names who may sign:
   - a cosign public key, or
   - a keyless signer: a certificate identity plus its OIDC issuer, for example a CI workflow.

   Optionally it also turns on **Require signature**.
2. **Sign** the file in the pipeline with `cosign sign-blob --bundle`.
3. **Upload** the file with its bundle in the same request:
   - form field `signature_bundle`, or
   - `signature` with an optional `certificate`.

   The CLI does this with `securestor upload … --bundle`. To sign an artifact that is already uploaded, use one of:
   - *Artifact → Signature → Attach a signature*;
   - `securestor sign --repository --name --version`;
   - `PUT /api/v1/embedded/artifacts/:id/signature`.
4. **Verify.** The artifact's scan decrypts the file, runs `cosign verify-blob` against the trust policy and stores the result:

   | Status | Meaning |
   |---|---|
   | `verified` | Signed by the trusted key or identity |
   | `invalid` | The signature does not match the file or the signer |
   | `error` | It could not be checked: no cosign on the server, or the policy names no signer |
   | `unsigned` | No signature attached |

   While a signature waits for its scan, the API reports it as `pending`.
5. **Enforce.**
   - With **Require signature** set, downloads of unverified artifacts are refused: through the UI, the API and the package-manager endpoints.
   - `securestor check --require signature` fails the pipeline.
   - The OTA update check returns no update.
6. **Tell people.** An invalid signature, or one that could not be checked, notifies the repository's security admins, admins and developers in the app. So does a missing signature where one is required. See [Email and notifications](EMAIL_AND_NOTIFICATIONS.md#in-app-notifications).

Container images are different: they carry their signatures in the registry (`cosign sign`). Verify those in the pipeline with `cosign verify`. They are not counted on the signing pages.

## In the app

- **Security → Artifact Signing** covers every repository's file artifacts:
  - the totals: verified, pending, failed and unsigned;
  - the newest artifacts that need attention, each linked to its Signature tab;
  - each repository's policy, with a link to its trust policy. A repository that requires signatures but names no signer is flagged.

  Repositories the user may not read are left out.
- **Artifact → Signature** shows:
  - the status, method, signer, when it was checked and any error;
  - a form to attach or replace a signature from files (bundle, or signature and certificate);
  - **Verify again**, which starts a scan.

## Pipeline

```bash
# Keyless, with the CI's OIDC identity (or --key cosign.key)
cosign sign-blob --yes --bundle app.bundle app.bin
```

```bash
# Upload with the signature: the upload's scan verifies it
securestor upload app.bin --repository firmware --name app --version 1.4.0 --bundle app.bundle
```

```bash
# Gate the release
securestor check --repository firmware --name app --version 1.4.0 --require signature --wait 15m
```

`securestor upload` exits non-zero when the file was stored but the signature was not recorded, so CI notices. `securestor sign` attaches a signature to an existing artifact by repository, name and version (or `--artifact-id`). It then starts a verification scan.

## API

| Call | Who | What |
|---|---|---|
| `POST /api/v1/artifacts/upload` with `signature_bundle`, or `signature` and `certificate` | contributors | Upload and sign in one request. The response's `signature` is `recorded`, or `failed: …` |
| `PUT /api/v1/embedded/artifacts/:id/signature` `{"bundle": {…}}` or `{"signature": "…", "certificate": "…"}` | contributors | Attach or replace a signature (at most 1 MiB) |
| `POST /api/v1/embedded/artifacts/:id/verify` | readers | Start a verification scan |
| `GET /api/v1/embedded/artifacts/:id/signature` | readers | Status against the trust policy: `status`, `method`, `signed_by`, `verified_at`, `error`, `require_signature`, `trust_configured`, `verifier_available` |
| `GET /api/v1/signing/overview?limit=50` | readers | Per-repository counts and the artifacts that need attention |
| `GET`/`PUT /api/v1/embedded/repositories/:id/policy` | security admins | The trust policy |

## What changed

The earlier signing page and its `/api/v1/signatures/*` API have been removed. Their problems:

- They asked for an artifact UUID and pasted signature text.
- They marked a cosign signature valid when a public-key field was merely present.
- PGP signatures stayed "pending" for ever.
- Nothing enforced the result.

The `artifact_signatures` tables they wrote are left in place, unused. The `signature_required` and `signature_verified` fields have been removed from the artifact API: they were always false. Use `GET /embedded/artifacts/:id/signature` instead.

Provenance attestations (in-toto / SLSA) are separate: see `securestor attest` and the repository's provenance signer settings.
