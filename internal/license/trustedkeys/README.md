# Trusted license signing keys

Every `*.pem` file in this directory is compiled into the SecureStor binary
as a trusted license-signing public key. The file name without `.pem` is the
key ID (`kid`) that `license-tool -key-id` writes into each license, so
`2026-q4.pem` verifies licenses signed with `-key-id 2026-q4`. A key named
`default.pem` also verifies legacy (v1) licenses.

Only public keys belong here. The matching private keys stay with the
license issuer, offline, and are never committed.

Production builds trust only these files: customers cannot add a key through
`LICENSE_PUBLIC_KEY` or `LICENSE_PUBLIC_KEYS`, because anyone who could would
be able to sign their own license. Builds made with `-tags licensedev` also
read those variables, for local testing with sample licenses.

Creating keys and issuing licenses is done by the license issuer with tools that
are not part of the open-source core. Tests and the release pipeline refuse
anything but public keys in this folder.

To rotate, add the new public key, release, start issuing with the new key
ID, and remove the old file only after every license it signed has expired.
