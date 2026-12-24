# Migrating from Artifactory or Nexus

> **Beta.** The tool is tested against servers that imitate the Artifactory and
> Nexus APIs, not yet against the real products. Try it with a few packages
> first, check the result, and keep your old server until you have. Please
> report problems in an [issue](https://github.com/securestor/securestor/issues).

`securestor-migrate` copies a repository from JFrog Artifactory or Sonatype
Nexus Repository 3 into SecureStor. Every copied package is scanned on arrival,
like any other upload.

Download it, or build it from this repository: see [Command line tools](TOOLS.md).

| Format | SecureStor side | Authentication |
|---|---|---|
| `npm`, `pypi` | native registry (`/npm/<repo>`, `/pypi/<repo>`) | `SECURESTOR_API_KEY` (`<key_id>:<secret>`, artifact write scope) |
| `docker` | native registry (`/v2/<repo>/...`) | `SECURESTOR_API_KEY` |
| `maven`, `generic` | hosted upload API, `-dest-repo-id <uuid>` | `SECURESTOR_TOKEN` (a session token or an API key), or `-dest-user` with `SECURESTOR_PASSWORD` |

Source credentials: `-source-user` with `SOURCE_PASSWORD`, or `SOURCE_TOKEN`
(Artifactory access token). Secrets are read from the environment so they stay
out of shell history.

## Examples

```bash
# npm from Artifactory
export SOURCE_PASSWORD=... SECURESTOR_API_KEY=key_id:secret
securestor-migrate -source artifactory -source-url https://acme.jfrog.io/artifactory \
  -source-repo npm-local -source-user ci -format npm \
  -dest-url https://securestor.acme.com -dest-repo npm

# PyPI from Nexus
securestor-migrate -source nexus -source-url https://nexus.acme.com -source-repo pypi-hosted \
  -source-user ci -format pypi -dest-url https://securestor.acme.com -dest-repo python

# Docker: give the source's Registry v2 root
#   Artifactory: https://acme.jfrog.io/artifactory/api/docker/<repo>
#   Nexus: the repository's HTTP connector, e.g. https://nexus.acme.com:8082
securestor-migrate -format docker -source-registry https://acme.jfrog.io/artifactory/api/docker/docker-local \
  -source-user ci -dest-url https://securestor.acme.com -dest-repo containers

# Maven through the hosted upload API
export SECURESTOR_PASSWORD=...
securestor-migrate -source nexus -source-url https://nexus.acme.com -source-repo maven-releases \
  -source-user ci -format maven -dest-url https://securestor.acme.com \
  -dest-repo-id 6f1c...-uuid -dest-user admin
```

Start with `-dry-run` to see what would be copied.

## Behaviour

- **Checksums:** downloads are checked against the SHA-256 (or SHA-1) the
  source reports; Docker blobs against their digests; npm and PyPI uploads
  against the hashes SecureStor computes.
- **Resuming:** finished items are appended to `-state`
  (default `securestor-migrate.state`). Rerun the same command to retry only
  what failed. Versions that already exist in SecureStor are reported as such
  rather than overwritten.
- **npm dist-tags:** `latest` ends on the highest stable version that was
  migrated. Other dist-tags are not copied.
- **Docker:** every tag of every image in the source catalog (or `-images a,b`),
  including all platforms of multi-platform images. Blobs SecureStor already
  holds are not uploaded again. Schema 1 manifests are not supported.
- **Maven/generic:** each file is stored under its repository path as the
  artifact name, with the Maven version as the version when the path follows
  the Maven layout. `maven-metadata.xml` and checksum sidecar files are skipped:
  SecureStor generates them. Maven and Gradle then read the repository from
  `https://<host>/maven/<repository>/`, see
  [Maven repositories](NATIVE_REGISTRIES.md#maven).
- **PyPI:** the required Python version is read from each package, so `pip`
  keeps choosing a version that fits.
- **Safety:** credentials are only sent to the configured source host
  (download links and token services elsewhere are refused). Client errors are
  not retried; server errors are retried three times with backoff.
- Accounts with MFA cannot use `-dest-user`; pass a session token in
  `SECURESTOR_TOKEN` instead.
