# Container images

Ready-made images exist from version 0.2.0 on. To try them, follow the
[quick start](../README.md#quick-start). To run them on a server, see
[Docker Compose](../deploy/compose/README.md). You can also
[build them yourself](../deploy/compose/README.md#build-the-images).

## The images

| Image | |
|---|---|
| `ghcr.io/securestor/securestor-api` | The server with its scanners |
| `ghcr.io/securestor/securestor-frontend` | The web interface |
| `ghcr.io/securestor/securestor-sources` | Source code of the copyleft programs in the two images above |

Each version is for Intel/AMD and ARM computers. There is no `latest`: name the version you
tested. A published version is never replaced.

## Check where an image was built

Every image carries signed provenance that names the commit and the workflow that built it:

```bash
gh attestation verify oci://ghcr.io/securestor/securestor-api:VERSION --repo securestor/securestor
```

## Source code of the programs

The images contain separate programs under the GPL, LGPL, AGPL and MPL, such as ClamAV,
TruffleHog, BusyBox and OpenJDK ([list](THIRD_PARTY_SOFTWARE.md)). For each version,
`securestor-sources` holds the source of exactly the versions in the images: the build recipes
of Alpine Linux with their source archives, and TruffleHog with the libraries it is built
from. `PACKAGES.tsv` in it lists them. To copy it to a folder:

```bash
docker create --name sources ghcr.io/securestor/securestor-sources:VERSION none
docker cp sources:/ securestor-sources
docker rm sources
```

If you pass our images on, or offer them in your own registry, pass this image on as well.

## For maintainers

`.github/workflows/release-images.yml` builds everything on pull requests that change it and
publishes nothing. To publish a version:

1. Once: under **Settings > Secrets and variables > Actions > Variables**, set `PUBLISH_IMAGES` to `true`.
2. Publish the release, then run **Actions > Release images** with its version.
3. The first time, make the three packages public under **Packages** of the organization.
4. Raise the version in `docker-compose.images.yml`, which the quick start uses. Do this after the
   images are public: until then the quick start would fail.

**Keep every `securestor-sources` version for as long as the images of that version can be
downloaded.** If you delete one, delete its images first.
