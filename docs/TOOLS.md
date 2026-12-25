# Command line tools

| Tool | What it is for | Guide |
|---|---|---|
| `securestor-cli` | Publish artifacts from a build pipeline and check them against your policy | [CI/CD integration](CI_CD_INTEGRATION.md) |
| `securestor-migrate` (beta) | Copy repositories from Artifactory or Nexus into SecureStor | [Migration](MIGRATION.md) |

They run on your computer or build server, not on the SecureStor server.

## Download

Each release on the [releases page](https://github.com/securestor/securestor/releases)
has one file per tool and platform. You can also [build them with Go](#build-with-go).

| System | File ends with |
|---|---|
| Linux, Intel or AMD | `linux_amd64.tar.gz` |
| Linux, ARM | `linux_arm64.tar.gz` |
| macOS, Apple chip | `darwin_arm64.tar.gz` |
| macOS, Intel | `darwin_amd64.tar.gz` |
| Windows | `windows_amd64.zip` |

On Linux, with the version you want:

```bash
VERSION=0.1.1
FILE=securestor-cli_${VERSION}_linux_amd64.tar.gz
URL=https://github.com/securestor/securestor/releases/download/v$VERSION
curl -fLO "$URL/$FILE" && curl -fLO "$URL/SHA256SUMS"
sha256sum --check --ignore-missing SHA256SUMS
tar xzf "$FILE"
sudo install "${FILE%.tar.gz}/securestor-cli" /usr/local/bin/
securestor-cli --version
```

On macOS, check with `shasum -a 256 --check --ignore-missing SHA256SUMS`.

The programs are not signed with an Apple or Microsoft certificate, so macOS
and Windows can warn about files downloaded with a browser. Check the file
first. On macOS you can then allow it with
`xattr -d com.apple.quarantine securestor-cli`.

To check that a file was built by this repository's release workflow, use the
[GitHub CLI](https://cli.github.com):

```bash
gh attestation verify "$FILE" --repo securestor/securestor
```

## Build with Go

```bash
go install github.com/securestor/securestor/cmd/securestor-cli@v0.1.1
go install github.com/securestor/securestor/cmd/securestor-migrate@v0.1.1
```

This puts them into `$(go env GOPATH)/bin`. `@main` instead of the version
gives the latest development state. In a checkout of this repository,
`go build ./cmd/securestor-cli` works too.

## Making a release (maintainers)

1. In a pull request, add the version's section to [CHANGELOG.md](../CHANGELOG.md) and set
   `appVersion` in `charts/securestor/Chart.yaml`. `scripts/release_notes.sh 0.1.1` checks both.
2. When it is merged and CI on `main` is green, tag that commit and push the tag:
   `git tag -a v0.1.1 -m "SecureStor 0.1.1" && git push origin v0.1.1`.
3. The workflow [release-tools.yml](../.github/workflows/release-tools.yml) builds
   the files and creates a draft release with the notes from the changelog.
4. Check the draft and publish it. Then add the version to the security advisories it fixes.

`scripts/build_tools.sh 0.1.1` builds the same files on your computer, in `dist/tools`.
