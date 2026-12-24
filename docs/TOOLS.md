# Command line tools

| Tool | What it is for | Guide |
|---|---|---|
| `securestor-cli` | Publish artifacts from a build pipeline and check them against your policy | [CI/CD integration](CI_CD_INTEGRATION.md) |
| `securestor-migrate` (beta) | Copy repositories from Artifactory or Nexus into SecureStor | [Migration](MIGRATION.md) |

They run on your computer or build server, not on the SecureStor server.

## Download

Each release on the [releases page](https://github.com/securestor/securestor/releases)
has one file per tool and platform. Until the first release is published,
[build them with Go](#build-with-go).

| System | File ends with |
|---|---|
| Linux, Intel or AMD | `linux_amd64.tar.gz` |
| Linux, ARM | `linux_arm64.tar.gz` |
| macOS, Apple chip | `darwin_arm64.tar.gz` |
| macOS, Intel | `darwin_amd64.tar.gz` |
| Windows | `windows_amd64.zip` |

On Linux, with the version you want:

```bash
VERSION=0.1.0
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
go install github.com/securestor/securestor/cmd/securestor-cli@main
go install github.com/securestor/securestor/cmd/securestor-migrate@main
```

This puts them into `$(go env GOPATH)/bin`. Replace `main` with a version, such
as `v0.1.0`, once it is released. In a checkout of this repository,
`go build ./cmd/securestor-cli` works too.

## Making a release (maintainers)

1. Tag a commit on `main` and push the tag: `git tag v0.1.0 && git push origin v0.1.0`.
2. The workflow [release-tools.yml](../.github/workflows/release-tools.yml) builds
   the files and creates a draft release.
3. Check the draft, edit its notes and publish it.

`scripts/build_tools.sh 0.1.0` builds the same files on your computer, in `dist/tools`.
