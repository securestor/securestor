# Native registries: Docker, npm, PyPI, NuGet, Maven, Go, Cargo, APT, RPM, Conan, Hugging Face, Terraform and Helm

SecureStor serves the standard package-manager protocols directly, so `docker push`,
`npm publish`, `twine upload`, `dotnet nuget push` and `mvn deploy` work against it with no plugins. Everything stored
this way is erasure-coded, scanned automatically, and subject to the download policy
(`DOWNLOAD_GATE_*`): a blocked artifact cannot be pulled.

| Format | Endpoint | Repository type |
|---|---|---|
| Docker / OCI | `https://<host>/v2/` — image `<host>/<repository>/<image>:<tag>` | `docker` |
| npm | `https://<host>/npm/<repository>/` | `npm` |
| PyPI | index `https://<host>/pypi/<repository>/simple/`, upload `https://<host>/pypi/<repository>/` | `pypi` |
| NuGet (v3) | service index `https://<host>/nuget/<repository>/v3/index.json` | `nuget` |
| Maven | `https://<host>/maven/<repository>/`, see [Maven](#maven) | `maven` |
| Go modules | `https://<host>/go/<repository>`, see [Go modules](#go-modules) | `go` |
| Rust crates | `sparse+https://<host>/cargo/<repository>/index/`, see [Rust crates](#rust-crates) | `cargo` |
| Debian packages | `https://<host>/apt/<repository>`, see [Debian packages](#debian-packages) | `apt` |
| RPM packages | `https://<host>/rpm/<repository>/<channel>/`, see [RPM packages](#rpm-packages) | `rpm` |
| C/C++ packages (Conan 2) | `https://<host>/conan/<repository>`, see [Conan packages](#conan-packages) | `conan` |
| Hugging Face models and datasets | `https://<host>/hf/<repository>`, see [Hugging Face](#hugging-face-models-and-datasets) | `model`, `dataset` |
| Terraform and OpenTofu modules | `<host>/<repository>/<name>/<system>`, see [Terraform](#terraform-and-opentofu-modules) | `terraform` |
| Helm charts | `https://<host>/helm/<repository>/`, see [Helm](#helm) | `helm` |

`<repository>` is the name of a SecureStor repository of that type in your tenant.
Create it in the UI first. A **local (hosted)** repository stores what you push; a
**remote** repository reads from a public registry (see
[Remote repositories](#remote-repositories)) and cannot be pushed to.

## Credentials

Create an API key in the UI (Settings → API Keys). It is shown once as
`<key_id>:<secret>`. Give it `artifacts:read` to pull, or `artifacts:write` to push.
The key's tenant decides which repositories the client sees.

Username/password logins also work for Docker, pip, NuGet, Maven, Go and Helm. They count against the same
account lockout as the web login and require Redis (lockout storage).
**Use API keys for CI.**

### Docker

```bash
docker login securestor.example.com -u ci -p '<key_id>:<secret>'
docker tag myapp:1.0 securestor.example.com/containers/team/myapp:1.0
docker push securestor.example.com/containers/team/myapp:1.0
docker pull securestor.example.com/containers/team/myapp:1.0
```

Supported: chunked and monolithic blob uploads, image manifests (Docker v2 and OCI),
multi-platform indexes, tags list, pull by tag or digest, manifest delete, OCI referrers API with
the artifactType filter (hosted and virtual repositories; remote repositories answer 404, so clients
use the fallback tag).
The API and the OCI-Subject header turn on in each server after its startup backfill pass finishes;
until then clients keep using the fallback tag. When the storage or the key service does not answer,
the pass is repeated for up to about 30 minutes before the API turns on. During a rolling upgrade,
servers can temporarily differ in whether they support the API. The descriptor list is returned in a
single response.
Not supported: cross-repository blob mounts (clients fall back to uploading), blob
delete / garbage collection, `/v2/_catalog`, schema-1 manifests.

Pushed images are scanned as an OCI image archive (for a multi-platform index, the
linux/amd64 image). A pull of a manifest that fails policy returns `403 DENIED`.

#### AI models in a Docker repository

Docker Model Runner, KitOps, ModelPack tools such as `modctl`, and ORAS store AI models in Docker
repositories. SecureStor recognises them and scans them [as models](AI_MODEL_TESTING.md#what-the-model-scan-checks),
not as container images. The UI marks them "AI model".

```bash
docker model package --gguf "$PWD/model.gguf" --push securestor.example.com/containers/my-model:1.0
kit pack . -t securestor.example.com/containers/my-kit:1.0 && kit push securestor.example.com/containers/my-kit:1.0
oras push securestor.example.com/containers/my-model:onnx model.onnx
```

- The model's files are scanned with their real names, also those in compressed layers. Licenses in the
  ModelPack or KitOps configuration are checked like a LICENSE file.
- [Scan workflows](SCAN_WORKFLOWS.md) for the type `model` apply to them, not those for `docker`.
- ORAS has no type for models. An ORAS artifact counts as a model if a file has a name such as
  `model.gguf`, `.safetensors`, `.onnx`, `.pt` or `.pkl`.
- An artifact that a container runtime can start is always scanned as an image. A manifest that has both
  container layers and Ollama or other model layers is refused with `400 MANIFEST_INVALID`.
- Models pushed before this was added get the model scan and the mark when they are scanned again.
- Of an index with several models, the model for linux/amd64 or the first one is scanned under
  the tag. Each model in it is also scanned as an artifact of its own.

**Ollama** cannot use SecureStor as its registry: it signs in with its own SSH key, not with an API key.
Keep the model file in a [`model` repository](#hugging-face-models-and-datasets) and create the model
from it:

```bash
hf download acme/llm model.gguf --local-dir .
echo 'FROM ./model.gguf' > Modelfile
ollama create acme-llm -f Modelfile
```

### npm

```bash
npm config set @acme:registry https://securestor.example.com/npm/js/
npm config set //securestor.example.com/npm/js/:_authToken '<key_id>:<secret>'
npm publish
npm install @acme/util
```

`npm login --registry https://securestor.example.com/npm/js/` also works if you enter
the API key as the password. Published versions are immutable. Publishing an existing
version is refused, also through the REST upload API and the UI (`409`), and unpublish and `npm dist-tag` edits are disabled. Dist-tags are
set at publish time (`npm publish --tag next`). Versions must be valid semver, and the
attachment a tarball with a `package.json`. Tarballs are checked against the
`shasum` and `integrity` the client sends.

### PyPI

```bash
twine upload --repository-url https://securestor.example.com/pypi/py/ \
  -u __token__ -p '<key_id>:<secret>' dist/*

# <key_id>:<secret> is the API key exactly as shown when it was created (it already
# contains the key ID); in the pip URL, write its ':' as %3A
pip install --index-url 'https://__token__:<key_id>%3A<secret>@securestor.example.com/pypi/py/simple/' my-package
```

Each distribution file (wheel, sdist) is stored and scanned separately. In the UI the
artifact name is the normalized project name and the version is the file name.
A file must be a real wheel or source archive whose name matches the project and version.
Re-uploading an existing file returns `409`. `twine upload --skip-existing` does not help:
twine accepts that option only for hosts it knows, such as pypi.org.

### NuGet

```bash
dotnet nuget add source https://securestor.example.com/nuget/dotnet/v3/index.json \
  -n securestor -u ci -p '<key_id>:<secret>' --store-password-in-clear-text
dotnet pack -c Release
dotnet nuget push bin/Release/Contoso.Utils.1.2.0.nupkg -s securestor -k '<key_id>:<secret>'
dotnet add package Contoso.Utils -s securestor
```

`--store-password-in-clear-text` is needed outside Windows, where dotnet cannot
encrypt the stored password. The push key goes in `-k` (sent as `X-NuGet-ApiKey`);
reads use the source's username and password. nuget.exe, Visual Studio, Rider and
Paket use the same service index.

What the feed serves:

- The NuGet v3 resources clients use: the package base address (flat container:
  version lists, `.nupkg`, `.nuspec`), registrations (SemVer 2.0 included, every
  version inline on one page) and search (`q`, `packageid:`, `skip`, `take`,
  `prerelease`, `semVerLevel`).
- Push (`PUT api/v2/package`), unlist (`dotnet nuget delete`) and relist (`POST`).
  Versions are immutable: pushing an existing version returns `409`
  (`--skip-duplicate` handles it). Unlisting hides a version from search but it still
  restores, as on nuget.org. To remove a version, delete it in the UI or API, where
  retention rules and legal holds apply.
- Every package is checked before it is stored: a zip with exactly one `.nuspec` at its
  root, no absolute or `..` paths, at most 50,000 entries, a valid ID and version, and
  no DTD in the manifest.

In the UI the artifact name is the lower-case package ID and the version is the
lower-case normalized version (`1.02.0` is stored as `1.2.0`), which is how NuGet
compares them. The original casing, the manifest, the SHA-512 package hash (as in
`packages.lock.json`), the signature flag and the files that run on install or build
are kept with the artifact and shown on its page.

Not supported: the v2 (OData) feed for nuget.exe 2.x, symbol packages (`.snupkg`),
the catalog resource, package signature verification on push, and owner or
reserved-prefix rules.

**Scanning.** NuGet packages are scanned by the NuGet Package Scanner and TruffleHog.
The NuGet scanner reports:

| Finding | Severity |
|---|---|
| `tools/init.ps1` (runs whenever the solution opens in Visual Studio) | Medium |
| `tools/install.ps1` / `uninstall.ps1` (packages.config installs) | Low |
| A script that downloads and runs code, runs encoded commands or changes Microsoft Defender settings | Critical |
| A script that downloads content or uses `Invoke-Expression` | High |
| An MSBuild `.props`/`.targets` in `build/`, `buildTransitive/` or `buildMultiTargeting/` whose `Exec` downloads or decodes code | Critical |
| An inline MSBuild task (`CodeTaskFactory`/`RoslynCodeTaskFactory`) or a `DownloadFile` task in those imports | High |
| An `Exec` that starts a shell / any other `Exec` | Medium / Low |
| A package ID one or two edits from a popular package (`Newtonsoft.Jsn`) | Medium |
| Known vulnerabilities in the package or its dependencies | From the advisory |

The dependency check builds a CycloneDX SBOM of the package and the lowest version
each dependency range allows (`[13.0.1, )` → 13.0.1, what restore picks when nothing
else constrains it) and matches it against Grype's offline database, which covers
the GitHub advisories for NuGet. Without Grype installed it is skipped and the
result says so. The download policy then decides, as for other formats, whether a
package with these findings can be pulled.

## Maven

`mvn deploy`, Gradle's `maven-publish` and other clients publish to and read from
`https://<host>/maven/<repository>/`. Put an API key into `~/.m2/settings.xml`:

```xml
<settings>
  <servers>
    <server><id>securestor</id><username>ci</username><password>KEY_ID:SECRET</password></server>
  </servers>
</settings>
```

To publish, add the repository to the project's `pom.xml` with the same `id`, and
run `mvn deploy`. Releases and snapshots can share a repository:

```xml
<distributionManagement>
  <repository><id>securestor</id><url>https://securestor.example.com/maven/libs/</url></repository>
</distributionManagement>
```

To use the packages in another project:

```xml
<repositories>
  <repository>
    <id>securestor</id><url>https://securestor.example.com/maven/libs/</url>
    <snapshots><enabled>true</enabled></snapshots>
  </repository>
</repositories>
```

With Gradle:

```groovy
publishing {
  repositories {
    maven {
      url = uri('https://securestor.example.com/maven/libs/')
      credentials { username = 'ci'; password = System.getenv('SECURESTOR_KEY') }
    }
  }
}
```

- **Published files are immutable.** Deploying a file again is accepted when it is
  the same, so a deploy that failed half-way can be repeated. Another file for the
  same version is refused. Each deploy of a `-SNAPSHOT` version adds a build. Only
  snapshot files without a build timestamp, as sbt publishes them, are replaced.
- **Checksums** the client sends are compared with the file that arrived.
  `maven-metadata.xml` and the `.md5`, `.sha1`, `.sha256` and `.sha512` files are
  generated on every read, so two builds that deploy at once do not lose versions.
- Each file is an artifact of its own, named by its path in the Maven layout:
  `com/acme/core/1.0.0/core-1.0.0.jar`. `securestor-migrate` stores files this way
  too. Through the upload API, send that path as `name`; files uploaded under
  another name are not visible to Maven.
- **Old snapshots** are not removed by themselves. Use a retention rule with a
  maximum age and a name pattern such as `*-SNAPSHOT/*`. "Keep the latest versions"
  has no effect here, because every file has a name of its own.
- The download policy applies to every file: a blocked one answers `403`.
- Plugin prefixes are not supported: name a plugin stored here by its full
  coordinates.

Maven shows only the status of a refused deploy. The reason is in the response:

| Status | Usual reason |
|---|---|
| `400` | The file is damaged, or its name does not follow the Maven layout |
| `401` | No key, or a wrong one. The `id` in `settings.xml` and `pom.xml` must match |
| `403` | The key lacks `artifacts:write`, or you have no write access to the repository |
| `404` | There is no Maven repository of that name |
| `405` | The repository is remote, or virtual without a deploy repository |
| `409` | This version is already published with other content |
| `413` | The file is larger than `REGISTRY_MAX_BLOB_MB` |

## Go modules

A `go` repository answers the `GOPROXY` protocol, so `go get`, `go build` and
`go mod download` read private modules from it. HTTPS is required: the go command
does not send credentials over plain HTTP.

```bash
# The port belongs to the name if it is not 443: securestor.example.com:8443
echo 'machine securestor.example.com login ci password <key_id>:<secret>' >> ~/.netrc
chmod 600 ~/.netrc
go env -w GOPROXY='https://securestor.example.com/go/mods,https://proxy.golang.org,direct'
go env -w GONOSUMDB='example.com/my-team/*'

go get example.com/my-team/my-module@v1.0.0
```

- **`GONOSUMDB`** names your private modules. Without it, the go command asks the
  public checksum database about them, which fails and reveals their names. Do not
  use `GOPRIVATE` for this: it also makes the go command bypass SecureStor.
- **Order matters.** The go command asks the next address only when SecureStor does
  not have a module (`404`). A mistyped private name is therefore sent to
  proxy.golang.org. Where that is not acceptable, set `GOPROXY` to SecureStor alone.
- A version that the download policy blocks answers `403`. The build stops and does
  not fetch it from the next address.

### Publishing a module

The go command cannot publish. Let git make a zip of the tag, and upload it:

```bash
MODULE=example.com/my-team/my-module VERSION=v1.0.0
git archive --format=zip --prefix="$MODULE@$VERSION/" -o module.zip "$VERSION"
curl -f -u 'ci:<key_id>:<secret>' -T module.zip \
  "https://securestor.example.com/go/mods/$MODULE/@v/$VERSION.zip"
```

- Write upper-case letters in the URL as `!` and the lower-case letter, as the
  protocol asks: `github.com/!burnt!sushi/toml`. In the zip they stay as they are.
- The version must be a full semantic version with a `v`, and fit the module path: a
  `v2.0.0` needs a path that ends in `/v2`. The module path must be the one in `go.mod`.
- For a module in a subfolder, archive that folder: `"$VERSION:subfolder"` in place
  of `"$VERSION"`, or the tag you use for it.
  If only the top folder has a `LICENSE`, copy it into the subfolder first: the go command
  adds it when it reads from Git, so the `go.sum` line would differ.
- SecureStor writes the zip again and leaves out what the go command leaves out:
  `vendor` packages, nested modules and symbolic links. The answer shows the lines for
  `go.sum`.
- Published versions are immutable. The upload in the web interface and the upload API
  apply the same checks; there, `name` is the module path without `!`.

**Scanning.** Syft and Grype report known vulnerabilities of the versions that `go.mod`
requires, and TruffleHog looks for secrets. Whether your code calls the vulnerable
function is not checked; `govulncheck` does that.

Public modules can be read through a [remote repository](#go-modules-from-proxygolangorg). Not supported
for hosted modules: branch names and commits as a version (`@main`).

## Rust crates

A `cargo` repository is a Cargo registry with a sparse index. It needs Cargo 1.74 or later.
Name it in `~/.cargo/config.toml`, or in `.cargo/config.toml` of a project:

```toml
[registries.my-team]
index = "sparse+https://securestor.example.com/cargo/crates/index/"
credential-provider = "cargo:token"
```

Without the second line, Cargo stops with "authenticated registries require a
credential-provider". `cargo:token` keeps the key in `~/.cargo/credentials.toml`; the
[Cargo book](https://doc.rust-lang.org/cargo/reference/registry-authentication.html) lists
providers that use the key store of the operating system.

```bash
cargo login --registry my-team      # paste the API key: <key_id>:<secret>
cargo publish --registry my-team
cargo add my-crate --registry my-team
```

In CI, set the key as `CARGO_REGISTRIES_MY_TEAM_TOKEN` instead of `cargo login`. Reading needs
a key too. Add `publish = ["my-team"]` to `[package]` in `Cargo.toml`, so that a private crate
cannot go to crates.io by mistake.

- **Every dependency names its registry.** One without `registry = "my-team"` comes from
  crates.io, never from SecureStor. A public crate with the same name cannot replace yours.
- **Published versions are immutable**, and `1.0.0+a` counts as the same version as `1.0.0+b`.
  Names that differ only in case, `-` or `_` are refused, as on crates.io.
- `cargo yank` hides a version from new projects. Those that have it in `Cargo.lock` keep
  building. To remove a version, delete it in the UI or API, where retention rules and legal
  holds apply.
- The crate must be a gzipped tar without links whose `Cargo.toml` has the name and version
  that is published. The upload API and the web interface do not accept crates, because only
  `cargo publish` sends what the index needs.
- In the UI, the artifact name is the crate name in lower case.
- A version that the download policy blocks answers `403`, and Cargo shows the reason.

**Scanning.** Syft and Grype report known vulnerabilities of the versions in the crate's
`Cargo.lock`, of the crate itself and of dependencies on one exact version (`=1.2.3`).
TruffleHog looks for secrets. Projects that use a library choose their own versions, so scan
the final program too. A crate without a `Cargo.lock` shows no other dependencies.

crates.io can be read through a [remote repository](#cratesio). Not supported: `cargo owner` (use the
repository's access settings), and the older Git index.

## Debian packages

An `apt` repository serves `.deb` packages to `apt` on Debian and Ubuntu. HTTPS is required: apt
does not send credentials over plain HTTP.

### Publishing a package

```bash
curl -f -u 'ci:<key_id>:<secret>' -T hello_1.0-1_amd64.deb \
  https://securestor.example.com/apt/debs/pool/stable/main/
```

The folders are the suite (`stable`) and the component (`main`). Choose any names; for packages
built per release, the code name is usual (`bookworm`, `noble`). End the URL with `/`, so that
curl adds the file name.

- **Published versions are immutable.** Another file with the same name, version and architecture
  answers `409`. Builds for several releases need different versions, as in Debian:
  `1.0-1~deb12u1` and `1.0-1~deb13u1`.
- To add a package to another suite, send the same file there. SecureStor keeps it once.
- The index is up to date as soon as the upload is done. To remove a package, delete it in the
  UI or API, where retention rules and legal holds apply. A suite without packages answers `404`.
- In the UI, the version of a package includes its architecture: `1.0-1_amd64`. The upload API
  and the web interface do not accept packages, because they do not ask for a suite.

### Installing packages

```bash
sudo install -d -m 0755 /etc/apt/keyrings
curl -fsS -u 'ci:<key_id>:<secret>' https://securestor.example.com/apt/debs/key.asc \
  | sudo tee /etc/apt/keyrings/debs.asc >/dev/null

# The port belongs to the name if it is not 443: securestor.example.com:8443/apt/debs
sudo install -m 0600 /dev/null /etc/apt/auth.conf.d/debs.conf
echo 'machine securestor.example.com/apt/debs login ci password <key_id>:<secret>' \
  | sudo tee /etc/apt/auth.conf.d/debs.conf >/dev/null

sudo tee /etc/apt/sources.list.d/debs.sources >/dev/null <<'EOF'
Types: deb
URIs: https://securestor.example.com/apt/debs
Suites: stable
Components: main
Signed-By: /etc/apt/keyrings/debs.asc
EOF

sudo apt update
sudo apt install hello
```

Give machines a key that can only read (`artifacts:read`). If SecureStor uses a private CA, the
machine must trust it (`update-ca-certificates`).

- **The signing key** is an Ed25519 key that SecureStor makes for each repository and keeps in its
  database, encrypted like the packages if encryption is on. It cannot be replaced: if it may
  have leaked, create a new repository. A virtual repository has its own key, too.
- **Another repository can have a package of the same name.** apt installs the highest version from
  any source. To prefer yours, add a file in `/etc/apt/preferences.d/`:

  ```
  Package: hello
  Pin: release o=SecureStor
  Pin-Priority: 1001
  ```

- A version that the download policy blocks stays in the index and answers `403`. apt does not
  show the reason; you find it in SecureStor.

**Scanning.** Syft and Grype report known vulnerabilities of what the package brings along, such as
Go and Rust programs, Java archives, Python and npm packages. The packages it depends on come from your
distribution, and its security updates cover those. They are not scanned, and neither are C and C++
libraries that are linked into a program. TruffleHog looks for secrets.

Not supported: remote repositories that cache a mirror, source packages, `.changes` uploads
(`dput`), and packages compressed with lzma.

## RPM packages

An `rpm` repository serves `.rpm` packages to `dnf` and `yum`, for Red Hat Enterprise Linux and its
relatives from version 8, and Fedora.

### Publishing a package

```bash
curl -f -u 'ci:<key_id>:<secret>' -T hello-1.0-1.el9.x86_64.rpm \
  https://securestor.example.com/rpm/pkgs/el9/
```

The folder is the channel (`el9`). Choose any names, such as one per release of the distribution, or
`stable` and `testing`. One channel holds packages for all architectures. End the URL with `/`, so
that curl adds the file name.

- **Published versions are immutable.** Another file with the same name, version, release and
  architecture answers `409`. Raise the release for a new build, and use the `%{?dist}` tag for builds
  for several distributions.
- To add a package to another channel, send the same file there. SecureStor keeps it once.
- The index is up to date as soon as the upload is done; there is no `createrepo` to run. To remove
  a package, delete it in the UI or API, where retention rules and legal holds apply. A channel
  without packages answers `404`.
- In the UI, the version of a package is what `dnf` shows after its name: `1.0-1.el9.x86_64`. The
  upload API and the web interface do not accept packages, because they do not ask for a channel.

### Installing packages

```bash
curl -fsS -u 'ci:<key_id>:<secret>' https://securestor.example.com/rpm/pkgs/key.asc \
  | sudo tee /etc/pki/rpm-gpg/pkgs.asc >/dev/null

sudo install -m 0600 /dev/null /etc/yum.repos.d/pkgs.repo
sudo tee /etc/yum.repos.d/pkgs.repo >/dev/null <<'EOF'
[pkgs]
name=Packages from SecureStor
baseurl=https://securestor.example.com/rpm/pkgs/el9/
username=ci
password=<key_id>:<secret>
repo_gpgcheck=1
gpgkey=file:///etc/pki/rpm-gpg/pkgs.asc
gpgcheck=0
EOF

sudo dnf install hello
```

Give machines a key that can only read (`artifacts:read`). If SecureStor uses a private CA, the
machine must trust it (`update-ca-trust`).

- **Signatures.** SecureStor signs the index (`repo_gpgcheck=1`), and the index has the SHA-256
  checksum of every package, so `dnf` notices a changed one. SecureStor does not sign the packages
  themselves. If you do (`rpmsign`), set `gpgcheck=1` and add your public key to `gpgkey`.
- **The signing key** is an RSA key that SecureStor makes for each repository and keeps in its
  database, encrypted like the packages if encryption is on. It cannot be replaced: if it may
  have leaked, create a new repository. A virtual repository has its own key, too.
- **`dnf` keeps the index** for up to 48 hours. `dnf --refresh install hello` sees a new package at
  once; `metadata_expire=5m` in the `.repo` file makes that the default.
- **Another repository can have a package of the same name.** To prefer yours, add `priority=10`
  to the `.repo` file; the default is 99.
- A version that the download policy blocks stays in the index and answers `403`. `dnf` does not
  show the reason; you find it in SecureStor.

**Scanning.** Syft and Grype report known vulnerabilities of what the package brings along, such as
Go and Rust programs, Java archives, Python and npm packages. The packages it depends on come from your
distribution, and its security updates cover those. They are not scanned, and neither are C and C++
libraries that are linked into a program. TruffleHog looks for secrets. Of packages compressed with
lzma or with files over 4 GiB, the content is not scanned for vulnerabilities.

Not supported: remote repositories that cache a mirror, module streams, package groups and
advisories (`dnf updateinfo`).

## Conan packages

A `conan` repository is a remote for Conan 2, for C and C++ libraries and tools.

### Connecting Conan

```bash
conan remote add securestor https://securestor.example.com/conan/cpp
conan remote login securestor ci -p '<key_id>:<secret>'
```

The user name can be anything; the password is the API key. Conan keeps it in its folder on this
computer (`~/.conan2`). In CI, set `CONAN_LOGIN_USERNAME=ci` and `CONAN_PASSWORD=<key_id>:<secret>`
instead. If SecureStor uses a private CA, add
`core.net.http:cacert_path=/path/to/ca.pem` to `~/.conan2/global.conf`.

Conan also asks its other remotes, such as ConanCenter, for a package. **If someone publishes a
package with the name of yours there, Conan can take that one.** Give your packages a user name
(`mylib/1.0@acme`) that nobody else uses, and give `-r securestor` when you need nothing from other
remotes. If you do not use ConanCenter at all, run `conan remote disable conancenter`.

### Publishing and using packages

```bash
conan create . --version=1.0
conan upload "mylib/1.0" -r securestor -c

conan install --requires=mylib/1.0 -r securestor
```

- **Published revisions are immutable.** A changed recipe or binary gets a new revision, and Conan
  uses the latest one. To always get the same, use a lock file (`conan lock create`) or
  `mylib/1.0#<revision>`.
- `conan upload` sends the recipe and its binaries. `conan upload "mylib/1.0" --only-recipe` sends
  the recipe alone.
- Files in Conan's metadata folder (build logs, signatures) can be added to a published revision
  with `conan upload … --metadata="*"`: up to 100 files of 64 MB for each revision.
- One file can have up to `REGISTRY_MAX_BLOB_MB`.
- `conan remove -r securestor` is refused. Delete packages in the UI or API, where retention rules
  and legal holds apply.

In the UI, each revision is an artifact: `1.0#<revision>` for a recipe, and
`1.0#<revision>:<package id>#<package revision>` for a binary. It downloads as one `.tar` with the
files that Conan sent. The upload API and the web interface do not accept packages.

**Scanning.** Syft and Grype report known vulnerabilities of the library itself, found by name and
version. For over 200 common libraries, SecureStor also searches with the name that the
vulnerability databases use, for example `curl` for `libcurl`. Keep in mind:

- A library that no database lists, such as your own, has no findings. Its dependencies are
  packages of their own, with their own scans.
- For a program or shared library, the libraries that are built into it are scanned as well, when
  Conan records their exact version (static libraries, by default). Conan records others only as a
  range, such as `zlib/1.3.Z`; these are not scanned with this package.
- A recipe can contain a patch for a vulnerability. The scan does not see that and still reports
  the version. Record such cases with [VEX](CRA_PRODUCTS_AND_TECHNICAL_FILE.md#how-a-finding-becomes-a-vex-status).
- Versions that are not those of the library, such as `cci.20200101`, may not match correctly.

TruffleHog looks for secrets. A binary or recipe that the download policy blocks answers `403`,
and Conan shows the reason.

ConanCenter can be read through a [remote repository](#conancenter). Not supported: Conan 1, and
`conan remove`.

## Hugging Face models and datasets

A `model` repository serves models and a `dataset` repository serves datasets to the `hf` command and
to Python libraries that use `huggingface_hub`. This was tested with `huggingface_hub` 2.8.

### Connecting the client

```bash
export HF_ENDPOINT=https://securestor.example.com/hf/ml-models
export HF_TOKEN='<key_id>:<secret>'
export HF_HUB_DISABLE_XET=1
```

- `HF_HUB_DISABLE_XET=1` is needed for uploads. SecureStor does not support Xet, the storage protocol
  of the Hugging Face Hub. Without this setting, uploads of large or binary files fail with
  `400 Bad Request` and an address that contains `xet-write-token`.
- `HF_ENDPOINT` applies to everything the client does in this shell. **Public models are not
  available through a local repository.** For those, use a
  [remote or virtual repository](#hugging-face). For datasets, set it to the dataset repository.
- If SecureStor uses a private CA, set `SSL_CERT_FILE=/path/to/ca.pem`.

### Uploading and downloading

```bash
hf upload acme/sentiment ./my-model
hf download acme/sentiment

hf upload acme/reviews ./my-data --repo-type dataset
hf download acme/reviews --repo-type dataset
```

In Python, `hf_hub_download`, `snapshot_download` and the other functions of `huggingface_hub` work
the same way. Set the variables before Python starts.

- **Each upload is a commit, and commits are immutable.** Files that did not change are stored once.
  To always get the same model, give the commit ID or a tag: `--revision <commit>`.
- Branches and tags work: `hf upload … --revision dev` uploads to a branch. A tag can be deleted and
  set again; only the commit ID is fixed. `main` cannot be deleted.
- `license`, `tags`, `pipeline_tag` and `library_name` are read from the metadata in `README.md`.
- One file can have up to `REGISTRY_MAX_BLOB_MB` (1 GB by default). **Raise it for large models.** All
  files of a commit together can have up to eight times that, and a commit up to 10,000 files.
- Models are deleted in the UI or API, one commit at a time, where retention rules and legal holds
  apply. A branch then continues at the commit before.

In the UI, each commit is an artifact with the model's name; its version is the commit ID. It
downloads as one `.tar` with all files. Single files can still be uploaded in the UI or with the API;
the Hugging Face client does not see them.

**Scanning.** Every commit is scanned as a whole for unsafe pickle files, malware and secrets (see
[model scans](AI_MODEL_TESTING.md#what-the-model-scan-checks)). If the download policy blocks a
commit, none of its files can be downloaded, and `hf` shows the reason. An older commit without the
problem can still be downloaded. Names, file lists and model information stay visible.

A [Cosign](https://docs.sigstore.dev/) signature of a file does not work for a commit: the checksum of
the artifact is that of its list of files, not of the `.tar`.

Not supported: `git clone`, pull requests, discussions, Spaces, renaming, and `hf repo delete`.

## Terraform and OpenTofu modules

A repository of the type `terraform` is a private module registry. The address of a module is
`<host>/<repository>/<name>/<system>`; the system is usually the main provider, such as `aws`.

```hcl
module "vpc" {
  source  = "securestor.example.com/infra/vpc/aws"
  version = "~> 1.0"
}
```

Folders inside a module work too: `securestor.example.com/infra/vpc/aws//modules/subnet`.

**Sign in.** Put an API key in `~/.terraformrc` (OpenTofu: `~/.tofurc`):

```hcl
credentials "securestor.example.com" {
  token = "<key_id>:<secret>"
}
```

In CI, set `TF_TOKEN_securestor_example_com` to the same value instead. A port is part of the host.

**Publish.** Terraform and OpenTofu have no command for this, so send a `.tar.gz` file, or upload it
in the web interface with the name `vpc/aws`:

```bash
git archive --format=tar.gz -o module.tar.gz v1.0.0
curl -f -u 'ci:<key_id>:<secret>' -T module.tar.gz \
  https://securestor.example.com/terraform/infra/vpc/aws/1.0.0.tar.gz
```

- The `.tf` files must be at the top of the archive, not in a folder. For a module in a folder of the
  Git repository, use `v1.0.0:path/to/module` in `git archive`.
- Links, state files and the folder `.terraform` are refused.
- Versions look like `1.2.0` or `1.2.0-beta.1` and cannot be replaced.
- The name of the repository can only have letters, digits, `-` and `_`, up to 64 characters.

**HTTPS is required**, with a certificate that the computer trusts. Terraform finds the registry
through `https://<host>/.well-known/terraform.json`, so your proxy must send that path and
`/terraform/` to the API. SecureStor must be at the top of the host, not in a folder.

**The host name must contain a dot.** Terraform and OpenTofu refuse `localhost:8443` with "must contain
at least one dot", before they contact the server. For a local test, give the server a name such as
`securestor.local.test` in the hosts file, and use the same name in the certificate (in the Compose bundle:
`SECURESTOR_DOMAIN`).

**Downloads.** The clients do not send the API key when they fetch the file. They get an address for
it that is valid for five minutes. The download policy is checked again when it is used. A blocked
version fails in `init` with the reason. An address that was given out stays valid until it expires,
also when the key is revoked.

**Scanning.** Trivy checks the configuration for insecure settings, such as public storage or open
ports, and reports the file and line. Its severities count for the download policy like those of
vulnerabilities. Secrets are searched as in every upload. What runs a program on the computer that
uses the module (`local-exec`, the data source `external`) is reported as medium. The folders
`examples` and `tests` are not checked. **Modules that a module calls from other addresses are not
downloaded or checked**; publish and scan them on their own.

Virtual repositories work. Public modules and providers can be read through a
[remote repository](#terraform-and-opentofu). Not supported: state storage.

### Your own providers

The same repository holds your own providers. The address of a provider is `<host>/<repository>/<type>`:

```hcl
terraform {
  required_providers {
    acme = {
      source  = "securestor.example.com/infra/acme"
      version = "~> 1.0"
    }
  }
}
```

Publish the `.zip` files that [GoReleaser](https://developer.hashicorp.com/terraform/registry/providers/publishing)
makes, one for each platform. Their names say what they are, so keep them, and end the address with `/`:

```bash
for f in dist/terraform-provider-*.zip; do
  curl -f -u 'ci:<key_id>:<secret>' -T "$f" https://securestor.example.com/terraform/infra/
done
```

- The file is named `terraform-provider-<type>_<version>_<os>_<arch>.zip`. The program
  `terraform-provider-<type>...` must be at the top of the archive.
- In the web interface, upload it with a name such as `acme/linux_amd64`. Each platform is an artifact of
  its own, with its own scan.
- **Publish all platforms of a version before anyone uses it.** The lock file gets the checksums of those
  that are there at the first `init`. For a platform that came later, run `terraform providers lock`.
- The name of the repository can only have lower-case letters, digits and single hyphens. This is
  stricter than for modules.
- A provider made with `terraform-plugin-framework` for protocol 6 needs the header
  `-H 'X-Terraform-Protocols: 6.0'`. Without it, `5.0` is announced. With it, old clients
  that do not know protocol 6 say so instead of failing later.

**Signature.** SecureStor signs the list of checksums with a key of the repository, and the client checks
it. Terraform shows `self-signed` and the key ID. This proves that the file is the one that was published
here, not who built it: a signature that you made yourself is not kept.

**Scanning.** A provider is scanned as a program: known vulnerabilities in the libraries that it was built
with, and secrets. If the download policy blocks it, `init` fails with `403` and no reason; the reason is
on the artifact's page. Update the Go libraries and build a new version.

## Helm

A `helm` repository is a chart repository for `helm repo add` and `helm install`, with an
upload API that ChartMuseum and the `helm cm-push` plugin can use. Create a local
repository of type `helm` in the UI first.

Add the repository with an API key:

```bash
helm repo add charts https://securestor.example.com/helm/charts \
  --username ci --password '<key_id>:<secret>'
```

Package a chart and upload the `.tgz` with `curl`:

```bash
helm package my-chart
curl -f -u 'ci:<key_id>:<secret>' -F chart=@my-chart-0.1.0.tgz \
  https://securestor.example.com/helm/charts/api/charts
```

With Helm 3 you can upload with the [helm-push plugin](https://github.com/chartmuseum/helm-push)
instead. It posts to the same `/api/charts` endpoint and uses the credentials saved by
`helm repo add`. Give it `--context-path=/helm/<repository>`, so that it posts to
`/helm/<repository>/api/charts` and not to `/api/helm/<repository>/charts`:

```bash
helm plugin install https://github.com/chartmuseum/helm-push
helm cm-push --context-path=/helm/charts my-chart-0.1.0.tgz charts
```

The plugin works with Helm 3 only. Helm 4 refuses to install it (unless `--verify=false`)
and does not provide `helm cm-push`; on Helm 4, upload with `curl` as above.

Then refresh the index and install:

```bash
helm repo update
helm install my-release charts/my-chart
```

- **Published chart versions are immutable.** Uploading a chart name and version that already
  exists returns `409`.
- The upload is a multipart form with the file in the `chart` field: a `.tgz` or `.tar.gz`
  archive of at most 64 MiB. The chart name and version come from `Chart.yaml`; they may
  contain only letters, digits, `.`, `_`, `+` and `-`, at most 128 characters each.
  SecureStor stores the file as `<name>-<version>.tgz`.
- `index.yaml` is generated when requested, so `helm repo update` sees a chart as soon as the
  upload finishes. The index and chart files are served under `/helm/<repository>/`, on the
  same host and port as the API.
- Reads need `artifacts:read`; uploads need a publishing role and, for API keys,
  `artifacts:write`. The Helm CLI signs in with HTTP Basic auth: the password can be an API
  key with any user name, as in the `helm repo add` command above. A user name and account
  password also work (with the web login lockout); accounts with MFA need an API key.
- A chart that the download policy blocks answers `403`. To remove a chart version, delete it
  in the UI or API, where retention rules and legal holds apply.

## Remote repositories

A remote repository serves packages from a public registry through SecureStor's
proxy, at the same endpoints as a local repository of its format (Maven gets its
own). The first request for a file fetches it and caches it; later requests are
served from the cache. Files are integrity-checked and the tenant's download policy
applies. The repository's Set me up tab shows the commands.

| Format | Remote URL (the only one accepted) | Endpoint |
|---|---|---|
| Docker | `https://registry-1.docker.io` | `<host>/<repository>/<image>:<tag>` — `alpine` means `library/alpine` |
| npm | `https://registry.npmjs.org` | `https://<host>/npm/<repository>/` |
| PyPI | `https://pypi.org` | `https://<host>/pypi/<repository>/simple/` |
| Maven | `https://repo1.maven.org/maven2` | `https://<host>/maven/<repository>/` (a `settings.xml` mirror) |
| NuGet | `https://api.nuget.org/v3/index.json` | `https://<host>/nuget/<repository>/v3/index.json` |
| Go | `https://proxy.golang.org` | `https://<host>/go/<repository>`, see [Go modules](#go-modules-from-proxygolangorg) |
| Cargo | `https://index.crates.io` | `https://<host>/cargo/<repository>/index/`, see [crates.io](#cratesio) |
| Conan | `https://center2.conan.io` | `https://<host>/conan/<repository>`, see [ConanCenter](#conancenter) |
| Terraform | `https://registry.terraform.io` or `https://registry.opentofu.org` | `https://<host>/terraform/<repository>/`, see [Terraform and OpenTofu](#terraform-and-opentofu) |
| Models, datasets | `https://huggingface.co` | `https://<host>/hf/<repository>`, see [Hugging Face](#hugging-face) |

Limits:

- Only these public registries are accepted. Creating a remote repository with any
  other URL (a private mirror, GHCR, a Helm chart repository) is refused. The
  allowlist is also what keeps the proxy from being pointed at internal hosts.
- Upstream credentials are not used, so private upstream packages cannot be read.
- Remote Helm repositories are not offered: the proxy's Helm upstream
  (`charts.helm.sh/stable`) is archived. Local `helm` repositories are described under
  [Helm](#helm).
- A remote PyPI repository has no project list: `/simple/` returns `404`, and
  `pip install <name>` works.
- A remote NuGet repository serves nuget.org's flat container and SemVer 2.0
  registrations, with links rewritten to the repository, and forwards searches to
  nuget.org's search service. Packages are fetched over HTTPS; their nuget.org
  repository signatures are not verified yet. In a virtual repository, a package ID
  found in a hosted member is answered from there only, so a public package with the
  same ID cannot replace it (dependency confusion).
- Known malicious packages are refused, and versions that are too new can be held
  back: see [Malicious and brand-new packages](MALICIOUS_PACKAGES.md).
- With the download gate on, the first download of a package waits for its scan
  (about 20 seconds on a small server); later ones are immediate. A client that
  gives up and retries, as pip does after 15 seconds, joins the running scan. If
  installs still time out, raise the limit: `pip install --timeout 120`.
  Only a few packages are scanned at once and the rest wait
  (`DOWNLOAD_GATE_SCAN_CONCURRENCY`, by default a quarter of the CPUs, at least
  2), so the first install of a large project takes minutes.
- Images and AI models are scanned too: see [Images from Docker Hub](#images-from-docker-hub).
- Pushes to a remote repository return `405`.
- One file can have up to 2 GB (`PROXY_MAX_ARTIFACT_MB=2048`), and a file of a model or dataset 20 GB
  (`PROXY_MAX_MODEL_MB=20480`). `PROXY_CACHE_MAX_GB` limits the whole cache; without it, the cache
  grows until files expire.
- The cache is shared by all remote repositories of a format, in every tenant: a
  file fetched through one is served from the cache to the others. Each tenant's
  download policy still applies.

### Images from Docker Hub

With the download gate on, an image is downloaded and scanned before its first pull. The scan covers
the platform the client asks for, with the same scanners as a pushed image. `docker pull` waits at
the start; the layers then come from the cache. If the download policy blocks the image, Docker
shows the reason. With the gate off, the image is served at once and scanned in the background.

- The result belongs to the image's digest and your tenant. A tag that moves to another image is
  scanned again.
- The first image a new server scans takes some minutes longer, because Trivy downloads its database
  for Java.
- A large image can take minutes. A client that gives up and tries again joins the running scan. An
  image's scan may take 10 minutes, or `DOWNLOAD_GATE_SCAN_TIMEOUT` if that is longer; the download
  does not count.
- If a scan fails, `DOWNLOAD_GATE_BLOCK_FAILED` decides. The next pull tries again.
- "Scan" on the Cache page scans an image under its digest. Tags show the result of the image that was
  scanned last.
- AI models are scanned as models, Helm charts as charts, and signatures and other artifacts as
  files.
- `docker manifest inspect` of a tag with several platforms and `HEAD` requests do not start a scan.
- A layer that a client requests by its digest, without the manifest, is served without a check. Docker,
  Podman and containerd always ask for the manifest first.
- Known malicious packages inside an image are found by its scan. The waiting time for new versions
  does not apply to images.
- During the scan, the server needs free space for the image twice: in `PROXY_CACHE_DIR` and in the
  temporary directory.

### Go modules from proxy.golang.org

```bash
echo 'machine securestor.example.com login ci password <key_id>:<secret>' >> ~/.netrc
chmod 600 ~/.netrc
go env -w GOPROXY='https://securestor.example.com/go/go-public'

go get github.com/spf13/cobra@latest
```

- **Name SecureStor alone in `GOPROXY`.** With `,direct` behind it, the go command fetches from Git
  what SecureStor does not find.
- **Checksums.** SecureStor compares each module with Go's public checksum database before it caches it.
  The go command does the same, and reads that database through SecureStor too, so builds need no other
  access to the internet.
- Branches and commits (`@main`) work, and so do the toolchains that Go downloads by itself.
- **Scanning.** A module is judged by its own known vulnerabilities and secrets, not by the old versions
  that its `go.mod` names. Each module that a build uses comes through SecureStor and is scanned itself.
- A refused module answers `403`, and the go command shows the reason.
- **With your own modules in a virtual repository**, a hosted module is answered from there only. Names
  below its path are not sent to proxy.golang.org either: with `example.com/team/app` hosted, nothing asks
  for `example.com/team/app/secret` outside. A public module below a hosted path is therefore not
  found. Set `GONOSUMDB` for your own modules, as [above](#go-modules).

### crates.io

```toml
# ~/.cargo/config.toml
[registries.crates-public]
index = "sparse+https://securestor.example.com/cargo/crates-public/index/"
credential-provider = "cargo:token"

[source.crates-io]
replace-with = "crates-public"
```

Run `cargo login --registry crates-public` and paste the API key. After that, every project gets its
crates.io dependencies from SecureStor. `Cargo.toml` and `Cargo.lock` stay as they are, so others can
build the project without SecureStor.

- Crates are compared with the checksum in the index before they are cached.
- **Scanning.** A crate is judged by its own known vulnerabilities and secrets, not by its `Cargo.lock`.
  Each crate that a build uses is scanned itself.
- A refused crate answers `403`, and Cargo shows the reason.
- `cargo search --registry crates-public <text>` searches crates.io. In a virtual repository it lists
  the hosted crates only, so that the names of private crates are not sent out.
- In a virtual repository, a hosted crate keeps the public one of the same name out.

### ConanCenter

```bash
conan remote add conan-public https://securestor.example.com/conan/conan-public
conan remote login conan-public ci -p '<key_id>:<secret>'
conan remote disable conancenter
conan install --requires=zlib/1.3.1 -r conan-public
```

- **Disable `conancenter`.** Conan asks all its remotes, and would take blocked packages from there.
- Recipes, sources and binaries are scanned with the name and version of the library, as described
  under [Conan packages](#conan-packages). Conan shows the reason when one is blocked.
- Recipes download source code from the addresses of each project when Conan builds a package
  (`--build`). That does not go through SecureStor.
- In a virtual repository, a name that a hosted member has is answered from there only, also for
  versions it does not have. A search with a wildcard in the name shows hosted packages only.

### Hugging Face

```bash
export HF_ENDPOINT=https://securestor.example.com/hf/hub
export HF_TOKEN='<key_id>:<secret>'
export HF_HUB_DISABLE_XET=1
export HF_HUB_DOWNLOAD_TIMEOUT=600

hf download openai-community/gpt2
```

A remote `model` repository reads models, and a remote `dataset` repository datasets.

- **The first download of a file waits** until SecureStor has fetched and scanned it. The client gives
  up after 10 seconds unless `HF_HUB_DOWNLOAD_TIMEOUT` is set. If it gives up, try again: the work on
  the server goes on. A proxy in front of SecureStor needs a long timeout too.
- **Each file is scanned on its own**, not the model as a whole. If a model has a dangerous `.bin` file,
  the client cannot download that file but can still get `model.safetensors`. `hf download <model>`
  then stops with the reason; `--exclude '*.bin'` leaves the file out.
- Text and pictures (`.md`, `.png`, and for models also `.json`, `.txt` and `.yaml`) are served without
  a scan.
- Files are checked against the checksums of the Hub, and cached by commit. A branch such as `main` is
  looked up again after `PROXY_METADATA_TTL` (10 minutes).
- Models that need an accepted licence (gated) and private ones cannot be downloaded: SecureStor uses
  no Hugging Face account. Download such a model yourself and upload it to a local repository.
- Lists of models have one page only. In a virtual repository, they show hosted models only, and a
  name that a hosted member has is answered from there only.

### Terraform and OpenTofu

The addresses in your configuration stay as they are, such as `terraform-aws-modules/vpc/aws`. Tell the
client where to find the public registry, in `~/.terraformrc`:

```hcl
host "registry.terraform.io" {
  services = {
    "modules.v1"   = "https://securestor.example.com/terraform/tf-public/"
    "providers.v1" = "https://securestor.example.com/terraform/tf-public/-/providers/"
  }
}
credentials "registry.terraform.io" {
  token = "<key_id>:<secret>"
}
```

For OpenTofu, create the repository with the URL `https://registry.opentofu.org`, and use that host in
`~/.tofurc`. This was tested with Terraform 1.13 and OpenTofu 1.10. Modules that a public module calls
come through SecureStor as well.

- **Keep both lines.** The client sends the token to the addresses given here. With the public
  address in one of them, your API key would go to the public registry.
- **Providers are scanned as programs, and many are blocked by the default policy.** They are written
  in Go, and a release that is some months old usually has known critical vulnerabilities in the Go
  libraries it was built with. Use a newer version, or raise `DOWNLOAD_GATE_MAX_CRITICAL`, which
  applies to all formats.
- When a provider is blocked, the client shows only `403`. The reason is in the notification and on the
  Cache page. For a module it shows the reason, except when the first scan takes longer than 7
  seconds: run `init` again.
- The registries keep modules on GitHub. SecureStor fetches the commit that the registry names, puts
  the files that links lead to in their place, and leaves out the folders `test`, `tests` and hidden
  ones at the top. Git submodules are not included. Modules at other places are refused.
- Providers keep the signature of their publisher, which the client checks.
- In a virtual repository, your own modules (`<host>/<repository>/<name>/<system>`) and the public
  ones both work, and cannot be confused.

The [minimum age](MALICIOUS_PACKAGES.md) for new versions applies to Conan, Terraform and Hugging Face too.
There is no list of known malware for them.

## Limits and configuration

| Setting | Default | Meaning |
|---|---|---|
| `REGISTRY_MAX_BLOB_MB` | `1024` | Largest single upload. Uploads are staged on disk under the upload directory and streamed into storage, so this is limited by disk space, not memory. |
| `PUBLIC_URL` | derived from the request (the compose bundle sets it from `SECURESTOR_DOMAIN` and `HTTPS_PORT`) | Used to build npm tarball URLs and NuGet resource URLs behind a proxy |
| `ENCRYPTION_ENABLED=true` | | Every stored layer, manifest, tarball and Python file is envelope-encrypted with the tenant's keys (streamed, segmented AES-256-GCM), bound to the tenant, and decrypted only to serve or scan it. Layers can be pulled in byte ranges. Blobs stored before encryption was enabled, and blobs sealed by earlier releases, stay readable. |

Chunked Docker uploads and large Hugging Face files are staged in `<STORAGE_PATH>/registry-uploads`. With several
replicas, that directory must be on shared storage, or uploads must be pinned to one
replica (sticky sessions).
