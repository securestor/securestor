# Malicious and brand-new packages

Attackers take over a popular package, publish a version with malware, and hope
that builds install it before anyone notices. The download gate has two answers.
Both apply before anything is downloaded.

| | What it does | Default |
|---|---|---|
| **Known malware** | Refuses versions listed as malware in [OSV](https://osv.dev), and stored artifacts that contain one | On |
| **Minimum age** | Remote repositories serve a public version only after it has existed for some days | Off |

Both follow `DOWNLOAD_GATE_MODE`: `block` refuses, `warn` serves and logs, `off`
does nothing.

## Settings

| Variable | Default | |
|---|---|---|
| `DOWNLOAD_GATE_BLOCK_MALICIOUS` | `true` | Refuse known malware |
| `DOWNLOAD_GATE_MIN_AGE_DAYS` | `0` | Days to wait, up to 365. 3 is a good start |
| `DOWNLOAD_GATE_EXCEPTIONS` | | Packages that need not wait, separated by commas |

With Helm: `downloadGate.blockMalicious`, `minAgeDays` and `exceptions`. The
values in use are under **Security > Scanners > Settings**, which also says when
the data about malware is not downloaded yet.

Exceptions:

| Example | Lets through |
|---|---|
| `@acme/*` | Every package of the scope, without waiting |
| `npm:react` | `react` from npm only. Formats: `npm`, `pypi`, `nuget`, `maven`, `go`, `cargo` |
| `org.acme:*` | Maven artifacts of a group |
| `conan:zlib`, `model:Qwen/*` | The same for `conan`, `model`, `dataset` and `terraform`, such as `terraform:hashicorp/*` |
| `left-pad@1.3.0` | Exactly this version, **also when it is listed as malware** |

Only an entry with an exact version lets malware through. Use it when a listing
is wrong.

## What people see

- **npm, pip and dotnet** do not see withheld versions, so `npm install express`
  gets the newest version that is old enough. If the `latest` tag points to a
  withheld version, it moves to the newest stable version before it.
- **Go and Cargo** do not see withheld versions either. `go get <module>@latest` and `cargo add` get the
  newest one that is old enough.
- **Terraform and OpenTofu** do not see withheld versions of modules and providers either, so `~> 5.0`
  gets the newest one that is old enough.
- **Conan** gets the newest revision of a recipe or binary that is old enough. A lockfile that names a
  newer one fails.
- **Hugging Face**: a branch such as `main` is served at its newest commit that is old enough. A tag or
  commit that is newer is refused.
- **An exact or locked version** that is withheld fails: with "no matching
  version" when the client reads the version list first, or with `403` and the
  reason, including the time from which it is available.
- The answer to a version list names what was left out, in the header
  `X-SecureStor-Policy-Withheld`:

  ```bash
  curl -sI -u "$KEY_ID:$SECRET" https://<host>/npm/<repository>/express | grep -i withheld
  ```

- Refused malware is reported like other blocked downloads. A version that has
  to wait is only written to the server log.

## Where the dates come from

| Format | Date |
|---|---|
| npm | `time` in the package's document |
| PyPI | Upload time of each file |
| NuGet | `published`. For unlisted versions, the last change |
| Maven | Date of the version's POM file on Maven Central |
| Go | When proxy.golang.org first had the version. The time that the go command shows is that of the commit, which its author can set |
| Cargo | Publication in the index of crates.io |
| Conan | Date of each recipe and binary revision on ConanCenter |
| Terraform | Publication on registry.terraform.io. For OpenTofu, when its registry first saw the version |
| Hugging Face | Date of the commit |

- A version that fixes a vulnerability known in OSV does not wait.
- If the date cannot be read, the version is refused. A file that has been in the
  cache for the whole waiting time is served without asking.

## Limits

- **Container images** do not wait: registries give no reliable date. Malicious
  packages inside a stored image are found by its scan.
- **Hugging Face** shows the date that the commit has. Whoever pushes with Git can set an earlier one, so
  the minimum age does not stop an attacker who thinks of it. The files are scanned in any case.
- **Known malware** is not listed for ConanCenter, Hugging Face and Terraform, so only the minimum age and
  the scan apply to them. Text and pictures of a model, such as `config.json`, do not wait when a commit
  is asked for by its ID.
- **Go**: dates are read for the highest 10 to 50 versions of a module. A new version further down, such as
  a fix for an old release, stays in the list and is refused with the reason. A commit that nobody asked
  proxy.golang.org for before counts as new.
- **Conan version ranges** choose the newest version before its age is known. If all of its revisions are
  too new, the install fails with the reason. Name an older version then.
- **Maven**: refused versions stay in `maven-metadata.xml`, because its checksums
  are published. Version ranges and `LATEST` can therefore fail with `403`.
- **NuGet search** still shows withheld versions. Installing them does not work.
- **Stored artifacts** are checked against the data of their last scan. Malware
  that becomes known later is found when the artifact is scanned again
  (`SCAN_REFRESH_AFTER`). Remote packages are checked on every download.
- **Your own package names.** Attackers register names of private packages in
  public. When an advisory covers every version of a package and you store a
  package with that name yourself, stored artifacts that contain it are not
  blocked.
- Malware that nobody has reported yet is not recognised. That is what the
  minimum age is for.
