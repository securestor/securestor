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
| `npm:react` | `react` from npm only. Formats: `npm`, `pypi`, `nuget`, `maven` |
| `org.acme:*` | Maven artifacts of a group |
| `left-pad@1.3.0` | Exactly this version, **also when it is listed as malware** |

Only an entry with an exact version lets malware through. Use it when a listing
is wrong.

## What people see

- **npm, pip and dotnet** do not see withheld versions, so `npm install express`
  gets the newest version that is old enough. If the `latest` tag points to a
  withheld version, it moves to the newest stable version before it.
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

- A version that fixes a vulnerability known in OSV does not wait.
- If the date cannot be read, the version is refused. A file that has been in the
  cache for the whole waiting time is served without asking.

## Limits

- **Container images** do not wait: registries give no reliable date. Malicious
  packages inside a stored image are found by its scan.
- **ConanCenter, Hugging Face and Terraform** are not covered: neither check applies to them. Their files
  are scanned.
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
