# Post-release monitoring (EU Cyber Resilience Act)

Since 11 September 2026, a manufacturer must send an early warning to its
CSIRT and ENISA within 24 hours of becoming aware of an actively exploited
vulnerability in a product it has placed on the EU market (CRA Art. 14). Its
duty to handle vulnerabilities (Annex I, Part II) lasts for the whole support
period, not only until release. SecureStor watches what it stores for both.

## What runs

Three background jobs run in the API server. With several replicas, a Postgres
advisory lock makes sure only one replica runs each job at a time.

| Job | Every | What it does |
|---|---|---|
| KEV sync and match | `MONITOR_MATCH_INTERVAL` (15m) | Refreshes the two [lists of exploited vulnerabilities](#the-two-lists) when they are older than `KEV_SYNC_INTERVAL` (12h). Then it matches them against the findings of every artifact's latest completed scan (the same scan the download gate uses). |
| SBOM check | 10m | Matches stored SBOMs against the vulnerability data when [there is new data](#new-vulnerabilities-between-scans), without scanning the files again. `SBOM_RECHECK_ENABLED=false` turns it off. |
| Scan refresh | `SCAN_REFRESH_INTERVAL` (1h) | Re-scans up to `SCAN_REFRESH_BATCH` (20) artifacts whose last scan is older than `SCAN_REFRESH_AFTER` (7 days), so findings follow the scanners' current vulnerability data. [Released products come first](#released-products-come-first). |

A finding matches when its CVE, or its scanner ID, is on one of the lists. Findings
the scanner marks as fixed or false positive are ignored.

### New vulnerabilities between scans

The files of an artifact do not change, but new vulnerabilities are published every day. SecureStor
refreshes the Grype vulnerability database about every 12 hours. When there is a newer one, it matches
the stored SBOM of each artifact against it. This needs neither the files nor the other scanners. Published
npm, Python, Rust, NuGet and Conan packages often have no SBOM of their own: for them it uses the components
that the latest scan read in the package's manifest.

- **What is new is added** to what the latest scan found, and recorded in the scan history as "SBOM
  check". The download gate, reports, policies and the match with the lists of exploited vulnerabilities
  use it like any other scan. **An artifact can therefore be blocked without a new upload.** A higher
  severity of a known vulnerability counts as new.
- **Nothing is removed.** Only a full scan can show that a vulnerability is gone.
- **People are told once**, and only about new critical and high findings. This holds for full re-scans too.
- The page of an artifact shows how current the vulnerability data was at the last check.

Not checked this way are: other artifacts without an SBOM, artifacts whose latest scan failed or whose scan
workflow does not use Grype, and packages cached from remote repositories. Full scans still cover them,
and also find what an SBOM cannot show: malware, secrets and the findings of other scanners. An SBOM that
leaves components out gives incomplete results.

SBOMs are checked each time there is new data. First, the packages of up to 1,000 artifacts are matched in one
Grype run, each package once, with separate runs for each Linux distribution and for storage zones with
different rules. Artifacts without news are then done. Only those with something new, and those that cannot be
merged, are checked one after the other with their own SBOM, and only that check adds findings. It needs a few
seconds for a small SBOM and can need minutes for one with thousands of components.

npm, Python, Rust, NuGet and Conan packages without an SBOM take part after their first full scan with this
version. With separate scan workers, update the workers too: older ones cannot do this.

An SBOM of an artifact in a [storage zone that files may not leave](production-hardening.md#storage-zones) goes
only to scan workers [inside the zones](SCAN_WORKERS.md#storage-zones). Without one, these SBOMs are tried
again every hour and the others are checked as usual.

### Released products come first

Artifacts that belong to a product version with the status *released* are scanned again first, while
that version is supported. For an image with several platforms, this includes the image of each
platform. Within a group, the oldest scan comes first.

A quarter of each run is kept for all other artifacts, so that they get a turn too. If one group does
not need its places, the other gets them.

With the default settings, 3,360 artifacts can be scanned again in 7 days: 20 every hour. With more,
the server's log warns `more artifacts than can be scanned again in time`, and says which
`SCAN_REFRESH_BATCH` would be enough (`batch_required`). Raise it, or lower `SCAN_REFRESH_INTERVAL`.
`released_late=true` means that released products wait too long as well. The scans must also fit
on your server: see `SCAN_WORKERS`.

### The two lists

| List | Setting | What it adds |
|---|---|---|
| CISA's Known Exploited Vulnerabilities catalog | `KEV_FEED_URL` | Names, descriptions and the required action |
| The EU list, published by ENISA | `KEV_EU_FEED_URL` | Vulnerabilities reported by European teams, and EUVD numbers. `off` leaves it out |

- A vulnerability on both lists raises one alert. The alert says which list it is on.
- Each list is loaded on its own. If one cannot be loaded, the other still works, and nothing that
  was known before disappears. The CRA Reporting screen shows the error.
- The EU list has no descriptions. For its own entries you see the vendor and the product instead.

## Exposures

Each match is stored as an *exposure*: one per tenant, artifact and CVE.

- **New** (the first time a match is seen): SecureStor raises the
  `vulnerability.exploited` alert through the platform channels (`ALERT_SLACK_WEBHOOK_URL`,
  `ALERT_WEBHOOK_URL`, `ALERT_EMAIL_TO`). It also emails every active `admin` and
  `security_admin` of the tenant. Alerts about exploited vulnerabilities ignore
  `ALERT_MIN_SEVERITY`. They [name the products](#which-products-are-affected).
- **Open CRA report**: creates an Art. 14 report of kind *exploited
  vulnerability*. The report is pre-filled from the lists: the name, the
  description, CISA's required action, and the affected components. Its 24-hour
  and 72-hour clocks start at **detection time**, not at the moment someone opens
  the report. Severity is at least *high*.
- **Dismiss**: records a justification of at least 10 characters for why no
  report is needed, for example "the vulnerable code is never loaded by this
  image". The justification is kept in the audit log.
- **Resolved**: once a full scan no longer finds the CVE (the artifact was
  rebuilt or patched), the exposure is marked resolved. A scan that failed, or
  in which one of the vulnerability engines failed, resolves nothing: what the
  last full scan found stays open. The same holds for replaced content until it
  is scanned. A report that was already opened stays open until you close it.

Exposures are listed under **Compliance > CRA Reporting**, above the reports.
The page shows when the lists were last updated, when the last check ran, and the last
error if a job failed. The API is:

```
GET  /api/v1/cra/monitoring?status=open|reported|dismissed|resolved|all
POST /api/v1/cra/exposures/:id/report
POST /api/v1/cra/exposures/:id/dismiss     {"reason": "..."}
```

These need a tenant administrator, like the CRA reports themselves.

### Which products are affected

The alert, the email and the notification name the product releases that contain the artifact, so that
you do not have to look them up while the 24 hours run. This needs
[products and releases](CRA_PRODUCTS_AND_TECHNICAL_FILE.md) with their artifacts.

- Releases with the status *released* or *withdrawn* are named, also when their support has ended:
  the duty to report does not depend on support. *Planned* releases are listed separately.
- For an image with several platforms, the image of each platform counts as part of the release.
- If no released product contains the artifact, the alert says so. That does not make it harmless: the
  product may not be recorded in SecureStor.
- Several artifacts of the same product with the same vulnerability, found in the same check, are in
  one alert. An artifact that is found later gets its own.
- A text names up to 10 releases and counts the rest. The webhook has all of them:

```json
{
  "type": "vulnerability.exploited",
  "cve": "CVE-2024-3094",
  "artifact_name": "base-image",
  "version": "1.2",
  "artifacts": [{"id": "…", "name": "base-image", "version": "1.2", "type": "docker"}],
  "products": [{"id": "…", "name": "Gateway", "version": "2.0", "status": "released"}]
}
```

`artifact_name` and the other single fields describe the first artifact. `products` is left out when
there is none.

## The text for the EU's platform

Reports go to the EU's reporting platform, run by ENISA. It has no interface for programs, so
somebody has to copy the report over. Open a report under **Compliance > CRA Reporting**: **Text for
the EU's reporting platform** shows each step in the order of that form.

1. Check the affected product releases. For a report about an artifact, they are already chosen. They
   fill in the name, version, category, end of support, manufacturer and countries. Record the
   countries once, in the product.
2. Fill in what is marked as required, and save.
3. Copy each field to the platform and submit the step there.
4. Record the step in SecureStor, with the platform's reference. The text is kept as it was at that
   moment, also in the evidence export.

Good to know:

- Required fields and length limits follow ENISA's glossary 1.8 and user manual 1.6 of December 2026.
  ENISA may change its form. If the platform asks for something else, the platform is right.
- Two things can only be answered on the platform: the product category, and a request to delay
  sharing the report with other countries.
- The platform counts the 72 hours from your early warning and shows 48 hours after it. The law counts
  from when you became aware, and so does SecureStor. The two times can differ.
- A step recorded by mistake can be corrected. The latest step of an open report can also be removed.
  The audit log keeps how it was. Neither changes anything on the platform.

## Reminders

With a plan that includes CRA reports, SecureStor reminds every active administrator of the
tenant before a deadline passes, in the app and by email:

| Deadline | Reminders |
|---|---|
| Early warning (24 hours) and notification (72 hours) of an open report | 12, 4 and 1 hours before, and once when it is overdue |
| Final report | 3 days and 1 day before, and once when it is overdue |
| An exposure nobody has reported or dismissed: 24 hours after detection | 12, 4 and 1 hours before, and once when it is overdue. One message covers all that are due |

- They stop when the step is recorded, or the report is closed or withdrawn. A deadline that
  moves, because the date of the corrective measure changes, gets its reminders again.
- They ignore the notification settings: a legal deadline must not pass because a category
  is switched off.
- Emails about a report do not say what it is about. The app shows its title.
- Deadlines are checked every 5 minutes. A reminder that was missed while the server was off is
  replaced by one message with the time that is left.
- Emails need a mail server, see the SMTP settings.

A report does not need a CVE number. A new attack often has none in the first 24 hours: leave
it empty and add it later.

## Limits

- A KEV match means the vulnerability is exploited somewhere. It does not mean
  it is exploited in your product. Deciding whether the product is affected,
  and therefore whether Art. 14 applies, is a human decision. That is why an
  exposure is not filed as a report automatically.
- SecureStor records what you submitted to the ENISA Single Reporting Platform;
  it does not submit anything itself. Nor does it inform your customers by itself: it writes a first text,
  sends it when you say so, and records it, see [Tell your customers](CRA_PRODUCTS_AND_TECHNICAL_FILE.md#tell-your-customers).
- Only artifacts that were scanned at least once are re-scanned. Unscanned
  artifacts are covered by `DOWNLOAD_GATE_BLOCK_UNSCANNED`.
- Air-gapped installations must mirror both lists (`KEV_FEED_URL=file:///…` and
  `KEV_EU_FEED_URL=file:///…`), or turn the EU list `off`. If a mirror goes stale, the list
  stays stale too. The CRA Reporting screen shows when the lists were last updated.
