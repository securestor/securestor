# Products, VEX, CSAF and the technical file

The Cyber Resilience Act (Regulation (EU) 2024/2847) is about *products*: what a manufacturer places on the market. Each product has a declared support period, a category that decides how conformity is assessed, and technical documentation for every release. SecureStor already holds the evidence for the artifacts a release is built from: scans, SBOMs, signatures, provenance and accepted risks. Products tie that evidence to what you ship.

Screen: **Compliance → Products**.

## Products

| Field | Why |
|---|---|
| Name, description, intended purpose | Annex VII (1), and the declaration of conformity |
| Category | `default`, `important_class_i`, `important_class_ii` or `critical` (Annex III and IV). It sets the conformity assessment route shown in the screen, the technical file and the declaration. |
| Manufacturer, address | The declaration of conformity (Annex V) and CSAF publisher. Without a manufacturer the tenant's name is used. |
| Vulnerability reporting contact | Email address or URL (Art. 13(17)). The technical file marks it missing when empty. |
| EU countries where it is sold | `member_states`, two-letter codes. A CRA report has to name them (Art. 14(2)(a)). |
| Support period (months) | Art. 13(8). Defaults to 60. A shorter period needs a justification (the product's expected time in use). |

```
GET    /api/v1/products
POST   /api/v1/products
GET    /api/v1/products/:id                 product with its releases
PUT    /api/v1/products/:id
DELETE /api/v1/products/:id                 also deletes its releases; refused while one is protected
PUT    /api/v1/products/:id/projects        {add, remove}: the projects it is made from
GET    /api/v1/products/:id/user-information   what its users have to be told, and what is missing
PUT    /api/v1/products/:id/user-information   replaces it
```

### User information

Annex II lists nine points that the users of a product have to be told (Art. 13(18)). The tab **User information** of a product has a field for what is not recorded elsewhere, and says which points are still missing. All fields are optional, and security administrators fill them in.

| Point | From the product or release | Fields of the tab |
|---|---|---|
| 1. Manufacturer | `manufacturer`, `manufacturer_address` | `digital_contact` (email or `https://` address), `website`* |
| 2. Reporting vulnerabilities | `security_contact` | `disclosure_policy_url` |
| 3. Product | `name`, `version` | `product_type` |
| 4. Purpose | `intended_purpose` | `main_functions`, `security_environment`, `security_properties` |
| 5. Risks | | `risks` |
| 6. Declaration of conformity | | `declaration_url`* |
| 7. Support | `support_until` | `support_kind` |
| 8. Instructions | | `instructions_url`, or a text for each topic: `secure_use`, `data_effects`, `installing_updates`, `decommissioning`, `auto_updates_off`*, `integration`* |
| 9. SBOM | | `sbom_location`* |

Fields with * are only needed if they apply to the product, and are never reported as missing. Web addresses start with `https://`. Texts have at most 5,000 characters, and addresses, the type and `sbom_location` at most 500. SecureStor checks that something is filled in, not whether it is right.

`PUT` replaces all fields: one that is left out becomes empty. Changing the product with `PUT /api/v1/products/:id` leaves them alone.

**The page for your users.** The page of a release has a section **Information for users**. It puts all nine points on one page, with the version and the end of its support. Open it to print it or to save it as PDF, or download it as one HTML file for your website, or as JSON. The headings are in English or Danish, and the texts are as you wrote them. Points that are not filled in are left out of the page, and named in SecureStor.

```
GET /api/v1/products/:id/releases/:releaseId/user-information?format=html&lang=da&download=true
```

`format` is `json` (the default) or `html`, and `lang`, for the HTML page, is `en` (the default) or `da`. The page is made from what is recorded now. The information has to stay available for at least ten years, or until support ends if that is later (Art. 13(18)), so keep the file that you gave to your users. With a plan that includes the [technical file](#the-technical-file), each [frozen version](#frozen-versions) keeps the page as it was. SecureStor does not publish it for you.

## Releases

A release has a version, a status (`planned`, `released`, `withdrawn`), a release date, a support end date and the artifacts it is built from. When the support end date is left empty it is the release date plus the product's support period. A release whose support end date has passed shows as *end of support*.

Administrators and security administrators get a [notification](EMAIL_AND_NOTIFICATIONS.md#in-app-notifications) 90, 30 and 7 days before the support of a *released* version ends, and on the day itself. An email as well if they turn it on for the category *End of support*. Versions of a product that end on the same day share one message. Each message comes once; if the date is moved, the messages follow the new date. SecureStor does not tell your users: that is up to you.

Releases can be made for you: list the product's **projects** (build names), and a build of one of them that enters a [lifecycle stage with product releases](CI_CD_INTEGRATION.md#from-a-stage-to-products-and-devices) makes the release of its version, or completes the one you planned.

```
POST   /api/v1/products/:id/releases                    {version, status, released_at, support_until, notes, artifact_ids}
GET    /api/v1/products/:id/releases/:releaseId         release, its artifacts with their policy decision, and the worst decision
PUT    /api/v1/products/:id/releases/:releaseId         artifact_ids, when present, replaces the list
DELETE /api/v1/products/:id/releases/:releaseId         refused while it is protected
PUT    /api/v1/products/:id/releases/:releaseId/protection   {lifted, reason}: administrators only
GET    /api/v1/artifacts/:id/releases                   the releases an artifact belongs to
```

Dates are `YYYY-MM-DD`. Creating and changing products and releases needs the security admin role. Everyone can read them.

### Released files stay available

A security update has to stay available for ten years after it was issued, or until the support period ends, whichever is later (Art. 13(9)). So a release with the status `released` or `withdrawn` protects itself and its artifacts until that day (`keep_until`).

| Not possible while a release is protected | Where |
|---|---|
| Delete one of its artifacts, or replace its content | The app, the API and all package managers. For a container image this includes moving its tag, and deleting the images of its platforms |
| Delete the repository of one of its artifacts | The app and the API |
| Delete it with a retention rule | Always kept, also by rules that do not protect product releases |
| Delete the release or its product, take an artifact out, or set it back to `planned` | The app and the API |

The answer is `409` with the code `release_protected` (`403` for Docker and Maven) and names the release and the date. Adding artifacts and uploading the same file again stay possible.

There are three ways out:

- **An administrator lifts the protection** on the page of the release, with a reason of at least 10 characters. Who, when and why is shown there and written to the audit log. It can be restored.
- **An approved erasure request** deletes personal data also from released artifacts. It needs two people and is in the audit log.
- **The deletion of the whole organization** removes everything. Export what you have to keep first.

A release with neither artifacts nor a frozen technical file, or whose day has passed, is not protected. A legal hold applies in addition.

## How a finding becomes a VEX status

SecureStor takes each vulnerability from the latest completed scan of each artifact and decides its status from waivers:

| Situation | OpenVEX status | CSAF product status |
|---|---|---|
| Waived with a VEX justification | `not_affected` with the justification; the waiver's reason is the impact statement | `known_not_affected` with a flag |
| Waived without a justification (risk accepted) | `affected`; the action statement says until when and why | `known_affected` with a mitigation |
| Not waived | `under_investigation`: a scanner hit nobody has assessed yet | `under_investigation` |
| Release scanned, vulnerability absent, an earlier release had it | — | `fixed` |
| Release scanned, vulnerability absent, no earlier release had it | — | `known_not_affected` |

A waiver's VEX justification is one of the OpenVEX labels: `component_not_present`, `vulnerable_code_not_present`, `vulnerable_code_not_in_execute_path`, `vulnerable_code_cannot_be_controlled_by_adversary`, `inline_mitigations_already_exist`. Pick it in the waiver dialog ("Is the product affected?") or send `vex_justification` to `POST /api/v1/security/waivers`. Artifacts that were never scanned, or whose latest scan failed, get no statements.

## OpenVEX

```
GET /api/v1/artifacts/:id/vex                             one artifact (409 until it has a completed scan)
GET /api/v1/products/:id/releases/:releaseId/vex          every artifact of a release
```

Add `?download=true` to get a file. Products are identified by package URL with the artifact's SHA-256 (`pkg:npm/name@1.0.0?checksum=sha256:…`). For a container image, the digest is the version (`pkg:oci/name@sha256:…?tag=1.0`). The documents follow OpenVEX v0.2.0.

## CSAF advisories

```
GET /api/v1/products/:id/vulnerabilities                       each vulnerability and its status per release
GET /api/v1/products/:id/advisories/:vulnId/csaf[?status=draft|interim|final]
```

The advisory is a CSAF 2.0 `csaf_security_advisory` for one vulnerability of one product: a product tree with every non-planned release, the product status per release, a vendor fix pointing at the first fixed release, flags for "not affected" justifications, and the publisher (manufacturer, with the namespace taken from an https security contact or the server URL). The tracking status defaults to `interim`.

The advisory also says:

- **How severe it is.** The CVSS 3 base score and its vector, for the releases that are or may be affected. They come from SecureStor's [vulnerability database](VULNERABILITY_DATABASE.md), and the advisory names the source. CSAF 2.0 has no field for CVSS 4.0, so that vector is a note. There is no score if the database is switched off or has no vector: a scan's own number is sometimes an estimate, so it is not used. In a [stored advisory](#stored-advisories) you can enter a vector yourself.
- **Which files it is about.** The package URL, file name and SHA-256 of each release's artifacts, so that tools can find them. CSAF 2.0 has room for one package URL per release. For a release with several artifacts, the package URLs are in `x_generic_uris` instead. A container image has no file name: its digest is in the package URL.

This document is made anew for each request, until a stored advisory about the vulnerability is published. From then on, the request returns the published one, whatever the `status`.

### Stored advisories

An advisory that you publish must keep its first date and count its versions. For that, store it. There is one for each product and vulnerability.

Open a product and its **Advisories** tab, or select **Advisory** next to a vulnerability. There you write the text, see the advisory as its readers will, submit it for review, delay or publish it, and find every earlier version with who did what. The preview shows the saved text: save the draft to update it.

The API does the same:

```
GET    /api/v1/products/:id/advisories                              all, with their versions
POST   /api/v1/products/:id/advisories/:vulnId                      start version 1, or the next one after a published version
GET    /api/v1/products/:id/advisories/:vulnId
PUT    /api/v1/products/:id/advisories/:vulnId                      replace the text of the draft
DELETE /api/v1/products/:id/advisories/:vulnId                      discard the version that is not published yet
POST   /api/v1/products/:id/advisories/:vulnId/submit               draft -> review
POST   /api/v1/products/:id/advisories/:vulnId/return               review -> draft
POST   /api/v1/products/:id/advisories/:vulnId/publish              review -> published
PUT    /api/v1/products/:id/advisories/:vulnId/delay                {"reason": "…", "review_on": "2027-01-31"}
DELETE /api/v1/products/:id/advisories/:vulnId/delay
GET    /api/v1/products/:id/advisories/:vulnId/versions/:version    the CSAF document (?download=true)
```

The text is `{"title", "summary", "advice", "changes", "tracking_status", "cvss_vector"}`. All of it is optional: SecureStor writes a title and a summary itself. `advice` tells users what to do. `changes` says what is new, and is required from version 2 on. `tracking_status` is `interim` or `final`; without it, an advisory is `interim` while a release is still under investigation. `cvss_vector` is your own CVSS 3.0 or 3.1 vector, for a vulnerability without a score or one that affects your product differently. It replaces the database's score and its CVSS 4.0 note, and the advisory names no source for it.

- **A draft shows today's data.** With `submit`, the document is fixed: what is published is what was reviewed, with the date of publication. To change it, use `return`.
- **A published version never changes.** The database refuses it. A correction is a new version, which keeps the ID and the first date, also when the product gets a new name. It goes with its product, which cannot be deleted while a [release is protected](#released-files-stay-available).
- **`outdated: true`** means that the releases, their files, their status or the severity have changed since the newest version was reviewed or published: start a new version.
- **Publication can wait** if it would harm users more than it helps them, for example until they could update (Annex I, Part II (4)). Give a reason and a date to decide again, within a year. The reason stays with the version. SecureStor does not remind you of the date, and does not prevent an earlier publication.
- **Who may do what:** security administrators change advisories, auditors can read them all. The published document is for every user of the tenant. One person can do all the steps: the audit log says who did each.
- A technical file contains the published advisory instead of a draft.

`publish` does not send the advisory to anyone. It also puts it on your [public address](#publish-advisories-on-a-public-address), if you have switched that on.

### Publish advisories on a public address

Each tenant can have a public address, where everyone can read its advisories without signing in and programs can fetch them as a CSAF trusted provider. It is **off until a tenant administrator switches it on**, under the list of products or with the API. The server needs an https address in `PUBLIC_URL`.

```
GET    /api/v1/advisories/publication                    whether it is on, the addresses and the key's fingerprint
PUT    /api/v1/advisories/publication                    {"publisher": "ACME", "namespace": "https://acme.example", "contact": "", "aggregators": false}
DELETE /api/v1/advisories/publication                    switch it off
POST   /api/v1/advisories/publication/key                replace the signing key and sign everything again
GET    /api/v1/advisories/publication/export             all files as a zip archive (?base_url=https://acme.example/csaf/)
```

The files are at `<PUBLIC_URL>/csaf/<name>/`. The name is the tenant's slug when it was first switched on, and never changes.

| File | Content |
|------|---------|
| *(the address itself)* | A page that lists the advisories |
| `provider-metadata.json` | Who publishes, the feed and the key. This is the address to give to CSAF tools |
| `service.json`, `white/csaf-feed-tlp-white.json` | The ROLIE service document and feed |
| `openpgp-key.asc` | The public key |
| `white/<year>/<id>.json` | The advisory, with `.json.sha256` and the signature `.json.asc` |
| `white/<year>/<id>.html` | The same advisory as a page |

**What becomes public**

- Only versions that you publish while the address is on. Advisories from before do not appear: publish a new version of those that should.
- The whole CSAF document: the product's releases, file names, package URLs, checksums, the reasons why a release is not affected, and the change notes of all versions, also of those from before. The preview shows the text and the releases; **Download CSAF file** gives you every detail. Read both before you publish. Give the product a manufacturer: without one, the product tree has the tenant's name.
- Not drafts, versions in review, delays and their reasons, or who wrote and published a version.
- An advisory that is public stays public in its next versions. While the address is off, they are prepared, and appear when it is on again.

To publish exactly what you were shown, send `{"public": true}` or `{"public": false}` with `publish`: it answers `409` if the address was switched on or off in the meantime.

**Good to know**

- **Let programs find it.** Put `CSAF: <address>/provider-metadata.json` in the `security.txt` of your own website. SecureStor's own `security.txt` (with `SECURITY_CONTACT` set) has the line too: at a tenant's own address only for that tenant, elsewhere for **all tenants** whose public address is on.
- **The signing key** is made for the tenant, and stored encrypted like its packages (unencrypted if encryption at rest is off). It signs with OpenPGP, when you publish.
- **Switching off** answers every visitor `404`, as if there had never been anything. Copies that others have made stay with them. A suspended tenant's address is off too.
- **When the plan ends,** the address stays online. You can still switch it off and export it, but not publish anything new.
- **Deleting a product** takes its advisories offline.
- **To use another web server,** export the files with its address as `base_url`. The signed documents still name SecureStor's address as their own, because a change would break the signature.
- **Behind your own reverse proxy,** forward `/csaf/` to the API. The configurations that come with SecureStor do. `RATE_LIMIT_PUBLIC_PER_MINUTE` limits the requests per IP address.

## Tell your customers

Art. 14(8) asks you to inform the affected users about an exploited vulnerability or a severe incident, and what they can do. You can do that without telling everybody: before there is a fix, public details can help attackers. SecureStor helps you write the message, can send it to the contacts of the product, and keeps a record. **Nothing is sent until a person selects who gets it and presses Send.** You can also send it your own way; then SecureStor needs no addresses.

1. Open a CRA report or a stored advisory and select **Write a message**. SecureStor writes a first text in English from what is saved there: the affected versions, what it is about, how severe it is and what customers should do. What is missing is marked, for example `[Add: what customers should do now]`.
2. Read and complete the text. It can contain details that you wrote for the authorities. SecureStor leaves out the fields about the attacker, the way of the attack, the root cause and what is sensitive.
3. Select **Send by email** (see [Send it from SecureStor](#send-it-from-securestor)). The record is made for you.
4. Or copy or download it, send it your own way, and select **Note that customers were informed**: when, how, and how many or which customers, for example "42 customers with version 2.0". E-mail addresses are refused here. If customers have to wait, write down why.

- After that note, or once an email is on its way, the text cannot be changed or deleted. The note can be corrected, and the audit log keeps what it said before. For news, such as a fix, write another message.
- A message of an advisory also appears in the reports about the same vulnerability and product.
- The record is in the CRA report, in the evidence export and in the technical file. Its checklist says for how many reports customers were informed.
- Closing a report warns you if nothing says that customers were informed, or why not yet. So does publishing an advisory about a vulnerability that attackers use and that has no fix. Neither is refused. The API does not warn, but an advisory has `exploited_without_fix`.
- Messages of a report are for administrators only. Those of an advisory can be read by auditors and changed by security administrators.

```
POST   /api/v1/cra/reports/:id/notices                             start a message
PUT    /api/v1/cra/reports/:id/notices/:noticeId                   {"title": "…", "body": "…", "not_yet_reason": ""}
DELETE /api/v1/cra/reports/:id/notices/:noticeId                   delete one that customers did not get
PUT    /api/v1/cra/reports/:id/notices/:noticeId/informed          {"informed_at": "2027-01-31T10:00:00Z", "channel": "email", "audience": "42 customers"}
```

The same four exist under `/api/v1/products/:id/advisories/:vulnId/notices`. `channel` is `email`, `portal`, `letter`, `phone`, `in_product`, `partner` or `other`. Without `informed_at`, it is now, or stays as it was in a correction.

### Send it from SecureStor

You need three things:

- **Your own mail server** under **Settings > Email**. SecureStor does not send to your customers through the server of the installation.
- **A public https address** of SecureStor (`PUBLIC_URL`), because each email has a link to unsubscribe.
- **Contacts.** Add them on the **Advisories** tab of the product, one for each line: `security@customer.example, Customer Ltd`. At most 500 for a product; it is not made for mass mail.

**Send by email** then shows the sender, the contacts and the whole email. Take out who should not get it, and send. A message from a CRA report goes to the contacts of all products whose releases the report names, and each address gets it once.

| Result | Meaning |
|---|---|
| Waiting | Not sent yet. If your mail server cannot be reached or asks to try later, SecureStor tries again after 1, 5, 20 and 60 minutes |
| Accepted | Your mail server took the email. **SecureStor does not see if it comes back later**: read the inbox of the sender address |
| Failed | The server refused it, or all tries failed. The reason is shown, and you can send it again |

- When the first email is accepted, SecureStor notes that customers were informed. If none is accepted, it does not.
- If the connection breaks in the middle, the email may or may not have been sent. SecureStor says so and does not send a second one by itself.
- Each email goes to one contact, as plain text. The end says why the customer gets it and how to stop it. That part is in English, like the first text.
- **Unsubscribing** takes a click on a button on the page behind the link, or the unsubscribe function of the mail program. It is for all your products, and adding the address again does not undo it. You see how many unsubscribed: the duty to inform them stays, so tell them another way.
- **Addresses are personal data.** Only security administrators see them (for a report, administrators). They are not in the audit log, the evidence export or the technical file, which only say how many got the message. Deleting a contact deletes the address, and also that the contact unsubscribed.

```
GET    /api/v1/products/:id/contacts                               the contacts
POST   /api/v1/products/:id/contacts                               {"contacts": [{"email": "security@customer.example", "name": "Customer Ltd"}]}
DELETE /api/v1/products/:id/contacts/:contactId                    delete one
GET    /api/v1/cra/reports/:id/notices/:noticeId/sending           who can get the message, and the result for each address
POST   /api/v1/cra/reports/:id/notices/:noticeId/sending           {"title": "…", "body": "…", "contacts": ["<contact_id>"]}: send it
```

`title` and `body` have to be the stored text, so that nobody sends something they did not see (`409`). The last two exist for advisories too.

**Behind your own reverse proxy,** customers must reach `/api/notices/`. It needs no sign-in and has the same limit as the public advisories.

## Risk assessment

The CRA asks for a cybersecurity risk assessment of every product, documented and kept up to date (Art. 13(2) to (4)). The tab **Risk assessment** of a product asks the questions in four steps, and the approved answer goes into the technical file of every release.

| Step | What you answer |
|---|---|
| 1. Product | Intended purpose, foreseeable use and misuse, environment, users, data and functions to protect, connections, what it relies on, expected time in use |
| 2. Risks | What could happen, how likely it is and how bad, what you do about it, what remains and why that is enough |
| 3. Requirements | For each of the 13 requirements of Annex I, Part I (2): does it apply, why not, or how is it met. Then the 8 requirements on handling vulnerabilities (Part II), which always apply |
| 4. Approval | What is still open, and the approval |

- **You can stop at any time.** A draft can be saved with open questions. If two people work on it at once, the second one is told and nothing is overwritten.
- **Approval needs every answer.** A requirement can only be "not applicable" with a reason, and not while a risk relies on it. If you limit the intended purpose to reduce a risk, you also write down what users are told.
- **There is no button to accept a risk.** Under the [Commission's guidance](https://eur-lex.europa.eu/eli/C/2026/6013) (section 7.1), cost or your own tolerance for risk is no reason to leave a risk open, and it cannot be passed on to the users.
- **An approved version never changes.** To update it, start the next version: it begins with the text of the last one, which stays in the technical file until the new one is approved. Files that are already frozen keep the version they had, and the page says that you can freeze them again.
- **One assessment for a product.** Write in it where releases or variants differ.
- **Who reads it.** On this tab, auditors and security administrators. The technical file with the approved version can be downloaded by everyone who can read the release.

SecureStor asks the questions and does not check the answers. An approved assessment does not mean that the product complies. The requirements are shown in short; the text of the Regulation decides. You can also [upload your own document](#your-own-documents), instead or in addition.

```
GET    /api/v1/products/:id/risk-assessment                                       the versions, the newest content and what is open in it
POST   /api/v1/products/:id/risk-assessment                                       start the first or the next version
PUT    /api/v1/products/:id/risk-assessment                                       {"revision": 3, "changes": "…", "content": {…}}: save the draft
DELETE /api/v1/products/:id/risk-assessment?revision=3                            discard the draft
POST   /api/v1/products/:id/risk-assessment/approve                               {"revision": 3}
GET    /api/v1/products/:id/risk-assessment/versions/:version?format=markdown     download; without format as JSON
```

`revision` is that of the draft you read. If somebody else changed it since, the answer is `409`.

## The technical file

```
GET /api/v1/products/:id/releases/:releaseId/technical-file                 zip archive
GET /api/v1/products/:id/releases/:releaseId/technical-file?format=checklist the Annex VII checklist only
```

The archive contains:

| File | Content |
|---|---|
| `README.md` | Overview, the Annex VII checklist with what is included, partial, missing or for the manufacturer to add, and an artifact table with digests |
| `checklist.json` | The same checklist, machine-readable |
| `product.json`, `release.json` | Product, release and artifact data |
| `artifacts/<name-version>/sbom.<format>.json` | The SBOM as stored |
| `artifacts/<name-version>/vulnerabilities.json` | The assessed findings of the latest scan |
| `artifacts/<name-version>/policy-check.json` | The security policy decision |
| `artifacts/<name-version>/provenance-N.json` | Build provenance attestations; the README says how many have a verified signature and how many also a verified ML-DSA-65 co-signature |
| `artifacts/<name-version>/provenance-verification.json` | For each attestation: status, method (for example `cosign-key+ml-dsa-65`), signer, when it was checked, the error if any, and `post_quantum` |
| `vulnerabilities/openvex.json` | OpenVEX for the release |
| `vulnerabilities/csaf/<id>.json` | The published CSAF advisories about the release's vulnerabilities, and drafts for the others that affect or may affect it |
| `vulnerabilities/waivers.json` | Active waivers that apply to the release's artifacts (`accepted-risks.json` in older files) |
| `risk-assessment/risk-assessment.md`, `.json` | The approved [risk assessment](#risk-assessment), to read and as data |
| `user-information/user-information.en.html`, `.da.html`, `.json` | The [page for your users](#user-information), once any field of the user information is filled in |
| `incidents/cra-reports.json` | Art. 14 reports that name the release or are about its artifacts, with the [messages to customers](#tell-your-customers) |
| `vulnerabilities/customer-notices.json` | What customers were told about the advisories, if they were. Drafts are not included |
| `declaration-of-conformity-DRAFT.md` | A draft EU declaration of conformity (Annex V) with the product, manufacturer, artifact digests, category and support period filled in |
| `documents/<kind>/<file>` | Your own documents, see below |
| `manifest.json`, `manifest.sig` | SHA-256 of every other file, and the signature of this list |

Some Annex VII items can only come from the manufacturer: the design and architecture description, the coordinated vulnerability disclosure policy, how updates are distributed securely, the harmonised standards applied and other test reports. The checklist marks them so until you add the document. The user information comes from the [fields of the product](#user-information) or from your document: without a document, the checklist names the points of Annex II that are still missing. The risk assessment comes from the [form](#risk-assessment) or from your document. The declaration is a draft: it says so at the top and is not valid until completed, signed and dated.

### Your own documents

```
GET    /api/v1/products/:id/documents                 the list
POST   /api/v1/products/:id/documents                 multipart form: kind, file, and optionally title and release_id
GET    /api/v1/products/:id/documents/:documentId     download
DELETE /api/v1/products/:id/documents/:documentId
```

Security administrators add them on the page of a release, at most 100 MB each. A document with a `release_id` belongs to that release; without one, to every release of the product. They are stored encrypted when encryption is on, and go into the technical file under `documents/<kind>/`. The checklist item they answer is then marked as included. SecureStor does not read or judge what is in them.

| `kind` | Answers |
|---|---|
| `user_information` | Annex VII (1): user information and instructions, if you do not use the [fields](#user-information), and photographs of hardware |
| `architecture` | Annex VII (2)(a) |
| `disclosure_policy` | Annex VII (2)(b): coordinated vulnerability disclosure policy |
| `update_distribution` | Annex VII (2)(b): how updates are distributed securely |
| `production` | Annex VII (2)(c) |
| `risk_assessment` | Annex VII (3), if you do not use the [form](#risk-assessment) |
| `standards` | Annex VII (5) |
| `test_report` | Annex VII (6): the item is included once every artifact is also scanned |
| `declaration` | Annex VII (7): the signed declaration, which takes the place of the draft |
| `other` | No item |

### Frozen versions

The technical file is built from today's data, so it changes with every scan. Art. 13(13) asks to keep it for at least ten years. A **frozen** version is stored and never changes.

```
GET  /api/v1/products/:id/releases/:releaseId/technical-files             the list, newest first
POST /api/v1/products/:id/releases/:releaseId/technical-files             freeze a new version ({"note": "..."}, optional)
GET  /api/v1/products/:id/releases/:releaseId/technical-files/:version    download
```

- **The first version comes on its own.** A released release with artifacts is frozen about 15 to 20 minutes after its last change, once its artifacts are scanned, or after a day in any case. This applies to existing releases too: their first version shows the data of the day it is frozen, not of the release. Releases whose protection was lifted are left out.
- **After a change, freeze again.** The page says when documents or artifacts were added or removed since the last version, a risk assessment was approved, or the information for users changed. New scan results alone do not count as a change.
- **Signed.** `manifest.sig` is an Ed25519 signature over `manifest.json`, made with the key of the audit log. The README in the archive says how to check it. Keep a copy of the public key outside SecureStor.
- **Checked.** SecureStor compares the stored file with its SHA-256 before each download, and refuses one that is damaged.
- **Kept.** The database refuses to change a version, and to delete it while the release is protected (see [Released files stay available](#released-files-stay-available)). It stays readable when the plan ends.
- **Confidential reports.** A frozen version contains the Art. 14 reports about the release. If there are any, only administrators can download it.

Backups must include the stored files, not only the database.

## Licensing

Products, releases, the vulnerability view and OpenVEX are in every plan. The technical file, its documents and frozen versions, CSAF advisories, messages to customers and the risk assessment are compliance documents and need the `compliance_reports` feature, like the CRA reports and evidence export. Stored advisories and risk assessments stay readable when the plan ends, and the public address stays online. Contacts can still be seen and deleted, and the links to unsubscribe work.

## What is not covered

- SecureStor sends nothing to your customers by itself, and customers cannot sign up for messages. A person sends each message, and advisories are on the public address.
- The conformity assessment itself, CE marking and notified body procedures happen outside SecureStor.
