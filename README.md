# FleetCVEs

A small local advisory inbox backed by NVD and optional CSAF provider feeds, SQLite, NiceGUI, a JSON API, and a CLI. Advisories are imported broadly; explicit product rules file away only those proven irrelevant. Everything uncertain stays in the Inbox for review. No CPE catalog download, asset inventory, or login is required.

## Quick start

Python 3.11+ on Linux/macOS (uses POSIX `fcntl` locking):

```bash
python -m venv .venv
source .venv/bin/activate
pip install -e .
fleetcves serve
```

Open <http://127.0.0.1:8080>. The first sync imports the NVD CVE collection and can take a long time without a key; later syncs use modification windows. Sync progress and errors appear in the UI and in rotating `<database path>.log` files (by default `fleetcves.sqlite3.log`), as well as stderr. Run `fleetcves sync` independently from cron/systemd or another scheduler; it forces all enabled sources and exits non-zero if any source fails. The local server runs periodic syncs (hourly for NVD, per-provider `poll_interval` defaulting to 6 hours for CSAF). It binds **localhost only**, rejects non-local `Host` headers and cross-site `Origin`/`Sec-Fetch-Site` mutations to mitigate DNS rebinding and CSRF, and has **no authentication**: do not expose it on a network without adding access control.

## Coverage and decisions

Add vendors in **Coverage** to focus the default **Monitored vendors** view in the Inbox and History. Adding/removing a vendor instantly includes/excludes its advisories from that view; this is bulk culling of the work queue, **not deletion or automatic archiving**. Switch **Scope** to **All advisories** to inspect every retained CVE, or **No product mapping** to audit unmapped CVEs. With no vendors configured the default view shows setup guidance, not the entire NVD feed. NVD's CVE API has no reliable affected-manufacturer parameter: sourceIdentifier identifies the CVE source, not the affected vendor; keywordSearch searches text, while CPE-based virtualMatchString depends on incomplete/correctable mappings. FleetCVEs imports without a vendor restriction and retains every advisory. Vendor filtering matches the CPE vendor field exactly (case-insensitive), and product search applies only to the product field of the **same** vulnerable CPE. Missing, incomplete, or differently named NVD mappings can still hide relevant entries from the monitored view; review **No product mapping** and **All advisories** periodically. Expand **View NVD technical details** on an advisory for CVSS scores/vectors, CWEs, affected CPE criteria/version bounds, source/status, and references.

Four rule modes are supported (each rule can carry an optional friendly name, multiple products, or `*`/`?` glob patterns such as `nginx*`, and can be edited in place):

- **Product exclusion:** one or more vendor/product names or glob patterns known not to be deployed, with an explicit reason. Existing advisories are re-evaluated immediately, including nested AND/OR NVD configurations. Every relevant affected product must be covered before an advisory can be auto-archived.
- **Deployed version(s):** one or more comma-separated numeric versions actually deployed for a product line (e.g. `17.1.3.1` or `17.1.3.1, 17.5.1.4`). Any numeric affected version or range that provably does **not** contain any of your declared deployed versions is safely excluded—including newer or older branches in multi-branch advisories (e.g. `16.1.x`, `17.5.x`, `21.0.0` when you only run `17.1.3.1`). Wildcard, unbounded overlapping, or non-numeric ranges stay in the Inbox. Updating the version edits one rule in place and re-evaluates all matching advisories.
- **Minimum deployed version:** a vendor/product, numeric branch (e.g. `17.6`), and minimum version (e.g. `17.6.6`). Only an affected range provably ending *before* the minimum on the same branch can be archived (e.g. `>=17.6.0, <17.6.4`). An inclusive end equal to the minimum is not safe. An upper-only range such as `<17.6.4` may also include older branches, so it stays in the Inbox under this rule.
- **Older versions not deployed:** explicitly exclude all numeric versions *below* a vendor/product cutoff across branches, with a reason. For example, cutoff `17.6.6` covers `>=13.1.0, <=17.6.4` and upper-only `<17.6.6`. It does not cover the cutoff itself unless the upper bound is exclusive, or any version above it. Choose this only if **no older branch is deployed**. Wildcard-only and nonnumeric ranges, negated or malformed configurations, and missing data remain in the Inbox.

Use the **Products** tab to browse every known CPE product seen in the database for a vendor (sorted by CVE count) and bulk-assign products to existing rules or create grouped rules. On Inbox cards, click **Rule…** to either attach an uncovered product to an existing rule in one click or create a new rule.

Auto-archive is **not** a patch or manual disposition. Its human-readable matching rule and reason are visible under **History → Auto-filed**. From an advisory, use **Create rule** to pick one of its affected NVD vendor/product pairs and choose a rule mode; the rule applies to that product across **all** existing and future advisories, not only the one you opened. Advisories with several affected products archive only when every relevant product is safely covered and at least one rule matches. When monitored vendors are configured in **Coverage**, uncovered products belonging to **unmonitored** vendors do not block auto-filing (the explanation notes which unmonitored vendors were not evaluated, and advisories affecting only unmonitored vendors are never auto-filed on their own); adding that vendor to **Coverage** later immediately re-evaluates and reopens any auto-filed advisory referencing it. The Rules tab also permits manual entry. Adding, disabling, or deleting rules (or changing Coverage) re-evaluates automatic decisions and updates all advisory views; changed NVD source data also re-evaluates its advisory.

Use **N/A** for an advisory manually judged not applicable, **Verified** for confirmed affected work that should remain in the Inbox, and **Resolved** after remediation. N/A and Resolved appear under **History → Reviewed**; Verified stays in the Inbox. All three survive sync and rule changes. A changed NVD modification time flags a manually reviewed advisory; **Reopen** clears its manual disposition and reapplies current product rules. Notes persist throughout.

## CSAF providers

NVD is the primary source; [CSAF](https://docs.oasis-open.org/csaf/csaf/v2.0/csaf-spec.html) provider repositories are a second, optional source for vendor advisories — for example Red Hat's security data feed. Add a provider under **Sources** or with the CLI:

```bash
fleetcves add-csaf-provider https://security.access.redhat.com/data/csaf/v2/advisories/
fleetcves csaf-providers
fleetcves disable-csaf-provider 1
fleetcves remove-csaf-provider 1
```

Point a provider at a CSAF feed root. Discovery is deliberately loose: FleetCVEs reads `provider-metadata.json` (at `.well-known/csaf/` or beside the base URL) and syncs the `distributions` it advertises, falling back to the base URL when metadata is absent or unparseable. Each feed root is indexed through `changes.csv`, `index.txt`, or a ROLIE/Atom `index.xml`, whichever is present. Syncing is incremental — a checkpoint stores the newest document timestamp seen, every run re-fetches a one-day overlap window, and re-fetching an unchanged document is a no-op. The first sync of a new provider imports its entire index, which can be large for high-volume feeds; later syncs only pull what changed. Provider requests are paced at least one second apart and retried on transient errors.

**Tested feeds.** The following CSAF provider feeds have been tested against FleetCVEs. Add a working one with `fleetcves add-csaf-provider <url>`, the **Sources** tab, or `POST /api/csaf-providers`:

- **Red Hat** — `https://security.access.redhat.com/data/csaf/v2/advisories/`. Publishes `changes.csv` with per-document ISO-8601 timestamps, so sync is incremental: after the first full import, each run fetches only what changed. (Its `provider-metadata.json` sits at the `v2/` root above this path, so discovery falls back to the base URL — which works fine.)
- **Microsoft (MSRC)** — add `https://msrc.microsoft.com/csaf/advisories/` (the advisories directory, not the `provider-metadata.json` file). The provider root `https://msrc.microsoft.com/csaf/` advertises **two** channels — `advisories` (~11.5k docs) and `vex` (~33k) — and FleetCVEs would sync both (~45k documents on first import), but the channels reuse tracking IDs with **different content** (a full advisory vs. a VEX statement), so the `vex` copy — synced second — overwrites the `advisories` one for any CVE present in both. The advisories-only URL sidesteps that (discovery falls back to the base URL and never sees `vex`) and keeps the first import to ~11.5k docs. Either way the feed publishes timestamped `changes.csv`, so sync is incremental after the first import.
- **F5 SIRT** — `https://f5sirt.f5.com/csaf/`. Two caveats today. (1) The endpoint serves an **incomplete TLS certificate chain** — leaf only, missing the Sectigo OV R40 intermediate — so strict clients (`curl`, Python) reject it while browsers mask it by fetching the intermediate via AIA. Until F5 fixes the binding, run the sync against an augmented CA bundle (system roots plus that intermediate) via `SSL_CERT_FILE`. (2) Its `index.txt` lists paths **without timestamps**, so every sync re-fetches the full ~5,600-document index instead of syncing incrementally. Both are current limitations of the feed, pending fixes on F5's side.
- **Cisco PSIRT** — `https://www.cisco.com/.well-known/csaf/`. Works, but only because FleetCVEs sends a **curl User-Agent** on its CSAF fetches: the feed sits behind Akamai, which answers non-curl UAs with **HTTP 403** (a custom `FleetCVEs/…` UA and even a browser UA on a non-browser TLS stack are both rejected) while allowing `curl/*`. So it is User-Agent filtering, not TLS fingerprinting or rate limiting. The feed itself is healthy — timestamped `changes.csv`, ~2.9k documents — so sync is incremental after the first full import. Caveat: the curl UA is impersonation that leans on Akamai's current rule; if that tightens, Cisco 403s again, and `csaf.fetch` does not retry 403s.

**Merge rule.** One record per CVE. A CSAF document whose CVE(s) NVD already imported attaches to every matching NVD record as enrichment, and NVD stays canonical for product matching and rules. A vendor-only document (none of its CVEs are in NVD yet) gets its own Inbox record keyed by tracking ID; when a referenced CVE later appears in NVD, reconciliation links the document to each matching NVD record and retires the temporary tracking-ID record, preserving notes and manual dispositions. Each advisory shows its source — `NVD`, `CSAF`, or `NVD + CSAF` — and the Inbox and CSV export can be filtered by it.

**Rule parity.** Product rules file CSAF advisories conservatively: an advisory auto-files only when every potentially affected product (`known_affected`, `first_affected`, `last_affected`, and `under_investigation` across all vulnerabilities in the document) is resolved via `product_tree` (`branches`, `full_product_names`, or `relationships`) and covered. For merged `NVD + CSAF` records, NVD configurations stay authoritative whenever NVD mentions a monitored vendor; when NVD has no configurations or mentions only unmonitored vendors, evaluation falls back to linked non-superseded CSAF documents. Version-based rules (`deployed`, `baseline`, and `older`) evaluate both numeric `product_version_range` (`vers:` URIs) / `product_version` branch nodes and numeric `vendor_fix` remediation `fixedVersion`/`fixedBuild` values. Inclusive CSAF upper bounds (`<= U` or exact `product_version` `U`) are widened conservatively to `< next(U)` so point releases (`U.*`) cannot be falsely auto-filed unless a sibling `product_status.fixed` node in the same product branch supplies a single unambiguous numeric sub-release fix `< F` (with no non-numeric hotfix label under `U`). Wildcards (`*`, `all`), `!=` constraints, unparseable or conflicting versions, products under investigation, and products without a rule-matchable CPE or Package URL stay in the Inbox. Documents that declare only `product_status.fixed`, or otherwise do not enumerate affected products, cannot be auto-filed by version and remain in the Inbox for review.

**Failure isolation & URL safety.** Each provider syncs independently. A malformed document, missing index, or unreachable provider is recorded against that provider (`last_error`) and never blocks the other providers or NVD. Permanent document errors (malformed JSON, 4xx, disallowed URLs) advance the checkpoint so a single broken file does not trigger repeated full-feed re-fetches, while transient network/5xx/429 errors keep the checkpoint for retry on the next poll interval. CSAF fetches and redirects allow only `http(s)` URLs, block loopback/link-local/unauthorized private IP hosts, and enforce a response size cap.

**Not yet implemented.** CSAF *aggregator* listings — a feed that indexes other providers' documents — are not followed; point FleetCVEs at each provider's feed root directly. CSAF document signatures are stored but **not** cryptographically verified, so treat provider content with the same trust you give NVD.

## Configuration

| Variable | Purpose |
| --- | --- |
| `FLEETCVES_DB` | SQLite file; default `./fleetcves.sqlite3` |
| `FLEETCVES_PORT` | Local UI/API port; default `8080` |
| `NVD_API_KEY` | Optional key for higher NVD request limits |
| `NVD_API_BASE` | NVD REST base URL; default `https://services.nvd.nist.gov/rest/json` |

Requests are serialized and spaced at least 6.1 seconds apart (0.65 with a key), within the NVD 5/30s or 50/30s limits. Sync requests 2,000 items per page and continues through `totalResults`; the UI's 50-row page size does not limit imports. The initial crawl resumes from its last saved page after interruption. Incremental queries use overlapping `lastModStartDate`/`lastModEndDate` windows smaller than the NVD 120-day maximum, checkpointing each completed window. A failed run keeps its saved advisories and resumes from the last checkpoint; replay is idempotent. No real-time guarantee or perfect vendor coverage is implied. See [NVD CVE API documentation](https://nvd.nist.gov/developers/vulnerabilities).

## CLI

```bash
fleetcves sync
fleetcves inbox --state inbox
fleetcves inbox --state reviewed --search CVE-2026
fleetcves inbox --source csaf
fleetcves add-coverage cisco
fleetcves remove-coverage cisco
fleetcves coverage
fleetcves add-rule exclude cisco unused_product --reason 'Not deployed'
fleetcves add-rule deployed f5 'big-ip_local_traffic_manager,big-ip_global_traffic_manager' --name 'BIG-IP' --minimum-version 17.1.3.1
fleetcves add-rule baseline cisco ios_xe --branch 17.6 --minimum-version 17.6.6
fleetcves add-rule older f5 big-ip_local_traffic_manager --minimum-version 17.1.3 --reason 'Older branches retired'
fleetcves edit-rule 1 --minimum-version 17.1.3.2
fleetcves add-rule-product 1 big-ip_domain_name_system
fleetcves rules
fleetcves disable-rule 1
fleetcves enable-rule 1
fleetcves delete-rule 1
fleetcves set-disposition CVE-2026-1234 verified
fleetcves set-disposition CVE-2026-1234 reopen
fleetcves set-notes CVE-2026-1234 'Patched in maintenance window'
fleetcves csaf-providers
fleetcves add-csaf-provider https://security.access.redhat.com/data/csaf/v2/advisories/ --name 'Red Hat' --interval 21600
fleetcves disable-csaf-provider 1
fleetcves enable-csaf-provider 1
fleetcves remove-csaf-provider 1
fleetcves export --state inbox --vendor cisco > inbox.csv
fleetcves export --source csaf > csaf.csv
fleetcves compact --drop-legacy
fleetcves --db /path/to/fleet.sqlite3 sync
```

`inbox` and `export` also accept `--source nvd|csaf`. `export` also accepts `--search`, `--product`, `--severity`, and `--state all|inbox|verified|reviewed|auto_archived`. CSV includes source, disposition, and decision data and prefixes formula-like cells to protect spreadsheet readers.

## JSON API

The localhost server exposes `GET /api/advisories` (search, vendor, product, severity, state, scope, source, limit, offset), `GET /api/advisories/count`, `GET /api/advisories/{cve_id}` (full stored raw record: NVD JSON, or CSAF JSON for CSAF-only records), `GET /api/advisories/{cve_id}/csaf` (linked CSAF documents with publisher, tracking status/version, dates, product-status summary, remediations, and references), `GET /api/export.csv` (and alias `GET /api/export`, streamed with the same filters), `GET/POST /api/sync`, coverage (`/api/coverage`), vendor product catalog (`GET /api/vendors/{vendor}/products`), rules (`/api/rules`, `PUT /api/rules/{id}`, `POST /api/rules/{id}/products`), and CSAF-provider (`/api/csaf-providers`) CRUD routes, and advisory notes/disposition updates (`PUT /api/advisories/{cve_id}/notes`, `PUT /api/advisories/{cve_id}/disposition`). Missing resources return `404`, duplicate providers return `409`, invalid inputs return `400`, and non-local `Host`/cross-site `Origin` requests return `403`. `source=nvd|csaf` filters by origin; `scope=covered|unmapped|all` defaults to `all` for API compatibility while the UI defaults to `covered`. The UI and CLI share one SQLite file (in WAL mode).

For a local integration, for example:

```bash
curl 'http://127.0.0.1:8080/api/advisories?state=inbox&vendor=cisco&severity=HIGH'
curl 'http://127.0.0.1:8080/api/advisories?state=inbox&source=csaf'
curl -X POST http://127.0.0.1:8080/api/coverage -H 'Content-Type: application/json' -d '{"vendor":"cisco"}'
curl -X POST http://127.0.0.1:8080/api/csaf-providers -H 'Content-Type: application/json' -d '{"base_url":"https://security.access.redhat.com/data/csaf/v2/advisories/"}'
curl -X PUT http://127.0.0.1:8080/api/advisories/CVE-2026-1234/disposition -H 'Content-Type: application/json' -d '{"disposition":"verified"}'
curl -o inbox.csv 'http://127.0.0.1:8080/api/export.csv?state=inbox&vendor=cisco'
```

In the UI, choose N/A, Verified, or Resolved on an advisory; change status or reopen it under **History → Reviewed**. The API accepts `not_applicable`, `verified`, `resolved`, or `null` to reopen. Automatic decisions appear separately under **History → Auto-filed**, with matching rule explanations. Filtering and CSV export use the selected view's filters; no advisory is deleted by a rule.

## Existing databases

Schema initialization is idempotent, enables SQLite WAL mode, sets owner-only (`0600`) file permissions, stores new/updated raw JSON blobs zlib-compressed, and keeps `triage` sparse (deleting empty inbox placeholder rows on upgrade). Existing cves rows gain raw JSON and display product columns; vulnerable CPE vendor/product pairs are indexed from stored raw NVD records once on upgrade and updated on source corrections. Existing manually completed advisories remain under Reviewed with the legacy **Completed** label; they are not silently reclassified as Resolved. Old CPE catalog (`cpes`), `findings`, and `statuses` tables are left intact automatically on upgrade. Nonempty legacy per-CPE statuses are copied into advisory notes, retaining their CPE names; they are **not** assumed to mean manual completion. Run `fleetcves compact` to zlib-compress legacy uncompressed `raw` JSON rows and `VACUUM` free space (add `--drop-legacy` to also drop unused `cpes`, `findings`, and `statuses` tables and reclaim their space). Historical CVEs without raw configurations appear under **No product mapping** until NVD imports them. Old CPE tracking/polling commands are removed; a fresh advisory sync is needed for complete coverage.

## Check

```bash
python -W error::ResourceWarning -m unittest discover -v
```

With dev tools installed (`pip install -e ".[dev]"`):

```bash
ruff check .
mypy fleetcves.py rules.py csaf.py web.py
pip-audit
```
