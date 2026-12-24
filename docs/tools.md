# Available Tools

## Response envelope

Every list-returning tool reports the same core alongside its rows, so reading an answer does
not depend on knowing which tool produced it:

| Field | Meaning |
|---|---|
| `data` | the rows — **always present**, including when empty |
| `returned` | how many rows this response carries — **always present**, including `0` |
| `total` | how many rows matched upstream; unchanged when rows are withheld for size |
| `next_cursor` | the cursor for the next page; absent when there is no next page |
| `notes` | what the API did to the query — see below |

`data` and `returned` are never omitted. An empty result is visibly empty rather than
missing, because "nothing matched" and "something went wrong" must not look the same.

`total > returned` means the rows in front of you are not the whole answer — `total` is. It
does **not** always mean a next page is reachable: `search_cpe` has no `page`, `limit` or
`cursor` argument, so its extra rows cannot be fetched through this server at all, and it
says so in `notes`. Check `notes` and `next_cursor` for the route rather than assuming one.

`search_docs` carries the core too, though it searches a locally-parsed documentation index
rather than API records, so it bounds itself and stays outside the byte budget below.

**Not yet covered:** the catalogue tools — `list_indices`, `list_backups`,
`v4_list_advisories`, `v4_list_advisory_backups` — return `{data, total}` with no `returned`,
and are not size-bounded. Of them only `v4_list_advisory_backups` carries `notes`, when it
leaves out Package Intelligence backups. `list_c2_hostnames` and `list_c2_tags` are further out
still: they return raw newline-delimited text, so they carry no envelope and no size bound at
all. `list_backups` is the one to know about: it returns every backup with its title, about
60 KB, with no way to ask for names only (and far more with `view=full`). Tracked separately from the envelope work.

Tools add fields of their own where they have something only they can report — `index` names
the index a product tool chose on your behalf, `vendors_tried` records the capitalisations
`v4_search_advisory` retried, `window` and `providers` describe a digest. These are additive;
the core above is always there.

### Notes

`notes` explains what the **API** did to a query. (What this server did to the response is
reported separately in `response_size`, below.) The ones to act on:

| Note begins | Meaning |
|---|---|
| `FILTERS NOT APPLIED` | **the answer is wrong, not merely partial** — always listed first. An index accepts only some filters, and the API ignores one it does not support instead of rejecting it, returning HTTP 200, unfiltered rows and a plausible-looking `total`. The named filter did nothing. Do not report these rows as narrowed by it. |
| `records match this query but none was returned` | an empty page with a non-zero `total`: the API filters a page *after* slicing it, so a small `limit` can yield nothing. Not an absence of data. The note ends with the remedy — **retry with a larger limit** normally, or **pass `next_cursor` back as `cursor`** when the response carries one, since enlarging the limit does not advance a walk. |
| `the cursor walk is complete` | the other reason a page is empty: you have paged to the end. `total` counts what matched upstream, not what remains, so a larger `limit` will not produce more. |
| `this tool cannot reach the rest` | `search_cpe` only: there is no `page`, `limit` or `cursor` argument, so the rows beyond the first 100 are unreachable here. Use `get_cpe_cves` with a wildcard CPE, or a backup. |
| `to reach the rest, set start_cursor` | the tool pages by cursor but only issues one when asked. |
| `these rows are one page of a larger match set`, or `total counts every advisory matching this window` from `list_recent_advisories` | report `total`, not the row count. |
| `total counts documents matched before`, or `total counts advisories matching this window before` | **the one case where reporting `total` overstates the answer** — the exception to the row above. `v4_search_advisory` and `list_recent_advisories` send `vendor`, `product` and `version` to an endpoint that applies them *after* slicing the page, so `total` counts the coarse match: it is an upper bound on what those filters can return, not a count of withheld records. The rows in front of you are the ones that survived — page on with `next_cursor` for more, and do not report `total` as the number of matching advisories. |
| `this index describes a population of hosts or events` | the rows are a sample of a population rather than an enumeration. |
| `total exceeds what a single sequence of pages can reach` | 10,000 records upstream. **Cursor pagination is not subject to it** — pass `start_cursor`, then feed `next_cursor` back as `cursor`. Use a backup of the index only if you want the whole set at once. |

#### Where filter-drop detection applies

Drops are detected by comparing the filters sent against the parameter list the index
publishes with every response, so it costs no extra request. That list only exists on
`/v3/index`, so detection covers exactly five tools: **`search_index`,
`search_target_intel`, `search_ip_intel`, `search_canaries`, `search_curated_exploits`**.

**On every other tool, the absence of a `FILTERS NOT APPLIED` note is not evidence that your
filters were applied.** `search_cve`, `search_cpe`, `search_purls`, `get_cpe_cves`,
`identify_component`, `v4_search_advisory` and `list_recent_advisories` sit on endpoints that
publish no parameter list, and they cannot be checked. Their upstream endpoints fail in two
different ways, and the second is the more dangerous:

- `/v3/search/cve`, `/v3/search/cpe`, `/v3/cpe` **ignore** an unrecognised parameter and
  return HTTP 200 with the *unfiltered* set — so a result can be broader than you asked for.
- `/v4/advisory` returns **nothing**: an unrecognised parameter yields `total: 0` with a
  response byte-identical to a genuine no-match. A typo'd filter and "no advisories match"
  are indistinguishable, and the failure points at *"nothing found"* — the answer you should
  be least willing to pass on unchecked.

The `search_nvd_*` tools are not affected. They send only the NVD parameters their endpoints
implement, and those endpoints validate what they receive: a malformed CVE ID or CPE, an
unknown `event_name` or tag, a date range missing an end or longer than 120 days is refused
with an error naming the parameter, never answered with a widened set. Two exceptions, both
narrow rather than wide: `match_criteria_id` and `cpe_name_id` are opaque identifiers and are
not format-checked, so an unknown one matches nothing.

Two further limits on the five tools that *are* checked. An index does not always publish its
parameter list on a zero-row response, and where the list is absent nothing is checked — safely,
because an ignored filter can only widen a result, so an empty answer cannot be hiding a
narrower one. This is not a property of the row count or of the index: `vulncheck-nvd2`
publishes all 19 of its parameters for a `cve` that matches nothing, and none for an unmatched
`threat_actor`, though it accepts both. So detection does still run on many zero-row responses
— which is why `epss` reports `date` as dropped even when the query matches nothing. And a
filter an index lists but does not honour is invisible from outside.

Call `describe_index` before querying an unfamiliar index — it reports the filters that index
accepts and the values each one takes. For the tools above it is the only check available.

## Response size

Every tool that returns API records keeps its response within a byte budget — 30,000 bytes
by default, overridable at startup with `VULNCHECK_MCP_MAX_RESPONSE_BYTES`. Record sizes
vary enormously between indices, and `limit` bounds the number of records rather than their
size: the Log4Shell record on `vulncheck-nvd2` is 2.16 MB on its own, which no row count
can bound.

A response within budget is returned exactly as the API produced it, byte for byte.

Over budget, arrays are shortened — every array in the response, at any depth, to the same
length. If that is not enough, records are removed as well: as many as fit are kept, in
order, though an oversized leading record is skipped rather than allowed to hide the smaller
ones behind it. Records that are removed are named so they can be fetched individually.

Records that are returned keep every field. Their **arrays** may be shortened, and `capped`
gives each one's true length — a record returned on the row-removal path has had its arrays
cut to a single item, so no count visible in it should be reported as real.

When a response is shortened it carries a `response_size` field alongside `data` — every
tool returns a JSON object, so the report always travels with the records it describes and
cannot be read apart from them. It describes what **this server** did to fit the response,
where [`notes`](#notes) describes what the API did to the query. It reports:

| Field | Meaning |
|---|---|
| `note` | **first field** — what was done and what not to trust; read this before the records |
| `capped` | each shortened array, by JSON Pointer, and its **true length** before shortening |
| `array_limit` | the length arrays were shortened to |
| `rows_returned` | how many records were returned, when records were dropped |
| `removed_ids` | identifiers of records that did not fit, so they can be fetched individually |
| `rows_removed` | how many did not fit — `removed_ids` names at most 25 of them |
| `arrays_shortened` | how many arrays were shortened, when `capped` lists only the longest 25 |
| `outline` | for a response that cannot be shortened at all, where its weight actually sits |

A shortened array is not a short array. If `capped` reports `references` had 5,376 entries,
three entries in the response does not mean there are three. This is a **successful
result**, not an error.

Records dropped for size are not on the following page — the cursor advances past the whole
page — so use `removed_ids` to fetch them, or narrow the query.

## Indices

| Tool | Description |
|------|-------------|
| `list_indices` | List VulnCheck index names. Returns names only unless a `search` (matched against name and title) narrows the set, since the full catalogue is large; titles can be requested explicitly with `include_title`. `view=full` adds each index's `description`: what one record is, where the data comes from and what is in it. |
| `describe_index` | Report which filters an index accepts, how large it is, and which tool to query it with. Call before `search_index` against an unfamiliar index — indices accept different filters, and one an index does not support has no effect rather than raising an error. |
| `search_index` | Query a VulnCheck index by name. Supports identifier, threat-intelligence and date-range filters, sorting, and cursor-based pagination (`limit` defaults to 1, maximum 200). For IP Intelligence, Target Intelligence and Canary Intelligence, prefer the dedicated product tools below. |

## Products

Tools for the flagship product indices. Each selects its own index, so no index name is needed, and each exposes the filters relevant to that product. Results are a **sample** of a matching population — `total` reports the size of the whole set — and responses are bounded by size rather than row count, as described under [Response size](#response-size).

Your MCP client lists the available arguments for each tool; the summaries below describe what each one answers.

| Tool | Description |
|------|-------------|
| `search_target_intel` | Find internet-facing hosts confirmed to be running vulnerable software, mapped to CVEs by version-level fingerprinting. Answers "which hosts are exposed to this CVE", and locates infrastructure by classification. Filter by CVE, software identity, network, or location. |
| `search_ip_intel` | Find attacker and target IP infrastructure over a rolling window — command-and-control servers, honeypots, and hosts potentially targeted by initial-access exploits — with geolocation and ASN enrichment. Choose the period with `window`. |
| `search_canaries` | Find exploitation attempts observed against VulnCheck's globally deployed vulnerable canary hosts. Because the canary is genuinely vulnerable, a hit is direct evidence of in-the-wild attack rather than an inference. Choose the period with `window`. |
| `search_curated_exploits` | Search curated exploit intelligence by how good the exploit is and how thoroughly it was validated, not merely whether one exists. Answers "which vulnerabilities have weaponized exploit code", "what have VulnCheck's exploit developers reviewed", and "what is in the VulnCheck KEV catalogue but not CISA's". Filter by maturity, validation level, either KEV catalogue, CVE, or a change-date range. |

## Backups

| Tool | Description |
|------|-------------|
| `list_backups` | List all VulnCheck index backups, each with its name and title. Call this first to discover which index names can be passed to `get_backup`. Accepts an optional `search` parameter to filter by name or title. `view=full` adds each backup's `description`. |
| `get_backup` | Return all backup links for a given index. |

## Documentation

| Tool | Description |
|------|-------------|
| `search_docs` | Search the VulnCheck documentation and return matching pages ranked by relevance, with titles, descriptions and URLs. Pass a URL to `get_doc` for the page itself. Searches every section except translations of the primary content; call without a query to list the sections. |
| `get_doc` | Fetch the raw markdown content of a VulnCheck documentation page. Use `search_docs` first to discover available page URLs. |

## CVE Search

| Tool | Description |
|------|-------------|
| `search_cve` | Search all VulnCheck indices for a CVE ID. Returns matching records aggregated across advisories, exploits, threat intelligence, and vulnerability databases. Supports cursor-based pagination. |

## NVD API 2.0 compatibility

These query VulnCheck's NVD API 2.0 compatible endpoints (`/rest/json`), which return NVD's
own records and accept NVD's filters. They work with **any VulnCheck API token, including
community**: for a community token they are the only route to NVD's change history, CPE match
criteria and source list, which the index tools refuse with HTTP 402. NVD's CPE dictionary is
reachable only through `search_nvd_cpes` for any token.

They are a fallback, not a second source. For what is known about a CVE, use `search_cve`.
In CVE records, `configurations` is NVD's own data and `vcConfigurations` is VulnCheck's
enrichment. Date filters are ISO-8601, need both ends, and span at most 120 days.

| Tool | Description |
|------|-------------|
| `search_nvd_cves` | Search CVE records as NVD publishes them. Filter by CVE ID, CPE name or match string with a version range, publish or modified date range, KEV, CVE tag, rejection status or source. `limit` defaults to 5, maximum 20. Cursor-paged. |
| `search_nvd_cve_history` | Search NVD's change history: each event in which NVD changed a CVE (initial analysis, reanalysis, CVSS and CWE changes, CPE remaps, KEV updates, rejections), with old and new values. Filter by CVE ID, event name or change date range. `limit` defaults to 10, maximum 100. Cursor-paged. |
| `search_nvd_cpes` | Search NVD's CPE dictionary for official CPE names, titles, references and deprecations, by CPE prefix, `cpe_name_id` or match criteria. For the CVEs affecting a CPE, use `get_cpe_cves`. `limit` defaults to 20, maximum 100. Cursor-paged. |
| `search_nvd_cpe_match` | Search NVD's CPE match criteria: the patterns and version ranges in a CVE's configurations, each expanded to the CPE names it covers. Filter by CVE ID, match criteria ID or modified date range. `limit` defaults to 10, maximum 50. Cursor-paged. |
| `search_nvd_sources` | List the organisations NVD records as data sources, with their identifiers and the CVSS and CWE data NVD accepts from each. `limit` defaults to 20, maximum 100. Pages by `start_index`; there is no cursor. |

## CPE & PURL

| Tool | Description |
|------|-------------|
| `get_cpe_cves` | Return all CVE IDs associated with a CPE 2.3 string. Optionally restrict to CVEs where the CPE is confirmed vulnerable. Any attribute accepts `*` and `?` wildcards, so a trailing wildcard on the product covers every product sharing that prefix in one call — prefer this over `search_cpe` when exploring a vendor: `search_cpe` returns at most 100 CPEs per call with no way to page to the rest, and its response can still reach tens of megabytes because each CPE carries its full CVE list. Wildcarding both vendor and product is unbounded and should be avoided. |
| `search_cpe` | Search for CPEs by component fields (vendor, product, version, part) and return matching CPEs with their associated CVEs. `vulnerable_only` narrows the CVEs listed against each CPE, **not** the CPEs returned — the row count is unchanged by it. |
| `search_purls` | Return known-vulnerability (CVE) findings for one or more Package URLs (PURLs). Each result includes associated CVEs and vulnerability details. **Only purls with known vulnerabilities get a row**: a purl missing from the results may have no known CVEs, be unknown to VulnCheck, or not exist. It does not report malicious, typosquatted, hijackable or abandoned packages that have no CVEs, so it cannot answer whether a package is safe to install. |
| `identify_component` | Convert a vendor, product, and optional version into best-match CPE and PURL identifiers with confidence levels. |

## Package Intelligence

**On by default.** The `package_intel` tool queries Package Intelligence on the v4 API
(`/v4/package`), and the server instructions include its routing paragraph. Start the
server with `VULNCHECK_MCP_PACKAGE_INTEL=false` to leave both out, for example when no token it
serves has the Package Intelligence subscription.

**One tool, several operations.** Every tool a server offers costs context in every
conversation, whether or not it is called. `package_intel` takes a required `operation`, and each
operation is one route of the API. Adding a route adds an operation, not a tool. An argument the
chosen operation does not take is refused, with the list of arguments it does take. Each
operation's result is the same as a tool of its own would return.

Every operation but `list_ecosystems` and `get_ecosystem` needs a token with the Package
Intelligence subscription. Any other token gets HTTP 402, and both the tool description and the
error say what that means. `list_ecosystems` and
`get_ecosystem` work with any token.

Three tools answer questions about a package. The server instructions route by the question:

| Question | Tool |
|---|---|
| The package or file itself: affected or not, the fix and best upgrade, distro won't-fix statements, malicious or typosquat flags, which packages ship a file, what a CVE affects across ecosystems | `package_intel` |
| CVE findings for a Package URL, from VulnCheck's vulnerability data, for any token entitled to it | `search_purls` |
| The advisory documents published for a package | `v4_search_advisory` |

**`search_purls` stays on `/v3/purls`.** `/v4/package/batch` would answer the same question with
more detail, but only for tokens with the Package Intelligence subscription. Moving
`search_purls` to it would make the tool return a 402 for every token without the subscription.
It will be retired only if `/v4/package/batch` becomes available to every token. Until then it is
also where a model goes after a `package_intel` 402.

`search_purls` answers a narrower question than `/v4/package/batch`. `/v3/purls` returns a row
only for a purl with known vulnerabilities, so a clean package, an unknown one and one that
does not exist all look the same: no row. Its `research_attributes` are filled only on rows
that also carry CVEs, so a malicious or typosquatted package with no CVE gets no row either.
The tool description says so, and the routing paragraph sends "is this package safe to install"
questions to `package_intel` (`lookup_package` or `packages_batch`), which return one row per
known purl with reputation flags and list the rest as `unmatched`.

There is no status operation. `/v4/status` reports only the API's own health, not each
dataset's. Every catalog row carries `last_published`, so `list_ecosystems` shows how fresh
each dataset is.

A lookup reports `decided`. An empty `vulnerabilities` list is a clean answer only when `decided`
is `true`. When it is `false`, or the ecosystem is not covered, `notes` says the result is
unknown, not clean.

| Tool | Description |
|------|-------------|
| `package_intel` | Package Intelligence: vulnerabilities, fixes and reputation for package versions and files across every language and OS ecosystem covered. `operation` is one of the operations below. |

| Operation | Arguments | Description |
|---|---|---|
| `lookup_package` | `purl` or `hash` (exactly one); `algorithm`, `release`, `arch`, `package_type`, `status`, `entitlements` | Look up one package version across every language and OS ecosystem covered. Returns the canonical record: vulnerabilities as the ecosystem states them (including ones a distro will not fix), fixed version, best upgrade, licenses, artifacts with checksums, and reputation flags. |
| `packages_batch` | `purls` (≤100), `hashes` (≤500); `algorithm`, `status`, `entitlements` | Look up many package versions in one call. Every input is accounted for in `submitted`, `matched` and `unmatched`. The hash limit is below the API's 1,000 so a call with the longest digests still fits the server's 128 KB request limit in HTTP mode. |
| `find_files` | `hash` or `purl`, or `cve` alone; `cve`, `ecosystem`, `tier`, `algorithm`; `cursor`, `limit` (cve alone) | Tie source files to packages and vulnerabilities. By `hash`: the package versions that ship the file, at what path, the vulnerabilities it evidences, and the evidence. By `purl`: the files of one package version. By `cve` alone: every file evidencing the CVE, cursor-paged (`limit` defaults to 25, maximum 1,000). `cve` with `hash` or `purl` narrows the matches. The default evidence tiers are `fix-commit` and `distro-patch`. An empty result says why and, where it helps, suggests widening `tier`. |
| `files_batch` | `hashes` (≤500); `tier` | Look up many file hashes in one call. Every input is accounted for in `submitted`, `matched` and `unmatched`. |
| `vulnerability_packages` | `cve`; `ecosystem`, `release`, `status`, `entitlements`, `binary`, `cursor`, `limit` | List the packages a CVE affects across every covered ecosystem, one row per package, with what the ecosystem states for it, the fixed version, the affected range and remediations. `ecosystem` is recommended for CVEs affecting many packages, such as kernel CVEs. Cursor-paged: `limit` defaults to 40, maximum 1,000. `coverage` lists every ecosystem asked about, and `notes` names the ones that were not searched. |
| `list_ecosystems` | `kind` (`language` or `os`) | List the covered ecosystems: id, purl types, which lookups answer for each, package count, last publication, and for distros the releases covered, each with the `distro=` qualifier spelling its purls take. **Works with any token.** `entitled` is the same on every row: whether this token has the subscription the lookups need. `notes` warns when it is false, and names ecosystems last published more than seven days ago. |
| `get_ecosystem` | `ecosystem` | Return one ecosystem by id or alias (`rhel`, `almalinux`, `opensuse`, …): the same fields, including the paid channels its fixes can come from, spelled as `entitlements` takes them. **Works with any token.** |
| `get_package_backup` | `ecosystem` | Return pre-signed URLs to download one ecosystem's whole dataset as a zip, with its `sha256` (`GET /v4/backup/{id}-packages`). Takes an id or alias (or the backup name, `npm-packages`): the backup is named after the catalog id only, so the operation resolves the argument with `get_ecosystem` first. Not the `get_backup` tool, which returns v3 index backups. An ecosystem whose catalog row has `features.browse: false` has no backup and is refused before the request. `available: false` means no dataset is published yet, not a refusal. |

## Advisories (v4)

| Tool | Description |
|------|-------------|
| `list_recent_advisories` | Summarise which advisories were published or updated over a time window — the answer to "what changed recently". Returns a compact digest of identity, provenance and timing rather than full records, so a page costs a fraction of the underlying data. Defaults to the last 24 hours; optionally scoped to one feed, vendor or product. Reports which feeds the page came from, and flags when a single feed dominates it. Follow up with `v4_search_advisory` and a `cve_id` for a record in full. |
| `v4_list_advisories` | List all available VulnCheck advisory feeds, each with its name and title. Call this first to discover which advisory names can be passed to `v4_search_advisory`. `view=full` adds each feed's `description`. A feed only v4 serves has no title or description yet. |
| `v4_search_advisory` | Search VulnCheck v4 advisory feeds. Filter by advisory name, CVE ID, vendor, product, version, CPE, PURL, and more. This is the tool that finds advisories carrying no CPE data, such as GHSA records for npm, PyPI and Go software — prefer it over the CPE tools for package-ecosystem products. Vendor and product are matched exactly and case-sensitively against the CNA-published strings; alternative capitalisations are retried automatically and an unmatchable product filter is dropped, with both explained in notes. |
| `v4_list_advisory_backups` | List all VulnCheck v4 advisory backup feeds, each with its name, title and availability. Call this first to discover which feed names can be passed to `v4_get_advisory_backup`. `view=full` adds each feed's `description`. For a token with Package Intelligence, `GET /v4/backup` also lists one `{ecosystem}-packages` backup per ecosystem. While `package_intel` is on they are left out, with a note, and `package_intel` `get_package_backup` returns them; with it off they are listed. |
| `v4_get_advisory_backup` | Return pre-signed download URLs for a VulnCheck v4 advisory feed backup. |

## Threat Intel

| Tool | Description |
|------|-------------|
| `list_c2_hostnames` | Retrieve the list of VulnCheck C2 hostnames. Useful for identifying command-and-control infrastructure in protective DNS services and denylists. Accepts an optional `search` parameter to look up a specific hostname. |
| `list_c2_tags` | Retrieve the list of VulnCheck C2 IP addresses. Useful for identifying command-and-control infrastructure in block lists or firewall rules. Accepts an optional `search` parameter to look up a specific IP address. |
| `get_rules` | Retrieve initial-access detection rules by type. Supported types: `suricata`, `snort`. Accepts an optional `cve` parameter to filter rules to those containing a specific CVE ID. |