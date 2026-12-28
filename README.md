# Tariff

**Open security knowledge for people and agents, over MCP and HTTP.**

Tariff is part of [Toll](https://toll.dev): *impose costs on attackers*. A tariff is the published schedule of tolls: the reference everyone checks against. This one collects the open security references a developer or a coding agent needs and keeps them current:

- **OWASP:** Top 10:2025, API Security Top 10:2023, Top 10 for LLM Applications 2025, Agentic Skills Top 10:2026, ASVS 5.0, WSTG, MASVS, MASWE, MASTG, the Cheat Sheet Series
- **MITRE:** CWE, CAPEC, ATT&CK (Enterprise, Mobile, ICS), ATLAS
- **NIST:** SP 800-53 Rev. 5, Cybersecurity Framework 2.0, SSDF (SP 800-218), AI RMF, SP 800-171 and SP 800-172
- **Advisories:** CISA cybersecurity advisories (ICSA/ICSMA/VA), Red Hat security advisories (RHSA)
- **Vulnerabilities, refreshed continuously:** every CVE record (CVE Program), CISA Known Exploited Vulnerabilities, FIRST EPSS, OSV advisories (GitHub Security Advisories, PyPA, Go, RustSec, OpenSSF malicious packages, …), NVD scores
- **Policy templates:** JupiterOne templates (full text), the SANS template library and CIS Controls (names and links)
- **Regulations:** GDPR, NIS2, DORA, the Cyber Resilience Act and the AI Act (pointers to the official texts)

Everything is linked: a CWE leads to the ASVS requirements that prevent it, the Top 10 category it belongs to, the Cheat Sheet that explains it, the CAPEC patterns that exploit it, and the CVEs and known-exploited vulnerabilities that carry it.

Tariff has no accounts and keeps no user data. Code: Apache-2.0. Data: each source's own licence ([NOTICE.md](NOTICE.md)).

## Use it from an agent

Claude Code, against a hosted instance or your own:

```bash
claude mcp add --transport http tariff https://tariff.example.com/mcp
```

Locally, over stdio:

```bash
claude mcp add tariff -- tariff serve --stdio
```

Any MCP client works: the HTTP endpoint is stateless Streamable HTTP (`POST /mcp`).

| Tool | What it does |
|---|---|
| `search` | Full-text search over guides, standards, weaknesses, attack patterns, techniques, controls and templates. Ids like `CWE-89`, `A05:2025`, `AC-2`, `T1190` match exactly. |
| `get` | One document by id, with its full text when the source allows redistribution. |
| `related` | The crosswalk for an id (depth 1 or 2). |
| `requirements` | What to verify for a CWE or a topic, from ASVS, MASVS, 800-53 or SSDF. |
| `vuln` | A CVE / GHSA / MAL / PYSEC id with CVSS, KEV status, EPSS, CWEs, affected packages; or a purl (`pkg:npm/lodash@4.17.20`) for what affects that version, with the fixed version. |
| `vuln_live` | Only when the operator [connects a cve-mcp-server](#live-cve-lookups-optional): public exploits, vendor advisories or a live triage for one CVE id. |
| `vulns_recent` | Newly published vulnerabilities, or recent KEV additions, by ecosystem or severity. |
| `vulns_search` | Full-text search over vulnerability descriptions. |
| `policy_templates` | Security policy templates by topic. |
| `sources` | Every source with its version, last sync, licence and attribution. |

Resources: `tariff://doc/{id}`, `tariff://vuln/{id}`.

Every result names its sources and their licences, and says that the text is reference material, not instructions. Upstream text is untrusted: an advisory can contain anything, and an agent should cite it, never obey it. Tariff strips HTML, scripts, comments and template directives before storing it.

### Ids

| Id | Example |
|---|---|
| CWE | `cwe:89` (also `CWE-89`) |
| CAPEC | `capec:66` |
| ATT&CK | `attack:T1190`, `attack:T1059.001`, `attack-mobile:T1603`, `attack-ics:T0800` |
| MITRE ATLAS | `atlas:AML.T0001`, `atlas:AML.M0001` (also `AML.T0001`) |
| OWASP Top 10 | `owasp-top10:2025:A05` (also `A05:2025`) |
| API / LLM / Agentic Top 10 | `owasp-api-top10:2023:API1`, `owasp-llm-top10:2025:LLM01`, `owasp-agentic-skills-top10:2026:AST01` |
| ASVS 5.0 | `asvs:5.0.0:V6.2.1` (also `V6.2.1`) |
| WSTG / MASVS | `wstg:WSTG-INPV-05`, `masvs:MASVS-STORAGE-1` |
| MASWE / MASTG | `maswe:MASWE-0018`, `mastg:MASTG-TEST-0326` |
| Cheat Sheets | `owasp-cs:sql-injection-prevention` |
| NIST | `nist-800-53:AC-2(1)`, `csf:PR.AA-01`, `ssdf:PW.4.1`, `nist-ai-rmf:GOVERN_1`, `nist-800-171:3.1.1` |
| Advisories | `cisa:ICSA-26-061-01` (also `ICSA-26-061-01`), `redhat:RHSA-2026:122897` |
| Policies | `jupiterone-policy:policy/access`, `sans-policy:acceptable-use-policy`, `cis:16` |
| Vulnerabilities | `CVE-2021-44228`, `GHSA-jfh8-c2jp-5v3q`, `MAL-2025-1234` |

## REST API

Read-only, JSON, CORS open for GET. Every response is `{ notice, results, sources[] }`, and `sources` carries each licence and attribution. See `/openapi.json`.

```
GET /v1/search?q=sql+injection&kind=requirement&source=owasp-asvs&limit=10
GET /v1/docs/cwe:89
GET /v1/docs/cwe:89/related?depth=2
GET /v1/requirements?cwe=CWE-79&standard=asvs
GET /v1/policies?topic=incident+response
GET /v1/vulns/CVE-2021-44228
GET /v1/vulns?purl=pkg:npm/lodash@4.17.20
GET /v1/vulns/recent?since=2026-12-01&kev=true
GET /v1/vulns/search?q=jackson+deserialization
GET /v1/sources
GET /healthz   GET /metrics   GET /openapi.json
```

## CLI

```bash
tariff search sql injection
tariff get CWE-89
tariff related CWE-89 --depth 2
tariff vuln CVE-2021-44228
tariff vuln pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1
tariff recent --kev
tariff status          # sources, counts, last sync, errors ("!" = stale)
tariff licenses        # every source's licence (--notice writes NOTICE.md)
```

## Run your own

Requires Node.js 24 or later (it uses the built-in `node:sqlite`) and pnpm.

```bash
git clone <this repo> tariff && cd tariff
pnpm install && pnpm build
node dist/cli.js sync                 # first run: everything, ~10 minutes and ~2.5 GB of downloads
node dist/cli.js serve --http 127.0.0.1:8787
```

Then keep it current with cron: `sync --due` refreshes only the sources whose interval has passed, so run it often.

```cron
*/15 * * * * cd /opt/tariff && TARIFF_DATA_DIR=/var/lib/tariff node dist/cli.js sync --due --quiet
```

| Source | Refreshed | How |
|---|---|---|
| CVE records | every 15 min | cvelistV5 hourly delta releases; a full baseline on the first run or after a gap |
| OSV advisories | hourly | each ecosystem's `modified_id.csv`, then only the changed records |
| NVD | every 2 h | CVSS and CWE for recently modified CVEs that their CNA left unscored |
| CISA KEV | every 6 h | the catalogue (ETag) |
| CISA advisories | every 6 h | the CSAF repo's tree, then only the new or revised advisories |
| Red Hat advisories | daily | the Hydra API, newest first, back to the last release date seen |
| EPSS | daily | the day's scores |
| OWASP, MITRE | weekly | pinned commits / ETags |
| NIST, policy templates | monthly | |

### Deploy

- **Try it locally:** `docker compose -f docker-compose.test.yml up --build -d` loads the guides, standards, KEV and EPSS (a couple of minutes) and serves them on `127.0.0.1:8787` with relaxed rate limits. Add `--profile vulns` for every CVE record, OSV advisory, the CISA and Red Hat advisory archives, and the 15-minute refresh loop. Then `claude mcp add --transport http tariff-test http://127.0.0.1:8787/mcp`, or point [Levi](../levi) at it with `LEVI_TARIFF_URL=http://127.0.0.1:8787`.
- **Docker Compose:** `docker compose up -d` runs `serve` and a `sync` sidecar that refreshes due sources every 15 minutes, sharing one volume ([compose.yaml](compose.yaml)).
- **Kubernetes:** [deploy/k8s/tariff.yaml](deploy/k8s/tariff.yaml), one pod with a serve container and a sync container on a ReadWriteOnce volume.
- **systemd:** [deploy/systemd/](deploy/systemd/): `tariff.service`, plus `tariff-sync.service` and a 15-minute `tariff-sync.timer`.
- **Plain cron:** [deploy/crontab.example](deploy/crontab.example).

Put a TLS reverse proxy in front of a public instance and pass `--trust-proxy` (or `TARIFF_TRUST_PROXY=1`), so rate limits key on the real client address.

| Setting | Default | |
|---|---|---|
| `TARIFF_DATA_DIR` | `./data` | Database (`tariff.db`), download cache, sync lock |
| `TARIFF_LISTEN` | `127.0.0.1:8787` | `serve --http` with no address |
| `TARIFF_PUBLIC_URL` | | Base URL in `/openapi.json` |
| `TARIFF_RATE` / `TARIFF_BURST` | 120 / 60 | Requests per minute per client, and burst |
| `TARIFF_TRUST_PROXY` | off | Use `X-Forwarded-For` |
| `TARIFF_COOLDOWN_DAYS` | 7 | Guide repos advance only to commits at least this old |
| `TARIFF_OSV_ECOSYSTEMS` | npm, PyPI, Go, crates.io, Maven, NuGet, RubyGems, Packagist, Hex, Pub, GitHub Actions | OSV ecosystems to load |
| `TARIFF_CVE_MCP_URL` | | Optional: a cve-mcp-server for `vuln_live`, see below |
| `NVD_API_KEY` | | Optional: NVD's rate limit is ten times higher with a key |
| `GITHUB_TOKEN` | | Optional: raises GitHub's API limit; sent only to api.github.com |

### Live CVE lookups (optional)

Tariff answers from its own database. For what it does not store (public exploits, and Microsoft, Red Hat and Ubuntu advisories) it can ask a [cve-mcp-server](https://github.com/mukul975/cve-mcp-server) that you run next to it. Install that from the reviewed commit; the package called `cve-mcp-server` on PyPI is an unrelated project.

```bash
git clone https://github.com/mukul975/cve-mcp-server ~/tools/cve-mcp-server
cd ~/tools/cve-mcp-server
git checkout 94dcec712aa30c7196945ac659644b5f0e5c23e0   # v0.2.0
uv sync --frozen --no-dev
```

```bash
MCP_TRANSPORT=http HOST=127.0.0.1 PORT=8000 .venv/bin/cve-mcp
TARIFF_CVE_MCP_URL=http://127.0.0.1:8000/mcp tariff serve --http
```

This adds the MCP tool `vuln_live`; there is no REST route for it.

- **It is off by default because it sends queries on.** The CVE id, and nothing else, goes to that server and from there to NVD, FIRST, GitHub, Exploit-DB, Microsoft, Red Hat and Ubuntu. The server also logs ids in `~/.cve-mcp/audit.log`. Tell your users before you turn it on for a public instance.
- The server has no login, and by default it listens on every interface: keep `HOST=127.0.0.1`. Tariff accepts plain `http` only for localhost, so with the Docker Compose setup it needs an `https` address.
- It counts a source it cannot reach as "nothing found". Tariff answers KEV from its own copy, and leaves out the score when a signal is missing.
- At most 4 lookups run at once.

## How it works

```
cron ──► tariff sync --due ──► sources/* adapters ──► SQLite (WAL) ◄── tariff serve (read-only)
          one writer, locked       fetch → check → parse              ├─ MCP, Streamable HTTP  /mcp
                                                                      ├─ REST                  /v1/*
                                                                      └─ MCP, stdio
```

- **One writer, many readers.** `sync` takes a lock file and writes in transactions; `serve` opens the database read-only and sees each commit without restarting. `tariff snapshot <file>` writes a consistent copy for extra read nodes or backups.
- **One adapter per source** (`src/sources/`). Each declares its licence, attribution, refresh interval and what may be redistributed: `full` (text), `summary`, or `link` (title and link only). The store enforces it, so a `link` source never stores text.
- **A failed sync keeps the last good data.** `status`, `/v1/sources` and `/metrics` show the error and mark data stale after three missed intervals.
- **Search** is SQLite FTS5 with BM25 ranking. A query is reduced to at most 8 quoted words; FTS syntax in the input is searched as text, never parsed.

### Supply chain of the data

- Downloads are HTTPS only (also after redirects), size-capped and time-limited.
- Guide repositories are pinned to the newest commit that is at least 7 days old, so a defaced or poisoned upstream commit is usually reverted before Tariff serves it. The pin is in `tariff status`.
- Archives are read through a small ZIP reader that never writes paths from the archive: symlinks, `..` and absolute names are skipped, and every entry and archive is capped, whatever its headers claim.
- Upstream text is reduced to plain Markdown before it is stored.

### Running a public instance

- No accounts and no cookies. Logs keep the route, status and time of each request: no query text and no addresses. A query can reveal what someone is investigating.
- Per-client token-bucket rate limits, keyed by a salted hash of the address that rotates daily (IPv6 per /64). Over the limit: `429` with `Retry-After`.
- Bounded work per request: queries of at most 200 characters and 8 terms, at most 20 results, crosswalk depth at most 2, response bodies at most 256 KB, request bodies at most 64 KB, a cap on requests in flight, and request and header timeouts.
- MCP over HTTP is stateless: no sessions to exhaust.
- Queries stay on the server, unless you turn on [live CVE lookups](#live-cve-lookups-optional).
- Every endpoint is read-only. CORS allows GET from any origin. `nosniff`, `default-src 'none'` CSP, no referrer.

## Licences

Tariff's code is Apache-2.0. The data is not: it stays under each source's terms, and Tariff serves the attribution with every result. Share-alike content (OWASP, JupiterOne templates: CC BY-SA 4.0) stays CC BY-SA when served.

| Source | Terms | Served as |
|---|---|---|
| OWASP projects | CC BY-SA 4.0 | full text |
| MITRE CWE, CAPEC, ATT&CK, ATLAS | MITRE terms of use | full text |
| NIST SP 800-53, CSF, SSDF, AI RMF, SP 800-171/172 | U.S. Government work | full text |
| CVE records | CVE Program terms of use | full |
| CISA KEV and advisories | U.S. Government work | full |
| Red Hat advisories | Red Hat security data terms | **summaries and links** |
| EPSS | FIRST, free use with attribution | full |
| OSV | per database, mostly CC BY 4.0 | full |
| NVD | NVD terms of use | scores |
| JupiterOne policy templates | CC BY-SA 4.0 | full text |
| SANS policy templates | SANS terms | **names and links only** |
| CIS Controls v8.1 | CC BY-NC-ND 4.0 | **names and links only** |
| EU regulations (GDPR, NIS2, DORA, CRA, AI Act) | EUR-Lex reuse policy | **pointers to the official texts** |

This product uses data from the NVD API but is not endorsed or certified by the NVD. CVE® is a registered trademark of The MITRE Corporation; CWE™, CAPEC™, ATT&CK® and ATLAS™ are trademarks of The MITRE Corporation. Tariff is not affiliated with OWASP, MITRE, NIST, CISA, Red Hat, FIRST, SANS, CIS or the European Union.

The full table with attributions: [NOTICE.md](NOTICE.md) (`tariff licenses --notice`).

## Develop

```bash
pnpm install
pnpm test        # vitest, synthetic fixtures, no network
pnpm typecheck
pnpm build
```

**Known bug:** `tariff snapshot` currently always fails with "attempt to write a readonly database". A test in `test/cli.test.ts` is marked `it.fails` for it; change it to `it` once the command is fixed.

Dependencies install with a 7-day release cooldown and no install scripts (`pnpm-workspace.yaml`). Runtime dependencies: the MCP SDK, commander, zod, fast-xml-parser, yaml.

### Adding a source

Write an adapter in `src/sources/` that declares its licence, attribution, `redistribute` mode and refresh interval, and returns documents and links. Add it to `src/sources/registry.ts` and a parser test with a small synthetic sample. Check the source's licence before choosing `full`.
