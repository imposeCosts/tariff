import { existsSync, mkdirSync, rmSync } from "node:fs";
import path from "node:path";
import { gunzipSync } from "node:zlib";
import type { AffectedPackage, Store, VulnRecord } from "../db/store.js";
import { fetchBytes, fetchJson, fetchToFile } from "../fetch/download.js";
import { extractEntry, listZip, readZip } from "../fetch/zip.js";
import { mapLimit, sleep } from "../util/limit.js";
import { clip, plain } from "../util/text.js";
import type { Source, SyncContext } from "./types.js";

const HOUR = 60;

/** Upsert in batches so one sync of 300k records is not one giant transaction. */
function upsertBatched(store: Store, records: Iterable<VulnRecord>, batch = 500): number {
  let n = 0;
  let buf: VulnRecord[] = [];
  const flush = () => {
    if (!buf.length) return;
    const b = buf;
    store.tx(() => b.forEach((v) => store.upsertVuln(v)));
    n += b.length;
    buf = [];
  };
  for (const r of records) {
    buf.push(r);
    if (buf.length >= batch) flush();
  }
  flush();
  return n;
}

// ---------------------------------------------------------------------------
// CVE records (CVEProject/cvelistV5)
// ---------------------------------------------------------------------------

interface CveMetric {
  cvssV4_0?: { baseScore: number; vectorString: string; baseSeverity?: string };
  cvssV3_1?: { baseScore: number; vectorString: string; baseSeverity?: string };
  cvssV3_0?: { baseScore: number; vectorString: string; baseSeverity?: string };
  cvssV2_0?: { baseScore: number; vectorString: string };
}
interface CveContainer {
  descriptions?: Array<{ lang: string; value: string }>;
  metrics?: CveMetric[];
  problemTypes?: Array<{ descriptions?: Array<{ cweId?: string; description?: string }> }>;
  references?: Array<{ url: string }>;
  affected?: Array<{ vendor?: string; product?: string; packageName?: string; collectionURL?: string; versions?: Array<{ version: string; lessThan?: string; lessThanOrEqual?: string; status?: string }> }>;
  rejectedReasons?: Array<{ lang: string; value: string }>;
  title?: string;
}
export interface CveRecord {
  cveMetadata: { cveId: string; state: string; datePublished?: string; dateUpdated?: string };
  containers?: { cna?: CveContainer; adp?: CveContainer[] };
}

const en = (xs?: Array<{ lang: string; value: string }>) => (xs?.find((x) => x.lang?.toLowerCase().startsWith("en")) ?? xs?.[0])?.value ?? "";

export function parseCveRecord(r: CveRecord): VulnRecord | null {
  const id = r.cveMetadata?.cveId;
  if (!id || !/^CVE-\d{4}-\d{4,}$/.test(id)) return null;
  const cna = r.containers?.cna ?? {};
  const containers = [cna, ...(r.containers?.adp ?? [])];
  const rejected = r.cveMetadata.state === "REJECTED";
  let score: number | undefined;
  let vector: string | undefined;
  let severity: string | undefined;
  for (const c of containers) {
    for (const m of c.metrics ?? []) {
      const v = m.cvssV4_0 ?? m.cvssV3_1 ?? m.cvssV3_0 ?? m.cvssV2_0;
      if (v && score === undefined) {
        score = v.baseScore;
        vector = v.vectorString;
        severity = "baseSeverity" in v ? (v.baseSeverity as string | undefined) : undefined;
      }
    }
  }
  const cwes = containers.flatMap((c) => (c.problemTypes ?? []).flatMap((p) => (p.descriptions ?? []).map((d) => d.cweId ?? /CWE-\d+/.exec(d.description ?? "")?.[0]))).filter((x): x is string => !!x && /^CWE-\d+$/.test(x));
  const desc = plain(rejected ? en(cna.rejectedReasons) : en(cna.descriptions));
  return {
    id,
    source: "cve",
    aliases: [],
    summary: clip(cna.title ? plain(cna.title) : desc, 300),
    details: desc,
    published: r.cveMetadata.datePublished,
    modified: r.cveMetadata.dateUpdated ?? r.cveMetadata.datePublished,
    withdrawn: rejected ? (r.cveMetadata.dateUpdated ?? r.cveMetadata.datePublished ?? "rejected") : undefined,
    severity: severity?.toUpperCase() ?? (score !== undefined ? scoreSeverity(score) : undefined),
    cvssScore: score,
    cvssVector: vector,
    cwes,
    refs: (cna.references ?? []).map((x) => x.url).filter((u) => /^https?:\/\//.test(u)),
    products: (cna.affected ?? []).slice(0, 50).map((a) => ({
      vendor: a.vendor,
      product: a.product ?? a.packageName,
      versions: (a.versions ?? [])
        .filter((v) => v.status !== "unaffected")
        .map((v) => (v.lessThan ? `${v.version} to <${v.lessThan}` : v.lessThanOrEqual ? `${v.version} to <=${v.lessThanOrEqual}` : v.version))
        .slice(0, 10)
        .join(", "),
    })),
    affected: [],
    url: `https://www.cve.org/CVERecord?id=${id}`,
  };
}

export const scoreSeverity = (s: number) => (s >= 9 ? "CRITICAL" : s >= 7 ? "HIGH" : s >= 4 ? "MEDIUM" : s > 0 ? "LOW" : "NONE");

function* cvesInZip(file: string): Generator<VulnRecord> {
  for (const e of readZip(file, { filter: (n) => /CVE-\d{4}-\d+\.json$/.test(n), maxEntryBytes: 8 * 1024 * 1024, maxTotalBytes: 64 * 1024 * 1024 * 1024 })) {
    try {
      const v = parseCveRecord(JSON.parse(e.data.toString("utf8")));
      if (v) yield v;
    } catch {
      /* one malformed record never stops the sync */
    }
  }
}

interface Release {
  tag_name: string;
  assets: Array<{ name: string; browser_download_url: string; size: number }>;
}

/** Which releases to apply since `after`: per day, the end-of-day delta if it exists, else the latest hourly one. */
export function planCveDeltas(releases: Release[], after: string): { releases: Release[]; gap: boolean } {
  const sorted = [...releases].sort((a, b) => a.tag_name.localeCompare(b.tag_name));
  const gap = !sorted.some((r) => r.tag_name <= after);
  const newer = sorted.filter((r) => r.tag_name > after);
  const byDay = new Map<string, Release>();
  for (const r of newer) {
    const day = /^cve_(\d{4}-\d{2}-\d{2})_/.exec(r.tag_name)?.[1];
    if (!day) continue;
    const cur = byDay.get(day);
    const eod = (x: Release) => x.tag_name.endsWith("_at_end_of_day");
    if (!cur || (!eod(cur) && (eod(r) || r.tag_name > cur.tag_name))) byDay.set(day, r);
  }
  return { releases: [...byDay.values()], gap };
}

export const cvelist: Source = {
  id: "cve",
  name: "CVE List (CVEProject/cvelistV5)",
  group: "vulns",
  homepage: "https://www.cve.org/",
  license: "CVE Terms of Use",
  licenseUrl: "https://www.cve.org/Legal/TermsOfUse",
  attribution: "CVE® records from the CVE Program (cve.org). CVE is a registered trademark of The MITRE Corporation.",
  redistribute: "full",
  cadenceMinutes: 15,
  incremental: true,
  async sync(ctx) {
    const releases = await fetchJson<Release[]>("https://api.github.com/repos/CVEProject/cvelistV5/releases?per_page=100", { maxBytes: 16 * 1024 * 1024 });
    if (!releases.length) throw new Error("no cvelistV5 releases");
    const latest = [...releases].sort((a, b) => b.tag_name.localeCompare(a.tag_name))[0]!;
    const after = ctx.cursor.tag as string | undefined;
    const plan = after && !ctx.full ? planCveDeltas(releases, after) : { releases: [], gap: true };
    let items = 0;
    mkdirSync(ctx.cacheDir, { recursive: true });

    if (plan.gap) {
      // Baseline: the midnight snapshot of every CVE (a zip inside a zip), then today's delta.
      const withAll = [...releases].sort((a, b) => b.tag_name.localeCompare(a.tag_name)).find((r) => r.assets.some((a) => a.name.endsWith("_all_CVEs_at_midnight.zip.zip")))!;
      const asset = withAll.assets.find((a) => a.name.endsWith("_all_CVEs_at_midnight.zip.zip"))!;
      ctx.log(`baseline ${asset.name} (${(asset.size / 1e6).toFixed(0)} MB)`);
      const outer = path.join(ctx.cacheDir, "baseline.zip.zip");
      const inner = path.join(ctx.cacheDir, "baseline.zip");
      await fetchToFile(asset.browser_download_url, outer, { maxBytes: 4 * 1024 * 1024 * 1024, timeoutMs: 60 * 60_000 });
      const innerName = listZip(outer).find((e) => e.name.endsWith(".zip"))?.name;
      if (!innerName) throw new Error("baseline archive has no inner zip");
      await extractEntry(outer, innerName, inner, 16 * 1024 * 1024 * 1024);
      rmSync(outer, { force: true });
      items += upsertBatched(ctx.store, cvesInZip(inner));
      rmSync(inner, { force: true });
      ctx.log(`baseline: ${items} records`);
      // Then the changes since that midnight: every release of the baseline's day sorts after "cve_<day>_".
      plan.releases = planCveDeltas(releases, `cve_${withAll.tag_name.slice(4, 14)}_`).releases;
    }

    for (const r of plan.releases) {
      const asset = r.assets.find((a) => /_delta_CVEs_at_.*\.zip$/.test(a.name));
      if (!asset) continue;
      const file = path.join(ctx.cacheDir, "delta.zip");
      await fetchToFile(asset.browser_download_url, file, { maxBytes: 512 * 1024 * 1024 });
      const n = upsertBatched(ctx.store, cvesInZip(file));
      rmSync(file, { force: true });
      ctx.log(`${asset.name}: ${n} records`);
      items += n;
    }
    const total = Number((ctx.store.q("SELECT count(*) n FROM vulns WHERE source = 'cve'").get() as { n: number }).n);
    return { items: total, version: latest.tag_name, cursor: { tag: latest.tag_name }, unchanged: items === 0 };
  },
};

// ---------------------------------------------------------------------------
// CISA KEV
// ---------------------------------------------------------------------------

interface KevFeed {
  catalogVersion: string;
  vulnerabilities: Array<{
    cveID: string;
    vendorProject?: string;
    product?: string;
    vulnerabilityName?: string;
    shortDescription?: string;
    dateAdded?: string;
    dueDate?: string;
    knownRansomwareCampaignUse?: string;
    requiredAction?: string;
    cwes?: string[];
  }>;
}

export function loadKev(store: Store, feed: KevFeed): number {
  return store.tx(() => {
    store.q("DELETE FROM kev").run();
    store.q("DELETE FROM links WHERE source = 'cisa-kev'").run();
    const ins = store.q("INSERT OR REPLACE INTO kev (cve, vendor, product, name, description, date_added, due_date, ransomware, action, cwes) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)");
    let n = 0;
    for (const v of feed.vulnerabilities) {
      if (!/^CVE-\d{4}-\d+$/.test(v.cveID)) continue;
      const cwes = (v.cwes ?? []).filter((c) => /^CWE-\d+$/.test(c));
      ins.run(v.cveID, v.vendorProject ?? null, v.product ?? null, v.vulnerabilityName ?? null, clip(v.shortDescription ?? "", 2000), v.dateAdded ?? null, v.dueDate ?? null, v.knownRansomwareCampaignUse ?? null, clip(v.requiredAction ?? "", 1000), JSON.stringify(cwes));
      store.insertLinks("cisa-kev", cwes.map((c) => ({ src: v.cveID, dst: `cwe:${Number(c.slice(4))}`, rel: "weakness" })));
      n++;
    }
    return n;
  });
}

export const kev: Source = {
  id: "cisa-kev",
  name: "CISA Known Exploited Vulnerabilities",
  group: "vulns",
  homepage: "https://www.cisa.gov/known-exploited-vulnerabilities-catalog",
  license: "US-Government-Work",
  licenseUrl: "https://www.cisa.gov/about/website-policies",
  attribution: "Known Exploited Vulnerabilities Catalog from the Cybersecurity and Infrastructure Security Agency (CISA).",
  redistribute: "full",
  cadenceMinutes: 6 * HOUR,
  incremental: true,
  async sync(ctx) {
    const r = await fetchBytes("https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json", { etag: ctx.full ? undefined : (ctx.cursor.etag as string | undefined), maxBytes: 64 * 1024 * 1024 });
    if (r.notModified) return { items: ctx.store.sourceRow("cisa-kev")?.items ?? 0, unchanged: true, cursor: ctx.cursor };
    const feed = JSON.parse(r.body.toString("utf8")) as KevFeed;
    const n = loadKev(ctx.store, feed);
    if (n === 0) throw new Error("KEV feed has no entries");
    return { items: n, version: feed.catalogVersion, cursor: { etag: r.etag } };
  },
};

// ---------------------------------------------------------------------------
// EPSS (FIRST)
// ---------------------------------------------------------------------------

export function parseEpss(csv: string): { date: string; model?: string; rows: Array<[string, number, number]> } {
  const lines = csv.split("\n");
  const meta = lines[0]?.startsWith("#") ? lines.shift()! : "";
  const date = /score_date:(\d{4}-\d{2}-\d{2})/.exec(meta)?.[1] ?? "";
  const model = /model_version:([^,]+)/.exec(meta)?.[1];
  const rows: Array<[string, number, number]> = [];
  for (const l of lines) {
    const [cve, s, p] = l.trim().split(",");
    if (!cve || !/^CVE-\d{4}-\d+$/.test(cve)) continue;
    const score = Number(s);
    const pct = Number(p);
    if (Number.isFinite(score) && Number.isFinite(pct)) rows.push([cve, score, pct]);
  }
  return { date, model, rows };
}

export const epss: Source = {
  id: "first-epss",
  name: "EPSS (Exploit Prediction Scoring System)",
  group: "vulns",
  homepage: "https://www.first.org/epss/",
  license: "EPSS usage terms (free use with attribution)",
  licenseUrl: "https://www.first.org/epss/user-guide",
  attribution: "EPSS scores by FIRST.org (Forum of Incident Response and Security Teams).",
  redistribute: "full",
  cadenceMinutes: 24 * HOUR,
  incremental: true,
  async sync(ctx) {
    const r = await fetchBytes("https://epss.empiricalsecurity.com/epss_scores-current.csv.gz", { maxBytes: 64 * 1024 * 1024 });
    const { date, model, rows } = parseEpss(gunzipSync(r.body, { maxOutputLength: 512 * 1024 * 1024 }).toString("utf8"));
    if (!ctx.full && date && date === ctx.cursor.date) return { items: rows.length, unchanged: true, cursor: ctx.cursor };
    if (rows.length < 1000) throw new Error(`EPSS file has only ${rows.length} rows`);
    ctx.store.tx(() => {
      ctx.store.q("DELETE FROM epss").run();
      const ins = ctx.store.q("INSERT INTO epss (cve, score, percentile, date) VALUES (?, ?, ?, ?)");
      for (const [cve, s, p] of rows) ins.run(cve, s, p, date);
    });
    return { items: rows.length, version: `${date}${model ? ` (model ${model})` : ""}`, cursor: { date } };
  },
};

// ---------------------------------------------------------------------------
// OSV (includes GitHub Security Advisories and OpenSSF malicious packages)
// ---------------------------------------------------------------------------

export interface OsvRecord {
  id: string;
  aliases?: string[];
  summary?: string;
  details?: string;
  published?: string;
  modified?: string;
  withdrawn?: string;
  severity?: Array<{ type: string; score: string }>;
  affected?: Array<{ package?: { ecosystem: string; name: string }; ranges?: unknown[]; versions?: string[]; database_specific?: Record<string, unknown> }>;
  references?: Array<{ url: string }>;
  database_specific?: { severity?: string; cwe_ids?: string[] };
}

export function parseOsvRecord(r: OsvRecord): VulnRecord | null {
  if (!r.id || !/^[A-Za-z0-9._:-]{3,80}$/.test(r.id)) return null;
  const affected: AffectedPackage[] = (r.affected ?? [])
    .filter((a) => a.package?.ecosystem && a.package.name)
    .map((a) => ({ ecosystem: a.package!.ecosystem.split(":")[0]!, name: a.package!.name, ranges: a.ranges ?? [], versions: a.versions ?? [] }));
  const vector = r.severity?.find((s) => s.type.startsWith("CVSS"))?.score;
  return {
    id: r.id,
    source: "osv",
    aliases: (r.aliases ?? []).filter((a) => /^[A-Za-z0-9._:-]{3,80}$/.test(a)),
    summary: clip(plain(r.summary ?? r.details ?? ""), 300),
    details: clip(r.details ?? "", 20_000),
    published: r.published,
    modified: r.modified,
    withdrawn: r.withdrawn,
    severity: r.database_specific?.severity?.toUpperCase() ?? (r.id.startsWith("MAL-") ? "CRITICAL" : undefined),
    cvssVector: vector,
    cwes: (r.database_specific?.cwe_ids ?? []).filter((c) => /^CWE-\d+$/.test(c)),
    refs: (r.references ?? []).map((x) => x.url).filter((u) => /^https?:\/\//.test(u)),
    products: [],
    affected,
    url: `https://osv.dev/vulnerability/${r.id}`,
  };
}

/** The OSV bucket folders levi and most projects care about. Override with TARIFF_OSV_ECOSYSTEMS. */
export const OSV_ECOSYSTEMS = ["npm", "PyPI", "Go", "crates.io", "Maven", "NuGet", "RubyGems", "Packagist", "Hex", "Pub", "GitHub Actions"];
const BUCKET = "https://osv-vulnerabilities.storage.googleapis.com";
const bucketPath = (eco: string) => encodeURIComponent(eco);

/** Ids modified after `since`, read from the newest-first modified_id.csv in 1 MiB ranges. Null = too far behind: reload. */
async function modifiedSince(eco: string, since: string): Promise<Array<{ ts: string; id: string }> | null> {
  const out: Array<{ ts: string; id: string }> = [];
  const step = 1024 * 1024;
  let carry = "";
  for (let off = 0; off < 64 * step; off += step) {
    const r = await fetchBytes(`${BUCKET}/${bucketPath(eco)}/modified_id.csv`, { headers: { range: `bytes=${off}-${off + step - 1}` }, maxBytes: step + 1024 });
    const text = carry + r.body.toString("utf8");
    const lines = text.split("\n");
    carry = r.body.length < step ? "" : lines.pop()!;
    for (const l of lines) {
      const [ts, id] = l.trim().split(",");
      if (!ts || !id) continue;
      if (ts <= since) return out;
      out.push({ ts, id: id.includes("/") ? id.slice(id.lastIndexOf("/") + 1) : id });
    }
    if (r.body.length < step) return out;
  }
  return null;
}

export const osv: Source = {
  id: "osv",
  name: "OSV (Open Source Vulnerabilities)",
  group: "vulns",
  homepage: "https://osv.dev/",
  license: "CC-BY-4.0 (most databases; see each record's source)",
  licenseUrl: "https://google.github.io/osv.dev/data/#data-sources",
  attribution: "Vulnerability data from OSV.dev, aggregated from GitHub Security Advisories, PyPA, Go, RustSec, OpenSSF Malicious Packages and other databases under their own licences (mostly CC BY 4.0).",
  redistribute: "full",
  cadenceMinutes: HOUR,
  incremental: true,
  async sync(ctx: SyncContext) {
    const ecosystems = (process.env.TARIFF_OSV_ECOSYSTEMS?.split(",").map((s) => s.trim()).filter(Boolean)) ?? OSV_ECOSYSTEMS;
    const cursor = { ...(ctx.cursor as Record<string, string>) };
    let changed = 0;
    for (const eco of ecosystems) {
      const since = ctx.full ? undefined : cursor[eco];
      const recent = since ? await modifiedSince(eco, since) : null;
      if (recent === null) {
        ctx.log(`${eco}: full load`);
        const file = path.join(ctx.cacheDir, `${eco.replace(/\W+/g, "_")}.zip`);
        mkdirSync(ctx.cacheDir, { recursive: true });
        await fetchToFile(`${BUCKET}/${bucketPath(eco)}/all.zip`, file, { maxBytes: 4 * 1024 * 1024 * 1024, timeoutMs: 60 * 60_000 });
        let newest = "";
        const recs = function* () {
          for (const e of readZip(file, { filter: (n) => n.endsWith(".json"), maxEntryBytes: 16 * 1024 * 1024, maxTotalBytes: 64 * 1024 * 1024 * 1024 })) {
            try {
              const v = parseOsvRecord(JSON.parse(e.data.toString("utf8")));
              if (v) {
                if ((v.modified ?? "") > newest) newest = v.modified!;
                yield v;
              }
            } catch {
              /* skip malformed */
            }
          }
        };
        const n = upsertBatched(ctx.store, recs());
        if (existsSync(file)) rmSync(file, { force: true });
        if (newest) cursor[eco] = newest;
        changed += n;
        ctx.log(`${eco}: ${n} records`);
        continue;
      }
      if (!recent.length) continue;
      const ids = [...new Set(recent.map((r) => r.id))];
      const records = await mapLimit(ids, 8, async (id) => {
        try {
          return parseOsvRecord(JSON.parse((await fetchBytes(`${BUCKET}/${bucketPath(eco)}/${encodeURIComponent(id)}.json`, { maxBytes: 16 * 1024 * 1024 })).body.toString("utf8")));
        } catch {
          return null;
        }
      });
      const n = upsertBatched(ctx.store, records.filter((r): r is VulnRecord => !!r));
      cursor[eco] = recent[0]!.ts;
      changed += n;
      ctx.log(`${eco}: ${n} updated`);
    }
    const total = Number((ctx.store.q("SELECT count(*) n FROM vulns WHERE source = 'osv'").get() as { n: number }).n);
    return { items: total, cursor, unchanged: changed === 0 };
  },
};

// ---------------------------------------------------------------------------
// NVD enrichment (CVSS and CWE for CVEs whose CNA left them out)
// ---------------------------------------------------------------------------

interface NvdPage {
  totalResults: number;
  resultsPerPage: number;
  vulnerabilities: Array<{
    cve: {
      id: string;
      lastModified?: string;
      metrics?: Record<string, Array<{ type?: string; cvssData?: { baseScore: number; vectorString: string; baseSeverity?: string } }>>;
      weaknesses?: Array<{ description?: Array<{ value: string }> }>;
    };
  }>;
}

export function nvdEnrichment(v: NvdPage["vulnerabilities"][number]["cve"]): { id: string; score?: number; vector?: string; severity?: string; cwes: string[] } {
  let best: { baseScore: number; vectorString: string; baseSeverity?: string } | undefined;
  for (const key of ["cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"]) {
    const ms = v.metrics?.[key] ?? [];
    const m = ms.find((x) => x.type === "Primary") ?? ms[0];
    if (m?.cvssData) {
      best = m.cvssData;
      break;
    }
  }
  const cwes = (v.weaknesses ?? []).flatMap((w) => (w.description ?? []).map((d) => d.value)).filter((c) => /^CWE-\d+$/.test(c));
  return { id: v.id, score: best?.baseScore, vector: best?.vectorString, severity: best?.baseSeverity ?? (best ? scoreSeverity(best.baseScore) : undefined), cwes };
}

export const nvd: Source = {
  id: "nvd",
  name: "NVD API 2.0 (enrichment)",
  group: "vulns",
  homepage: "https://nvd.nist.gov/",
  license: "NVD terms of use",
  licenseUrl: "https://nvd.nist.gov/developers/terms-of-use",
  attribution: "This product uses data from the NVD API but is not endorsed or certified by the NVD.",
  redistribute: "full",
  cadenceMinutes: 2 * HOUR,
  incremental: true,
  async sync(ctx) {
    const key = process.env.NVD_API_KEY;
    const end = new Date();
    // First run: the last 7 days (NVD allows at most 120 days per query); CVE records carry most scores already.
    const start = new Date(Math.max(Date.parse((ctx.cursor.since as string | undefined) ?? "") || 0, end.getTime() - (ctx.cursor.since ? 119 : 7) * 86_400_000));
    let index = 0;
    let updated = 0;
    for (let page = 0; page < 200; page++) {
      const url = `https://services.nvd.nist.gov/rest/json/cves/2.0?lastModStartDate=${start.toISOString()}&lastModEndDate=${end.toISOString()}&startIndex=${index}&resultsPerPage=2000`;
      const data = await fetchJson<NvdPage>(url, { headers: key ? { apiKey: key } : {}, maxBytes: 256 * 1024 * 1024, timeoutMs: 5 * 60_000 });
      ctx.store.tx(() => {
        for (const item of data.vulnerabilities) {
          const e = nvdEnrichment(item.cve);
          const r = ctx.store
            .q("UPDATE vulns SET cvss_score = coalesce(cvss_score, ?), cvss_vector = coalesce(cvss_vector, ?), severity = coalesce(severity, ?) WHERE id = ?")
            .run(e.score ?? null, e.vector ?? null, e.severity ?? null, e.id);
          if (Number(r.changes) > 0) updated++;
          ctx.store.insertLinks("nvd", e.cwes.map((c) => ({ src: e.id, dst: `cwe:${Number(c.slice(4))}`, rel: "weakness" })));
        }
      });
      index += data.resultsPerPage;
      if (index >= data.totalResults || data.resultsPerPage === 0) break;
      await sleep(key ? 700 : 6500); // NVD: 50 requests / 30 s with a key, 5 without
    }
    return { items: updated, cursor: { since: end.toISOString() }, unchanged: updated === 0 };
  },
};

export const VULN_SOURCES: Source[] = [cvelist, kev, epss, osv, nvd];
