import type { Doc, Link } from "../db/store.js";
import { fetchJson, fetchText } from "../fetch/download.js";
import { resolvePin, rawUrl } from "../fetch/github.js";
import { mapLimit } from "../util/limit.js";
import { clip, cleanMarkdown, plain } from "../util/text.js";
import { type Source, mergeReplace, snapshotSource } from "./types.js";

const SIX_HOURS = 6 * 60;

// ---------------------------------------------------------------------------
// CISA cybersecurity advisories, as CSAF 2.0 JSON in the cisagov/CSAF repo.
// The repo only moves when CISA publishes, and the tree tells us which files
// changed, so a sync fetches the new or revised advisories and keeps the rest.
// ---------------------------------------------------------------------------

interface CsafNote {
  category?: string;
  text?: string;
}
interface CsafVuln {
  cve?: string;
  cwe?: { id?: string };
  notes?: CsafNote[];
  remediations?: Array<{ category?: string; description?: string }>;
}
interface Csaf {
  document?: {
    title?: string;
    notes?: CsafNote[];
    tracking?: { id?: string; status?: string; version?: string; initial_release_date?: string; current_release_date?: string };
    references?: Array<{ url?: string }>;
  };
  vulnerabilities?: CsafVuln[];
  product_tree?: unknown;
}

/** Product names from a CSAF product tree, any depth. */
export function csafProducts(tree: unknown, cap = 40): string[] {
  const out: string[] = [];
  const walk = (node: unknown, depth: number) => {
    if (!node || typeof node !== "object" || depth > 12 || out.length >= cap) return;
    const n = node as Record<string, unknown>;
    if (Array.isArray(n.branches)) for (const b of n.branches) walk(b, depth + 1);
    const product = n.product as Record<string, unknown> | undefined;
    if (n.category === "product_name" && typeof n.name === "string" && !out.includes(n.name)) out.push(n.name);
    else if (product?.name && typeof product.name === "string" && !out.includes(product.name)) out.push(product.name);
  };
  walk(tree, 0);
  return out;
}

export function parseCsaf(json: Csaf, path: string): { doc: Doc; links: Link[] } {
  const d = json.document ?? {};
  const t = d.tracking ?? {};
  const id = t.id ?? path.split("/").pop()!.replace(/\.json$/i, "").toUpperCase();
  const cat = /csaf_files\/(IT|OT|VA)\//i.exec(path)?.[1]?.toLowerCase() ?? "";
  const vulns = json.vulnerabilities ?? [];
  const summaryText =
    vulns.map((v) => v.notes?.find((n) => n.category === "summary")?.text).find(Boolean) ??
    d.notes?.find((n) => n.category === "general")?.text ??
    "";
  const cves = [...new Set(vulns.map((v) => v.cve).filter((c): c is string => !!c))];
  const cwes = [...new Set(vulns.map((v) => v.cwe?.id).filter((c): c is string => !!c))];
  const products = csafProducts(json.product_tree);
  const webUrl = d.references?.find((r) => r.url?.includes("cisa.gov"))?.url;
  const body = cleanMarkdown(
    [
      `Published ${t.initial_release_date?.slice(0, 10) ?? "?"}, updated ${t.current_release_date?.slice(0, 10) ?? "?"} (${t.status ?? "unknown"}${t.version ? `, v${t.version}` : ""}).`,
      products.length ? `## Affected products\n\n${products.map((p) => `- ${p}`).join("\n")}` : "",
      vulns.length
        ? `## Vulnerabilities\n\n${vulns
            .map((v) => `- ${[v.cve, v.cwe?.id].filter(Boolean).join(" ")}: ${clip(plain(v.notes?.find((n) => n.category === "summary")?.text ?? ""), 400)}`)
            .join("\n")}`
        : "",
      vulns.some((v) => v.remediations?.length)
        ? `## Remediation\n\n${vulns
            .flatMap((v) => (v.remediations ?? []).map((r) => `- ${clip(plain(r.description ?? ""), 300)}`))
            .join("\n")}`
        : "",
      d.references?.length ? `## References\n\n${d.references.filter((r) => r.url).map((r) => `- ${r.url}`).join("\n")}` : "",
    ]
      .filter(Boolean)
      .join("\n\n"),
  );
  const doc: Doc = {
    id: `cisa:${id}`,
    kind: "advisory",
    title: `${id} ${d.title ?? ""}`.trim(),
    summary: clip(plain(summaryText), 600),
    body,
    url: webUrl ?? `https://github.com/cisagov/CSAF/blob/develop/${path}`,
    tags: ["cisa", "advisory", ...(cat ? [cat] : []), ...(id.match(/-(\d{2})-\d{3}-\d{2}$/)?.[1] ? [`20${id.match(/-(\d{2})-\d{3}-\d{2}$/)![1]}`] : [])],
  };
  const links: Link[] = [
    ...cves.map((c) => ({ src: doc.id, dst: c, rel: "covers" as const })),
    ...cwes.map((c) => ({ src: doc.id, dst: `cwe:${Number(c.replace(/^CWE-/i, ""))}`, rel: "maps-to" as const })),
  ];
  return { doc, links };
}

const ADVISORY_FILE = /^csaf_files\/(IT|OT|VA)\/white\/(?:[^/]+\/)?(?:icsa|icsma|va)-\d{2}-\d{3}-\d{2}[a-z]?\.json$/i;

export const cisaAdvisories: Source = {
  id: "cisa-advisories",
  name: "CISA Cybersecurity Advisories (CSAF)",
  group: "advisories",
  homepage: "https://www.cisa.gov/news-events/cybersecurity-advisories",
  license: "US-Government-Work",
  licenseUrl: "https://www.cisa.gov/about/website-policies",
  attribution: "CISA cybersecurity advisories (ICSA, ICSMA, VA), U.S. Government work, from CISA's CSAF feed on GitHub.",
  redistribute: "full",
  cadenceMinutes: SIX_HOURS,
  async sync(ctx) {
    const repo = "cisagov/CSAF";
    // Advisories are time-critical: no cooldown, the publisher is the authority.
    const pin = await resolvePin(repo, "develop", 0);
    const tree = await fetchJson<{ tree: Array<{ path: string; type: string; sha: string }> }>(`https://api.github.com/repos/${repo}/git/trees/${pin.sha}?recursive=1`, {
      maxBytes: 32 * 1024 * 1024,
      timeoutMs: 120_000,
    });
    // path -> [blob sha, doc id]; the doc id lets a later run drop or replace it exactly.
    const saved = (ctx.cursor.manifest ?? {}) as Record<string, [string, string]>;
    const manifest: Record<string, [string, string]> = {};
    for (const x of tree.tree) {
      if (x.type === "blob" && ADVISORY_FILE.test(x.path)) manifest[x.path] = saved[x.path]?.[0] === x.sha ? saved[x.path]! : [x.sha, ""];
    }
    if (!Object.keys(manifest).length) throw new Error("the CSAF repo has no advisory files");
    if (!ctx.full && Object.keys(saved).length && JSON.stringify(saved) === JSON.stringify(manifest)) {
      return { items: ctx.store.sourceRow("cisa-advisories")?.items ?? 0, unchanged: true, cursor: ctx.cursor };
    }
    const toFetch = Object.keys(manifest).filter((p) => !manifest[p]![1]);
    ctx.log(`${Object.keys(manifest).length} advisories at ${pin.sha.slice(0, 12)}, fetching ${toFetch.length}`);
    const fresh = await mapLimit(toFetch, 8, async (p) => {
      const parsed = parseCsaf(JSON.parse(await fetchText(rawUrl(repo, pin.sha, p), { maxBytes: 4 * 1024 * 1024 })), p);
      manifest[p] = [manifest[p]![0], parsed.doc.id];
      return parsed;
    });
    const removed = Object.keys(saved).filter((p) => !manifest[p]).map((p) => saved[p]![1]);
    const items = mergeReplace(ctx, "cisa-advisories", "full", fresh, removed, `@${pin.sha.slice(0, 12)}`);
    return { items, version: `@${pin.sha.slice(0, 12)}`, cursor: { manifest, pin } };
  },
};

// ---------------------------------------------------------------------------
// Pointers to CISA guidance without a machine-readable feed.
// ---------------------------------------------------------------------------

const CISA_GUIDES: Array<[id: string, title: string, summary: string, url: string]> = [
  [
    "cross-sector-cpg",
    "CISA Cross-Sector Cybersecurity Performance Goals (CPG)",
    "A baseline of voluntary cybersecurity practices for all sectors of the U.S. critical infrastructure, drawn from what works across organizations.",
    "https://www.cisa.gov/cybersecurity-performance-goals",
  ],
  [
    "zero-trust-maturity-model",
    "CISA Zero Trust Maturity Model (ZTMM)",
    "Five pillars (identity, devices, networks, applications and data, plus visibility and analytics) with maturity levels for adopting zero trust.",
    "https://www.cisa.gov/zero-trust-maturity-model",
  ],
];

export const cisaGuides: Source = snapshotSource(
  {
    id: "cisa-guides",
    name: "CISA guide pointers",
    group: "guides",
    homepage: "https://www.cisa.gov/topics/cybersecurity-best-practices",
    license: "US-Government-Work",
    licenseUrl: "https://www.cisa.gov/about/website-policies",
    attribution: "Pointers to CISA guidance, U.S. Government work.",
    redistribute: "summary",
    cadenceMinutes: 180 * 24 * 60,
  },
  async () => ({
    docs: CISA_GUIDES.map(([id, title, summary, url]) => ({ id: `cisa-guide:${id}`, kind: "guide" as const, title, summary, url, tags: ["cisa", "guide"] })),
    links: [],
  }),
);

export const CISA_SOURCES: Source[] = [cisaAdvisories, cisaGuides];