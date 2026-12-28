import type { Doc } from "../db/store.js";
import { fetchJson, fetchText } from "../fetch/download.js";
import { pinFor, rawUrl } from "../fetch/github.js";
import { mapLimit } from "../util/limit.js";
import { cleanMarkdown, firstHeading, firstParagraph, slug } from "../util/text.js";
import { type Source, snapshotSource } from "./types.js";

const MONTH = 30 * 24 * 60;
const titleCase = (s: string) => s.replace(/-/g, " ").replace(/\b\w/g, (c) => c.toUpperCase());

// ---------------------------------------------------------------------------
// SANS: an index only. The templates' redistribution terms are not clear, so Tariff stores
// the name and the link, never the text.
// ---------------------------------------------------------------------------

export function sansSlugs(html: string): string[] {
  return [...new Set([...html.matchAll(/href="(?:https:\/\/www\.sans\.org)?\/information-security-policy\/([a-z0-9-]{3,100})\/?"/g)].map((m) => m[1]!))];
}

export const sansIndex: Source = snapshotSource(
  {
    id: "sans-policies",
    name: "SANS Security Policy Templates (index)",
    group: "policy",
    homepage: "https://www.sans.org/information-security-policy/",
    license: "SANS terms (text not redistributed)",
    licenseUrl: "https://www.sans.org/information-security-policy/",
    attribution: "Template names and links from the SANS Institute policy template library. Read and download the templates at sans.org.",
    redistribute: "link",
    cadenceMinutes: MONTH,
  },
  async () => {
    const slugs = new Set<string>();
    for (let page = 1; page <= 20; page++) {
      let html: string;
      try {
        html = await fetchText(`https://www.sans.org/information-security-policy${page > 1 ? `?page=${page}` : ""}`, {
          maxBytes: 8 * 1024 * 1024,
          headers: { accept: "text/html" },
        });
      } catch (e) {
        if (page > 1 && /HTTP 404/.test((e as Error).message)) break; // past the last page
        throw e;
      }
      const before = slugs.size;
      for (const s of sansSlugs(html)) slugs.add(s);
      if (slugs.size === before) break;
    }
    const docs: Doc[] = [...slugs].map((s) => ({
      id: `sans-policy:${s}`,
      kind: "policy-template",
      title: `SANS ${titleCase(s)}`,
      summary: "",
      url: `https://www.sans.org/information-security-policy/${s}`,
      tags: ["policy", "sans", ...s.split("-").filter((w) => w.length > 2 && w !== "policy")],
    }));
    return { docs, links: [] };
  },
);

// ---------------------------------------------------------------------------
// CIS Critical Security Controls v8.1: ids, titles and links only (CC BY-NC-ND 4.0).
// ---------------------------------------------------------------------------

export const CIS_CONTROLS: Array<[number, string]> = [
  [1, "Inventory and Control of Enterprise Assets"],
  [2, "Inventory and Control of Software Assets"],
  [3, "Data Protection"],
  [4, "Secure Configuration of Enterprise Assets and Software"],
  [5, "Account Management"],
  [6, "Access Control Management"],
  [7, "Continuous Vulnerability Management"],
  [8, "Audit Log Management"],
  [9, "Email and Web Browser Protections"],
  [10, "Malware Defenses"],
  [11, "Data Recovery"],
  [12, "Network Infrastructure Management"],
  [13, "Network Monitoring and Defense"],
  [14, "Security Awareness and Skills Training"],
  [15, "Service Provider Management"],
  [16, "Application Software Security"],
  [17, "Incident Response Management"],
  [18, "Penetration Testing"],
];

export const cisControls: Source = snapshotSource(
  {
    id: "cis-controls",
    name: "CIS Critical Security Controls v8.1 (references)",
    group: "policy",
    homepage: "https://www.cisecurity.org/controls",
    license: "CC-BY-NC-ND-4.0 (text not redistributed)",
    licenseUrl: "https://www.cisecurity.org/controls/v8-1",
    attribution: "CIS Controls® names from the Center for Internet Security. Read the controls at cisecurity.org.",
    redistribute: "link",
    cadenceMinutes: MONTH,
  },
  async () => ({
    docs: CIS_CONTROLS.map(([n, t]) => ({
      id: `cis:${n}`,
      kind: "control" as const,
      title: `CIS Control ${n}: ${t}`,
      summary: "",
      url: `https://www.cisecurity.org/controls/${slug(t)}`,
      tags: ["cis", "control"],
    })),
    links: [],
    version: "v8.1",
  }),
);

// ---------------------------------------------------------------------------
// JupiterOne security policy templates (CC BY-SA 4.0): full text.
// ---------------------------------------------------------------------------

/** Template placeholders become visible fill-ins: {{companyName}} -> [companyName]. */
export function fillIns(md: string): string {
  return md.replace(/\{\{\s*[#/^]?\s*([A-Za-z][\w.]*)[^{}]{0,80}\}\}/g, "[$1]");
}

export function parseJupiterOneTemplate(p: string, md: string, sha: string): Doc {
  const body = cleanMarkdown(fillIns(md));
  const base = p.split("/").pop()!.replace(/\.md\.tmpl$|\.md$/, "");
  const kind = p.includes("/standards/") ? "standard" : "policy";
  return {
    id: `jupiterone-policy:${kind}/${slug(base)}`,
    kind: "policy-template",
    title: `${firstHeading(body) || titleCase(base)} (${kind} template)`,
    summary: firstParagraph(body),
    body,
    url: `https://github.com/JupiterOne/security-policy-templates/blob/${sha}/${p}`,
    tags: ["policy", "template", kind, ...base.split("-").filter((w) => w.length > 2)],
  };
}

export const jupiterOne: Source = snapshotSource(
  {
    id: "jupiterone-policies",
    name: "JupiterOne Security Policy Templates",
    group: "policy",
    homepage: "https://github.com/JupiterOne/security-policy-templates",
    license: "CC-BY-SA-4.0",
    licenseUrl: "https://creativecommons.org/licenses/by-sa/4.0/",
    attribution: "Security policy templates by JupiterOne, licensed CC BY-SA 4.0. Placeholders shown as [name]; derived works must keep the same licence.",
    redistribute: "full",
    cadenceMinutes: MONTH,
  },
  async (ctx) => {
    const repo = "JupiterOne/security-policy-templates";
    const { pin, changed } = await pinFor(repo, "main", ctx);
    if (!changed) return "unchanged";
    const tree = await fetchJson<{ tree: Array<{ path: string; type: string }> }>(`https://api.github.com/repos/${repo}/git/trees/${pin.sha}?recursive=1`, { maxBytes: 8 * 1024 * 1024 });
    const paths = tree.tree.filter((x) => x.type === "blob" && /^templates\/(policies|standards)\/[^/]+\.md(\.tmpl)?$/.test(x.path)).map((x) => x.path);
    const docs = await mapLimit(paths, 8, async (p) => parseJupiterOneTemplate(p, await fetchText(rawUrl(repo, pin.sha, p), { maxBytes: 2 * 1024 * 1024 }), pin.sha));
    return { docs, links: [], version: `@${pin.sha.slice(0, 12)}`, cursor: { pin } };
  },
);

export const POLICY_SOURCES: Source[] = [sansIndex, cisControls, jupiterOne];
