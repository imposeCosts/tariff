import { XMLParser } from "fast-xml-parser";
import { existsSync } from "node:fs";
import path from "node:path";
import type { Doc, Link } from "../db/store.js";
import { fetchBytes, fetchJson, fetchToFile } from "../fetch/download.js";
import { readZip } from "../fetch/zip.js";
import { clip, cleanMarkdown, plain } from "../util/text.js";
import { type Source, snapshotSource } from "./types.js";

const WEEK = 7 * 24 * 60;

const xml = new XMLParser({
  ignoreAttributes: false,
  attributeNamePrefix: "@_",
  removeNSPrefix: true,
  isArray: (name) => ["Weakness", "Attack_Pattern", "Related_Weakness", "Related_Attack_Pattern", "Mitigation", "Taxonomy_Mapping", "Alternate_Term", "p", "li"].includes(name),
  processEntities: true,
  htmlEntities: false,
});

/** All text inside an XML node (mixed XHTML content included), as plain text. */
export function textOf(node: unknown): string {
  if (node == null) return "";
  if (typeof node === "string" || typeof node === "number") return String(node);
  if (Array.isArray(node)) return node.map(textOf).filter(Boolean).join("\n");
  if (typeof node === "object") {
    return Object.entries(node as Record<string, unknown>)
      .filter(([k]) => !k.startsWith("@_"))
      .map(([, v]) => textOf(v))
      .filter(Boolean)
      .join("\n");
  }
  return "";
}

const arr = <T>(v: T | T[] | undefined): T[] => (v === undefined ? [] : Array.isArray(v) ? v : [v]);

// ---------------------------------------------------------------------------
// CWE
// ---------------------------------------------------------------------------

export function parseCwe(xmlText: string): { docs: Doc[]; links: Link[]; version?: string } {
  const root = xml.parse(xmlText).Weakness_Catalog;
  const docs: Doc[] = [];
  const links: Link[] = [];
  for (const w of arr(root?.Weaknesses?.Weakness) as Array<Record<string, any>>) {
    const n = Number(w["@_ID"]);
    if (!n) continue;
    const id = `cwe:${n}`;
    const status = String(w["@_Status"] ?? "");
    const desc = plain(textOf(w.Description));
    const ext = textOf(w.Extended_Description);
    const mitigations = arr(w.Potential_Mitigations?.Mitigation)
      .map((m: any) => `- ${[m.Phase ? `(${arr(m.Phase).join(", ")})` : "", plain(textOf(m.Description))].filter(Boolean).join(" ")}`)
      .slice(0, 20);
    const alt = arr(w.Alternate_Terms?.Alternate_Term)
      .map((t: any) => plain(textOf(t.Term)))
      .filter((t: string) => t && t.length < 60);
    docs.push({
      id,
      kind: "weakness",
      title: `CWE-${n}: ${w["@_Name"]}`,
      summary: clip(desc, 600),
      body: cleanMarkdown([desc, alt.length ? `Also known as: ${alt.join(", ")}` : "", ext, mitigations.length ? `## Potential mitigations\n\n${mitigations.join("\n")}` : ""].filter(Boolean).join("\n\n")),
      url: `https://cwe.mitre.org/data/definitions/${n}.html`,
      tags: ["cwe", String(w["@_Abstraction"] ?? "").toLowerCase(), status.toLowerCase(), ...alt.map((t: string) => t.toLowerCase())].filter(Boolean),
    });
    for (const r of arr(w.Related_Weaknesses?.Related_Weakness) as any[]) {
      if (r["@_Nature"] === "ChildOf" && r["@_CWE_ID"]) links.push({ src: id, dst: `cwe:${Number(r["@_CWE_ID"])}`, rel: "child-of" });
    }
    for (const r of arr(w.Related_Attack_Patterns?.Related_Attack_Pattern) as any[]) {
      if (r["@_CAPEC_ID"]) links.push({ src: `capec:${Number(r["@_CAPEC_ID"])}`, dst: id, rel: "exploits" });
    }
  }
  return { docs, links, version: root?.["@_Version"] ? `CWE ${root["@_Version"]}` : undefined };
}

const MITRE_CWE = {
  license: "CWE Terms of Use",
  licenseUrl: "https://cwe.mitre.org/about/termsofuse.html",
  attribution: "CWE™ content © The MITRE Corporation, used under the CWE Terms of Use. CWE is a trademark of The MITRE Corporation.",
};

export const cwe: Source = snapshotSource(
  { id: "mitre-cwe", name: "MITRE CWE", group: "mitre", homepage: "https://cwe.mitre.org/", ...MITRE_CWE, redistribute: "full", cadenceMinutes: WEEK },
  async (ctx) => {
    const file = path.join(ctx.cacheDir, "cwec_latest.xml.zip");
    const etag = ctx.full || !existsSync(file) ? undefined : (ctx.cursor.etag as string | undefined);
    const r = await fetchToFile("https://cwe.mitre.org/data/xml/cwec_latest.xml.zip", file, { etag, maxBytes: 64 * 1024 * 1024 });
    if (r.notModified) return "unchanged";
    const entry = [...readZip(file, { filter: (n) => n.endsWith(".xml"), maxEntryBytes: 256 * 1024 * 1024 })][0];
    if (!entry) throw new Error("no XML in the CWE archive");
    return { ...parseCwe(entry.data.toString("utf8")), cursor: { etag: r.etag } };
  },
);

// ---------------------------------------------------------------------------
// CAPEC
// ---------------------------------------------------------------------------

export function parseCapec(xmlText: string): { docs: Doc[]; links: Link[]; version?: string } {
  const root = xml.parse(xmlText).Attack_Pattern_Catalog;
  const docs: Doc[] = [];
  const links: Link[] = [];
  for (const a of arr(root?.Attack_Patterns?.Attack_Pattern) as Array<Record<string, any>>) {
    const n = Number(a["@_ID"]);
    const status = String(a["@_Status"] ?? "");
    if (!n || status === "Deprecated") continue;
    const id = `capec:${n}`;
    const desc = plain(textOf(a.Description));
    const mitigations = arr(a.Mitigations?.Mitigation).map((m) => `- ${plain(textOf(m))}`).slice(0, 15);
    docs.push({
      id,
      kind: "attack-pattern",
      title: `CAPEC-${n}: ${a["@_Name"]}`,
      summary: clip(desc, 600),
      body: cleanMarkdown([desc, textOf(a.Extended_Description), mitigations.length ? `## Mitigations\n\n${mitigations.join("\n")}` : ""].filter(Boolean).join("\n\n")),
      url: `https://capec.mitre.org/data/definitions/${n}.html`,
      tags: ["capec", String(a["@_Abstraction"] ?? "").toLowerCase()].filter(Boolean),
    });
    for (const r of arr(a.Related_Weaknesses?.Related_Weakness) as any[]) if (r["@_CWE_ID"]) links.push({ src: id, dst: `cwe:${Number(r["@_CWE_ID"])}`, rel: "exploits" });
    for (const t of arr(a.Taxonomy_Mappings?.Taxonomy_Mapping) as any[]) {
      if (t["@_Taxonomy_Name"] !== "ATTACK" || t.Entry_ID == null) continue;
      const tid = String(t.Entry_ID).trim();
      if (/^\d{4}(\.\d{3})?$/.test(tid)) links.push({ src: id, dst: `attack:T${tid}`, rel: "related-technique" });
    }
  }
  return { docs, links, version: root?.["@_Version"] ? `CAPEC ${root["@_Version"]}` : undefined };
}

export const capec: Source = snapshotSource(
  {
    id: "mitre-capec",
    name: "MITRE CAPEC",
    group: "mitre",
    homepage: "https://capec.mitre.org/",
    license: "CAPEC Terms of Use",
    licenseUrl: "https://capec.mitre.org/about/termsofuse.html",
    attribution: "CAPEC™ content © The MITRE Corporation, used under the CAPEC Terms of Use. CAPEC is a trademark of The MITRE Corporation.",
    redistribute: "full",
    cadenceMinutes: WEEK,
  },
  async (ctx) => {
    const r = await fetchBytes("https://capec.mitre.org/data/xml/capec_latest.xml", { etag: ctx.full ? undefined : (ctx.cursor.etag as string | undefined), maxBytes: 64 * 1024 * 1024 });
    if (r.notModified) return "unchanged";
    return { ...parseCapec(r.body.toString("utf8")), cursor: { etag: r.etag } };
  },
);

// ---------------------------------------------------------------------------
// ATT&CK (Enterprise, STIX 2.1)
// ---------------------------------------------------------------------------

interface StixObject {
  type: string;
  id?: string;
  name?: string;
  description?: string;
  revoked?: boolean;
  x_mitre_deprecated?: boolean;
  x_mitre_platforms?: string[];
  x_mitre_version?: string;
  kill_chain_phases?: Array<{ phase_name: string }>;
  external_references?: Array<{ source_name: string; external_id?: string; url?: string }>;
  relationship_type?: string;
  source_ref?: string;
  target_ref?: string;
}

export interface AttackParseOpts {
  /** Id prefix for the docs: "attack" (Enterprise), "attack-mobile", "attack-ics". */
  prefix?: string;
  /** external_references source_name that carries the technique id. */
  refSource?: string;
  /** Version label for the collection object. */
  version?: (v: string) => string;
  /** Fallback url for a technique without one. */
  url?: (id: string) => string;
  /** First tag, e.g. ["attack", "mobile"]. */
  tags?: string[];
}

export function parseAttack(bundle: { objects?: StixObject[] }, o: AttackParseOpts = {}): { docs: Doc[]; links: Link[]; version?: string } {
  const prefix = o.prefix ?? "attack";
  const refSource = o.refSource ?? "mitre-attack";
  const baseTags = o.tags ?? ["attack"];
  const docs: Doc[] = [];
  const links: Link[] = [];
  let version: string | undefined;
  for (const obj of bundle.objects ?? []) {
    if (obj.type === "x-mitre-collection" && obj.x_mitre_version) version = o.version ? o.version(obj.x_mitre_version) : `ATT&CK Enterprise v${obj.x_mitre_version}`;
    if (obj.type !== "attack-pattern" || obj.revoked || obj.x_mitre_deprecated) continue;
    const ref = obj.external_references?.find((r) => r.source_name === refSource && r.external_id);
    if (!ref?.external_id) continue;
    const id = `${prefix}:${ref.external_id}`;
    const desc = cleanMarkdown((obj.description ?? "").replace(/\s*\(Citation:[^)]*\)/g, ""));
    docs.push({
      id,
      kind: "technique",
      title: `${ref.external_id} ${obj.name ?? ""}`.trim(),
      summary: clip(plain(desc.split("\n\n")[0] ?? ""), 600),
      body: desc,
      url: ref.url ?? o.url?.(ref.external_id) ?? `https://attack.mitre.org/techniques/${ref.external_id.replace(".", "/")}/`,
      tags: [...baseTags, ...(obj.kill_chain_phases ?? []).map((k) => k.phase_name), ...(obj.x_mitre_platforms ?? []).map((p) => p.toLowerCase().replace(/\s+/g, "-"))],
    });
    if (ref.external_id.includes(".")) links.push({ src: id, dst: `${prefix}:${ref.external_id.split(".")[0]}`, rel: "child-of" });
    for (const r of obj.external_references ?? []) {
      const m = r.source_name === "capec" ? /^CAPEC-(\d+)$/.exec(r.external_id ?? "") : null;
      if (m) links.push({ src: `capec:${Number(m[1])}`, dst: id, rel: "related-technique" });
    }
  }
  return { docs, links, version };
}

const ATTACK_LICENSE = {
  license: "ATT&CK Terms of Use",
  licenseUrl: "https://attack.mitre.org/resources/legal-and-branding/terms-of-use/",
  attribution: "© The MITRE Corporation. This work is reproduced and distributed with the permission of The MITRE Corporation. ATT&CK® is a registered trademark of The MITRE Corporation.",
};

/**
 * The Mobile and ICS matrices live in the same repo and use the same STIX shape. MITRE numbers
 * techniques in one shared namespace (mobile T1603 and ics T0800 do not exist in Enterprise), so
 * the technique pages all live at attack.mitre.org/techniques/{id}/ and the bundle's own urls work.
 */
const attackMatrix = (id: string, name: string, matrix: "mobile" | "ics", tag: string): Source =>
  snapshotSource(
    { id, name, group: "mitre", homepage: `https://attack.mitre.org/matrices/${matrix}/`, ...ATTACK_LICENSE, redistribute: "full", cadenceMinutes: WEEK },
    async (ctx) => {
      const r = await fetchBytes(`https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/${matrix}-attack/${matrix}-attack.json`, {
        etag: ctx.full ? undefined : (ctx.cursor.etag as string | undefined),
        maxBytes: 256 * 1024 * 1024,
        timeoutMs: 10 * 60_000,
      });
      if (r.notModified) return "unchanged";
      const parsed = parseAttack(JSON.parse(r.body.toString("utf8")), {
        prefix: `attack-${matrix}`,
        version: (v) => `ATT&CK ${tag} v${v}`,
        tags: ["attack", matrix],
      });
      return { ...parsed, cursor: { etag: r.etag } };
    },
  );

export const attackMobile = attackMatrix("mitre-attack-mobile", "MITRE ATT&CK Mobile", "mobile", "Mobile");
export const attackIcs = attackMatrix("mitre-attack-ics", "MITRE ATT&CK ICS", "ics", "ICS");

export const attack: Source = snapshotSource(
  { id: "mitre-attack", name: "MITRE ATT&CK Enterprise", group: "mitre", homepage: "https://attack.mitre.org/", ...ATTACK_LICENSE, redistribute: "full", cadenceMinutes: WEEK },
  async (ctx) => {
    const r = await fetchBytes("https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/enterprise-attack/enterprise-attack.json", {
      etag: ctx.full ? undefined : (ctx.cursor.etag as string | undefined),
      maxBytes: 256 * 1024 * 1024,
      timeoutMs: 10 * 60_000,
    });
    if (r.notModified) return "unchanged";
    return { ...parseAttack(JSON.parse(r.body.toString("utf8"))), cursor: { etag: r.etag } };
  },
);

// ---------------------------------------------------------------------------
// ATLAS (AI systems), STIX 2.1: techniques AML.T…, mitigations AML.M…
// ---------------------------------------------------------------------------

/** Techniques and mitigations as docs; subtechnique-of and mitigates relationships as links. */
export function parseAtlas(bundle: { objects?: StixObject[] }): { docs: Doc[]; links: Link[] } {
  const idOf = new Map<string, string>();
  const docs: Doc[] = [];
  const links: Link[] = [];
  for (const o of bundle.objects ?? []) {
    if ((o.type !== "attack-pattern" && o.type !== "course-of-action") || o.revoked || o.x_mitre_deprecated) continue;
    const ref = o.external_references?.find((r) => r.source_name === "mitre-atlas" && r.external_id);
    if (!ref?.external_id || !o.id) continue;
    const mitigation = o.type === "course-of-action";
    const id = `atlas:${ref.external_id}`;
    idOf.set(o.id, id);
    const desc = cleanMarkdown(o.description ?? "");
    docs.push({
      id,
      kind: mitigation ? "control" : "technique",
      title: `${ref.external_id} ${o.name ?? ""}`.trim(),
      summary: clip(plain(desc.split("\n\n")[0] ?? ""), 600),
      body: desc,
      url: ref.url ?? `https://atlas.mitre.org/${mitigation ? "mitigations" : "techniques"}/${ref.external_id}`,
      tags: ["atlas", "ai", ...(mitigation ? ["mitigation"] : [])],
    });
  }
  for (const r of bundle.objects ?? []) {
    if (r.type !== "relationship" || !r.source_ref || !r.target_ref) continue;
    const src = idOf.get(r.source_ref);
    const dst = idOf.get(r.target_ref);
    if (!src || !dst) continue;
    if (r.relationship_type === "subtechnique-of") links.push({ src, dst, rel: "child-of" });
    else if (r.relationship_type === "mitigates") {
      // Direction-agnostic: the link always reads mitigation -> technique.
      if (src.includes(":AML.M")) links.push({ src, dst, rel: "mitigates" });
      else if (dst.includes(":AML.M")) links.push({ src: dst, dst: src, rel: "mitigates" });
    }
  }
  return { docs, links };
}

export const atlas: Source = snapshotSource(
  {
    id: "mitre-atlas",
    name: "MITRE ATLAS",
    group: "mitre",
    homepage: "https://atlas.mitre.org/",
    license: "ATLAS Terms of Use",
    licenseUrl: "https://atlas.mitre.org/",
    attribution: "© The MITRE Corporation. ATLAS™ content is reproduced and distributed with the permission of The MITRE Corporation. ATLAS is a trademark of The MITRE Corporation.",
    redistribute: "full",
    cadenceMinutes: WEEK,
  },
  async (ctx) => {
    const r = await fetchBytes("https://raw.githubusercontent.com/mitre-atlas/atlas-navigator-data/main/dist/stix-atlas.json", {
      etag: ctx.full ? undefined : (ctx.cursor.etag as string | undefined),
      maxBytes: 64 * 1024 * 1024,
      timeoutMs: 5 * 60_000,
    });
    if (r.notModified) return "unchanged";
    let version: string | undefined;
    try {
      const rel = await fetchJson<{ tag_name?: string }>("https://api.github.com/repos/mitre-atlas/atlas-data/releases/latest", { maxBytes: 1024 * 1024 });
      if (rel.tag_name) version = `ATLAS ${rel.tag_name}`;
    } catch {
      // The release label is cosmetic; the bundle itself is what matters.
    }
    return { ...parseAtlas(JSON.parse(r.body.toString("utf8"))), version, cursor: { etag: r.etag } };
  },
);

export const MITRE_SOURCES: Source[] = [cwe, capec, attack, attackMobile, attackIcs, atlas];
