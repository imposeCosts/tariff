import { XMLParser } from "fast-xml-parser";
import { existsSync } from "node:fs";
import path from "node:path";
import type { Doc, Link } from "../db/store.js";
import { fetchBytes, fetchToFile } from "../fetch/download.js";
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
  name?: string;
  description?: string;
  revoked?: boolean;
  x_mitre_deprecated?: boolean;
  x_mitre_platforms?: string[];
  x_mitre_version?: string;
  kill_chain_phases?: Array<{ phase_name: string }>;
  external_references?: Array<{ source_name: string; external_id?: string; url?: string }>;
}

export function parseAttack(bundle: { objects?: StixObject[] }): { docs: Doc[]; links: Link[]; version?: string } {
  const docs: Doc[] = [];
  const links: Link[] = [];
  let version: string | undefined;
  for (const o of bundle.objects ?? []) {
    if (o.type === "x-mitre-collection" && o.x_mitre_version) version = `ATT&CK Enterprise v${o.x_mitre_version}`;
    if (o.type !== "attack-pattern" || o.revoked || o.x_mitre_deprecated) continue;
    const ref = o.external_references?.find((r) => r.source_name === "mitre-attack" && r.external_id);
    if (!ref?.external_id) continue;
    const id = `attack:${ref.external_id}`;
    const desc = cleanMarkdown((o.description ?? "").replace(/\s*\(Citation:[^)]*\)/g, ""));
    docs.push({
      id,
      kind: "technique",
      title: `${ref.external_id} ${o.name ?? ""}`.trim(),
      summary: clip(plain(desc.split("\n\n")[0] ?? ""), 600),
      body: desc,
      url: ref.url ?? `https://attack.mitre.org/techniques/${ref.external_id.replace(".", "/")}/`,
      tags: ["attack", ...(o.kill_chain_phases ?? []).map((k) => k.phase_name), ...(o.x_mitre_platforms ?? []).map((p) => p.toLowerCase().replace(/\s+/g, "-"))],
    });
    if (ref.external_id.includes(".")) links.push({ src: id, dst: `attack:${ref.external_id.split(".")[0]}`, rel: "child-of" });
    for (const r of o.external_references ?? []) {
      const m = r.source_name === "capec" ? /^CAPEC-(\d+)$/.exec(r.external_id ?? "") : null;
      if (m) links.push({ src: `capec:${Number(m[1])}`, dst: id, rel: "related-technique" });
    }
  }
  return { docs, links, version };
}

export const attack: Source = snapshotSource(
  {
    id: "mitre-attack",
    name: "MITRE ATT&CK Enterprise",
    group: "mitre",
    homepage: "https://attack.mitre.org/",
    license: "ATT&CK Terms of Use",
    licenseUrl: "https://attack.mitre.org/resources/legal-and-branding/terms-of-use/",
    attribution: "© The MITRE Corporation. This work is reproduced and distributed with the permission of The MITRE Corporation. ATT&CK® is a registered trademark of The MITRE Corporation.",
    redistribute: "full",
    cadenceMinutes: WEEK,
  },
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

export const MITRE_SOURCES: Source[] = [cwe, capec, attack];
