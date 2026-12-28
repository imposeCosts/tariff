import type { Doc, Link } from "../db/store.js";
import { fetchBytes } from "../fetch/download.js";
import { pinFor, rawUrl } from "../fetch/github.js";
import { clip, cleanMarkdown, plain } from "../util/text.js";
import { type Source, type SourceMeta, snapshotSource } from "./types.js";

const MONTH = 30 * 24 * 60;
const NIST_LICENSE = {
  license: "US-Government-Work",
  licenseUrl: "https://www.nist.gov/oism/copyrights",
  attribution: "Courtesy of the National Institute of Standards and Technology (NIST). U.S. Government work, not subject to copyright in the United States.",
};

// ---------------------------------------------------------------------------
// SP 800-53 rev5 (OSCAL catalog)
// ---------------------------------------------------------------------------

interface OscalPart {
  name: string;
  id?: string;
  prose?: string;
  parts?: OscalPart[];
  props?: Array<{ name: string; value: string }>;
}
interface OscalControl {
  id: string;
  title: string;
  params?: Array<{ id: string; label?: string; select?: { choice?: string[] } }>;
  props?: Array<{ name: string; value: string }>;
  parts?: OscalPart[];
  links?: Array<{ href: string; rel?: string }>;
  controls?: OscalControl[];
}

/** "ac-2" -> "AC-2", "ac-2.1" -> "AC-2(1)". */
export const controlLabel = (oscalId: string) => {
  const [base, enh] = oscalId.toUpperCase().split(".");
  return enh ? `${base}(${Number(enh)})` : base!;
};

function prose(parts: OscalPart[] | undefined, params: Map<string, string>, depth = 0): string {
  const out: string[] = [];
  for (const p of parts ?? []) {
    const label = p.props?.find((x) => x.name === "label")?.value;
    const text = (p.prose ?? "").replace(/\{\{\s*insert: param, ([\w.-]+)\s*\}\}/g, (_m, id: string) => `[${params.get(id) ?? "organization-defined value"}]`);
    if (text || label) out.push(`${"  ".repeat(depth)}${label ? `${label} ` : ""}${text}`.trimEnd());
    const sub = prose(p.parts, params, depth + 1);
    if (sub) out.push(sub);
  }
  return out.join("\n");
}

export interface OscalOpts {
  prefix: string;
  /** OSCAL control id -> the id part of a Tariff doc id. */
  idOf: (oscalId: string) => string;
  tags: string[];
  url: string;
  /** Title for a control; defaults to "<label> <OSCAL title>". */
  titleOf?: (label: string, c: OscalControl) => string;
  /** Requirements withdrawn upstream carry no prose at all. Leave them out. */
  skipEmpty?: boolean;
}

type OscalCatalog = { catalog?: { metadata?: { version?: string }; groups?: Array<{ id: string; title: string; controls?: OscalControl[] }> } };

/** Walk any OSCAL control catalog (SP 800-53, the AI RMF, SP 800-171/172) into docs and links. */
export function parseOscal(catalog: OscalCatalog, o: OscalOpts): { docs: Doc[]; links: Link[]; version?: string } {
  const docs: Doc[] = [];
  const links: Link[] = [];
  const walk = (c: OscalControl, family: string, parent?: string) => {
    if (c.props?.some((p) => p.name === "status" && p.value === "withdrawn")) return;
    const label = o.idOf(c.id);
    const id = `${o.prefix}:${label}`;
    const params = new Map((c.params ?? []).map((p) => [p.id, p.label ?? (p.select?.choice ? p.select.choice.join(" | ") : "organization-defined value")]));
    const statement = prose(c.parts?.filter((p) => p.name === "statement"), params);
    const guidance = prose(c.parts?.filter((p) => p.name === "guidance"), params);
    if (o.skipEmpty && !statement && !guidance) return;
    docs.push({
      id,
      kind: "control",
      title: o.titleOf ? o.titleOf(label, c) : `${label} ${c.title}`,
      summary: clip(plain(statement), 600),
      body: cleanMarkdown(`${statement}${guidance ? `\n\n## Discussion\n\n${guidance}` : ""}\n\nFamily: ${family}`),
      url: o.url,
      tags: [...o.tags, family.toLowerCase()],
    });
    if (parent) links.push({ src: id, dst: parent, rel: "child-of" });
    for (const l of c.links ?? []) if (l.rel === "related" && l.href.startsWith("#")) links.push({ src: id, dst: `${o.prefix}:${o.idOf(l.href.slice(1))}`, rel: "related" });
    for (const sub of c.controls ?? []) walk(sub, family, id);
  };
  for (const g of catalog.catalog?.groups ?? []) for (const c of g.controls ?? []) walk(c, g.title);
  return { docs, links, version: catalog.catalog?.metadata?.version };
}

export function parse80053(catalog: OscalCatalog): { docs: Doc[]; links: Link[]; version?: string } {
  const { docs, links, version } = parseOscal(catalog, { prefix: "nist-800-53", idOf: controlLabel, tags: ["nist", "800-53"], url: "https://csrc.nist.gov/pubs/sp/800/53/r5/upd1/final" });
  return { docs, links, version: version ? `SP 800-53 rev5 ${version}` : undefined };
}

/** "SP_800_171_03.01.01" -> "3.1.1"; letter suffixes survive ("01E" -> "1E"). */
const cuiLabel = (prefix: string) => (oscalId: string) =>
  oscalId.replace(new RegExp(`^${prefix}_`), "").split(".").map((seg) => seg.replace(/^0+(?=\d)/, "")).join(".");

/** A catalog from usnistgov/oscal-content, pinned like the other NIST sources. */
function oscalSource(meta: SourceMeta, path: string, opts: OscalOpts, version: (v: string) => string): Source {
  return snapshotSource(
    meta,
    async (ctx) => {
      const repo = "usnistgov/oscal-content";
      const { pin, changed } = await pinFor(repo, "main", ctx);
      if (!changed) return "unchanged";
      const r = await fetchBytes(rawUrl(repo, pin.sha, path), { maxBytes: 64 * 1024 * 1024 });
      const out = parseOscal(JSON.parse(r.body.toString("utf8")), opts);
      return { ...out, version: out.version ? version(out.version) : undefined, cursor: { pin } };
    },
  );
}

export const nist80053: Source = oscalSource(
  { id: "nist-800-53", name: "NIST SP 800-53 Rev. 5", group: "nist", homepage: "https://csrc.nist.gov/pubs/sp/800/53/r5/upd1/final", ...NIST_LICENSE, redistribute: "full", cadenceMinutes: MONTH },
  "nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_catalog.json",
  { prefix: "nist-800-53", idOf: controlLabel, tags: ["nist", "800-53"], url: "https://csrc.nist.gov/pubs/sp/800/53/r5/upd1/final" },
  (v) => `SP 800-53 rev5 ${v}`,
);

// ---------------------------------------------------------------------------
// CSF 2.0 and SSDF (NIST CPRT exports)
// ---------------------------------------------------------------------------

interface CprtExport {
  response?: {
    elements?: {
      documents?: Array<{ version?: string }>;
      elements?: Array<{ element_type: string; element_identifier: string; title: string; text: string }>;
      relationships?: Array<{ source_element_identifier: string; dest_element_identifier: string; relationship_identifier: string; source_doc_identifier: string; dest_doc_identifier: string }>;
    };
  };
}

export function parseCprt(
  data: CprtExport,
  o: { prefix: string; kinds: string[]; tags: string[]; url: (id: string) => string; docId: string },
): { docs: Doc[]; links: Link[]; version?: string } {
  const els = data.response?.elements?.elements ?? [];
  const rels = data.response?.elements?.relationships ?? [];
  const keep = new Set(o.kinds);
  // Elements carried over from an earlier version and withdrawn have a "withdraw_reason" child
  // WR-<id>, which is "incorporated_into" / "moved_to" its replacements. Keep them out, but
  // link old id -> new id.
  const withdrawn = new Map<string, string[]>();
  for (const e of els) if (e.element_type === "withdraw_reason" && e.element_identifier.startsWith("WR-")) withdrawn.set(e.element_identifier.slice(3), []);
  for (const r of rels) {
    if (r.relationship_identifier !== "incorporated_into" && r.relationship_identifier !== "moved_to") continue;
    const old = r.source_element_identifier.replace(/^WR-/, "");
    if (withdrawn.has(old)) withdrawn.get(old)!.push(r.dest_element_identifier);
  }
  const docs: Doc[] = [];
  const ids = new Set<string>();
  for (const e of els) {
    if (!keep.has(e.element_type) || withdrawn.has(e.element_identifier)) continue;
    const id = `${o.prefix}:${e.element_identifier}`;
    ids.add(id);
    const text = plain(e.text ?? "");
    docs.push({
      id,
      kind: "control",
      title: `${e.element_identifier}${e.title ? ` ${e.title}` : ` ${clip(text, 100)}`}`,
      summary: clip(text, 600),
      body: cleanMarkdown(e.text ?? ""),
      url: o.url(e.element_identifier),
      tags: [...o.tags, e.element_type],
    });
  }
  const links: Link[] = [];
  for (const [old, to] of withdrawn) for (const t of to) if (ids.has(`${o.prefix}:${t}`)) links.push({ src: `${o.prefix}:${old}`, dst: `${o.prefix}:${t}`, rel: "replaced-by" });
  for (const r of rels) {
    if (r.relationship_identifier !== "projection" || r.source_doc_identifier !== o.docId || r.dest_doc_identifier !== o.docId) continue;
    const parent = `${o.prefix}:${r.source_element_identifier}`;
    const child = `${o.prefix}:${r.dest_element_identifier}`;
    if (ids.has(parent) && ids.has(child)) links.push({ src: child, dst: parent, rel: "child-of" });
  }
  const v = data.response?.elements?.documents?.[0]?.version;
  return { docs, links, version: v ? v.replace(/\s+/g, " ").trim() : undefined };
}

const CPRT = (fw: string) => `https://csrc.nist.gov/extensions/nudp/services/json/nudp/framework/version/${fw}/export/json?element=all`;

export const csf: Source = snapshotSource(
  { id: "nist-csf", name: "NIST Cybersecurity Framework 2.0", group: "nist", homepage: "https://www.nist.gov/cyberframework", ...NIST_LICENSE, redistribute: "full", cadenceMinutes: MONTH },
  async (ctx) => {
    const r = await fetchBytes(CPRT("csf_2_0_0"), { etag: ctx.full ? undefined : (ctx.cursor.etag as string | undefined), maxBytes: 32 * 1024 * 1024 });
    if (r.notModified) return "unchanged";
    const parsed = parseCprt(JSON.parse(r.body.toString("utf8")), {
      prefix: "csf",
      kinds: ["function", "category", "subcategory"],
      tags: ["nist", "csf"],
      url: () => "https://csrc.nist.gov/projects/cybersecurity-framework/filters#/csf/filters",
      docId: "CSF_2_0_0",
    });
    return { ...parsed, version: `CSF 2.0 ${parsed.version ?? ""}`.trim(), cursor: { etag: r.etag } };
  },
);

export const ssdf: Source = snapshotSource(
  { id: "nist-ssdf", name: "NIST SSDF (SP 800-218 v1.1)", group: "nist", homepage: "https://csrc.nist.gov/projects/ssdf", ...NIST_LICENSE, redistribute: "full", cadenceMinutes: MONTH },
  async (ctx) => {
    const r = await fetchBytes(CPRT("sp_800_218_1_1_0"), { etag: ctx.full ? undefined : (ctx.cursor.etag as string | undefined), maxBytes: 32 * 1024 * 1024 });
    if (r.notModified) return "unchanged";
    const parsed = parseCprt(JSON.parse(r.body.toString("utf8")), {
      prefix: "ssdf",
      kinds: ["group", "practice", "task"],
      tags: ["nist", "ssdf", "sdlc"],
      url: () => "https://csrc.nist.gov/pubs/sp/800/218/final",
      docId: "SP_800_218_1_1_0",
    });
    return { ...parsed, cursor: { etag: r.etag } };
  },
);

// ---------------------------------------------------------------------------
// AI RMF (AI 100-1), SP 800-171 rev3 and SP 800-172: the same OSCAL repo
// ---------------------------------------------------------------------------

export const aiRmf: Source = oscalSource(
  { id: "nist-ai-rmf", name: "NIST AI RMF (AI 100-1)", group: "nist", homepage: "https://www.nist.gov/itl/ai-risk-management-framework", ...NIST_LICENSE, redistribute: "full", cadenceMinutes: MONTH },
  "nist.gov/AI100-1/ver1/json/NIST_AI-RMF_v1_catalog.json",
  { prefix: "nist-ai-rmf", idOf: (id) => id, tags: ["nist", "ai-rmf"], url: "https://www.nist.gov/itl/ai-risk-management-framework", titleOf: (label, c) => c.title.replace(/_/g, " ") || label },
  (v) => `AI RMF ${v}`,
);

export const s800171: Source = oscalSource(
  { id: "nist-800-171", name: "NIST SP 800-171 Rev. 3", group: "nist", homepage: "https://csrc.nist.gov/pubs/sp/800/171/r3/final", ...NIST_LICENSE, redistribute: "full", cadenceMinutes: MONTH },
  "nist.gov/SP800-171/rev3/json/NIST_SP800-171_rev3_catalog.json",
  { prefix: "nist-800-171", idOf: cuiLabel("SP_800_171"), tags: ["nist", "800-171", "cui"], url: "https://csrc.nist.gov/pubs/sp/800/171/r3/final", skipEmpty: true },
  (v) => `SP 800-171 rev3 ${v}`,
);

export const s800172: Source = oscalSource(
  { id: "nist-800-172", name: "NIST SP 800-172", group: "nist", homepage: "https://csrc.nist.gov/pubs/sp/800/172/final", ...NIST_LICENSE, redistribute: "full", cadenceMinutes: MONTH },
  "nist.gov/SP800-172/rev3/json/NIST_SP800-172_rev3_catalog.json",
  { prefix: "nist-800-172", idOf: cuiLabel("SP_800_172"), tags: ["nist", "800-172", "cui"], url: "https://csrc.nist.gov/pubs/sp/800/172/final", skipEmpty: true },
  (v) => `SP 800-172 ${v}`,
);

// ---------------------------------------------------------------------------
// Pointers to NIST guides that have no machine-readable catalogue: title, our
// summary and a link, no upstream text.
// ---------------------------------------------------------------------------

const GUIDE_POINTERS: Array<[sp: string, title: string, summary: string, url: string]> = [
  ["800-207", "Zero Trust Architecture", "NIST's zero trust guidance: never base trust on network location, verify every request, grant least-privilege access and assess risk continuously.", "https://csrc.nist.gov/pubs/sp/800/207/final"],
  ["800-190", "Application Container Security Guide", "Security guidance for container platforms: image integrity, runtime protection and orchestrator security.", "https://csrc.nist.gov/pubs/sp/800/190/final"],
  ["800-161", "Cybersecurity Supply Chain Risk Management (C-SCRM)", "How to identify and manage security risks across the supply chain of systems, components and services.", "https://csrc.nist.gov/pubs/sp/800/161/r1/final"],
  ["800-122", "Guide to Protecting the Confidentiality of PII", "How to categorize and protect personally identifiable information.", "https://csrc.nist.gov/pubs/sp/800/122/final"],
  ["800-30", "Guide for Conducting Risk Assessments", "How to run risk assessments for information systems and organizations.", "https://csrc.nist.gov/pubs/sp/800/30/r1/final"],
  ["800-61", "Incident Response Recommendations", "Guidance on incident handling: preparation, detection and analysis, containment, eradication and recovery.", "https://csrc.nist.gov/pubs/sp/800/61/r2/final"],
];

export const nistGuides: Source = snapshotSource(
  { id: "nist-guides", name: "NIST guide pointers", group: "guides", homepage: "https://csrc.nist.gov/publications", ...NIST_LICENSE, redistribute: "summary", cadenceMinutes: MONTH * 6 },
  async () => ({
    docs: GUIDE_POINTERS.map(([sp, title, summary, url]) => ({ id: `nist-sp:${sp}`, kind: "guide" as const, title: `NIST SP ${sp}: ${title}`, summary, url, tags: ["nist", "guide"] })),
    links: [],
  }),
);

export const NIST_SOURCES: Source[] = [nist80053, csf, ssdf, aiRmf, s800171, s800172, nistGuides];
