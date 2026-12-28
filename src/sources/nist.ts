import type { Doc, Link } from "../db/store.js";
import { fetchBytes } from "../fetch/download.js";
import { pinFor, rawUrl } from "../fetch/github.js";
import { clip, cleanMarkdown, plain } from "../util/text.js";
import { type Source, snapshotSource } from "./types.js";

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

export function parse80053(catalog: { catalog?: { metadata?: { version?: string }; groups?: Array<{ id: string; title: string; controls?: OscalControl[] }> } }): {
  docs: Doc[];
  links: Link[];
  version?: string;
} {
  const docs: Doc[] = [];
  const links: Link[] = [];
  const walk = (c: OscalControl, family: string, parent?: string) => {
    if (c.props?.some((p) => p.name === "status" && p.value === "withdrawn")) return;
    const label = controlLabel(c.id);
    const id = `nist-800-53:${label}`;
    const params = new Map((c.params ?? []).map((p) => [p.id, p.label ?? (p.select?.choice ? p.select.choice.join(" | ") : "organization-defined value")]));
    const statement = prose(c.parts?.filter((p) => p.name === "statement"), params);
    const guidance = prose(c.parts?.filter((p) => p.name === "guidance"), params);
    docs.push({
      id,
      kind: "control",
      title: `${label} ${c.title}`,
      summary: clip(plain(statement), 600),
      body: cleanMarkdown(`${statement}${guidance ? `\n\n## Discussion\n\n${guidance}` : ""}\n\nFamily: ${family}`),
      url: "https://csrc.nist.gov/pubs/sp/800/53/r5/upd1/final",
      tags: ["nist", "800-53", family.toLowerCase()],
    });
    if (parent) links.push({ src: id, dst: parent, rel: "child-of" });
    for (const l of c.links ?? []) if (l.rel === "related" && l.href.startsWith("#")) links.push({ src: id, dst: `nist-800-53:${controlLabel(l.href.slice(1))}`, rel: "related" });
    for (const sub of c.controls ?? []) walk(sub, family, id);
  };
  for (const g of catalog.catalog?.groups ?? []) for (const c of g.controls ?? []) walk(c, g.title);
  return { docs, links, version: catalog.catalog?.metadata?.version ? `SP 800-53 rev5 ${catalog.catalog.metadata.version}` : undefined };
}

export const nist80053: Source = snapshotSource(
  { id: "nist-800-53", name: "NIST SP 800-53 Rev. 5", group: "nist", homepage: "https://csrc.nist.gov/pubs/sp/800/53/r5/upd1/final", ...NIST_LICENSE, redistribute: "full", cadenceMinutes: MONTH },
  async (ctx) => {
    const repo = "usnistgov/oscal-content";
    const { pin, changed } = await pinFor(repo, "main", ctx);
    if (!changed) return "unchanged";
    const r = await fetchBytes(rawUrl(repo, pin.sha, "nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_catalog.json"), { maxBytes: 64 * 1024 * 1024 });
    return { ...parse80053(JSON.parse(r.body.toString("utf8"))), cursor: { pin } };
  },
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

export const NIST_SOURCES: Source[] = [nist80053, csf, ssdf];
