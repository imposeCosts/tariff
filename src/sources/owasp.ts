import YAML from "yaml";
import type { Doc, Link } from "../db/store.js";
import { fetchJson, fetchText } from "../fetch/download.js";
import { pinFor, rawUrl } from "../fetch/github.js";
import { mapLimit } from "../util/limit.js";
import { clip, cleanMarkdown, cwesIn, firstHeading, firstParagraph, plain, section, slug } from "../util/text.js";
import { type Source, type SourceMeta, snapshotSource } from "./types.js";

// ---------------------------------------------------------------------------
// Shared: OWASP licence, GitHub repos pinned after a cooldown
// ---------------------------------------------------------------------------

const OWASP_LICENSE = { license: "CC-BY-SA-4.0", licenseUrl: "https://creativecommons.org/licenses/by-sa/4.0/" };
const attribution = (project: string) =>
  `${project} by the OWASP Foundation, licensed CC BY-SA 4.0. Converted to plain Markdown by Tariff; derived works must keep the same licence.`;

const WEEK = 7 * 24 * 60;

async function listTree(repo: string, sha: string): Promise<string[]> {
  const t = await fetchJson<{ tree: Array<{ path: string; type: string }>; truncated: boolean }>(
    `https://api.github.com/repos/${repo}/git/trees/${sha}?recursive=1`,
    { maxBytes: 32 * 1024 * 1024, timeoutMs: 60_000 },
  );
  return t.tree.filter((x) => x.type === "blob").map((x) => x.path);
}

async function rawFiles(repo: string, sha: string, paths: string[]): Promise<Array<{ path: string; text: string }>> {
  return mapLimit(paths, 8, async (p) => ({ path: p, text: await fetchText(rawUrl(repo, sha, p), { maxBytes: 4 * 1024 * 1024, timeoutMs: 60_000 }) }));
}

/** A source built from Markdown files in one GitHub repo. */
function repoMarkdownSource(
  meta: SourceMeta,
  repo: string,
  branch: string,
  pick: (path: string) => boolean,
  parse: (path: string, md: string, sha: string) => { docs: Doc[]; links: Link[] },
): Source {
  return snapshotSource(meta, async (ctx) => {
    const { pin, changed } = await pinFor(repo, branch, ctx);
    if (!changed) return "unchanged";
    const paths = (await listTree(repo, pin.sha)).filter(pick);
    ctx.log(`${paths.length} files at ${pin.sha.slice(0, 12)} (${pin.date.slice(0, 10)})`);
    const docs: Doc[] = [];
    const links: Link[] = [];
    for (const f of await rawFiles(repo, pin.sha, paths)) {
      const r = parse(f.path, f.text, pin.sha);
      docs.push(...r.docs);
      links.push(...r.links);
    }
    return { docs, links, version: `${branch}@${pin.sha.slice(0, 12)} (${pin.date.slice(0, 10)})`, cursor: { pin } };
  });
}

const githubBlob = (repo: string, sha: string, p: string) => `https://github.com/${repo}/blob/${sha}/${p}`;

/** Cheat sheet links anywhere in a text, as owasp-cs ids. */
export function cheatSheetsIn(md: string): string[] {
  return [...new Set([...md.matchAll(/cheatsheetseries\.owasp\.org\/cheatsheets\/([A-Za-z0-9_-]+)\.html/g)].map((m) => cheatSheetId(m[1]!)))];
}
export const cheatSheetId = (base: string) => `owasp-cs:${slug(base.replace(/_Cheat_Sheet$/i, ""))}`;

// ---------------------------------------------------------------------------
// Cheat Sheet Series
// ---------------------------------------------------------------------------

export function parseCheatSheet(file: string, md: string): { docs: Doc[]; links: Link[] } {
  const base = file.split("/").pop()!.replace(/\.md$/, "");
  const id = cheatSheetId(base);
  const body = cleanMarkdown(md);
  const intro = section(body, /^introduction/i);
  const doc: Doc = {
    id,
    kind: "guide",
    title: firstHeading(body) || base.replace(/_/g, " "),
    summary: firstParagraph(intro || body),
    body,
    url: `https://cheatsheetseries.owasp.org/cheatsheets/${base}.html`,
    tags: ["owasp", "cheat-sheet"],
  };
  const links: Link[] = [
    ...cwesIn(body).map((c) => ({ src: id, dst: c, rel: "covers" })),
    ...cheatSheetsIn(md)
      .filter((x) => x !== id)
      .map((x) => ({ src: id, dst: x, rel: "references" })),
  ];
  return { docs: [doc], links };
}

export const cheatSheets = repoMarkdownSource(
  {
    id: "owasp-cheatsheets",
    name: "OWASP Cheat Sheet Series",
    group: "owasp",
    homepage: "https://cheatsheetseries.owasp.org/",
    ...OWASP_LICENSE,
    attribution: attribution("OWASP Cheat Sheet Series"),
    redistribute: "full",
    cadenceMinutes: WEEK,
  },
  "OWASP/CheatSheetSeries",
  "master",
  (p) => /^cheatsheets\/[^/]+\.md$/.test(p),
  (p, md) => parseCheatSheet(p, md),
);

// ---------------------------------------------------------------------------
// Top 10 lists (web 2025, API 2023, LLM 2025)
// ---------------------------------------------------------------------------

export function parseTopTen(
  md: string,
  o: { idPrefix: string; code: string; url: string; tags: string[] },
): { docs: Doc[]; links: Link[] } {
  const body = cleanMarkdown(md);
  const id = `${o.idPrefix}:${o.code}`;
  const title = firstHeading(body);
  const desc = section(body, /^(description|is the api vulnerable)/i) || body;
  const doc: Doc = { id, kind: "guide", title, summary: firstParagraph(desc), body, url: o.url, tags: ["owasp", "top-10", ...o.tags] };
  const mapped = section(body, /^list of mapped cwes/i);
  const links: Link[] = [
    ...cwesIn(mapped || body).map((c) => ({ src: id, dst: c, rel: "maps-to" })),
    ...cheatSheetsIn(md).map((x) => ({ src: id, dst: x, rel: "references" })),
  ];
  return { docs: [doc], links };
}

export const top10 = repoMarkdownSource(
  {
    id: "owasp-top10",
    name: "OWASP Top 10:2025",
    group: "owasp",
    homepage: "https://owasp.org/Top10/",
    ...OWASP_LICENSE,
    attribution: attribution("OWASP Top 10:2025"),
    redistribute: "full",
    cadenceMinutes: WEEK,
  },
  "OWASP/Top10",
  "master",
  (p) => /^2025\/docs\/en\/A\d\d_2025-[^/]+\.md$/.test(p),
  (p, md) => {
    const file = p.split("/").pop()!.replace(/\.md$/, "");
    const code = /^(A\d\d)/.exec(file)![1]!;
    return parseTopTen(md, { idPrefix: "owasp-top10:2025", code, url: `https://owasp.org/Top10/2025/${file}/`, tags: ["web"] });
  },
);

export const apiTop10 = repoMarkdownSource(
  {
    id: "owasp-api-top10",
    name: "OWASP API Security Top 10:2023",
    group: "owasp",
    homepage: "https://owasp.org/API-Security/",
    ...OWASP_LICENSE,
    attribution: attribution("OWASP API Security Top 10:2023"),
    redistribute: "full",
    cadenceMinutes: WEEK,
  },
  "OWASP/API-Security",
  "master",
  (p) => /^editions\/2023\/en\/0xa[0-9a]-[^/]+\.md$/.test(p),
  (p, md) => {
    const file = p.split("/").pop()!.replace(/\.md$/, "");
    const code = `API${parseInt(file.slice(3, 4), 16)}`;
    return parseTopTen(md, { idPrefix: "owasp-api-top10:2023", code, url: `https://owasp.org/API-Security/editions/2023/en/${file}/`, tags: ["api"] });
  },
);

export const llmTop10 = repoMarkdownSource(
  {
    id: "owasp-llm-top10",
    name: "OWASP Top 10 for LLM Applications 2025",
    group: "owasp",
    homepage: "https://genai.owasp.org/llm-top-10/",
    ...OWASP_LICENSE,
    attribution: attribution("OWASP Top 10 for LLM Applications 2025"),
    redistribute: "full",
    cadenceMinutes: WEEK,
  },
  "OWASP/www-project-top-10-for-large-language-model-applications",
  "main",
  (p) => /^2_0_vulns\/LLM(0[1-9]|10)_[^/]+\.md$/.test(p),
  (p, md, sha) => {
    const code = /LLM\d\d/.exec(p)![0];
    return parseTopTen(md, {
      idPrefix: "owasp-llm-top10:2025",
      code,
      url: githubBlob("OWASP/www-project-top-10-for-large-language-model-applications", sha, p),
      tags: ["llm", "ai"],
    });
  },
);

// ---------------------------------------------------------------------------
// ASVS 5.0
// ---------------------------------------------------------------------------

interface AsvsReq {
  chapter_id: string;
  chapter_name: string;
  section_id: string;
  section_name: string;
  req_id: string;
  req_description: string;
  L: string;
}

export function parseAsvs(flat: { requirements: AsvsReq[] }, beTo500: Record<string, string>, beCwe: Record<string, string>): { docs: Doc[]; links: Link[] } {
  const docs: Doc[] = flat.requirements.map((r) => ({
    id: `asvs:5.0.0:${r.req_id}`,
    kind: "requirement" as const,
    title: `ASVS ${r.req_id} ${r.chapter_name} › ${r.section_name}`,
    summary: clip(plain(r.req_description), 600),
    body: `${cleanMarkdown(r.req_description)}\n\nLevel: L${r.L} · Chapter ${r.chapter_id} ${r.chapter_name} · Section ${r.section_id} ${r.section_name}`,
    // Chapter files are 0x10-V1-…, 0x19-V10-…, 0x20-V11-… (the number after 0x is 9 + chapter, in decimal).
    url: `https://github.com/OWASP/ASVS/blob/master/5.0/en/0x${9 + Number(r.chapter_id.slice(1))}-${r.chapter_id}-${r.chapter_name.replace(/[^A-Za-z0-9]+/g, "-")}.md`,
    tags: ["owasp", "asvs", `L${r.L}`, r.chapter_id],
  }));
  const known = new Set(docs.map((d) => d.id));
  const links: Link[] = [];
  for (const [be, cwe] of Object.entries(beCwe)) {
    const v5 = beTo500[be];
    if (!v5) continue;
    const id = `asvs:5.0.0:V${v5.replace(/^v5\.0\.0-/, "")}`;
    if (!known.has(id)) continue;
    for (const c of String(cwe).split(/[,\s]+/).filter((x) => /^\d+$/.test(x))) links.push({ src: id, dst: `cwe:${Number(c)}`, rel: "mitigates" });
  }
  return { docs, links };
}

export const asvs: Source = snapshotSource(
  {
    id: "owasp-asvs",
    name: "OWASP Application Security Verification Standard 5.0",
    group: "owasp",
    homepage: "https://owasp.org/www-project-application-security-verification-standard/",
    ...OWASP_LICENSE,
    attribution: attribution("OWASP ASVS 5.0"),
    redistribute: "full",
    cadenceMinutes: WEEK,
  },
  async (ctx) => {
    const repo = "OWASP/ASVS";
    const { pin, changed } = await pinFor(repo, "master", ctx);
    if (!changed) return "unchanged";
    const get = (p: string) => fetchText(rawUrl(repo, pin.sha, p), { maxBytes: 16 * 1024 * 1024 });
    const flat = JSON.parse(await get("5.0/docs_en/OWASP_Application_Security_Verification_Standard_5.0.0_en.flat.json"));
    const beTo500 = (YAML.parse(await get("5.0/mappings/mapping_v5.0.be_to_v5.0.0.yml")) ?? {}) as Record<string, string>;
    const beCwe = JSON.parse(await get("5.0/mappings/v5.0.be_cwe_mapping.json")) as Record<string, string>;
    return { ...parseAsvs(flat, beTo500, beCwe), version: `5.0.0 @${pin.sha.slice(0, 12)}`, cursor: { pin } };
  },
);

// ---------------------------------------------------------------------------
// WSTG
// ---------------------------------------------------------------------------

export function parseWstg(p: string, md: string, sha: string): { docs: Doc[]; links: Link[] } {
  const body = cleanMarkdown(md);
  const m = /\bWSTG-[A-Z]{2,6}-\d{2}\b/.exec(body);
  if (!m) return { docs: [], links: [] };
  const id = `wstg:${m[0]}`;
  const doc: Doc = {
    id,
    kind: "guide",
    title: `${m[0]} ${firstHeading(body)}`,
    summary: firstParagraph(section(body, /^summary/i) || body),
    body,
    url: githubBlob("OWASP/wstg", sha, p),
    tags: ["owasp", "wstg", "testing"],
  };
  return { docs: [doc], links: [...cwesIn(body).map((c) => ({ src: id, dst: c, rel: "tests-for" })), ...cheatSheetsIn(md).map((x) => ({ src: id, dst: x, rel: "references" }))] };
}

export const wstg = repoMarkdownSource(
  {
    id: "owasp-wstg",
    name: "OWASP Web Security Testing Guide",
    group: "owasp",
    homepage: "https://owasp.org/www-project-web-security-testing-guide/",
    ...OWASP_LICENSE,
    attribution: attribution("OWASP Web Security Testing Guide"),
    redistribute: "full",
    cadenceMinutes: WEEK,
  },
  "OWASP/wstg",
  "master",
  (p) => /^document\/.+\.md$/.test(p) && !/README\.md$/.test(p),
  (p, md, sha) => {
    const r = parseWstg(p, md, sha);
    return r;
  },
);

// ---------------------------------------------------------------------------
// MASVS
// ---------------------------------------------------------------------------

export function parseMasvs(y: { groups?: Array<{ id: string; title: string; description?: string; controls?: Array<{ id: string; statement: string; description?: string }> }> }): { docs: Doc[]; links: Link[] } {
  const docs: Doc[] = [];
  const links: Link[] = [];
  for (const g of y.groups ?? []) {
    for (const c of g.controls ?? []) {
      const id = `masvs:${c.id}`;
      docs.push({
        id,
        kind: "requirement",
        title: `${c.id} ${c.statement}`,
        summary: clip(plain(c.statement), 400),
        body: cleanMarkdown(`${c.statement}\n\n${c.description ?? ""}\n\nGroup: ${g.id} ${g.title}`),
        url: `https://mas.owasp.org/MASVS/controls/${c.id}/`,
        tags: ["owasp", "masvs", "mobile", g.id],
      });
    }
  }
  return { docs, links };
}

export const masvs: Source = snapshotSource(
  {
    id: "owasp-masvs",
    name: "OWASP Mobile Application Security Verification Standard",
    group: "owasp",
    homepage: "https://mas.owasp.org/MASVS/",
    ...OWASP_LICENSE,
    attribution: attribution("OWASP MASVS"),
    redistribute: "full",
    cadenceMinutes: WEEK,
  },
  async (ctx) => {
    const repo = "OWASP/masvs";
    const { pin, changed } = await pinFor(repo, "master", ctx);
    if (!changed) return "unchanged";
    const y = YAML.parse(await fetchText(rawUrl(repo, pin.sha, "OWASP_MASVS.yaml"), { maxBytes: 4 * 1024 * 1024 }));
    return { ...parseMasvs(y), version: `@${pin.sha.slice(0, 12)}`, cursor: { pin } };
  },
);

// ---------------------------------------------------------------------------
// MASWE, MASTG and the Agentic Skills Top 10: Markdown with YAML frontmatter
// ---------------------------------------------------------------------------

/** Split YAML frontmatter from the Markdown body. Unparsable frontmatter is treated as body. */
export function frontMatter(md: string): { fm: Record<string, unknown>; body: string } {
  const m = /^---\r?\n([\s\S]*?)\r?\n---\r?\n?/.exec(md);
  if (!m) return { fm: {}, body: md };
  try {
    return { fm: (YAML.parse(m[1]!) as Record<string, unknown>) ?? {}, body: md.slice(m[0].length) };
  } catch {
    return { fm: {}, body: md };
  }
}

const arrOf = (v: unknown): string[] => (Array.isArray(v) ? v.map(String) : []);

/** MASWE: mobile weaknesses, the bridge between MASVS controls and MASTG tests. */
export function parseMaswe(p: string, md: string, sha: string): { docs: Doc[]; links: Link[] } {
  const { fm, body } = frontMatter(md);
  const text = cleanMarkdown(body);
  const id = String(fm.id ?? /MASWE-\d{4}/.exec(p)?.[0] ?? "");
  if (!id) return { docs: [], links: [] };
  const mappings = (fm.mappings ?? {}) as Record<string, unknown>;
  const doc: Doc = {
    id: `maswe:${id}`,
    kind: "weakness",
    title: `${id}: ${fm.title ?? ""}`.trim(),
    summary: firstParagraph(section(text, /^overview/i) || text),
    body: cleanMarkdown(`${fm.requirement ? `Requirement: ${fm.requirement}\n\n` : ""}${body}`),
    url: githubBlob("OWASP/maswe", sha, p),
    tags: ["owasp", "maswe", ...arrOf(fm.platform), p.split("/")[1]!],
  };
  const links: Link[] = [
    ...arrOf(mappings["masvs-v2"]).map((c) => ({ src: doc.id, dst: `masvs:${c}`, rel: "maps-to" as const })),
    ...arrOf(mappings.cwe).map((c) => ({ src: doc.id, dst: `cwe:${Number(c)}`, rel: "maps-to" as const })),
  ];
  return { docs: [doc], links };
}

export const maswe = repoMarkdownSource(
  {
    id: "owasp-maswe",
    name: "OWASP Mobile Application Security Weakness Enumeration",
    group: "owasp",
    homepage: "https://mas.owasp.org/MASWE/",
    ...OWASP_LICENSE,
    attribution: attribution("OWASP MASWE"),
    redistribute: "full",
    cadenceMinutes: WEEK,
  },
  "OWASP/maswe",
  "main",
  (p) => /^weaknesses\/[^/]+\/MASWE-\d{4}\.md$/.test(p),
  (p, md, sha) => parseMaswe(p, md, sha),
);

/** MASTG: the mobile testing guide (tests, best practices, tools, knowledge, techniques). */
export function parseMastg(p: string, md: string, sha: string): { docs: Doc[]; links: Link[] } {
  const { fm, body } = frontMatter(md);
  const text = cleanMarkdown(body);
  const base = p.split("/").pop()!.replace(/\.md$/, "");
  const id = String(fm.id ?? base);
  if (!/^MASTG-(TEST|BEST|TOOL|KNOW|TECH)-\d{4}$/.test(id)) return { docs: [], links: [] };
  const doc: Doc = {
    id: `mastg:${id}`,
    kind: "guide",
    title: `${id} ${fm.title ?? firstHeading(text)}`.trim(),
    summary: firstParagraph(section(text, /^overview/i) || text),
    body: text,
    url: githubBlob("OWASP/mastg", sha, p),
    tags: ["owasp", "mastg", ...(fm.platform ? [String(fm.platform)] : []), ...arrOf(fm.type), id.split("-")[1]!.toLowerCase()],
  };
  const refs = new Set([...arrOf(fm.knowledge), ...arrOf(fm["best-practices"])]);
  for (const m of text.matchAll(/@MASTG-(?:KNOW|TECH|TEST|BEST|TOOL)-\d{4}/g)) refs.add(m[0].slice(1));
  refs.delete(id);
  const links: Link[] = [
    ...arrOf(fm.maswe).map((w) => ({ src: doc.id, dst: `maswe:${w}`, rel: "tests-for" as const })),
    ...[...refs].map((r) => ({ src: doc.id, dst: `mastg:${r}`, rel: "references" as const })),
  ];
  return { docs: [doc], links };
}

export const mastg = repoMarkdownSource(
  {
    id: "owasp-mastg",
    name: "OWASP Mobile Application Security Testing Guide",
    group: "owasp",
    homepage: "https://mas.owasp.org/MASTG/",
    ...OWASP_LICENSE,
    attribution: attribution("OWASP MASTG"),
    redistribute: "full",
    cadenceMinutes: WEEK,
  },
  "OWASP/mastg",
  "master",
  (p) => /^(tests-beta|tests|best-practices|tools|knowledge|techniques)\//.test(p) && /MASTG-(TEST|BEST|TOOL|KNOW|TECH)-\d{4}\.md$/.test(p),
  (p, md, sha) => parseMastg(p, md, sha),
);

/** OWASP Agentic Skills Top 10: risks in the skill packages agents load (SKILL.md, skill.json, …). */
export function parseAgenticSkills(p: string, md: string, sha: string): { docs: Doc[]; links: Link[] } {
  const { fm, body } = frontMatter(md);
  const text = cleanMarkdown(body);
  const code = /AST(\d{2})/.exec(String(fm.title ?? ""))?.[1] ?? /^ast(\d{2})\.md$/.exec(p)?.[1]?.toUpperCase();
  if (!code) return { docs: [], links: [] };
  const doc: Doc = {
    id: `owasp-agentic-skills-top10:2026:AST${code}`,
    kind: "guide",
    title: String(fm.title ?? `AST${code}`),
    summary: firstParagraph(section(text, /^description/i) || text),
    body: text,
    url: githubBlob("OWASP/www-project-agentic-skills-top-10", sha, p),
    tags: ["owasp", "top-10", "agentic", "ai", "skills"],
  };
  const links: Link[] = [
    ...cwesIn(text).map((c) => ({ src: doc.id, dst: c, rel: "maps-to" as const })),
    ...cheatSheetsIn(md).map((x) => ({ src: doc.id, dst: x, rel: "references" as const })),
  ];
  return { docs: [doc], links };
}

export const agenticSkillsTop10 = repoMarkdownSource(
  {
    id: "owasp-agentic-skills-top10",
    name: "OWASP Agentic Skills Top 10:2026",
    group: "owasp",
    homepage: "https://owasp.org/www-project-agentic-skills-top-10/",
    ...OWASP_LICENSE,
    attribution: attribution("OWASP Agentic Skills Top 10:2026"),
    redistribute: "full",
    cadenceMinutes: WEEK,
  },
  "OWASP/www-project-agentic-skills-top-10",
  "main",
  (p) => /^ast\d{2}\.md$/.test(p),
  (p, md, sha) => parseAgenticSkills(p, md, sha),
);

export const OWASP_SOURCES: Source[] = [cheatSheets, top10, apiTop10, llmTop10, asvs, wstg, masvs, maswe, mastg, agenticSkillsTop10];
