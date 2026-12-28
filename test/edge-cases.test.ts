import { rmSync, utimesSync, writeFileSync } from "node:fs";
import path from "node:path";
import { describe, expect, it } from "vitest";
import { Store, type VulnRecord } from "../src/db/store.js";
import { resolveId } from "../src/ids.js";
import { LIMITS, getDoc, policyTemplates, related, requirements, search, searchVulns, vuln, vulnsForPackage, vulnsRecent } from "../src/query.js";
import { parseAttack, parseCapec, parseCwe, textOf } from "../src/sources/mitre.js";
import { parse80053, parseCprt } from "../src/sources/nist.js";
import { parseCheatSheet, parseMasvs, parseTopTen, parseWstg } from "../src/sources/owasp.js";
import { parseJupiterOneTemplate } from "../src/sources/policy.js";
import type { Source } from "../src/sources/types.js";
import { type CveRecord, loadKev, nvdEnrichment, parseCveRecord, parseEpss, parseOsvRecord, planCveDeltas, scoreSeverity } from "../src/sources/vulns.js";
import { acquireLock, isDue, runSync } from "../src/sync.js";
import { clip, cwesIn, firstHeading, firstParagraph, section } from "../src/util/text.js";
import { compareVersions, fixedIn, isAffected, parsePurl } from "../src/versions.js";
import { tmp } from "./helpers.js";

const record = (o: Partial<VulnRecord> & { id: string }): VulnRecord => ({ source: "osv", aliases: [], summary: "", details: "", cwes: [], refs: [], products: [], affected: [], ...o });

describe("versions", () => {
  it.each([
    ["1.0.0", "1.0.0", 0],
    ["v1.2", "1.2.0", 0],
    ["1.0.0+build1", "1.0.0", 0],
    ["1.2.10", "1.2.9", 1],
    ["1.0.0", "1.0.0-rc.1", 1],
    ["1.0.0-rc.1", "1.0.0", -1],
    ["1.0.0-alpha", "1.0.0-alpha.1", -1],
    ["1.0.0-alpha.1", "1.0.0-alpha", 1],
    ["1.0.0-alpha", "1.0.0-beta", -1],
    ["1.0.0-beta", "1.0.0-alpha", 1],
    ["1.0.0-1", "1.0.0-alpha", 1],
    ["1.0.0-alpha", "1.0.0-1", -1],
    ["", "0", 0],
    ["1..2", "1.2", 0],
  ])("compares %s with %s", (a, b, want) => expect(compareVersions(a, b)).toBe(want));

  it("evaluates each kind of range", () => {
    const r = (...events: object[]) => [{ type: "SEMVER", events }];
    expect(isAffected("1.5.0", r({ introduced: "1.0.0" }, { last_affected: "1.5.0" }), [])).toBe(true);
    expect(isAffected("1.5.1", r({ introduced: "1.0.0" }, { last_affected: "1.5.0" }), [])).toBe(false);
    expect(isAffected("1.5.0", r({ introduced: "0" }, { limit: "1.5.0" }), [])).toBe(false);
    expect(isAffected("9.0.0", r({ introduced: "0" }), [])).toBe(true);
    expect(isAffected("9.0.0", r({ introduced: "8.0.0" }), [])).toBe(true);
    expect(isAffected("7.0.0", r({ introduced: "8.0.0" }), [])).toBe(false);
    expect(isAffected("2.5.0", r({ introduced: "1.0.0" }, { fixed: "1.1.0" }, { introduced: "2.0.0" }, { fixed: "3.0.0" }), [])).toBe(true);
    expect(isAffected("1.0.0", [{ type: "GIT", events: [{ introduced: "abc" }] }, {}], [])).toBe("unknown");
    expect(isAffected("1.0.0", [], ["1.0.1"])).toBe(false);
  });

  it("finds the nearest fix", () => {
    expect(fixedIn("1.5.0", [{ events: [{ fixed: "3.0.0" }, { fixed: "2.0.0" }, { fixed: "1.0.0" }] }, { type: "GIT", events: [{ fixed: "9" }] }, {}])).toBe("2.0.0");
    expect(fixedIn("5.0.0", [])).toBeUndefined();
  });

  it("reads purls", () => {
    expect(parsePurl("pkg:npm/%40scope/name@1.2.3")).toEqual({ ecosystem: "npm", name: "@scope/name", version: "1.2.3" });
    expect(parsePurl("pkg:pypi/Foo_Bar?x=1")).toEqual({ ecosystem: "PyPI", name: "foo-bar", version: undefined });
    expect(parsePurl("pkg:maven/g/a@1")).toEqual({ ecosystem: "Maven", name: "g:a", version: "1" });
    expect(parsePurl("pkg:rpm/x@1")).toBeNull();
    expect(parsePurl("lodash")).toBeNull();
  });
});

it("resolves the less common ids", () => {
  const id = (s: string) => resolveId(s).id;
  expect(["wstg-inpv-05", "masvs-auth-1", "API1:2023", "llm01:2025", "CIS:3", "plain"].map(id)).toEqual(["wstg:WSTG-INPV-05", "masvs:MASVS-AUTH-1", "owasp-api-top10:2023:API1", "owasp-llm-top10:2025:LLM01", "cis:3", "plain"]);
});

describe("queries", () => {
  const store = () => {
    const s = new Store(":memory:");
    s.replaceSourceDocs("mitre-cwe", "full", [{ id: "cwe:79", kind: "weakness", title: "CWE-79: Cross-site Scripting", summary: "XSS." }, { id: "cwe:80", kind: "weakness", title: "CWE-80: Basic XSS", summary: "" }], [{ src: "cwe:80", dst: "cwe:79", rel: "child-of" }, { src: "cwe:80", dst: "cwe:80", rel: "self" }]);
    s.replaceSourceDocs("owasp-asvs", "full", [{ id: "asvs:5.0.0:V3.2.2", kind: "requirement", title: "ASVS V3.2.2 Scripting", summary: "Encode cross-site output." }], []);
    return s;
  };

  it("falls back to any word when all words match nothing, and filters by source", () => {
    const s = store();
    expect(search(s, { query: "scripting zebra" }).results.length).toBeGreaterThan(0);
    expect(search(s, { query: "scripting", sources: ["owasp-asvs"] }).results.map((h) => h.id)).toEqual(["asvs:5.0.0:V3.2.2"]);
    expect(() => search(s, { query: "!?" })).toThrow("no words to search for");
    expect(() => searchVulns(s, { query: "!?" })).toThrow("no words to search for");
  });

  it("truncates very long bodies and redirects vulnerability ids", () => {
    const s = store();
    s.replaceSourceDocs("x", "full", [{ id: "x:1", kind: "guide", title: "t", summary: "", body: "a".repeat(LIMITS.bodyChars + 1) }], []);
    const d = getDoc(s, "x:1").results;
    expect([d.truncated, d.body!.length]).toEqual([true, LIMITS.bodyChars]);
    expect(() => getDoc(s, "CVE-2099-0001")).toThrow("CVE-2099-0001 is a vulnerability id: use vuln");
  });

  it("stops the second hop at vulnerabilities, filters kinds and caps the fan-out", () => {
    const s = store();
    s.insertLinks("nvd", [{ src: "CVE-2099-0001", dst: "cwe:79", rel: "weakness" }]);
    const ids = (raw: string, o: object) => related(s, raw, o).results.related.map((r) => r.id);
    expect(ids("cwe:80", { depth: 2 })).toEqual(["cwe:79"]);
    expect(ids("cwe:79", { kinds: ["guide"] })).toEqual([]);
    expect(ids("cwe:79", {}).sort()).toEqual(["CVE-2099-0001", "cwe:80"]);
    s.insertLinks("many", Array.from({ length: 80 }, (_, i) => ({ src: "hub:1", dst: `leaf:${i}`, rel: "x" })));
    expect(ids("hub:1", {})).toHaveLength(LIMITS.relatedPerLevel);
  });

  it("requirements: maps, then searches by the weakness's name, then explains", () => {
    const s = store();
    expect(requirements(s, { cwe: "CWE-79" }).results.map((r) => r.id)).toEqual(["asvs:5.0.0:V3.2.2"]);
    expect(() => requirements(s, { cwe: "CWE-1", standard: "ssdf" })).toThrow("no mapping for cwe:1 in ssdf, and no such weakness");
    expect(() => requirements(s, {})).toThrow("give a cwe or a topic");
    expect(policyTemplates(s, {}).results).toEqual([]);
  });

  it("explains ids that are not, or not yet, vulnerabilities", () => {
    const s = store();
    expect(() => vuln(s, "cwe:79")).toThrow("cwe:79 is not a vulnerability id");
    expect(() => vuln(s, "CVE-2099-0404")).toThrow("no record for CVE-2099-0404 yet");
  });

  it("merges records in any order, tolerating corrupt JSON", () => {
    const s = store();
    s.upsertVuln(record({ id: "GHSA-2222-2222-2222", aliases: ["CVE-2099-0002"], details: "Advisory text", cvssVector: "CVSS:3.1/X", severity: "LOW", withdrawn: "2099" }));
    s.upsertVuln(record({ id: "CVE-2099-0002", source: "cve", cwes: ["CWE-79"] }));
    s.upsertVuln(record({ id: "PYSEC-2099-1", aliases: ["CVE-2099-0002"] }));
    s.db.exec("UPDATE vulns SET refs = '{broken', products = '' WHERE id = 'CVE-2099-0002'");
    const m = vuln(s, "CVE-2099-0002").results;
    expect(m).toMatchObject({ id: "CVE-2099-0002", details: "Advisory text", severity: "LOW", withdrawn: null, references: [], cvss: { score: NaN, vector: "CVSS:3.1/X" }, kev: null, epss: null });
    expect(m.records.map((x) => x.id)).toEqual(["CVE-2099-0002", "GHSA-2222-2222-2222", "PYSEC-2099-1"]);
    expect(vuln(s, "CVE-2099-0002").sources.map((x) => x.source)).toEqual(["cve", "mitre-cwe", "nvd", "osv"]);
    s.upsertVuln(record({ id: "MAL-2099-1", withdrawn: "2099-01-01" }));
    expect(vuln(s, "MAL-2099-1").results).toMatchObject({ id: "MAL-2099-1", aliases: [], withdrawn: "2099-01-01", severity: null, cvss: null, details: "" });
  });

  it("falls back to the summary when the match has no snippet", () => {
    const s = store();
    s.replaceSourceDocs("tagged", "full", [{ id: "x:1", kind: "guide", title: "T", summary: "The summary", tags: ["zebra"] }], []);
    expect(search(s, { query: "zebra" }).results[0]).toMatchObject({ id: "x:1", snippet: "zebra" });
  });

  it("ranks a package's vulnerabilities: malicious, exploited, then likely", () => {
    const s = store();
    const affected = [{ ecosystem: "npm", name: "p", ranges: [], versions: [] }];
    for (const [id, alias] of [["GHSA-2222-2222-2222", "CVE-2099-1001"], ["GHSA-3333-3333-3333", "CVE-2099-1002"], ["GHSA-4444-4444-4444", "CVE-2099-1003"], ["MAL-2099-2", ""], ["GHSA-5555-5555-5555", ""]] as const) s.upsertVuln(record({ id, aliases: alias ? [alias] : [], affected: [...affected, ...affected] }));
    s.upsertVuln(record({ id: "GHSA-6666-6666-6666", withdrawn: "x", affected }));
    s.q("INSERT INTO affected (vuln_id, ecosystem, name) VALUES ('gone', 'npm', 'p')").run();
    s.q("INSERT INTO epss VALUES ('CVE-2099-1002', 0.9, 0.9, 'd')").run();
    s.q("INSERT INTO kev (cve) VALUES ('CVE-2099-1003')").run();
    const r = vulnsForPackage(s, "pkg:npm/p").results.vulns;
    expect(r.map((v) => v.id)).toEqual(["MAL-2099-2", "GHSA-4444-4444-4444", "GHSA-3333-3333-3333", "GHSA-2222-2222-2222", "GHSA-5555-5555-5555"]);
    expect(r[0]).toMatchObject({ affected: true, fixed: undefined, epss: null });
    expect(vulnsRecent(s, { since: "not a date" }).results).toEqual([]);
  });
});

describe("store", () => {
  it("rolls a failed transaction back", () => {
    const s = new Store(":memory:");
    expect(() => s.tx(() => (s.insertLinks("x", [{ src: "a", dst: "b", rel: "r" }]), (() => { throw new Error("boom"); })()))).toThrow("boom");
    expect(s.q("SELECT count(*) n FROM links").get()).toEqual({ n: 0 });
  });

  it("treats a missing or corrupt cursor as empty", () => {
    const s = new Store(":memory:");
    expect(s.cursor("a")).toEqual({});
    s.recordResult("a", s.recordAttempt("a"), { ok: true });
    s.db.exec("UPDATE sources SET cursor = '{'");
    expect(s.cursor("a")).toEqual({});
    s.recordResult("a", s.recordAttempt("a"), { ok: false });
    expect(s.sourceRow("a")?.last_error).toBe("failed");
  });
});

describe("sync runner", () => {
  const src = (id: string, sync: Source["sync"]) => ({ id, cadenceMinutes: 60, sync }) as Source;

  it("passes the saved cursor, or none on a full run, and reports unchanged", async () => {
    const s = new Store(":memory:");
    const seen: unknown[] = [];
    const logs: string[] = [];
    const a = src("a", async (c) => (c.log("hello"), seen.push(c.cursor), { items: 1, unchanged: true, cursor: { tag: "1" } }));
    expect(isDue(s, a)).toBe(true);
    const o = { cacheDir: tmp(), log: (m: string) => logs.push(m) };
    expect((await runSync(s, [a, src("b", async () => ({ items: 1 }))], { ...o, only: ["a"] })).map((r) => [r.source, r.status])).toEqual([["a", "unchanged"]]);
    await runSync(s, [a], o);
    await runSync(s, [a], { ...o, full: true });
    expect(seen).toEqual([{}, { tag: "1" }, {}]);
    expect(logs.slice(0, 2)).toEqual(["a: syncing", "a: hello"]);
    expect(logs[2]).toMatch(/^a: unchanged in 0\.\ds$/);
  });

  it("takes over a lock whose process is gone, is garbage, or is over 12 hours old", () => {
    const f = path.join(tmp(), "sync.lock");
    writeFileSync(f, "2147483646"); // above any real pid
    acquireLock(f)();
    writeFileSync(f, "garbage");
    acquireLock(f)();
    writeFileSync(f, String(process.pid));
    const old = Date.now() / 1000 - 13 * 3600;
    utimesSync(f, old, old);
    acquireLock(f)();
    rmSync(f, { force: true });
    writeFileSync(path.join(path.dirname(f), "file"), "");
    expect(() => acquireLock(path.join(path.dirname(f), "x".repeat(300)))).toThrow(/ENAMETOOLONG/);
  });
});

describe("text", () => {
  it("handles documents with nothing to find", () => {
    expect([firstHeading("no heading"), firstParagraph("# H\n\nshort"), section("# A\n\ntext", /^zzz/)]).toEqual(["", "", ""]);
    expect(clip("abcdef", 4)).toBe("abc…");
    expect(cwesIn("CWE-79 CWE-079 CWE-89")).toEqual(["cwe:79", "cwe:89"]);
  });
});

describe("catalogue formats, sparse input", () => {
  it("empty upstream documents give no docs", () => {
    expect(parseCwe("<Weakness_Catalog/>")).toEqual({ docs: [], links: [], version: undefined });
    expect(parseCapec("<Attack_Pattern_Catalog/>")).toEqual({ docs: [], links: [], version: undefined });
    expect(parseAttack({})).toEqual({ docs: [], links: [], version: undefined });
    expect(parse80053({}).docs).toEqual([]);
    expect(parse80053({ catalog: { groups: [{ id: "a", title: "A" }] } }).docs).toEqual([]);
    expect(parseMasvs({}).docs).toEqual([]);
    expect(parseMasvs({ groups: [{ id: "g", title: "G" }] }).docs).toEqual([]);
    expect(parseCprt({}, { prefix: "p", kinds: [], tags: [], url: () => "", docId: "" })).toEqual({ docs: [], links: [], version: undefined });
  });

  it("textOf flattens anything XML can hold", () => {
    expect(textOf({ "@_id": "skip", a: ["x", 1, null], b: { c: "y" } })).toBe("x\n1\ny");
    expect(textOf(true)).toBe("");
  });

  it("CWE and CAPEC entries with missing or odd references", () => {
    const w = parseCwe(`<Weakness_Catalog><Weaknesses><Weakness ID="1" Name="N"><Description>d</Description><Potential_Mitigations><Mitigation><Description>Fix.</Description></Mitigation></Potential_Mitigations><Related_Attack_Patterns><Related_Attack_Pattern/></Related_Attack_Patterns></Weakness></Weaknesses></Weakness_Catalog>`);
    expect(w.docs[0]!.body).toContain("- Fix.");
    expect(w.links).toEqual([]);
    const a = parseCapec(`<Attack_Pattern_Catalog><Attack_Patterns><Attack_Pattern ID="2" Name="N"><Related_Weaknesses><Related_Weakness/></Related_Weaknesses><Taxonomy_Mappings><Taxonomy_Mapping Taxonomy_Name="WASC"><Entry_ID>1</Entry_ID></Taxonomy_Mapping><Taxonomy_Mapping Taxonomy_Name="ATTACK"><Entry_ID>bad</Entry_ID></Taxonomy_Mapping></Taxonomy_Mappings></Attack_Pattern></Attack_Patterns></Attack_Pattern_Catalog>`);
    expect([a.docs.length, a.links]).toEqual([1, []]);
  });

  it("ATT&CK techniques without a name, with an odd CAPEC reference", () => {
    const r = parseAttack({ objects: [{ type: "attack-pattern", external_references: [{ source_name: "mitre-attack", external_id: "T1" }, { source_name: "capec" }] }] });
    expect(r).toMatchObject({ docs: [{ title: "T1", summary: "" }], links: [] });
  });

  it("NIST: unrelated links, and withdrawals that point nowhere", () => {
    const c = parse80053({ catalog: { groups: [{ id: "a", title: "A", controls: [{ id: "ac-1", title: "T", links: [{ href: "#x", rel: "reference" }, { href: "https://x", rel: "related" }] }] }] } });
    expect(c.links).toEqual([]);
    const rel = (s: string, d: string) => ({ source_element_identifier: s, dest_element_identifier: d, relationship_identifier: "moved_to", source_doc_identifier: "D", dest_doc_identifier: "D" });
    const r = parseCprt({ response: { elements: { elements: [{ element_type: "withdraw_reason", element_identifier: "WR-A", title: "", text: "" }, { element_type: "task", element_identifier: "B", title: "B", text: undefined as never }], relationships: [rel("WR-A", "gone"), rel("WR-UNKNOWN", "B")] } } }, { prefix: "p", kinds: ["task"], tags: [], url: () => "", docId: "D" });
    expect([r.docs.map((d) => d.id), r.links]).toEqual([["p:B"], []]);
  });

  it("OWASP and policy pages without headings, with cross references", () => {
    const cs = "https://cheatsheetseries.owasp.org/cheatsheets";
    expect(parseCheatSheet("cheatsheets/No_Heading_Cheat_Sheet.md", `See ${cs}/Logging_Cheat_Sheet.html and ${cs}/No_Heading_Cheat_Sheet.html`)).toMatchObject({ docs: [{ title: "No Heading Cheat Sheet" }], links: [{ dst: "owasp-cs:logging", rel: "references" }] });
    expect(parseWstg("p", `# T\n\nWSTG-ATHN-01 CWE-287 ${cs}/Authentication_Cheat_Sheet.html`, "sha").links.map((l) => [l.dst, l.rel])).toEqual([["cwe:287", "tests-for"], ["owasp-cs:authentication", "references"]]);
    expect(parseTopTen("CWE-1 only", { idPrefix: "x", code: "1", url: "", tags: [] }).links.map((l) => l.dst)).toEqual(["cwe:1"]);
    expect(parseJupiterOneTemplate("templates/standards/data-retention.md", "text", "sha")).toMatchObject({ id: "jupiterone-policy:standard/data-retention", title: "Data Retention (standard template)" });
  });
});

describe("vulnerability records, sparse input", () => {
  const cve = (cna: NonNullable<CveRecord["containers"]>["cna"], meta = {}) => parseCveRecord({ cveMetadata: { cveId: "CVE-2099-0001", state: "PUBLISHED", ...meta }, containers: { cna } })!;

  it("reads every CVSS version, taking the first score", () => {
    const m = (k: string, baseScore: number, extra = {}) => ({ metrics: [{ [k]: { baseScore, vectorString: k, ...extra } }] });
    expect(cve(m("cvssV4_0", 9.1, { baseSeverity: "critical" }))).toMatchObject({ cvssVector: "cvssV4_0", severity: "CRITICAL" });
    expect(cve(m("cvssV3_0", 7))).toMatchObject({ severity: "HIGH" });
    expect(cve(m("cvssV2_0", 5))).toMatchObject({ severity: "MEDIUM" });
    expect(cve({ metrics: [{}, { cvssV3_1: { baseScore: 3, vectorString: "a" } }, { cvssV3_1: { baseScore: 9, vectorString: "b" } }] })).toMatchObject({ cvssScore: 3, severity: "LOW" });
    expect([9, 7, 4, 0.1, 0].map(scoreSeverity)).toEqual(["CRITICAL", "HIGH", "MEDIUM", "LOW", "NONE"]);
  });

  it("finds CWEs in text, titles, version ranges and other languages", () => {
    const v = cve({ title: "**Title**", descriptions: [{ lang: "es", value: "Hola" }], problemTypes: [{}, { descriptions: [{ description: "CWE-22 Path Traversal" }, { description: "none" }, {}] }], affected: [{ packageName: "pkg" }, { product: "p", versions: [{ version: "1", lessThanOrEqual: "2" }, { version: "3" }, { version: "4", status: "unaffected" }] }] });
    expect(v).toMatchObject({ summary: "Title", details: "Hola", cwes: ["CWE-22"], products: [{ product: "pkg", versions: "" }, { versions: "1 to <=2, 3" }] });
    expect(parseCveRecord({ cveMetadata: { cveId: "CVE-2099-0001", state: "PUBLISHED" } })).toMatchObject({ summary: "", products: [] });
  });

  it("dates a rejection as well as it can", () => {
    expect(cve({}, { state: "REJECTED", datePublished: "2099" }).withdrawn).toBe("2099");
    expect(cve({}, { state: "REJECTED" }).withdrawn).toBe("rejected");
  });

  it("OSV: severity vectors, CWE ids, safe references", () => {
    expect(parseOsvRecord({ id: "GHSA-x", aliases: ["CVE-1", "<b>"], details: "D", severity: [{ type: "CVSS_V3", score: "V" }], references: [{ url: "https://a" }, { url: "javascript:x" }], database_specific: { severity: "high", cwe_ids: ["CWE-1", "x"] } })).toMatchObject({ aliases: ["CVE-1"], summary: "D", severity: "HIGH", cvssVector: "V", refs: ["https://a"], cwes: ["CWE-1"] });
    expect(parseOsvRecord({ id: "" })).toBeNull();
  });

  it("EPSS without a header, KEV without CWEs, unparseable release tags", () => {
    expect(parseEpss("CVE-2099-0001,x,y\nCVE-2099-0002,0.1,0.2")).toEqual({ date: "", model: undefined, rows: [["CVE-2099-0002", 0.1, 0.2]] });
    expect(loadKev(new Store(":memory:"), { catalogVersion: "", vulnerabilities: [{ cveID: "CVE-2099-0001" }] })).toBe(1);
    const rel = (tag_name: string) => ({ tag_name, assets: [] });
    expect(planCveDeltas([rel("zzz"), rel("cve_2099-01-01_at_end_of_day"), rel("cve_2099-01-01_zz")], "a").releases.map((r) => r.tag_name)).toEqual(["cve_2099-01-01_at_end_of_day"]);
  });

  it("NVD: first metric without a primary, severity from the score", () => {
    expect(nvdEnrichment({ id: "X", metrics: { cvssMetricV31: [{}], cvssMetricV2: [{ cvssData: { baseScore: 4, vectorString: "v" } }] } })).toEqual({ id: "X", score: 4, vector: "v", severity: "MEDIUM", cwes: [] });
    expect(nvdEnrichment({ id: "Y" })).toEqual({ id: "Y", score: undefined, vector: undefined, severity: undefined, cwes: [] });
  });
});
