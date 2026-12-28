import { existsSync, readFileSync, readdirSync } from "node:fs";
import path from "node:path";
import { gzipSync } from "node:zlib";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { Store } from "../src/db/store.js";
import { licenseOf, sourceMeta, SOURCES } from "../src/sources/registry.js";
import { OSV_ECOSYSTEMS } from "../src/sources/vulns.js";
import type { SyncContext } from "../src/sources/types.js";
import { sleep } from "../src/util/limit.js";
import { fakeFetch, tmp, writeZip } from "./helpers.js";

// The sources' own sync functions against canned upstream replies.

vi.mock("../src/util/limit.js", async (original) => ({ ...(await original<typeof import("../src/util/limit.js")>()), sleep: vi.fn(async () => {}) }));

const SHA = "c".repeat(40);
const PIN = { sha: SHA, date: "2099-01-01T00:00:00Z" };
const commit = [{ sha: SHA, commit: { committer: { date: PIN.date } } }];
const source = (id: string) => SOURCES.find((s) => s.id === id)!;

let store: Store;
let cacheDir: string;
let logs: string[];
const ctx = (o: Partial<SyncContext> = {}): SyncContext => ({ store, cacheDir, log: (m) => logs.push(m), cursor: {}, full: false, cooldownDays: 7, ...o });
const docIds = () => (store.q("SELECT id FROM docs ORDER BY id").all() as Array<{ id: string }>).map((d) => d.id);
const vulnIds = () => (store.q("SELECT id FROM vulns ORDER BY id").all() as Array<{ id: string }>).map((d) => d.id);
const zip = (entries: Parameters<typeof writeZip>[1]) => readFileSync(writeZip(path.join(tmp(), "z.zip"), entries));

beforeEach(() => {
  store = new Store(":memory:");
  cacheDir = path.join(tmp(), "cache");
  logs = [];
});
afterEach(() => {
  store.close();
  vi.unstubAllGlobals();
  vi.unstubAllEnvs();
  vi.mocked(sleep).mockClear();
});

describe("registry", () => {
  it("has unique ids and answers for unknown sources", () => {
    expect(new Set(SOURCES.map((s) => s.id)).size).toBe(SOURCES.length);
    expect(sourceMeta("osv")?.name).toMatch(/^OSV/);
    expect(sourceMeta("nope")).toBeUndefined();
    expect(licenseOf("nope")).toEqual({ source: "nope", name: "nope", license: "unknown", licenseUrl: "", attribution: "" });
  });
});

describe("guides from a pinned GitHub repo", () => {
  const cases: Array<{ id: string; keep: string; skip: string; md: string; doc: string }> = [
    { id: "owasp-cheatsheets", keep: "cheatsheets/Logging_Cheat_Sheet.md", skip: "README.md", md: "# Logging Cheat Sheet", doc: "owasp-cs:logging" },
    { id: "owasp-top10", keep: "2025/docs/en/A01_2025-Broken_Access_Control.md", skip: "2021/docs/A01.md", md: "# A01:2025 Broken Access Control", doc: "owasp-top10:2025:A01" },
    { id: "owasp-api-top10", keep: "editions/2023/en/0xaa-unsafe-consumption-of-apis.md", skip: "editions/2019/en/0xa1-x.md", md: "# API10:2023 Unsafe Consumption", doc: "owasp-api-top10:2023:API10" },
    { id: "owasp-llm-top10", keep: "2_0_vulns/LLM01_PromptInjection.md", skip: "2_0_vulns/LLM00_Preface.md", md: "## LLM01:2025 Prompt Injection", doc: "owasp-llm-top10:2025:LLM01" },
    { id: "owasp-wstg", keep: "document/4-Tests/05.md", skip: "document/README.md", md: "# Testing for SQL Injection\n\nWSTG-INPV-05", doc: "wstg:WSTG-INPV-05" },
    { id: "jupiterone-policies", keep: "templates/policies/access.md.tmpl", skip: "docs/x.md", md: "# Access for {{companyName}}", doc: "jupiterone-policy:policy/access" },
  ];

  it.each(cases)("$id loads the matching files and saves the pin", async ({ id, keep, skip, md, doc }) => {
    const calls = fakeFetch([
      ["/commits?", commit],
      ["/git/trees/", { tree: [{ path: keep, type: "blob" }, { path: skip, type: "blob" }, { path: "dir", type: "tree" }] }],
      ["raw.githubusercontent.com", () => md],
    ]);
    const r = await source(id).sync(ctx());
    expect(r).toMatchObject({ items: 1, cursor: { pin: PIN } });
    expect(r.version).toContain(SHA.slice(0, 12));
    expect(docIds()).toEqual([doc]);
    expect(calls.filter((c) => c.url.includes("raw."))).toHaveLength(1);
  });

  it.each([...cases.map((c) => c.id), "owasp-asvs", "owasp-masvs", "nist-800-53"])("%s stops early when the pin has not moved", async (id) => {
    const calls = fakeFetch([["/commits?", commit]]);
    expect(await source(id).sync(ctx({ cursor: { pin: PIN } }))).toEqual({ items: 0, unchanged: true, cursor: { pin: PIN } });
    expect(calls).toHaveLength(1);
  });

  it("keeps the last good data when upstream returns nothing", async () => {
    store.replaceSourceDocs("owasp-top10", "full", [{ id: "keep", kind: "guide", title: "t", summary: "s" }], []);
    fakeFetch([["/commits?", commit], ["/git/trees/", { tree: [] }]]);
    await expect(source("owasp-top10").sync(ctx())).rejects.toThrow(/keeping the last good data/);
    expect(docIds()).toEqual(["keep"]);
  });

  it("ASVS joins the requirement, id and CWE files", async () => {
    fakeFetch([
      ["/commits?", commit],
      ["flat.json", { requirements: [{ chapter_id: "V1", chapter_name: "Encoding", section_id: "V1.2", section_name: "Injection", req_id: "V1.2.4", req_description: "Verify queries.", L: "1" }] }],
      ["be_to_v5.0.0.yml", "be-1: v5.0.0-1.2.4\nbe-2: v5.0.0-9.9.9\n"],
      ["be_cwe_mapping.json", { "be-1": "89, 564", "be-2": "1", "be-3": "2" }],
    ]);
    expect((await source("owasp-asvs").sync(ctx())).items).toBe(1);
    expect(store.q("SELECT dst FROM links ORDER BY dst").all().map((l) => l.dst)).toEqual(["cwe:564", "cwe:89"]);
  });

  it("MASVS and SP 800-53", async () => {
    fakeFetch([
      ["/commits?", commit],
      ["OWASP_MASVS.yaml", "groups:\n  - id: MASVS-AUTH\n    title: Auth\n    controls:\n      - id: MASVS-AUTH-1\n        statement: Uses secure authentication.\n        description: More.\n"],
      ["rev5_catalog.json", { catalog: { groups: [{ id: "ac", title: "Access Control", controls: [{ id: "ac-1", title: "Policy", params: [{ id: "p1", select: { choice: ["a", "b"] } }, { id: "p2" }], parts: [{ name: "statement", prose: "Pick {{ insert: param, p1 }} or {{ insert: param, p2 }} or {{ insert: param, gone }}." }, { name: "guidance", prose: "Discuss." }] }] }] } }],
    ]);
    await source("owasp-masvs").sync(ctx());
    const r = await source("nist-800-53").sync(ctx());
    expect(r.version).toBeUndefined();
    expect(docIds()).toEqual(["masvs:MASVS-AUTH-1", "nist-800-53:AC-1"]);
    const body = store.q("SELECT body FROM docs WHERE id = 'nist-800-53:AC-1'").get()!.body;
    expect(body).toContain("Pick [a | b] or [organization-defined value] or [organization-defined value].");
    expect(body).toContain("## Discussion\n\nDiscuss.");
  });
});

describe("catalogues with an ETag", () => {
  const cweXml = `<Weakness_Catalog><Weaknesses><Weakness ID="79" Name="XSS"><Description>Script.</Description></Weakness><Weakness Name="no id"/></Weaknesses></Weakness_Catalog>`;
  const cprt = (type: string, id: string) => ({ response: { elements: { elements: [{ element_type: type, element_identifier: id, title: "", text: "Do the thing." }] } } });

  it("CWE: from the archive, then unchanged by ETag, then reloaded in full", async () => {
    const calls = fakeFetch([["cwec_latest", (_u, i) => ((i.headers as Record<string, string>)["if-none-match"] ? new Response(null, { status: 304 }) : new Response(new Uint8Array(zip([{ name: "cwec.xml", data: cweXml }])), { headers: { etag: '"c1"' } }))]]);
    const first = await source("mitre-cwe").sync(ctx());
    expect(first).toEqual({ items: 1, version: undefined, cursor: { etag: '"c1"' } });
    expect(docIds()).toEqual(["cwe:79"]);
    expect(await source("mitre-cwe").sync(ctx({ cursor: first.cursor }))).toMatchObject({ unchanged: true });
    expect(await source("mitre-cwe").sync(ctx({ cursor: first.cursor, full: true }))).toMatchObject({ items: 1 });
    expect(calls.map((c) => c.headers["if-none-match"])).toEqual([undefined, '"c1"', undefined]);
  });

  it("CWE: an archive without XML is an error", async () => {
    fakeFetch([["cwec_latest", zip([{ name: "readme.txt", data: "x" }])]]);
    await expect(source("mitre-cwe").sync(ctx())).rejects.toThrow("no XML in the CWE archive");
  });

  const etagged: Array<[string, string, string]> = [
    ["mitre-capec", `<Attack_Pattern_Catalog Version="3"><Attack_Patterns><Attack_Pattern ID="7" Name="Blind SQLi"><Description>x</Description><Mitigations><Mitigation>Validate.</Mitigation></Mitigations></Attack_Pattern></Attack_Patterns></Attack_Pattern_Catalog>`, "capec:7"],
    ["mitre-attack", JSON.stringify({ objects: [{ type: "attack-pattern", name: "Phishing", x_mitre_platforms: ["Office Suite"], external_references: [{ source_name: "mitre-attack", external_id: "T1566" }] }, { type: "attack-pattern", name: "no reference" }] }), "attack:T1566"],
    ["nist-csf", JSON.stringify(cprt("function", "GV")), "csf:GV"],
    ["nist-ssdf", JSON.stringify(cprt("practice", "PW.4")), "ssdf:PW.4"],
  ];
  it.each(etagged)("%s loads, then is unchanged by ETag", async (id, body, doc) => {
    const calls = fakeFetch([[/./, (_u, i) => ((i.headers as Record<string, string>)["if-none-match"] === '"e"' ? new Response(null, { status: 304 }) : new Response(body, { headers: { etag: '"e"' } }))]]);
    const r = await source(id).sync(ctx());
    expect(r).toMatchObject({ items: 1, cursor: { etag: '"e"' } });
    expect(docIds()).toEqual([doc]);
    expect(await source(id).sync(ctx({ cursor: r.cursor }))).toMatchObject({ unchanged: true });
    expect(await source(id).sync(ctx({ cursor: r.cursor, full: true }))).toMatchObject({ items: 1 });
    expect(calls).toHaveLength(3);
  });
});

describe("policy indexes", () => {
  const page = (...slugs: string[]) => slugs.map((s) => `<a href="/information-security-policy/${s}">x</a>`).join("");

  it("SANS: pages until nothing new, storing names and links only", async () => {
    const calls = fakeFetch([["page=2", page("password-policy")], ["page=3", page("password-policy")], ["information-security-policy", page("acceptable-use-policy")]]);
    expect((await source("sans-policies").sync(ctx())).items).toBe(2);
    expect(calls).toHaveLength(3);
    expect(store.q("SELECT title, summary, body, tags FROM docs WHERE id = 'sans-policy:acceptable-use-policy'").get()).toEqual({ title: "SANS Acceptable Use Policy", summary: "", body: null, tags: "policy sans acceptable use" });
  });

  it("SANS: a 404 after page one is the end, any other failure is an error", async () => {
    fakeFetch([["page=2", () => new Response("", { status: 404 })], ["information-security-policy", page("one-policy")]]);
    expect((await source("sans-policies").sync(ctx())).items).toBe(1);
    fakeFetch([["page=2", () => new Response("", { status: 500 })], ["information-security-policy", page("one-policy")]]);
    await expect(source("sans-policies").sync(ctx())).rejects.toThrow(/HTTP 500/);
    fakeFetch([["information-security-policy", () => new Response("", { status: 404 })]]);
    await expect(source("sans-policies").sync(ctx())).rejects.toThrow(/HTTP 404/);
  });

  it("CIS: 18 control names, no text", async () => {
    expect(await source("cis-controls").sync(ctx())).toMatchObject({ items: 18, version: "v8.1" });
    expect(store.q("SELECT count(*) n FROM docs WHERE body IS NOT NULL OR summary <> ''").get()).toEqual({ n: 0 });
  });
});

describe("CVE list", () => {
  const cve = (n: number) => ({ name: `cves/CVE-2099-${1000 + n}.json`, data: JSON.stringify({ cveMetadata: { cveId: `CVE-2099-${1000 + n}`, state: "PUBLISHED" }, containers: { cna: { descriptions: [{ lang: "en", value: `Flaw ${n}` }] } } }) });
  const asset = (name: string) => ({ name, browser_download_url: `https://github.com/dl/${name}`, size: 2_000_000 });
  const base = { tag_name: "cve_2099-01-02_0000Z", assets: [asset("2099-01-02_all_CVEs_at_midnight.zip.zip")] };
  const delta = { tag_name: "cve_2099-01-02_0100Z", assets: [asset("2099-01-02_delta_CVEs_at_0100Z.zip")] };

  it("first run: the baseline (a zip in a zip), then today's deltas; bad records skipped", async () => {
    const inner = zip([cve(1), { name: "CVE-2099-9999.json", data: "{broken" }, { name: "CVE-2099-9998.json", data: "{}" }, { name: "notes.txt", data: "x" }]);
    fakeFetch([["/releases?", [base, delta]], ["_all_CVEs_", zip([{ name: "cves.zip", data: inner }])], ["_delta_", zip([cve(1), cve(2)])]]);
    expect(await source("cve").sync(ctx())).toEqual({ items: 2, version: delta.tag_name, cursor: { tag: delta.tag_name }, unchanged: false });
    expect(vulnIds()).toEqual(["CVE-2099-1001", "CVE-2099-1002"]);
    expect(readdirSync(cacheDir)).toEqual([]); // downloads are cleaned up
  });

  it("later runs: only newer deltas, and unchanged when there are none", async () => {
    const calls = fakeFetch([["/releases?", () => [base, delta, { tag_name: "cve_2099-01-03_0100Z", assets: [] }]], ["_delta_", zip([cve(3)])]]);
    expect(await source("cve").sync(ctx({ cursor: { tag: base.tag_name } }))).toMatchObject({ items: 1, unchanged: false });
    expect(await source("cve").sync(ctx({ cursor: { tag: "cve_2099-01-03_0100Z" } }))).toMatchObject({ items: 1, unchanged: true });
    expect(calls.some((c) => c.url.includes("_all_CVEs_"))).toBe(false);
  });

  it("fails clearly with no releases or an empty baseline", async () => {
    fakeFetch([["/releases?", []]]);
    await expect(source("cve").sync(ctx())).rejects.toThrow("no cvelistV5 releases");
    fakeFetch([["/releases?", [base]], ["_all_CVEs_", zip([{ name: "x.txt", data: "" }])]]);
    await expect(source("cve").sync(ctx())).rejects.toThrow("baseline archive has no inner zip");
  });
});

describe("KEV and EPSS", () => {
  it("KEV: loads, then is unchanged by ETag; an empty feed is an error", async () => {
    fakeFetch([["known_exploited", (_u, i) => ((i.headers as Record<string, string>)["if-none-match"] ? new Response(null, { status: 304 }) : new Response(JSON.stringify({ catalogVersion: "2099.1", vulnerabilities: [{ cveID: "CVE-2099-0001", cwes: ["CWE-79", "junk"] }, { cveID: "nope" }] }), { headers: { etag: '"k"' } }))]]);
    const r = await source("cisa-kev").sync(ctx());
    expect(r).toEqual({ items: 1, version: "2099.1", cursor: { etag: '"k"' } });
    expect(store.q("SELECT dst FROM links WHERE source = 'cisa-kev'").all()).toEqual([{ dst: "cwe:79" }]);
    expect(await source("cisa-kev").sync(ctx({ cursor: r.cursor }))).toEqual({ items: 0, unchanged: true, cursor: r.cursor });
    fakeFetch([["known_exploited", { catalogVersion: "x", vulnerabilities: [] }]]);
    await expect(source("cisa-kev").sync(ctx({ full: true }))).rejects.toThrow("KEV feed has no entries");
  });

  const csv = (rows: number, meta = "#model_version:v9,score_date:2099-01-02T00:00:00+0000\n") => gzipSync(`${meta}cve,epss,percentile\n${Array.from({ length: rows }, (_, i) => `CVE-2099-${10000 + i},0.1,0.2`).join("\n")}`);

  it("EPSS: replaces the scores once per day and refuses a truncated file", async () => {
    fakeFetch([["epss_scores", () => csv(1000)]]);
    expect(await source("first-epss").sync(ctx())).toEqual({ items: 1000, version: "2099-01-02 (model v9)", cursor: { date: "2099-01-02" } });
    expect(store.q("SELECT count(*) n FROM epss").get()).toEqual({ n: 1000 });
    expect(await source("first-epss").sync(ctx({ cursor: { date: "2099-01-02" } }))).toMatchObject({ unchanged: true });
    fakeFetch([["epss_scores", () => csv(5)]]);
    await expect(source("first-epss").sync(ctx())).rejects.toThrow("EPSS file has only 5 rows");
    expect(store.q("SELECT count(*) n FROM epss").get()).toEqual({ n: 1000 });
    fakeFetch([["epss_scores", () => csv(1000, "")]]);
    expect((await source("first-epss").sync(ctx())).version).toBe("");
  });
});

describe("OSV", () => {
  const rec = (id: string, modified: string) => ({ id, modified, affected: [{ package: { ecosystem: "npm", name: "p" } }] });

  it("full load per ecosystem, remembering the newest record", async () => {
    vi.stubEnv("TARIFF_OSV_ECOSYSTEMS", "npm, GitHub Actions");
    const calls = fakeFetch([
      ["/npm/all.zip", zip([{ name: "GHSA-1.json", data: JSON.stringify(rec("GHSA-aaaa", "2099-01-02")) }, { name: "GHSA-2.json", data: JSON.stringify(rec("GHSA-bbbb", "2099-01-01")) }, { name: "bad.json", data: "{" }, { name: "noid.json", data: "{}" }])],
      ["/GitHub%20Actions/all.zip", zip([])],
    ]);
    const r = await source("osv").sync(ctx());
    expect(r).toEqual({ items: 2, cursor: { npm: "2099-01-02" }, unchanged: false });
    expect(calls).toHaveLength(2);
    expect(existsSync(path.join(cacheDir, "npm.zip"))).toBe(false);
  });

  it("then fetches only what changed since", async () => {
    vi.stubEnv("TARIFF_OSV_ECOSYSTEMS", "npm");
    fakeFetch([["modified_id.csv", "2099-01-05,npm/GHSA-cccc\n2099-01-04,GHSA-gone\n\n2099-01-02,GHSA-aaaa\n"], ["GHSA-cccc.json", rec("GHSA-cccc", "2099-01-05")], ["GHSA-gone.json", () => new Response("", { status: 404 })]]);
    expect(await source("osv").sync(ctx({ cursor: { npm: "2099-01-02" } }))).toEqual({ items: 1, cursor: { npm: "2099-01-05" }, unchanged: false });
    expect(vulnIds()).toEqual(["GHSA-cccc"]);
    fakeFetch([["modified_id.csv", "2099-01-05,GHSA-cccc"]]);
    expect(await source("osv").sync(ctx({ cursor: { npm: "2099-01-05" } }))).toMatchObject({ unchanged: true });
  });

  it("loads every default ecosystem, writing in batches, and ignores the cursor on a full run", async () => {
    vi.stubEnv("TARIFF_OSV_ECOSYSTEMS", undefined);
    const many = zip(Array.from({ length: 501 }, (_, i) => ({ name: `${i}.json`, data: JSON.stringify({ id: `GHSA-${1000 + i}` }) })));
    const calls = fakeFetch([["/npm/all.zip", many], ["all.zip", zip([])]]);
    expect(await source("osv").sync(ctx({ full: true, cursor: { npm: "2099" } }))).toMatchObject({ items: 501, cursor: { npm: "2099" } });
    expect(calls.map((c) => c.url.split("/").at(-2))).toEqual(OSV_ECOSYSTEMS.map(encodeURIComponent));
  });

  it("reads the change list in ranges, and reloads when it is too far behind", async () => {
    vi.stubEnv("TARIFF_OSV_ECOSYSTEMS", "npm");
    const MiB = 1024 * 1024;
    const filler = `${" ".repeat(1023)}\n`.repeat(1024);
    // The id is split across the first and second range.
    const head = `${" ".repeat(MiB - 16)}\n2099-01-05,GHSA`;
    expect(head).toHaveLength(MiB);
    const calls = fakeFetch([["modified_id.csv", (_u, i) => ((i.headers as Record<string, string>).range === `bytes=0-${MiB - 1}` ? head : "-dddd\n")], ["GHSA-dddd.json", rec("GHSA-dddd", "2099-01-05")]]);
    await source("osv").sync(ctx({ cursor: { npm: "2099-01-01" } }));
    expect(vulnIds()).toEqual(["GHSA-dddd"]);
    expect(calls[1]!.headers.range).toBe(`bytes=${MiB}-${2 * MiB - 1}`);

    const far = fakeFetch([["modified_id.csv", () => filler], ["all.zip", zip([])]]);
    await source("osv").sync(ctx({ cursor: { npm: "2099-01-01" } }));
    expect(far.at(-1)!.url).toMatch(/npm\/all\.zip$/);
    expect(logs).toContain("npm: full load");
  });
});

describe("NVD enrichment", () => {
  const item = (id: string, o: object) => ({ cve: { id, ...o } });

  it("fills gaps in known CVEs only, page by page, and adds CWE links", async () => {
    vi.stubEnv("NVD_API_KEY", "test-key");
    store.upsertVuln({ id: "CVE-2099-0001", source: "cve", aliases: [], summary: "", details: "", cwes: [], refs: [], products: [], affected: [] });
    store.upsertVuln({ id: "CVE-2099-0002", source: "cve", aliases: [], summary: "", details: "", cvssScore: 5, severity: "MEDIUM", cwes: [], refs: [], products: [], affected: [] });
    const metric = (baseScore: number, type = "Primary") => ({ cvssMetricV31: [{ type: "Secondary", cvssData: { baseScore: 1, vectorString: "S" } }, { type, cvssData: { baseScore, vectorString: "V" } }] });
    const calls = fakeFetch([
      ["startIndex=0&", { totalResults: 3, resultsPerPage: 2, vulnerabilities: [item("CVE-2099-0001", { metrics: metric(9.8), weaknesses: [{ description: [{ value: "CWE-79" }, { value: "NVD-CWE-noinfo" }] }, {}] }), item("CVE-2099-0002", { metrics: metric(9.9) })] }],
      ["startIndex=2&", { totalResults: 3, resultsPerPage: 2, vulnerabilities: [item("CVE-2099-0003", {})] }],
    ]);
    const r = await source("nvd").sync(ctx());
    expect(r).toMatchObject({ items: 2, unchanged: false });
    expect(calls.map((c) => c.headers.apiKey)).toEqual(["test-key", "test-key"]);
    expect(sleep).toHaveBeenCalledExactlyOnceWith(700);
    expect(store.q("SELECT id, cvss_score s, severity v FROM vulns ORDER BY id").all()).toEqual([
      { id: "CVE-2099-0001", s: 9.8, v: "CRITICAL" },
      { id: "CVE-2099-0002", s: 5, v: "MEDIUM" }, // the CNA's score wins
    ]);
    expect(store.q("SELECT src, dst FROM links WHERE source = 'nvd'").all()).toEqual([{ src: "CVE-2099-0001", dst: "cwe:79" }]);
  });

  it("starts from the saved time, at most 119 days back, and slows down without a key", async () => {
    vi.stubEnv("NVD_API_KEY", "");
    const span = (u: string) => {
      const p = new URL(u).searchParams;
      return (Date.parse(p.get("lastModEndDate")!) - Date.parse(p.get("lastModStartDate")!)) / 86_400_000;
    };
    const calls = fakeFetch([["startIndex=0&", { totalResults: 2, resultsPerPage: 1, vulnerabilities: [] }], ["startIndex=1&", { totalResults: 2, resultsPerPage: 0, vulnerabilities: [] }]]);
    expect(await source("nvd").sync(ctx({ cursor: { since: "2001-01-01T00:00:00Z" } }))).toMatchObject({ unchanged: true });
    expect(span(calls[0]!.url)).toBe(119);
    expect(calls[0]!.headers.apiKey).toBeUndefined();
    expect(sleep).toHaveBeenCalledExactlyOnceWith(6500);
    await source("nvd").sync(ctx());
    expect(span(calls[2]!.url)).toBe(7);
  });
});
