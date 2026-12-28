import { describe, expect, it } from "vitest";
import type { Attributed, PackageVuln, RecentVuln, Related, SourceStatus, VulnView } from "../src/query.js";
import { renderDoc, renderHits, renderPackage, renderRecent, renderRelated, renderSources, renderVuln } from "../src/render.js";

const at = <T>(results: T): Attributed<T> => ({ notice: "NOTICE", results, sources: [{ source: "s", name: "Src", license: "L", licenseUrl: "https://l", attribution: "By S." }, { source: "u", name: "Bare", license: "?", licenseUrl: "", attribution: "" }] });
const TRAILER = "\n---\nNOTICE\n- Src: L (https://l). By S.\n- Bare: ?. ";

describe("hits and documents", () => {
  it("numbers the hits and ends with the licences", () => {
    expect(renderHits(at([]))).toBe(`No matches.${TRAILER}`);
    const out = renderHits(at([{ id: "a:1", kind: "guide", title: "One", snippet: "first", url: "https://x", source: "s" }, { id: "a:2", kind: "guide", title: "Two", snippet: "second", url: null, source: "s" }]));
    expect(out).toContain("1. One  [a:1] (guide)\n   first\n   https://x\n2. Two  [a:2] (guide)\n   second\n\n");
    expect(out.endsWith(TRAILER)).toBe(true);
  });

  it("shows the body, or says why there is none", () => {
    const d = { id: "a:1", kind: "guide", title: "T", summary: "Sum", body: "Body", truncated: true, url: "https://x", version: "1", tags: [], source: "s", updated_at: "" };
    expect(renderDoc(at(d))).toContain("# T\nid: a:1 · kind: guide · source: s · version: 1\nurl: https://x\n\nBody\n\n[truncated]");
    const bare = { ...d, body: null, truncated: false, url: null, version: null };
    expect(renderDoc(at(bare))).toContain("source: s\n\nSum\n\n(Full text is not redistributed");
    expect(renderDoc(at({ ...bare, summary: "" }))).toContain("(Only the title and link are redistributed");
  });

  it("groups related documents by relation and direction", () => {
    const x = (o: Partial<Related>): Related => ({ id: "i", rel: "maps-to", direction: "out", via: "r", depth: 1, title: null, kind: null, url: null, source: null, ...o });
    expect(renderRelated(at({ id: "r", title: null, related: [] }))).toBe(`Nothing linked to r.${TRAILER}`);
    expect(renderRelated(at({ id: "r", title: "Root", related: [x({ id: "a", title: "A", url: "https://a" }), x({ id: "b" }), x({ id: "c", direction: "in", depth: 2, via: "a" })] }))).toBe(
      `Root [r]\n\nmaps-to:\n  - a  A  https://a\n  - b\nmaps-to (from) via a:\n  - c${TRAILER}`,
    );
    expect(renderRelated(at({ id: "r", title: null, related: [x({})] }))).toMatch(/^r\n\n/);
  });
});

describe("vulnerabilities", () => {
  const v: VulnView = {
    id: "CVE-1", aliases: ["GHSA-1"], summary: "Short", details: "Long", published: "2099-01-01", modified: "2099-01-02", withdrawn: "2099-01-03", severity: "HIGH",
    cvss: { score: 8, vector: "V" }, kev: { dateAdded: "d1", dueDate: "d2", ransomware: "Known", action: "Patch", name: "N" }, epss: { score: 0.5, percentile: 0.9, date: "d3" },
    weaknesses: [{ id: "cwe:1", title: "W" }, { id: "cwe:2", title: null }], affected: [{ ecosystem: "npm", name: "p" }], products: [{ vendor: "Acme", product: "W", versions: "1" }, { product: "Z" }],
    references: ["https://r"], records: [{ id: "CVE-1", source: "cve", url: null }],
  };

  it("renders every field", () => {
    const out = renderVuln(at(v));
    for (const line of [
      "# CVE-1 (withdrawn / rejected)", "aliases: GHSA-1", "summary: Short", "severity: HIGH · CVSS 8 (V)", "known exploited (CISA KEV): YES, added d1, due d2, used in ransomware. Required action: Patch",
      "EPSS: 50.000% probability of exploitation in the next 30 days (percentile 90.00, d3)", "published: 2099-01-01 · modified: 2099-01-02", "weaknesses: W [cwe:1]; cwe:2", "  - npm p", "  - Acme W: 1", "  - Z", "  - https://r", "Records: CVE-1 (cve)", "For guidance: related cwe:1",
    ]) expect(out.split("\n")).toContain(line);
  });

  it("leaves out what is unknown", () => {
    const out = renderVuln(at({ ...v, aliases: [], summary: "Long", published: null, withdrawn: null, severity: null, cvss: { score: NaN, vector: null }, kev: null, epss: null, weaknesses: [], affected: [], products: [], references: [] }));
    expect(out).toContain("# CVE-1\n\nseverity: unknown · CVSS ?\nknown exploited (CISA KEV): no\nEPSS: no score\n");
    expect(out).not.toMatch(/aliases:|summary:|published:|weaknesses:|Affected|References|guidance/);
    expect(renderVuln(at({ ...v, cvss: null, modified: null, kev: { ...v.kev!, ransomware: "Unknown" } }))).toMatch(/severity: HIGH\n.*due d2\. Required[\s\S]*published: 2099-01-01\n/);
  });

  it("lists a package's vulnerabilities", () => {
    const p: PackageVuln = { id: "MAL-1", aliases: ["a", "b", "c", "d"], summary: "Bad", severity: "CRITICAL", affected: "unknown", fixed: "2", kev: true, epss: 0.25, url: null, malicious: true };
    const pkg = { ecosystem: "npm", name: "p", version: "1" };
    expect(renderPackage(at({ package: pkg, vulns: [] }))).toContain("npm p@1: no known vulnerabilities affecting this version in");
    expect(renderPackage(at({ package: { ...pkg, version: undefined }, vulns: [] }))).toContain("npm p: no known vulnerabilities in");
    expect(renderPackage(at({ package: pkg, vulns: [p] }))).toContain("npm p@1: 1 affecting this version\n- MALICIOUS PACKAGE MAL-1 (a, b, c) CRITICAL KEV EPSS 25.0% (version match unknown) · fixed in 2\n  Bad");
    const plain: PackageVuln = { ...p, id: "G-1", aliases: [], severity: null, affected: true, fixed: undefined, kev: false, epss: null, malicious: false };
    expect(renderPackage(at({ package: { ...pkg, version: undefined }, vulns: [plain] }))).toContain("npm p: 1 known\n- G-1 \n  Bad");
  });

  it("lists recent vulnerabilities", () => {
    const r: RecentVuln = { id: "CVE-1", summary: "S", severity: "HIGH", cvss: 8.1, published: "2099-01-01T00:00:00Z", modified: null, kev: true, epss: 0.1, url: null };
    expect(renderRecent(at([]))).toBe(`None.${TRAILER}`);
    expect(renderRecent(at([r, { ...r, severity: null, cvss: null, kev: false, epss: null, published: null }]))).toBe(`- CVE-1 HIGH 8.1 KEV EPSS 10.0% 2099-01-01\n  S\n- CVE-1  \n  S${TRAILER}`);
  });
});

it("marks stale and failing sources", () => {
  const s = { id: "a", items: 5, lastOk: "2099-01-01T10:20:30Z", redistribute: "full", license: "L", version: "v1", lastError: null, stale: false } as unknown as SourceStatus;
  const [ok, bad, err] = renderSources([s, { ...s, stale: true, lastOk: null, version: null, lastError: "down" }]).split("\n");
  expect(ok).toMatch(/^ {2}a +5 {2}2099-01-01T10:20 {2}full {4}L {2}\[v1\]$/);
  expect(bad).toMatch(/^! a .*never .*L$/);
  expect(err).toBe("    last error: down");
});
