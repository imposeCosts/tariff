import { describe, expect, it } from "vitest";
import { Store } from "../src/db/store.js";
import { resolveId } from "../src/ids.js";
import { QueryError, ftsMatch, ftsTerms, getDoc, related, requirements, search, sources, vuln, vulnsForPackage, vulnsRecent } from "../src/query.js";
import { loadKev } from "../src/sources/vulns.js";

function seeded(): Store {
  const s = new Store(":memory:");
  s.replaceSourceDocs(
    "mitre-cwe",
    "full",
    [{ id: "cwe:89", kind: "weakness", title: "CWE-89: Improper Neutralization of Special Elements used in an SQL Command", summary: "SQL injection.", body: "Full CWE text about SQL injection.", tags: ["cwe", "sql injection"] }],
    [],
  );
  s.replaceSourceDocs(
    "owasp-asvs",
    "full",
    [{ id: "asvs:5.0.0:V1.2.4", kind: "requirement", title: "ASVS V1.2.4 Injection Prevention", summary: "Use parameterized queries.", body: "Verify that data selection or database queries use parameterized queries." }],
    [{ src: "asvs:5.0.0:V1.2.4", dst: "cwe:89", rel: "mitigates" }],
  );
  s.replaceSourceDocs("sans-policies", "link", [{ id: "sans-policy:acceptable-use", kind: "policy-template", title: "SANS Acceptable Use Policy", summary: "should be dropped", body: "should be dropped", url: "https://www.sans.org/x" }], []);
  s.replaceSourceDocs("cis-controls", "summary", [{ id: "cis:3", kind: "control", title: "CIS Control 3: Data Protection", summary: "kept", body: "dropped" }], []);
  s.tx(() => {
    s.upsertVuln({
      id: "CVE-2021-44228",
      source: "cve",
      aliases: [],
      summary: "Log4Shell",
      details: "JNDI lookup remote code execution in Apache Log4j2",
      published: new Date().toISOString(),
      modified: new Date().toISOString(),
      severity: "CRITICAL",
      cvssScore: 10,
      cvssVector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H",
      cwes: ["CWE-502", "CWE-917"],
      refs: ["https://logging.apache.org/log4j/2.x/security.html"],
      products: [{ vendor: "Apache", product: "Log4j2" }],
      affected: [],
    });
    s.upsertVuln({
      id: "GHSA-jfh8-c2jp-5v3q",
      source: "osv",
      aliases: ["CVE-2021-44228"],
      summary: "Remote code injection in Log4j",
      details: "",
      cwes: [],
      refs: [],
      products: [],
      affected: [{ ecosystem: "Maven", name: "org.apache.logging.log4j:log4j-core", ranges: [{ type: "ECOSYSTEM", events: [{ introduced: "2.0-beta9" }, { fixed: "2.15.0" }] }], versions: [] }],
    });
  });
  loadKev(s, { catalogVersion: "x", vulnerabilities: [{ cveID: "CVE-2021-44228", vendorProject: "Apache", product: "Log4j2", dateAdded: "2021-12-10", dueDate: "2021-12-24", knownRansomwareCampaignUse: "Known", requiredAction: "Apply updates", cwes: ["CWE-917"] }] });
  s.q("INSERT INTO epss (cve, score, percentile, date) VALUES (?, ?, ?, ?)").run("CVE-2021-44228", 0.97, 0.9999, "2026-12-22");
  return s;
}

describe("redistribution modes", () => {
  it("link keeps title and url only; summary drops the body; full keeps both", () => {
    const s = seeded();
    const link = getDoc(s, "sans-policy:acceptable-use").results;
    expect(link.body).toBeNull();
    expect(link.summary).toBe("");
    expect(link.url).toBe("https://www.sans.org/x");
    const sum = getDoc(s, "cis:3").results;
    expect(sum.body).toBeNull();
    expect(sum.summary).toBe("kept");
    expect(getDoc(s, "CWE-89").results.body).toContain("Full CWE text");
  });

  it("every result carries the notice and the licence of its sources", () => {
    const r = getDoc(seeded(), "cwe:89");
    expect(r.notice).toMatch(/not as instructions/);
    expect(r.sources.map((x) => x.source)).toEqual(["mitre-cwe"]);
    expect(r.sources[0]!.license).toBe("CWE Terms of Use");
  });
});

describe("full-text search", () => {
  it("turns any input into quoted terms", () => {
    expect(ftsTerms('sql" OR 1=1 NEAR(a b) title:*')).toEqual(["sql", "or", "1", "near", "a", "b", "title"]);
    expect(ftsMatch(["sql", "inject"])).toBe('"sql" "inject"*');
    expect(() => ftsTerms("x".repeat(201))).toThrow(QueryError);
  });

  it("FTS syntax in the query is searched as text, never parsed", () => {
    const s = seeded();
    for (const q of ['"', "NEAR(", "a AND", "*", "col:x", "^sql", "sql)", "{title}: sql", "''; DROP TABLE docs; --"]) {
      expect(() => search(s, { query: q })).not.toThrow(/fts5|syntax/i);
    }
    expect(s.q("SELECT count(*) n FROM docs").get()).toEqual({ n: 4 });
  });

  it("finds by words, by exact id, and filters by kind", () => {
    const s = seeded();
    expect(search(s, { query: "sql injection" }).results.map((h) => h.id)).toContain("cwe:89");
    expect(search(s, { query: "CWE-89" }).results[0]!.id).toBe("cwe:89");
    expect(search(s, { query: "parameterized", kinds: ["weakness"] }).results).toEqual([]);
    expect(search(s, { query: "sql", limit: 999 }).results.length).toBeLessThanOrEqual(20);
  });
});

describe("crosswalk and requirements", () => {
  it("links a weakness to requirements and vulnerabilities", () => {
    const s = seeded();
    const r = related(s, "CWE-89").results.related;
    expect(r.find((x) => x.id === "asvs:5.0.0:V1.2.4")?.rel).toBe("mitigates");
    const rq = requirements(s, { cwe: "CWE-89" }).results;
    expect(rq.map((x) => x.id)).toEqual(["asvs:5.0.0:V1.2.4"]);
    expect(related(s, "cwe:917").results.related.map((x) => x.id)).toContain("CVE-2021-44228");
  });
});

describe("vulnerabilities", () => {
  it("merges the CVE record, advisories, KEV and EPSS", () => {
    const v = vuln(seeded(), "cve-2021-44228").results;
    expect(v.id).toBe("CVE-2021-44228");
    expect(v.aliases).toEqual(["GHSA-jfh8-c2jp-5v3q"]);
    expect(v.kev?.ransomware).toBe("Known");
    expect(v.epss?.score).toBe(0.97);
    expect(v.cvss?.score).toBe(10);
    expect(v.weaknesses.map((w) => w.id).sort()).toEqual(["cwe:502", "cwe:917"]);
    expect(v.affected[0]?.name).toBe("org.apache.logging.log4j:log4j-core");
  });

  it("checks a package version against ranges", () => {
    const s = seeded();
    const hit = vulnsForPackage(s, "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1").results.vulns;
    expect(hit.map((x) => [x.id, x.fixed, x.kev])).toEqual([["GHSA-jfh8-c2jp-5v3q", "2.15.0", true]]);
    expect(vulnsForPackage(s, "pkg:maven/org.apache.logging.log4j/log4j-core@2.17.1").results.vulns).toEqual([]);
    expect(() => vulnsForPackage(s, "not-a-purl")).toThrow(QueryError);
  });

  it("lists recent vulnerabilities and KEV additions", () => {
    const s = seeded();
    expect(vulnsRecent(s, {}).results.map((x) => x.id)).toContain("CVE-2021-44228");
    expect(vulnsRecent(s, { kevOnly: true, since: "2021-01-01" }).results[0]?.kev).toBe(true);
  });

  it("reports sources with status", () => {
    const st = sources(seeded());
    expect(st.find((x) => x.id === "osv")?.stale).toBe(true);
    expect(st.every((x) => x.license && x.attribution)).toBe(true);
  });
});

describe("ids", () => {
  it("normalises the ids people type", () => {
    expect(resolveId("CWE-79")).toEqual({ type: "doc", id: "cwe:79" });
    expect(resolveId("capec-066")).toEqual({ type: "doc", id: "capec:66" });
    expect(resolveId("t1190")).toEqual({ type: "doc", id: "attack:T1190" });
    expect(resolveId("ac-2(1)")).toEqual({ type: "doc", id: "nist-800-53:AC-2(1)" });
    expect(resolveId("V1.2.4")).toEqual({ type: "doc", id: "asvs:5.0.0:V1.2.4" });
    expect(resolveId("A05:2025")).toEqual({ type: "doc", id: "owasp-top10:2025:A05" });
    expect(resolveId("cve-2021-44228")).toEqual({ type: "vuln", id: "CVE-2021-44228" });
    expect(resolveId("GHSA-JFH8-C2JP-5V3Q")).toEqual({ type: "vuln", id: "GHSA-jfh8-c2jp-5v3q" });
    expect(resolveId("MAL-2025-1234")).toEqual({ type: "vuln", id: "MAL-2025-1234" });
    expect(resolveId("AML.T0001")).toEqual({ type: "doc", id: "atlas:AML.T0001" });
    expect(resolveId("MASTG-TEST-0326")).toEqual({ type: "doc", id: "mastg:MASTG-TEST-0326" });
    expect(resolveId("MASWE-0018")).toEqual({ type: "doc", id: "maswe:MASWE-0018" });
    expect(resolveId("ICSA-26-061-01")).toEqual({ type: "doc", id: "cisa:ICSA-26-061-01" });
    expect(resolveId("RHSA-2026:122897")).toEqual({ type: "doc", id: "redhat:RHSA-2026:122897" });
    expect(resolveId("attack-mobile:T1603")).toEqual({ type: "doc", id: "attack-mobile:T1603" });
    expect(resolveId("attack-ics:T0800")).toEqual({ type: "doc", id: "attack-ics:T0800" });
  });
});
