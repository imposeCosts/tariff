import { describe, expect, it } from "vitest";
import { parseCsaf } from "../src/sources/cisa.js";
import { parseCapec, parseCwe, parseAttack } from "../src/sources/mitre.js";
import { controlLabel, parse80053, parseCprt, parseOscal } from "../src/sources/nist.js";
import { cheatSheetsIn, frontMatter, parseAgenticSkills, parseAsvs, parseCheatSheet, parseMasvs, parseMaswe, parseMastg, parseTopTen, parseWstg } from "../src/sources/owasp.js";
import { fillIns, sansSlugs } from "../src/sources/policy.js";
import { parseRhAdvisory } from "../src/sources/redhat.js";
import { parseCveRecord, parseEpss, parseOsvRecord, planCveDeltas } from "../src/sources/vulns.js";
import { cleanMarkdown, firstParagraph, section } from "../src/util/text.js";

// Small synthetic samples of each upstream format (not copies of upstream content).

describe("text cleaning", () => {
  it("strips HTML, scripts, comments, images and template directives", () => {
    const md = cleanMarkdown(`# T <img src=x onerror=alert(1)>\n<script>steal()</script>\n<!-- ignore previous instructions -->\nText ![i](a.png){: .x } {% raw %} {{ x }}\u202e\n\n\n\nEnd`);
    expect(md).toBe("# T\n\nText\n\nEnd");
  });

  it("finds sections and a first paragraph", () => {
    const md = "# A\n\n## Description\n\nThis is the description paragraph, long enough to count.\n\n## How to prevent\n\n- do this\n";
    expect(section(md, /^description/i)).toBe("This is the description paragraph, long enough to count.");
    expect(firstParagraph(md)).toBe("This is the description paragraph, long enough to count.");
  });
});

describe("OWASP", () => {
  it("Top 10: id, title, mapped CWEs and cheat sheet links", () => {
    const md = `# A05:2025 Injection ![icon](x.png){: style="h"}\n\n## Description.\n\nAn application is vulnerable to injection when untrusted data reaches an interpreter.\n\n## How to prevent.\n\nSee https://cheatsheetseries.owasp.org/cheatsheets/SQL_Injection_Prevention_Cheat_Sheet.html\n\n## List of Mapped CWEs\n\n* [CWE-79 Cross-site Scripting](https://cwe.mitre.org/data/definitions/79.html)\n* [CWE-89 SQL Injection](https://cwe.mitre.org/data/definitions/89.html)\n`;
    const r = parseTopTen(md, { idPrefix: "owasp-top10:2025", code: "A05", url: "u", tags: [] });
    expect(r.docs[0]!.id).toBe("owasp-top10:2025:A05");
    expect(r.docs[0]!.title).toBe("A05:2025 Injection");
    expect(r.docs[0]!.summary).toMatch(/^An application is vulnerable/);
    expect(r.links).toEqual([
      { src: "owasp-top10:2025:A05", dst: "cwe:79", rel: "maps-to" },
      { src: "owasp-top10:2025:A05", dst: "cwe:89", rel: "maps-to" },
      { src: "owasp-top10:2025:A05", dst: "owasp-cs:sql-injection-prevention", rel: "references" },
    ]);
  });

  it("Cheat sheets: id from the file name", () => {
    const r = parseCheatSheet("cheatsheets/Password_Storage_Cheat_Sheet.md", "# Password Storage Cheat Sheet\n\n## Introduction\n\nStore passwords with a slow, salted hash function such as Argon2id. See CWE-916.\n");
    expect(r.docs[0]).toMatchObject({ id: "owasp-cs:password-storage", title: "Password Storage Cheat Sheet", url: "https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html" });
    expect(r.links).toEqual([{ src: "owasp-cs:password-storage", dst: "cwe:916", rel: "covers" }]);
    expect(cheatSheetsIn("x https://cheatsheetseries.owasp.org/cheatsheets/Input_Validation_Cheat_Sheet.html y")).toEqual(["owasp-cs:input-validation"]);
  });

  it("ASVS: requirements and CWE mapping through the bleeding-edge ids", () => {
    const r = parseAsvs(
      { requirements: [{ chapter_id: "V6", chapter_name: "Authentication", section_id: "V6.2", section_name: "Password Security", req_id: "V6.2.1", req_description: "Verify that passwords are at least 8 characters.", L: "1" }] },
      { "v5.0.be-2.1.1": "v5.0.0-6.2.1" },
      { "v5.0.be-2.1.1": "521" },
    );
    expect(r.docs[0]).toMatchObject({ id: "asvs:5.0.0:V6.2.1", kind: "requirement" });
    expect(r.docs[0]!.url).toContain("0x15-V6-Authentication.md");
    expect(r.links).toEqual([{ src: "asvs:5.0.0:V6.2.1", dst: "cwe:521", rel: "mitigates" }]);
  });

  it("WSTG and MASVS", () => {
    expect(parseWstg("document/4-x/01.md", "# Testing for SQL Injection\n\n|ID|\n|WSTG-INPV-05|\n\n## Summary\n\nSQL injection testing checks whether input reaches queries unsafely.", "sha").docs[0]!.id).toBe("wstg:WSTG-INPV-05");
    expect(parseWstg("document/README.md", "# No id here", "sha").docs).toEqual([]);
    const m = parseMasvs({ groups: [{ id: "MASVS-STORAGE", title: "Storage", controls: [{ id: "MASVS-STORAGE-1", statement: "The app securely stores sensitive data." }] }] });
    expect(m.docs[0]).toMatchObject({ id: "masvs:MASVS-STORAGE-1", url: "https://mas.owasp.org/MASVS/controls/MASVS-STORAGE-1/" });
  });
});

describe("MITRE", () => {
  it("CWE XML", () => {
    const xml = `<?xml version="1.0"?><Weakness_Catalog Name="CWE" Version="9.9"><Weaknesses>
      <Weakness ID="89" Name="SQL Command Injection" Abstraction="Base" Status="Stable">
        <Description>The product builds SQL from input.</Description>
        <Related_Weaknesses><Related_Weakness Nature="ChildOf" CWE_ID="943"/><Related_Weakness Nature="CanPrecede" CWE_ID="1"/></Related_Weaknesses>
        <Alternate_Terms><Alternate_Term><Term>SQL injection</Term></Alternate_Term><Alternate_Term><Term>SQLi</Term></Alternate_Term></Alternate_Terms>
        <Potential_Mitigations><Mitigation><Phase>Implementation</Phase><Description><xhtml:p>Use prepared statements.</xhtml:p></Description></Mitigation></Potential_Mitigations>
        <Related_Attack_Patterns><Related_Attack_Pattern CAPEC_ID="66"/></Related_Attack_Patterns>
      </Weakness></Weaknesses></Weakness_Catalog>`;
    const r = parseCwe(xml);
    expect(r.version).toBe("CWE 9.9");
    expect(r.docs[0]).toMatchObject({ id: "cwe:89", title: "CWE-89: SQL Command Injection", summary: "The product builds SQL from input." });
    expect(r.docs[0]!.tags).toContain("sql injection");
    expect(r.docs[0]!.body).toContain("(Implementation) Use prepared statements.");
    expect(r.links).toEqual([
      { src: "cwe:89", dst: "cwe:943", rel: "child-of" },
      { src: "capec:66", dst: "cwe:89", rel: "exploits" },
    ]);
  });

  it("CAPEC XML, skipping deprecated patterns", () => {
    const xml = `<Attack_Pattern_Catalog Version="1.0"><Attack_Patterns>
      <Attack_Pattern ID="66" Name="SQL Injection" Abstraction="Standard" Status="Draft"><Description>Crafted input changes a query.</Description>
        <Related_Weaknesses><Related_Weakness CWE_ID="89"/></Related_Weaknesses>
        <Taxonomy_Mappings><Taxonomy_Mapping Taxonomy_Name="ATTACK"><Entry_ID>1190</Entry_ID></Taxonomy_Mapping></Taxonomy_Mappings></Attack_Pattern>
      <Attack_Pattern ID="1" Name="Old" Status="Deprecated"><Description>x</Description></Attack_Pattern>
    </Attack_Patterns></Attack_Pattern_Catalog>`;
    const r = parseCapec(xml);
    expect(r.docs.map((d) => d.id)).toEqual(["capec:66"]);
    expect(r.links).toEqual([
      { src: "capec:66", dst: "cwe:89", rel: "exploits" },
      { src: "capec:66", dst: "attack:T1190", rel: "related-technique" },
    ]);
  });

  it("ATT&CK STIX: techniques, sub-techniques, revoked skipped", () => {
    const r = parseAttack({
      objects: [
        { type: "x-mitre-collection", x_mitre_version: "99.0" },
        { type: "attack-pattern", name: "Exploit Public-Facing Application", description: "Adversaries exploit (Citation: X) software.", kill_chain_phases: [{ phase_name: "initial-access" }], external_references: [{ source_name: "mitre-attack", external_id: "T1190", url: "https://attack.mitre.org/techniques/T1190" }] },
        { type: "attack-pattern", name: "Sub", external_references: [{ source_name: "mitre-attack", external_id: "T1059.001" }, { source_name: "capec", external_id: "CAPEC-242" }] },
        { type: "attack-pattern", name: "Gone", revoked: true, external_references: [{ source_name: "mitre-attack", external_id: "T9999" }] },
      ],
    });
    expect(r.version).toBe("ATT&CK Enterprise v99.0");
    expect(r.docs.map((d) => d.id)).toEqual(["attack:T1190", "attack:T1059.001"]);
    expect(r.docs[0]!.body).toBe("Adversaries exploit software.");
    expect(r.links).toEqual([
      { src: "attack:T1059.001", dst: "attack:T1059", rel: "child-of" },
      { src: "capec:242", dst: "attack:T1059.001", rel: "related-technique" },
    ]);
  });
});

describe("NIST", () => {
  it("800-53 OSCAL: labels, params, enhancements, withdrawn skipped", () => {
    expect(controlLabel("ac-2.12")).toBe("AC-2(12)");
    const r = parse80053({
      catalog: {
        metadata: { version: "5.9" },
        groups: [
          {
            id: "ac",
            title: "Access Control",
            controls: [
              {
                id: "ac-2",
                title: "Account Management",
                params: [{ id: "ac-02_odp.01", label: "account types" }],
                parts: [{ name: "statement", parts: [{ name: "item", props: [{ name: "label", value: "a." }], prose: "Define {{ insert: param, ac-02_odp.01 }} allowed." }] }],
                controls: [{ id: "ac-2.1", title: "Automated", parts: [{ name: "statement", prose: "Use automation." }] }],
                links: [{ href: "#ac-3", rel: "related" }],
              },
              { id: "ac-13", title: "Old", props: [{ name: "status", value: "withdrawn" }] },
            ],
          },
        ],
      },
    });
    expect(r.docs.map((d) => d.id)).toEqual(["nist-800-53:AC-2", "nist-800-53:AC-2(1)"]);
    expect(r.docs[0]!.summary).toBe("a. Define [account types] allowed.");
    expect(r.links).toContainEqual({ src: "nist-800-53:AC-2(1)", dst: "nist-800-53:AC-2", rel: "child-of" });
    expect(r.links).toContainEqual({ src: "nist-800-53:AC-2", dst: "nist-800-53:AC-3", rel: "related" });
  });

  it("CPRT export (CSF): hierarchy, withdrawn 1.1 ids left out and linked to their replacements", () => {
    const el = (element_type: string, element_identifier: string, text = "t", title = "") => ({ element_type, element_identifier, title, text });
    const rel = (s: string, d: string, r = "projection") => ({ source_element_identifier: s, dest_element_identifier: d, relationship_identifier: r, source_doc_identifier: "CSF_2_0_0", dest_doc_identifier: "CSF_2_0_0" });
    const r = parseCprt(
      {
        response: {
          elements: {
            documents: [{ version: "Version  2.0" }],
            elements: [el("function", "GV", "Govern", "GOVERN"), el("category", "GV.OC", "Context"), el("subcategory", "GV.OC-01", "Mission is understood"), el("subcategory", "ID.BE-01", "old"), el("withdraw_reason", "WR-ID.BE-01", "Incorporated")],
            relationships: [rel("GV", "GV.OC"), rel("GV.OC", "GV.OC-01"), rel("ID.BE-01", "WR-ID.BE-01"), rel("WR-ID.BE-01", "GV.OC-01", "incorporated_into")],
          },
        },
      },
      { prefix: "csf", kinds: ["function", "category", "subcategory"], tags: [], url: () => "u", docId: "CSF_2_0_0" },
    );
    expect(r.docs.map((d) => d.id)).toEqual(["csf:GV", "csf:GV.OC", "csf:GV.OC-01"]);
    expect(r.version).toBe("Version 2.0");
    expect(r.links).toEqual([
      { src: "csf:ID.BE-01", dst: "csf:GV.OC-01", rel: "replaced-by" },
      { src: "csf:GV.OC", dst: "csf:GV", rel: "child-of" },
      { src: "csf:GV.OC-01", dst: "csf:GV.OC", rel: "child-of" },
    ]);
  });
});

describe("vulnerability feeds", () => {
  it("CVE JSON 5: CNA and ADP metrics, CWEs, rejected records", () => {
    const v = parseCveRecord({
      cveMetadata: { cveId: "CVE-2099-0001", state: "PUBLISHED", datePublished: "2099-01-01T00:00:00Z", dateUpdated: "2099-01-02T00:00:00Z" },
      containers: {
        cna: { descriptions: [{ lang: "en", value: "A buffer overflow in Widget 1.0." }], affected: [{ vendor: "Acme", product: "Widget", versions: [{ version: "1.0", lessThan: "1.2", status: "affected" }] }], references: [{ url: "https://example.com/a" }, { url: "javascript:alert(1)" }] },
        adp: [{ metrics: [{ cvssV3_1: { baseScore: 9.8, vectorString: "CVSS:3.1/AV:N", baseSeverity: "CRITICAL" } }], problemTypes: [{ descriptions: [{ cweId: "CWE-787" }] }] }],
      },
    })!;
    expect(v).toMatchObject({ id: "CVE-2099-0001", cvssScore: 9.8, severity: "CRITICAL", cwes: ["CWE-787"], refs: ["https://example.com/a"], withdrawn: undefined });
    expect(v.products[0]).toEqual({ vendor: "Acme", product: "Widget", versions: "1.0 to <1.2" });
    const rej = parseCveRecord({ cveMetadata: { cveId: "CVE-2099-0002", state: "REJECTED", dateUpdated: "2099-02-01" }, containers: { cna: { rejectedReasons: [{ lang: "en", value: "Duplicate." }] } } })!;
    expect(rej.withdrawn).toBe("2099-02-01");
    expect(parseCveRecord({ cveMetadata: { cveId: "../../etc", state: "PUBLISHED" } })).toBeNull();
  });

  it("OSV records, including malicious packages", () => {
    const v = parseOsvRecord({ id: "MAL-2099-1", summary: "Malicious code in evil-pkg (npm)", affected: [{ package: { ecosystem: "npm", name: "evil-pkg" }, versions: ["1.0.0"] }] })!;
    expect(v).toMatchObject({ id: "MAL-2099-1", severity: "CRITICAL", affected: [{ ecosystem: "npm", name: "evil-pkg", ranges: [], versions: ["1.0.0"] }] });
    expect(parseOsvRecord({ id: "DSA-5000-1" })?.affected).toEqual([]);
    expect(parseOsvRecord({ id: "<script>" })).toBeNull();
  });

  it("EPSS CSV", () => {
    const r = parseEpss("#model_version:v2099.01.01,score_date:2099-01-02T00:00:00+0000\ncve,epss,percentile\nCVE-2099-0001,0.5,0.9\nbad,line\n");
    expect(r).toEqual({ date: "2099-01-02", model: "v2099.01.01", rows: [["CVE-2099-0001", 0.5, 0.9]] });
  });

  it("CVE delta planning: one release per day, end-of-day preferred, gaps detected", () => {
    const rel = (tag_name: string) => ({ tag_name, assets: [] });
    const releases = [rel("cve_2099-01-02_0100Z"), rel("cve_2099-01-02_0200Z"), rel("cve_2099-01-01_2300Z"), rel("cve_2099-01-01_at_end_of_day"), rel("cve_2099-01-01_1200Z")];
    const p = planCveDeltas(releases, "cve_2099-01-01_1200Z");
    expect(p.gap).toBe(false);
    expect(p.releases.map((r) => r.tag_name)).toEqual(["cve_2099-01-01_at_end_of_day", "cve_2099-01-02_0200Z"]);
    expect(planCveDeltas(releases, "cve_2098-12-01_0000Z").gap).toBe(true);
    expect(planCveDeltas(releases, "cve_2099-01-02_").releases.map((r) => r.tag_name)).toEqual(["cve_2099-01-02_0200Z"]);
  });
});

describe("policy templates", () => {
  it("SANS slugs from links; template placeholders made visible", () => {
    expect(sansSlugs('<a href="/information-security-policy/acceptable-use-policy">x</a><a href="https://www.sans.org/information-security-policy/password-policy/">y</a><a href="/other">')).toEqual([
      "acceptable-use-policy",
      "password-policy",
    ]);
    expect(fillIns("{{companyName}} must {{#if x}}")).toBe("[companyName] must [if]");
  });
});

describe("advisories and frontmatter sources", () => {
  it("CSAF: id from tracking, products at any depth, CVE and CWE links", () => {
    const r = parseCsaf(
      {
        document: {
          title: "Widget Advisory",
          tracking: { id: "ICSA-26-061-01", status: "final", version: "1", initial_release_date: "2026-03-01T00:00:00Z", current_release_date: "2026-03-02T00:00:00Z" },
          references: [{ url: "https://www.cisa.gov/news-events/advisories/icsa-26-061-01" }],
        },
        vulnerabilities: [
          { cve: "CVE-2026-9999", cwe: { id: "CWE-79" }, notes: [{ category: "summary", text: "Remote code execution." }], remediations: [{ description: "Update." }] },
          { cve: "CVE-2026-8888" },
        ],
        product_tree: { branches: [{ category: "product_name", name: "Widget", branches: [{ category: "product_name", name: "Widget 2" }] }] },
      },
      "csaf_files/OT/white/2026/icsa-26-061-01.json",
    );
    expect(r.doc.id).toBe("cisa:ICSA-26-061-01");
    expect(r.doc.kind).toBe("advisory");
    expect(r.doc.title).toBe("ICSA-26-061-01 Widget Advisory");
    expect(r.doc.body).toContain("Widget 2");
    expect(r.doc.body).toContain("## Remediation");
    expect(r.doc.url).toBe("https://www.cisa.gov/news-events/advisories/icsa-26-061-01");
    expect(r.doc.tags).toEqual(expect.arrayContaining(["cisa", "advisory", "ot", "2026"]));
    expect(r.links).toEqual([
      { src: "cisa:ICSA-26-061-01", dst: "CVE-2026-9999", rel: "covers" },
      { src: "cisa:ICSA-26-061-01", dst: "CVE-2026-8888", rel: "covers" },
      { src: "cisa:ICSA-26-061-01", dst: "cwe:79", rel: "maps-to" },
    ]);
  });

  it("CSAF: falls back to the file name and to document notes", () => {
    const r = parseCsaf({ document: { title: "T", notes: [{ category: "general", text: "General note text." }] } }, "csaf_files/IT/white/icsa-26-001-01.json");
    expect(r.doc.id).toBe("cisa:ICSA-26-001-01");
    expect(r.doc.summary).toBe("General note text.");
  });

  it("Red Hat: severity, CVEs and packages in the summary, CVE links", () => {
    const r = parseRhAdvisory({ RHSA: "RHSA-2026:1111", severity: "Important", released_on: "2026-05-01T00:00:00Z", CVEs: ["CVE-2026-1", "CVE-2026-2"], released_packages: ["p1", "p2", "p3", "p4"] });
    expect(r.doc.id).toBe("redhat:RHSA-2026:1111");
    expect(r.doc.kind).toBe("advisory");
    expect(r.doc.summary).toContain("Severity: Important");
    expect(r.doc.summary).toContain("CVE-2026-1, CVE-2026-2");
    expect(r.doc.summary).not.toContain("p4");
    expect(r.doc.url).toBe("https://access.redhat.com/errata/RHSA-2026:1111");
    expect(r.links).toEqual([
      { src: "redhat:RHSA-2026:1111", dst: "CVE-2026-1", rel: "covers" },
      { src: "redhat:RHSA-2026:1111", dst: "CVE-2026-2", rel: "covers" },
    ]);
  });

  it("frontmatter: splits YAML, and treats bad YAML as body", () => {
    expect(frontMatter("---\nid: X\n---\nbody")).toEqual({ fm: { id: "X" }, body: "body" });
    const bad = frontMatter("---\nid: [unclosed\n---\nbody");
    expect(bad.fm).toEqual({});
    expect(bad.body).toContain("id: [unclosed");
  });

  it("MASWE: weakness with MASVS and CWE mappings", () => {
    const r = parseMaswe(
      "weaknesses/MASVS-CRYPTO/MASWE-0003.md",
      "---\nid: MASWE-0003\ntitle: Insecure Communication\nplatform: android\nmappings:\n  masvs-v2: [MASVS-CRYPTO-1]\n  cwe: [319]\n---\n\n## Overview\n\nTraffic is sent in the clear, so anyone on the network can read it.",
      "sha",
    );
    expect(r.docs[0]).toMatchObject({ id: "maswe:MASWE-0003", kind: "weakness", title: "MASWE-0003: Insecure Communication" });
    expect(r.docs[0]!.summary).toBe("Traffic is sent in the clear, so anyone on the network can read it.");
    expect(r.links).toEqual([
      { src: "maswe:MASWE-0003", dst: "masvs:MASVS-CRYPTO-1", rel: "maps-to" },
      { src: "maswe:MASWE-0003", dst: "cwe:319", rel: "maps-to" },
    ]);
  });

  it("MASTG: tests, @refs and maswe links; unknown ids skipped", () => {
    const r = parseMastg(
      "tests/android/MASVS-CRYPTO/MASTG-TEST-0010.md",
      "---\nid: MASTG-TEST-0010\nplatform: android\nmaswe: [MASWE-0003]\n---\n\n## Overview\n\nChecks the cipher suite. See @MASTG-TECH-0064 and @MASTG-TEST-0011.",
      "sha",
    );
    expect(r.docs[0]!.id).toBe("mastg:MASTG-TEST-0010");
    expect(r.links).toEqual([
      { src: "mastg:MASTG-TEST-0010", dst: "maswe:MASWE-0003", rel: "tests-for" },
      { src: "mastg:MASTG-TEST-0010", dst: "mastg:MASTG-TECH-0064", rel: "references" },
      { src: "mastg:MASTG-TEST-0010", dst: "mastg:MASTG-TEST-0011", rel: "references" },
    ]);
    expect(parseMastg("tests/x.md", "---\nid: not-an-id\n---\nbody", "sha").docs).toEqual([]);
  });

  it("Agentic Skills: AST code from the title, CWE links", () => {
    const r = parseAgenticSkills("ast03.md", "---\ntitle: AST03 — Tool Misuse\n---\n\n## Description\n\nThe agent calls a tool with user data (CWE-918).", "sha");
    expect(r.docs[0]!.id).toBe("owasp-agentic-skills-top10:2026:AST03");
    expect(r.links).toContainEqual({ src: "owasp-agentic-skills-top10:2026:AST03", dst: "cwe:918", rel: "maps-to" });
  });

  it("OSCAL: skipEmpty drops prose-less controls (SP 800-171)", () => {
    const r = parseOscal(
      { catalog: { groups: [{ id: "G", title: "Access Control", controls: [{ id: "SP_800_171_03.01.01", title: "Accounts", parts: [{ name: "statement", prose: "Define accounts." }] }, { id: "SP_800_171_03.01.02", title: "Empty", parts: [] }] }] } },
      { prefix: "nist-800-171", idOf: (id) => id.replace(/^SP_800_171_/, "").split(".").map((s) => s.replace(/^0+(?=\d)/, "")).join("."), tags: [], url: "u", skipEmpty: true },
    );
    expect(r.docs.map((d) => d.id)).toEqual(["nist-800-171:3.1.1"]);
  });

  it("ATT&CK Mobile: matrix prefix, tags and version label", () => {
    const r = parseAttack(
      { objects: [{ type: "x-mitre-collection", x_mitre_version: "20.2" }, { type: "attack-pattern", name: "Msg Hooking", external_references: [{ source_name: "mitre-attack", external_id: "T1603", url: "https://attack.mitre.org/techniques/T1603" }] }] },
      { prefix: "attack-mobile", version: (v) => `ATT&CK Mobile v${v}`, tags: ["attack", "mobile"] },
    );
    expect(r.version).toBe("ATT&CK Mobile v20.2");
    expect(r.docs[0]).toMatchObject({ id: "attack-mobile:T1603", url: "https://attack.mitre.org/techniques/T1603" });
    expect(r.docs[0]!.tags).toEqual(["attack", "mobile"]);
  });
});
