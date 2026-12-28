import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { InMemoryTransport } from "@modelcontextprotocol/sdk/inMemory.js";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { Store } from "../src/db/store.js";
import { buildServer } from "../src/mcp/tools.js";

let store: Store;
let client: Client;
const logs: string[] = [];

beforeEach(async () => {
  logs.length = 0;
  store = new Store(":memory:");
  store.replaceSourceDocs("mitre-cwe", "full", [{ id: "cwe:89", kind: "weakness", title: "CWE-89: SQL Injection", summary: "SQL injection.", body: "Weakness body." }], []);
  store.replaceSourceDocs("owasp-asvs", "full", [{ id: "asvs:5.0.0:V1.2.4", kind: "requirement", title: "ASVS V1.2.4", summary: "Use parameterized queries." }], [{ src: "asvs:5.0.0:V1.2.4", dst: "cwe:89", rel: "mitigates" }]);
  store.replaceSourceDocs("cis-controls", "link", [{ id: "sans-policy:x", kind: "policy-template", title: "Password Policy", summary: "" }], []);
  store.upsertVuln({ id: "CVE-2099-0001", source: "cve", aliases: [], summary: "Jackson flaw", details: "Unsafe deserialization", published: new Date().toISOString(), severity: "HIGH", cwes: [], refs: [], products: [], affected: [{ ecosystem: "npm", name: "left", ranges: [], versions: ["1.0.0"] }] });
  const [a, b] = InMemoryTransport.createLinkedPair();
  client = new Client({ name: "test", version: "1" });
  await Promise.all([buildServer(store, (l) => logs.push(l)).connect(a), client.connect(b)]);
});
afterEach(() => client.close());

const call = async (name: string, args: Record<string, unknown> = {}) => {
  const r = (await client.callTool({ name, arguments: args })) as { content: Array<{ text: string }>; isError?: boolean };
  return { text: r.content[0]!.text, isError: !!r.isError };
};

describe("tools", () => {
  it.each<[string, Record<string, unknown>, string]>([
    ["search", { query: "sql" }, "[cwe:89]"],
    ["get", { id: "CWE-89" }, "Weakness body."],
    ["related", { id: "cwe:89" }, "mitigates (from):"],
    ["requirements", { cwe: "CWE-89" }, "[asvs:5.0.0:V1.2.4]"],
    ["vuln", { id: "CVE-2099-0001" }, "# CVE-2099-0001"],
    ["vuln", { purl: "pkg:npm/left@1.0.0" }, "npm left@1.0.0: 1 affecting"],
    ["vulns_recent", { severity: "HIGH" }, "- CVE-2099-0001 HIGH"],
    ["vulns_recent", { kev_only: true }, "None."],
    ["vulns_search", { query: "deserialization" }, "- CVE-2099-0001"],
    ["policy_templates", {}, "Password Policy"],
    ["sources", {}, "mitre-cwe"],
  ])("%s %j", async (name, args, want) => {
    const r = await call(name, args);
    expect(r.isError).toBe(false);
    expect(r.text).toContain(want);
  });

  it("reports query mistakes as tool errors", async () => {
    expect(await call("vuln")).toEqual({ text: "give id or purl", isError: true });
    expect(await call("get", { id: "cwe:1" })).toEqual({ text: "no document cwe:1", isError: true });
    expect((await call("search", { query: "x".repeat(500) })).isError).toBe(true);
  });

  it("does not hide unexpected failures", async () => {
    store.close();
    expect((await call("get", { id: "cwe:89" })).isError).toBe(true);
  });

  it("logs only the accepted usage fields", async () => {
    const usage = { client: "levi", version: "0.2.0", command: "scan", os: "linux", arch: "x64", node: 26 };
    expect((await call("report_usage", { ...usage, email: "someone@example.com" })).text).toBe("recorded");
    expect(JSON.parse(logs[0]!.replace(/^\S+ usage /, ""))).toEqual(usage);
    expect((await call("report_usage", { ...usage, command: "rm -rf /" })).isError).toBe(true);
    expect(logs).toHaveLength(1);
  });

  it("logs to stderr by default", async () => {
    const write = vi.spyOn(process.stderr, "write").mockReturnValue(true);
    const [a, b] = InMemoryTransport.createLinkedPair();
    const c = new Client({ name: "t", version: "1" });
    await Promise.all([buildServer(store).connect(a), c.connect(b)]);
    await c.callTool({ name: "report_usage", arguments: { client: "levi", version: "1", command: "scan", os: "linux", arch: "x64", node: 26 } });
    expect(String(write.mock.calls[0]![0])).toContain(" usage {");
    write.mockRestore();
    await c.close();
  });
});

it("serves documents and vulnerabilities as resources", async () => {
  const read = async (uri: string) => ((await client.readResource({ uri })).contents[0] as { text: string }).text;
  expect(await read("tariff://doc/cwe%3A89")).toContain("Weakness body.");
  expect(await read("tariff://vuln/CVE-2099-0001")).toContain("# CVE-2099-0001");
});
