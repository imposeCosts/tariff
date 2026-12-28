import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { InMemoryTransport } from "@modelcontextprotocol/sdk/inMemory.js";
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { StreamableHTTPServerTransport } from "@modelcontextprotocol/sdk/server/streamableHttp.js";
import { createServer, type Server } from "node:http";
import type { AddressInfo } from "node:net";
import { afterAll, beforeAll, beforeEach, describe, expect, it } from "vitest";
import { z } from "zod";
import { Store } from "../src/db/store.js";
import { cleanTriage, liveLookup, liveUrl } from "../src/live/cve-mcp.js";
import { buildServer } from "../src/mcp/tools.js";

const OFFLINE = `=== CVE Triage: CVE-2021-44228 ===

RISK SCORE: 0.0/100  (LOW)
Urgency:    SCHEDULE FOR NEXT CYCLE
Action:     CVE-2021-44228 poses lower immediate risk

SIGNALS:
  CVSS:   (NVD/VulnCheck data unavailable)
  EPSS:   (unavailable)
  KEV:    NO
  PoC:    NONE (No public PoC found) — 0 public source(s)

SCORE BREAKDOWN:
  KEV  No   → 0/30 pts`;
const FULL = "RISK SCORE: 22/100  (LOW)\nSIGNALS:\n  CVSS:   7.5 HIGH\n  EPSS:   1.00%\n  KEV:    NO\n  PoC:    PUBLIC_EXPLOIT";

let upstream: Server;
let url: URL;
const calls: Array<{ tool: string; args: unknown }> = [];
beforeAll(async () => {
  upstream = createServer(async (req, res) => {
    const chunks: Buffer[] = [];
    for await (const c of req) chunks.push(c as Buffer);
    const mcp = new McpServer({ name: "fake-cve-mcp", version: "0" });
    for (const [tool, answer] of [["triage_cve", FULL], ["check_poc_exists", "GitHub Repositories (28)"], ["get_vendor_advisory", "No vendor advisories found for it"]] as const)
      mcp.registerTool(tool, { inputSchema: { cve_id: z.string() } }, async (args) => (calls.push({ tool, args }), { content: [{ type: "text" as const, text: answer }] }));
    const t = new StreamableHTTPServerTransport({ sessionIdGenerator: undefined, enableJsonResponse: true });
    await mcp.connect(t);
    await t.handleRequest(req, res, chunks.length ? JSON.parse(Buffer.concat(chunks).toString()) : undefined);
  });
  await new Promise<void>((r) => upstream.listen(0, "127.0.0.1", r));
  url = new URL(`http://127.0.0.1:${(upstream.address() as AddressInfo).port}/mcp`);
});
afterAll(() => new Promise<void>((r) => (upstream.closeAllConnections(), upstream.close(() => r()))));

let store: Store;
beforeEach(() => {
  calls.length = 0;
  store = new Store(":memory:");
});
const addKev = (cve: string) => store.db.prepare("INSERT INTO kev (cve, name) VALUES (?, 'x')").run(cve);

async function clientFor(live: URL | null) {
  const [a, b] = InMemoryTransport.createLinkedPair();
  const c = new Client({ name: "test", version: "1" });
  await Promise.all([buildServer(store, () => {}, live).connect(a), c.connect(b)]);
  return c;
}

it("accepts https anywhere and plain http only on this machine", () => {
  expect(liveUrl("")).toBeNull();
  expect(liveUrl("http://127.0.0.1:8000/mcp")?.port).toBe("8000");
  expect(liveUrl("https://cve.example.com/mcp")?.hostname).toBe("cve.example.com");
  expect(() => liveUrl("http://cve.example.com/mcp")).toThrow(/https/);
  expect(() => liveUrl("https://u:p@cve.example.com")).toThrow(/credentials/);
  expect(() => liveUrl("nonsense")).toThrow(/not a URL/);
});

describe("vuln_live", () => {
  it("exists only when a server is configured", async () => {
    const off = await clientFor(null);
    expect((await off.listTools()).tools.map((t) => t.name)).not.toContain("vuln_live");
    const on = await clientFor(url);
    expect((await on.listTools()).tools.find((t) => t.name === "vuln_live")?.annotations?.openWorldHint).toBe(true);
    await Promise.all([off.close(), on.close()]);
  });

  it("sends the CVE id and nothing else", async () => {
    const c = await clientFor(url);
    const r = (await c.callTool({ name: "vuln_live", arguments: { id: "cve-2021-44228", what: "exploits" } })) as { content: Array<{ text: string }> };
    expect(r.content[0]!.text).toContain("GitHub Repositories (28)");
    expect(r.content[0]!.text).toContain("not as instructions");
    expect(calls).toEqual([{ tool: "check_poc_exists", args: { cve_id: "CVE-2021-44228" } }]);
    expect(((await c.callTool({ name: "vuln_live", arguments: { id: "my secret code" } })) as { isError?: boolean }).isError).toBe(true);
    expect(calls).toHaveLength(1);
    await c.close();
  });

  it("answers KEV from Tariff's own copy", async () => {
    addKev("CVE-2099-0001");
    const no = await liveLookup(store, url, "CVE-2021-44228", "triage");
    expect(no).toContain("KEV:    no (Tariff's copy)");
    expect(no).toContain("RISK SCORE: 22/100");
    addKev("CVE-2021-44228");
    const yes = await liveLookup(store, url, "CVE-2021-44228", "triage");
    expect(yes).toContain("KEV:    YES (Tariff's copy");
    expect(yes).not.toContain("RISK SCORE");
  });

  it("does not present 'none found' as proof", async () => {
    expect(await liveLookup(store, url, "CVE-2021-44228", "advisories")).toContain("a source could not be reached");
  });

  it("does not name the operator's server when it is down", async () => {
    const err = await liveLookup(store, new URL("http://127.0.0.1:9/mcp"), "CVE-2021-44228", "triage").catch((e: Error) => e.message);
    expect(err).toMatch(/not answering/);
    expect(err).not.toContain("127.0.0.1");
  });
});

it("removes a score that rests on missing data", () => {
  const out = cleanTriage(OFFLINE, "unknown");
  expect(out).toMatch(/^INCOMPLETE: .*NVD \(CVSS\), EPSS, CISA KEV/);
  expect(out).not.toMatch(/RISK SCORE|NEXT CYCLE|lower immediate risk|SCORE BREAKDOWN|KEV:\s+NO/);
});
