import type { AddressInfo } from "node:net";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { Store } from "../src/db/store.js";
import { RateLimiter } from "../src/http/ratelimit.js";
import { type ServeOptions, createHttpServer } from "../src/http/server.js";

let store: Store;
let servers: Array<ReturnType<typeof createHttpServer>> = [];
let logs: string[];

beforeEach(() => {
  logs = [];
  store = new Store(":memory:");
  store.replaceSourceDocs("mitre-cwe", "full", [{ id: "cwe:89", kind: "weakness", title: "CWE-89: SQL Injection", summary: "SQL injection.", body: "Body." }, { id: "big:1", kind: "guide", title: "Big", summary: "s", body: "é".repeat(200_000) }], []);
  store.replaceSourceDocs("owasp-asvs", "full", [{ id: "asvs:5.0.0:V1.2.4", kind: "requirement", title: "ASVS V1.2.4", summary: "Use parameterized queries." }], [{ src: "asvs:5.0.0:V1.2.4", dst: "cwe:89", rel: "mitigates" }]);
  store.recordResult("mitre-cwe", store.recordAttempt("mitre-cwe"), { ok: true, items: 2 });
  store.recordResult("osv", store.recordAttempt("osv"), { ok: false, error: "down" });
  store.upsertVuln({ id: "CVE-2099-0001", source: "cve", aliases: [], summary: "Jackson flaw", details: "Unsafe deserialization", published: new Date().toISOString(), severity: "HIGH", cwes: [], refs: [], products: [], affected: [{ ecosystem: "npm", name: "left", ranges: [], versions: ["1.0.0"] }] });
});
afterEach(async () => {
  await Promise.all(servers.map((s) => new Promise((r) => s.close(r))));
  servers = [];
});

async function start(o: Partial<ServeOptions> = {}): Promise<string> {
  const s = createHttpServer(store, { host: "127.0.0.1", port: 8787, log: (l) => logs.push(l), ...o });
  servers.push(s);
  await new Promise<void>((r) => s.listen(0, "127.0.0.1", r));
  return `http://127.0.0.1:${(s.address() as AddressInfo).port}`;
}
const json = async (url: string, init?: RequestInit) => {
  const r = await fetch(url, init);
  return { status: r.status, headers: r.headers, body: (await r.json()) as Record<string, any> };
};

describe("REST routes", () => {
  it("answers each route", async () => {
    const b = await start();
    const get = async (p: string) => (await json(b + p)).body.results;
    expect(await get("/v1/docs/cwe%3A89")).toMatchObject({ id: "cwe:89", body: "Body." });
    expect((await get("/v1/docs/cwe:89/related?depth=2&kind=requirement,guide")).related).toHaveLength(1);
    expect((await get("/v1/requirements?cwe=CWE-89&standard=asvs"))[0].id).toBe("asvs:5.0.0:V1.2.4");
    expect(await get("/v1/requirements?topic=parameterized&limit=1")).toHaveLength(1);
    expect(await get("/v1/policies")).toEqual([]);
    expect(await get("/v1/policies?topic=password")).toEqual([]);
    expect(await get("/v1/vulns/recent?severity=high&ecosystem=npm&since=2020-01-01")).toHaveLength(1);
    expect(await get("/v1/vulns/recent?kev=1")).toEqual([]);
    expect(await get("/v1/vulns/search?q=deserialization")).toHaveLength(1);
    expect(await get("/v1/vulns/CVE-2099-0001")).toMatchObject({ severity: "HIGH" });
    expect((await get("/v1/vulns?purl=pkg:npm/left@1.0.0&limit=nonsense")).vulns).toHaveLength(1);
    expect((await json(`${b}/v1/sources`)).body.sources.length).toBeGreaterThan(10);
  });

  it("serves the front page and an OpenAPI document with the public URL", async () => {
    const b = await start();
    expect(await (await fetch(b)).text()).toContain("Tariff: open security knowledge");
    expect((await json(`${b}/openapi.json`)).body.servers).toEqual([{ url: "http://127.0.0.1:8787" }]);
    const pub = await start({ publicUrl: "https://tariff.example" });
    expect((await json(`${pub}/openapi.json`)).body.servers).toEqual([{ url: "https://tariff.example" }]);
  });

  it("answers CORS preflight", async () => {
    const r = await fetch(`${await start()}/mcp`, { method: "OPTIONS" });
    expect([r.status, r.headers.get("access-control-allow-methods")]).toEqual([204, "GET, POST, OPTIONS"]);
  });

  it("exposes metrics by route and source, without ids", async () => {
    const b = await start();
    await fetch(`${b}/v1/docs/cwe%3A89`);
    const m = await (await fetch(`${b}/metrics`)).text();
    expect(m).toContain('tariff_requests_total{route="/v1/docs/:id",status="200"} 1');
    expect(m).toContain('tariff_source_items{source="mitre-cwe"} 2');
    expect(m).toMatch(/tariff_source_age_seconds\{source="mitre-cwe"\} \d/);
    expect(m).not.toContain('tariff_source_age_seconds{source="osv"}');
    expect(m).toContain('tariff_source_failing{source="osv"} 1');
  });
});

describe("refusals", () => {
  it.each([
    ["/v1/search", 400, "missing ?q="],
    ["/v1/docs/%E0%A4%A", 400, "bad escape in path"],
    ["/nope", 404, "not found"],
    [`/v1/search?q=${"x".repeat(1100)}`, 414, "query string too long"],
    ["/v1/docs/big%3A1", 413, "response too large: narrow the query or lower the limit"],
    ["/mcp", 405, "this server is stateless: POST JSON-RPC to /mcp"],
  ])("GET %s is %i", async (p, status, error) => {
    expect(await json((await start()) + p)).toMatchObject({ status, body: { error } });
  });

  it("limits the MCP body and requires JSON", async () => {
    const b = await start();
    expect(await json(`${b}/mcp`, { method: "POST", body: "{" })).toMatchObject({ status: 400, body: { error: "body is not JSON" } });
    expect(await json(`${b}/mcp`, { method: "POST", body: "x".repeat(70_000) })).toMatchObject({ status: 413, body: { error: "request body too large" } });
  });

  it("sheds load past the in-flight cap", async () => {
    const r = await json(`${await start({ maxInFlight: 0 })}/v1/sources`);
    expect([r.status, r.headers.get("retry-after")]).toEqual([503, "2"]);
  });

  it("hides internal errors from the client but logs them", async () => {
    const b = await start();
    store.close();
    expect(await json(`${b}/v1/sources`)).toMatchObject({ status: 500, body: { error: "internal error" } });
    expect(logs[0]).toMatch(/^error \/v1\/sources: /);
  });
});

describe("clients", () => {
  it("uses X-Forwarded-For only behind a trusted proxy", async () => {
    const from = async (b: string, ip?: string) => (await fetch(`${b}/v1/policies`, { headers: ip ? { "x-forwarded-for": `${ip}, 10.0.0.1` } : {} })).status;
    const open = await start({ burst: 1, ratePerMinute: 1 });
    expect([await from(open, "1.1.1.1"), await from(open, "2.2.2.2")]).toEqual([200, 429]);
    const proxied = await start({ burst: 1, ratePerMinute: 1, trustProxy: true });
    expect([await from(proxied, "1.1.1.1"), await from(proxied, "2.2.2.2"), await from(proxied, "1.1.1.1"), await from(proxied)]).toEqual([200, 200, 429, 200]);
  });

  it("logs to stdout by default", async () => {
    const write = vi.spyOn(process.stdout, "write").mockReturnValue(true);
    await fetch(`${await start({ log: undefined })}/healthz`);
    await vi.waitFor(() => expect(write.mock.calls.join("")).toMatch(/GET healthz 200 \d+ms\n/));
    write.mockRestore();
  });

  it("forgets idle clients when full, then everyone if still full", () => {
    const rl = new RateLimiter(60, 1, 2);
    rl.take("1.1.1.1", 1, 0);
    rl.take("2.2.2.2", 1, 5000);
    rl.take("3.3.3.3", 1, 5000); // 1.1.1.1 has refilled: dropped
    expect(rl.take("2.2.2.2", 1, 5000)).toBe(1);
    rl.take("4.4.4.4", 1, 5000); // nobody is idle: cleared
    expect(rl.take("2.2.2.2", 1, 5000)).toBe(true);
    expect(rl.key("::ffff:9.9.9.9")).toBe(rl.key("9.9.9.9"));
  });

  it("changes the address salt daily", () => {
    vi.useFakeTimers({ now: new Date("2099-01-01T12:00:00Z") });
    try {
      const rl = new RateLimiter(60, 1);
      const before = rl.key("1.1.1.1");
      vi.setSystemTime(new Date("2099-01-02T12:00:00Z"));
      expect(rl.key("1.1.1.1")).not.toBe(before);
    } finally {
      vi.useRealTimers();
    }
  });
});
