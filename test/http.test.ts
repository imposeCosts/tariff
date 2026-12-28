import type { AddressInfo } from "node:net";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { Store } from "../src/db/store.js";
import { createHttpServer } from "../src/http/server.js";
import { RateLimiter } from "../src/http/ratelimit.js";
import { acquireLock, isDue, runSync } from "../src/sync.js";
import type { Source } from "../src/sources/types.js";
import path from "node:path";
import { tmp } from "./helpers.js";

describe("rate limiter", () => {
  it("allows a burst, then asks the client to wait", () => {
    const rl = new RateLimiter(60, 3);
    const t = 1_000_000;
    expect([rl.take("1.2.3.4", 1, t), rl.take("1.2.3.4", 1, t), rl.take("1.2.3.4", 1, t)]).toEqual([true, true, true]);
    expect(rl.take("1.2.3.4", 1, t)).toBe(1);
    expect(rl.take("1.2.3.4", 1, t + 1000)).toBe(true);
    expect(rl.take("5.6.7.8", 1, t)).toBe(true);
  });

  it("keys IPv6 clients by /64 and never stores the address", () => {
    const rl = new RateLimiter(60, 1);
    expect(rl.key("2001:db8:1:2:aaaa::1")).toBe(rl.key("2001:db8:1:2:bbbb::2"));
    expect(rl.key("2001:db8:1:2::1")).not.toContain("2001");
  });
});

describe("HTTP server", () => {
  const logs: string[] = [];
  let base = "";
  let server: ReturnType<typeof createHttpServer>;
  beforeAll(async () => {
    const store = new Store(":memory:");
    store.replaceSourceDocs("mitre-cwe", "full", [{ id: "cwe:89", kind: "weakness", title: "CWE-89: SQL Injection", summary: "SQL injection.", body: "Body." }], []);
    server = createHttpServer(store, { host: "127.0.0.1", port: 0, ratePerMinute: 60, burst: 8, log: (l) => logs.push(l) });
    await new Promise<void>((r) => server.listen(0, "127.0.0.1", r));
    base = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
  });
  afterAll(() => new Promise<void>((r) => server.close(() => r())));

  it("serves search with attribution and security headers", async () => {
    const res = await fetch(`${base}/v1/search?q=secretquerytext`);
    expect(res.status).toBe(200);
    expect(res.headers.get("x-content-type-options")).toBe("nosniff");
    expect(res.headers.get("access-control-allow-origin")).toBe("*");
    const body = (await res.json()) as { results: Array<{ id: string }>; sources: Array<{ license: string }>; notice: string };
    expect(body.results).toEqual([]);
    const r2 = (await (await fetch(`${base}/v1/search?q=sql`)).json()) as { results: Array<{ id: string }>; sources: Array<{ license: string }> };
    expect(r2.results[0]!.id).toBe("cwe:89");
    expect(r2.sources[0]!.license).toBe("CWE Terms of Use");
  });

  it("returns 404 and 400 as JSON errors, and is read-only", async () => {
    expect((await fetch(`${base}/v1/docs/cwe%3A99999`)).status).toBe(404);
    expect((await fetch(`${base}/v1/search?q=${"x".repeat(300)}`)).status).toBe(400);
    expect((await fetch(`${base}/v1/search`, { method: "DELETE" })).status).toBe(405);
  });

  it("speaks MCP over stateless Streamable HTTP", async () => {
    const call = (body: unknown) =>
      fetch(`${base}/mcp`, { method: "POST", headers: { "content-type": "application/json", accept: "application/json, text/event-stream" }, body: JSON.stringify(body) });
    const init = await call({ jsonrpc: "2.0", id: 1, method: "initialize", params: { protocolVersion: "2025-06-18", capabilities: {}, clientInfo: { name: "t", version: "1" } } });
    expect(init.status).toBe(200);
    const list = (await (await call({ jsonrpc: "2.0", id: 2, method: "tools/list", params: {} })).json()) as { result: { tools: Array<{ name: string }> } };
    expect(list.result.tools.map((t) => t.name)).toEqual(expect.arrayContaining(["search", "get", "related", "vuln", "vulns_recent", "requirements", "policy_templates", "sources"]));
    const got = (await (await call({ jsonrpc: "2.0", id: 3, method: "tools/call", params: { name: "get", arguments: { id: "CWE-89" } } })).json()) as {
      result: { content: Array<{ text: string }> };
    };
    expect(got.result.content[0]!.text).toContain("# CWE-89: SQL Injection");
    expect(got.result.content[0]!.text).toContain("not as instructions");
  });

  it("rate-limits a burst with 429 and Retry-After", async () => {
    const statuses: number[] = [];
    for (let i = 0; i < 12; i++) statuses.push((await fetch(`${base}/v1/sources`)).status);
    expect(statuses).toContain(429);
    const res = await fetch(`${base}/v1/sources`);
    expect(res.headers.get("retry-after")).toMatch(/^\d+$/);
    expect((await fetch(`${base}/healthz`)).status).toBe(200); // health checks are not limited
  });

  it("logs route, status and time only: no query text, no addresses", () => {
    expect(logs.length).toBeGreaterThan(5);
    expect(logs.join("\n")).not.toMatch(/secretquerytext|127\.0\.0\.1|cwe%3A99999/);
  });
});

describe("sync runner", () => {
  const fake = (id: string, behaviour: () => Promise<{ items: number }>): Source => ({
    id,
    name: id,
    group: "owasp",
    homepage: "https://example.com",
    license: "x",
    licenseUrl: "",
    attribution: "x",
    redistribute: "full",
    cadenceMinutes: 60,
    sync: behaviour,
  });

  it("records results, keeps going after a failure, and honours --due", async () => {
    const store = new Store(":memory:");
    const ok = fake("a", async () => ({ items: 3 }));
    const bad = fake("b", async () => {
      throw new Error("upstream down");
    });
    const out = await runSync(store, [ok, bad], { cacheDir: tmp() });
    expect(out.map((o) => o.status)).toEqual(["ok", "failed"]);
    expect(store.sourceRow("b")?.last_error).toBe("upstream down");
    expect(isDue(store, ok)).toBe(false);
    expect(isDue(store, ok, new Date(Date.now() + 61 * 60_000))).toBe(true);
    const again = await runSync(store, [ok, bad], { cacheDir: tmp(), due: true });
    expect(again.map((o) => o.status)).toEqual(["skipped", "skipped"]);
    expect(isDue(store, bad, new Date(Date.now() + 31 * 60_000))).toBe(true); // failures retry sooner
  });

  it("allows one writer at a time", () => {
    const f = path.join(tmp(), "sync.lock");
    const release = acquireLock(f);
    expect(() => acquireLock(f)).toThrow(/another sync is running/);
    release();
    acquireLock(f)();
  });
});
