import { InMemoryTransport } from "@modelcontextprotocol/sdk/inMemory.js";
import { existsSync, readFileSync, writeFileSync } from "node:fs";
import path from "node:path";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { Store } from "../src/db/store.js";
import { SOURCES } from "../src/sources/registry.js";
import { fakeFetch, tmp } from "./helpers.js";

// src/cli.ts parses process.argv when imported, so each run imports a fresh copy.

let dir: string;
let out: string;
let err: string;
let exits: number[];
let signals: Record<string, () => void>;
const argv = process.argv;

beforeEach(() => {
  dir = tmp();
  out = err = "";
  exits = [];
  signals = {};
  vi.stubEnv("TARIFF_DATA_DIR", dir);
  vi.spyOn(process.stdout, "write").mockImplementation((s) => ((out += String(s)), true));
  vi.spyOn(process.stderr, "write").mockImplementation((s) => ((err += String(s)), true));
  vi.spyOn(process, "exit").mockImplementation(((code?: number) => {
    exits.push(code ?? 0);
    if (code && !err.includes("tariff: ")) throw new Error("(exited)"); // stop the command, as a real exit would
  }) as never);
  const on = process.on.bind(process);
  vi.spyOn(process, "on").mockImplementation(((ev: string, fn: () => void) => (/^SIG/.test(ev) ? ((signals[ev] = fn), process) : on(ev as never, fn as never))) as never);
});
afterEach(() => {
  process.argv = argv;
  process.exitCode = undefined;
  vi.restoreAllMocks();
  vi.unstubAllEnvs();
  vi.unstubAllGlobals();
  vi.doUnmock("@modelcontextprotocol/sdk/server/stdio.js");
});

async function tariff(...args: string[]): Promise<string> {
  out = err = "";
  exits = [];
  vi.resetModules();
  process.argv = ["node", "tariff", ...args];
  await import("../src/cli.js");
  return out;
}

function seed() {
  const s = new Store(path.join(dir, "tariff.db"));
  s.replaceSourceDocs("mitre-cwe", "full", [{ id: "cwe:89", kind: "weakness", title: "CWE-89: SQL Injection", summary: "SQL injection.", body: "Body text." }], [{ src: "capec:66", dst: "cwe:89", rel: "exploits" }]);
  s.upsertVuln({ id: "CVE-2099-0001", source: "cve", aliases: [], summary: "Flaw", details: "Flaw details", published: new Date().toISOString(), cwes: [], refs: [], products: [], affected: [{ ecosystem: "npm", name: "left", ranges: [], versions: ["1.0.0"] }] });
  s.close();
}

describe("reading", () => {
  it("answers each query command", async () => {
    seed();
    expect(await tariff("search", "sql", "injection", "-n", "3")).toContain("1. CWE-89: SQL Injection  [cwe:89]");
    expect(await tariff("get", "CWE-89")).toContain("Body text.");
    expect(await tariff("related", "cwe:89")).toContain("exploits (from):\n  - capec:66");
    expect(await tariff("vuln", "CVE-2099-0001")).toContain("Flaw details");
    expect(await tariff("vuln", "pkg:npm/left@1.0.0")).toContain("npm left@1.0.0: 1 affecting this version");
    expect(await tariff("recent")).toContain("- CVE-2099-0001");
    expect(exits).toEqual([]);
  });

  it("exits 3 for not found, 2 for a bad query, 1 for anything else", async () => {
    seed();
    await tariff("get", "cwe:1");
    expect([exits[0], err]).toEqual([3, expect.stringContaining("no document cwe:1")]);
    await tariff("search", "***");
    expect(exits[0]).toBe(2);
    writeFileSync(path.join(dir, "tariff.db"), "not a database, but long enough to be read as one".repeat(100));
    await tariff("get", "cwe:89");
    await vi.waitFor(() => expect(exits).toEqual([1]));
    expect(err).toMatch(/^tariff: .*not a database/);
  });

  it("points to sync when there is no database", async () => {
    await tariff("get", "cwe:89");
    expect([exits[0], err]).toEqual([1, expect.stringContaining("Run: tariff sync")]);
    await tariff("status");
    expect(err).toContain("No database yet");
    expect(exits).toEqual([]);
  });

  it("prints status as text and JSON", async () => {
    seed();
    expect(await tariff("status")).toMatch(/^! mitre-cwe .*never/m);
    expect(JSON.parse(await tariff("status", "--json"))).toHaveLength(SOURCES.length);
  });

  it("lists licences, and writes the NOTICE that ships with the project", async () => {
    const plain = await tariff("licenses");
    for (const s of SOURCES) expect(plain).toContain(`${s.id.padEnd(20)} ${s.redistribute}`);
    expect((await tariff("licenses", "--notice")).trim()).toBe(readFileSync(new URL("../NOTICE.md", import.meta.url), "utf8").trim());
  });

  // Known bug: the store opens read-only with PRAGMA query_only = ON, and SQLite then refuses
  // VACUUM INTO, so `tariff snapshot` always fails. Change to it() once that is fixed.
  it.fails("snapshots the database, replacing an old copy", async () => {
    seed();
    const copy = path.join(dir, "copy.db");
    writeFileSync(copy, "old");
    await tariff("snapshot", copy);
    expect(err).toBe(`wrote ${copy}\n`);
    const s = new Store(copy, { readOnly: true });
    expect(s.q("SELECT count(*) n FROM docs").get()).toEqual({ n: 1 });
    s.close();
  });
});

describe("sync", () => {
  it("updates the chosen sources, releases the lock and reports", async () => {
    await tariff("sync", "--source", "cis-controls");
    await vi.waitFor(() => expect(err).toContain("done: 1 updated, 0 unchanged, 0 not due, 0 failed"));
    expect(process.exitCode).toBe(0);
    await vi.waitFor(() => expect(existsSync(path.join(dir, "sync.lock"))).toBe(false));
    await tariff("sync", "--source", "cis-controls", "--due", "--quiet");
    await vi.waitFor(() => expect(process.exitCode).toBe(0));
    expect(err).toBe("");
  });

  it("prints failures even when quiet, and exits 1", async () => {
    fakeFetch([]);
    await tariff("sync", "-s", "cisa-kev", "-q");
    await vi.waitFor(() => expect(process.exitCode).toBe(1));
    expect(err).toMatch(/cisa-kev: FAILED: unexpected request/);
    expect(err).not.toMatch(/syncing|done:/);
  });

  it("rejects unknown sources before touching anything", async () => {
    await tariff("sync", "--source", "nope");
    await vi.waitFor(() => expect(exits).toEqual([1]));
    expect(err).toContain("unknown source nope");
    expect(existsSync(path.join(dir, "tariff.db"))).toBe(false);
  });
});

describe("serve", () => {
  it("starts over HTTP on an empty database and stops on SIGTERM", async () => {
    vi.stubEnv("TARIFF_LISTEN", "127.0.0.1:0");
    await tariff("serve", "--http");
    await vi.waitFor(() => expect(err).toMatch(/on http:\/\/127\.0\.0\.1:0 {2}\(MCP: \/mcp/));
    expect(Object.keys(signals).sort()).toEqual(["SIGINT", "SIGTERM"]);
    signals.SIGTERM!();
    await vi.waitFor(() => expect(exits).toEqual([0]));
  });

  it.each([
    ["[::1]:0", "http://[::1]:0"],
    ["0", "http://127.0.0.1:0"],
    ["[]:0", "http://0.0.0.0:0"],
  ])("listens on %s", async (addr, shown) => {
    await tariff("serve", "--http", addr);
    await vi.waitFor(() => expect(err).toContain(shown));
    signals.SIGINT!();
    await vi.waitFor(() => expect(exits).toEqual([0]));
  });

  it("speaks MCP over stdio by default", async () => {
    const [client, server] = InMemoryTransport.createLinkedPair();
    vi.doMock("@modelcontextprotocol/sdk/server/stdio.js", () => ({ StdioServerTransport: function () { return server; } }));
    const got: unknown[] = [];
    client.onmessage = (m) => got.push(m);
    await client.start();
    await tariff("serve");
    await client.send({ jsonrpc: "2.0", id: 1, method: "initialize", params: { protocolVersion: "2025-06-18", capabilities: {}, clientInfo: { name: "t", version: "1" } } });
    await vi.waitFor(() => expect(got[0]).toMatchObject({ id: 1, result: { serverInfo: { name: "tariff" } } }));
    await client.close();
  });
});
