import { existsSync, readFileSync, readdirSync } from "node:fs";
import path from "node:path";
import { afterEach, describe, expect, it, vi } from "vitest";
import { fetchBytes, fetchJson, fetchText, fetchToFile } from "../src/fetch/download.js";
import { inRepo, pinFor, rawUrl, repoArchive, resolvePin } from "../src/fetch/github.js";
import { mapLimit, sleep } from "../src/util/limit.js";
import { fakeFetch, tmp } from "./helpers.js";

afterEach(() => {
  vi.unstubAllGlobals();
  vi.unstubAllEnvs();
});

const SHA = "a".repeat(40);
const SHA2 = "b".repeat(40);
const redirectedTo = (url: string) => Object.defineProperty(new Response("x"), "url", { value: url });

describe("downloads", () => {
  it("returns the body, its hash and the validators", async () => {
    fakeFetch([["example.com", new Response("hello", { headers: { etag: '"1"', "last-modified": "Mon" } })]]);
    const r = await fetchBytes("https://example.com/a");
    expect(r).toMatchObject({ notModified: false, etag: '"1"', lastModified: "Mon", sha256: "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824" });
    expect(r.body.toString()).toBe("hello");
  });

  it("refuses non-https URLs, before and after redirects", async () => {
    const calls = fakeFetch([["example.com", redirectedTo("http://evil.test/x")]]);
    await expect(fetchText("http://example.com/")).rejects.toThrow("refusing non-https URL: http://example.com");
    expect(calls).toHaveLength(0);
    await expect(fetchText("https://example.com/")).rejects.toThrow("refusing non-https URL: http://evil.test");
  });

  it("sends validators and treats 304 as unchanged", async () => {
    const calls = fakeFetch([["example.com", () => new Response(null, { status: 304 })]]);
    const r = await fetchBytes("https://example.com/a", { etag: '"1"', lastModified: "Mon" });
    expect(r).toMatchObject({ notModified: true, sha256: "" });
    expect(calls[0]!.headers).toMatchObject({ "if-none-match": '"1"', "if-modified-since": "Mon" });
    const file = path.join(tmp(), "f");
    expect(await fetchToFile("https://example.com/a", file)).toMatchObject({ notModified: true, bytes: 0 });
    expect(existsSync(file)).toBe(false);
  });

  it("sends the GitHub token to api.github.com and nowhere else", async () => {
    vi.stubEnv("GITHUB_TOKEN", "test-token");
    const calls = fakeFetch([[/./, () => "{}"]]);
    await fetchJson("https://api.github.com/x");
    await fetchJson("https://api.github.com.evil.test/x");
    await fetchJson("https://raw.githubusercontent.com/x");
    expect(calls.map((c) => c.headers.authorization)).toEqual(["Bearer test-token", undefined, undefined]);
    expect(calls[0]!.headers.accept).toBe("application/json");
  });

  it("reports HTTP errors without the query string", async () => {
    fakeFetch([["example.com", () => new Response("no", { status: 500 })]]);
    await expect(fetchText("https://example.com/p?key=secret")).rejects.toThrow("GET example.com/p?…: HTTP 500");
    await expect(fetchText("https://example.com/p")).rejects.toThrow("GET example.com/p: HTTP 500");
  });

  it("enforces the size cap from the header and while streaming", async () => {
    fakeFetch([
      ["/declared", () => new Response("x", { headers: { "content-length": "999" } })],
      ["/huge", () => new Response("x", { headers: { "content-length": String(65 * 1024 * 1024) } })],
      ["/lying", () => "x".repeat(50)],
    ]);
    await expect(fetchBytes("https://e.test/declared", { maxBytes: 10 })).rejects.toThrow(/999 bytes is over the 10 byte cap/);
    await expect(fetchBytes("https://e.test/huge")).rejects.toThrow(/over the 67108864 byte cap/);
    await expect(fetchBytes("https://e.test/lying", { maxBytes: 10 })).rejects.toThrow(/body is over the 10 byte cap/);
  });

  it("streams to a file, creating the folder, and leaves nothing behind on failure", async () => {
    const dir = path.join(tmp(), "deep", "er");
    const big = "z".repeat(300_000);
    fakeFetch([["/ok", () => new Response(big, { headers: { etag: '"e"' } })], ["/big", () => "x".repeat(50)]]);
    const file = path.join(dir, "out.bin");
    expect(await fetchToFile("https://e.test/ok", file)).toMatchObject({ notModified: false, bytes: 300_000, etag: '"e"' });
    expect(readFileSync(file, "utf8")).toBe(big);
    await expect(fetchToFile("https://e.test/big", path.join(dir, "bad.bin"), { maxBytes: 10 })).rejects.toThrow(/over the 10 byte cap/);
    expect(readdirSync(dir)).toEqual(["out.bin"]);
  });
});

describe("GitHub pins", () => {
  const commits = (sha: string) => [{ sha, commit: { committer: { date: "2099-01-01T00:00:00Z" } } }];

  it("asks for the newest commit older than the cooldown", async () => {
    const calls = fakeFetch([["/commits", commits(SHA)]]);
    expect(await resolvePin("o/r", "main", 7, new Date("2099-01-10T00:00:00Z"))).toEqual({ sha: SHA, date: "2099-01-01T00:00:00Z" });
    expect(new URL(calls[0]!.url).searchParams.get("until")).toBe("2099-01-03T00:00:00.000Z");
  });

  it("rejects a missing or malformed commit", async () => {
    fakeFetch([["/o/none/", []], ["/o/bad/", commits("../../etc")]]);
    await expect(resolvePin("o/none", "main", 7)).rejects.toThrow("o/none: no commit on main older than 7 days");
    await expect(resolvePin("o/bad", "main", 7)).rejects.toThrow(/no commit/);
  });

  it("reports a change only when the pin moved, is new, or a full load is asked for", async () => {
    fakeFetch([["/commits", () => commits(SHA)]]);
    const at = (cursor: Record<string, unknown>, full = false) => pinFor("o/r", "main", { cursor, cooldownDays: 7, full }).then((r) => r.changed);
    expect(await at({})).toBe(true);
    expect(await at({ pin: { sha: SHA2, date: "" } })).toBe(true);
    expect(await at({ pin: { sha: SHA, date: "" } })).toBe(false);
    expect(await at({ pin: { sha: SHA, date: "" } }, true)).toBe(true);
  });

  it("downloads an archive once per commit", async () => {
    const calls = fakeFetch([["codeload.github.com", () => "zip"]]);
    const dir = tmp();
    const f = await repoArchive("o/r", SHA, dir);
    expect(path.basename(f)).toBe(`o__r-${SHA}.zip`);
    expect(await repoArchive("o/r", SHA, dir)).toBe(f);
    expect(calls).toHaveLength(1);
    await expect(repoArchive("o/r", "main", dir)).rejects.toThrow("bad commit sha for o/r");
  });

  it("escapes raw paths and strips the archive folder", () => {
    expect(rawUrl("o/r", SHA, "a b/c#d.md")).toBe(`https://raw.githubusercontent.com/o/r/${SHA}/a%20b/c%23d.md`);
    expect(inRepo("r-abc/docs/x.md")).toBe("docs/x.md");
  });
});

describe("concurrency", () => {
  it("keeps order and never exceeds the limit", async () => {
    let live = 0;
    let peak = 0;
    const out = await mapLimit([5, 1, 4, 2, 3], 2, async (n, i) => {
      peak = Math.max(peak, ++live);
      await sleep(n);
      live--;
      return `${i}:${n}`;
    });
    expect(out).toEqual(["0:5", "1:1", "2:4", "3:2", "4:3"]);
    expect(peak).toBe(2);
    expect(await mapLimit([], 4, async () => 1)).toEqual([]);
  });
});
