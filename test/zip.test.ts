import { readFileSync, writeFileSync } from "node:fs";
import path from "node:path";
import { describe, expect, it } from "vitest";
import { extractEntry, listZip, readZip, unsafeName } from "../src/fetch/zip.js";
import { tmp, writeZip } from "./helpers.js";

describe("zip reader", () => {
  it("reads stored and deflated entries", () => {
    const f = writeZip(path.join(tmp(), "a.zip"), [
      { name: "x/a.json", data: '{"a":1}' },
      { name: "x/b.json", data: '{"b":2}'.repeat(100), deflate: true },
    ]);
    const got = [...readZip(f)].map((e) => [e.name, e.data.toString()]);
    expect(got).toEqual([
      ["x/a.json", '{"a":1}'],
      ["x/b.json", '{"b":2}'.repeat(100)],
    ]);
  });

  it("skips symlinks, directories and unsafe names", () => {
    const f = writeZip(path.join(tmp(), "evil.zip"), [
      { name: "../escape.json", data: "{}" },
      { name: "/etc/passwd", data: "root" },
      { name: "C:/win.ini", data: "x" },
      { name: "link.json", data: "/etc/shadow", symlink: true },
      { name: "dir/", data: "" },
      { name: "ok.json", data: "{}" },
    ]);
    expect([...readZip(f)].map((e) => e.name)).toEqual(["ok.json"]);
    expect(listZip(f).find((e) => e.name === "link.json")?.isSymlink).toBe(true);
    expect(unsafeName("a/../../b")).toBe(true);
    expect(unsafeName("a\\..\\b")).toBe(true);
    expect(unsafeName("cvelistV5-main/cves/2021/44xxx/CVE-2021-44228.json")).toBe(false);
  });

  it("caps entries that inflate past the limit even when the header lies", () => {
    const bomb = Buffer.alloc(4 * 1024 * 1024, 0); // compresses to a few KB
    const f = writeZip(path.join(tmp(), "bomb.zip"), [
      { name: "bomb.json", data: bomb, deflate: true, claimSize: 10 },
      { name: "small.json", data: "{}" },
    ]);
    expect([...readZip(f, { maxEntryBytes: 1024 * 1024 })].map((e) => e.name)).toEqual(["small.json"]);
  });

  it("enforces a total cap", () => {
    const f = writeZip(path.join(tmp(), "many.zip"), [
      { name: "a", data: "x".repeat(600) },
      { name: "b", data: "x".repeat(600) },
    ]);
    expect(() => [...readZip(f, { maxTotalBytes: 1000 })]).toThrow(/more than 1000 bytes/);
  });

  it("streams one entry to a file, capped", async () => {
    const dir = tmp();
    const f = writeZip(path.join(dir, "outer.zip"), [{ name: "inner.zip", data: "y".repeat(5000), deflate: true }]);
    const out = path.join(dir, "inner.out");
    expect(await extractEntry(f, "inner.zip", out, 10_000)).toBe(5000);
    expect(readFileSync(out, "utf8")).toBe("y".repeat(5000));
    await expect(extractEntry(f, "inner.zip", out, 100)).rejects.toThrow();
  });

  it("rejects files that are not zips", () => {
    const dir = tmp();
    const f = path.join(dir, "no.zip");
    writeZip(f, []);
    expect(listZip(f)).toEqual([]);
  });

  it("rejects files with no end record, or one that points outside the file", () => {
    const f = path.join(tmp(), "bad.zip");
    writeFileSync(f, "x".repeat(100));
    expect(() => listZip(f)).toThrow(/not a zip file/);
    const eocd = (count: number, size: number, offset: number) => {
      const b = Buffer.alloc(22);
      b.writeUInt32LE(0x06054b50, 0);
      b.writeUInt16LE(count, 10);
      b.writeUInt32LE(size, 12);
      b.writeUInt32LE(offset, 16);
      return b;
    };
    writeFileSync(f, eocd(1, 46, 1000));
    expect(() => listZip(f)).toThrow(/central directory is outside the file/);
    writeFileSync(f, Buffer.concat([Buffer.alloc(46), eocd(1, 46, 0)]));
    expect(() => listZip(f)).toThrow(/bad central directory entry/);
    writeFileSync(f, eocd(0xffff, 0, 0));
    expect(() => listZip(f)).toThrow(/zip64 locator missing/);
    const loc = Buffer.alloc(20);
    loc.writeUInt32LE(0x07064b50, 0);
    writeFileSync(f, Buffer.concat([Buffer.alloc(56), loc, eocd(0xffff, 0, 0)]));
    expect(() => listZip(f)).toThrow(/zip64 end record missing/);
  });

  it("reads zip64 records and extra fields", () => {
    const f = writeZip(path.join(tmp(), "z64.zip"), [{ name: "a.txt", data: "hello" }]);
    const b = readFileSync(f);
    const cdAt = 30 + 5 + 5;
    const local = b.subarray(0, cdAt);
    const cen = Buffer.from(b.subarray(cdAt, cdAt + 46));
    for (const at of [20, 24, 42]) cen.writeUInt32LE(0xffffffff, at);
    // An unrelated extra field first, then the zip64 one: size, compressed size, offset.
    const extra = Buffer.alloc(6 + 28);
    extra.writeUInt16LE(0x9999, 0);
    extra.writeUInt16LE(2, 2);
    extra.writeUInt16LE(0x0001, 6);
    extra.writeUInt16LE(24, 8);
    extra.writeBigUInt64LE(5n, 10);
    extra.writeBigUInt64LE(5n, 18);
    extra.writeBigUInt64LE(0n, 26);
    cen.writeUInt16LE(extra.length, 30);
    const cd = Buffer.concat([cen, Buffer.from("a.txt"), extra]);
    const rec = Buffer.alloc(56);
    rec.writeUInt32LE(0x06064b50, 0);
    rec.writeBigUInt64LE(1n, 32);
    rec.writeBigUInt64LE(BigInt(cd.length), 40);
    rec.writeBigUInt64LE(BigInt(cdAt), 48);
    const loc = Buffer.alloc(20);
    loc.writeUInt32LE(0x07064b50, 0);
    loc.writeBigUInt64LE(BigInt(cdAt + cd.length), 8);
    const eocd = Buffer.alloc(22);
    eocd.writeUInt32LE(0x06054b50, 0);
    eocd.writeUInt16LE(0xffff, 10);
    eocd.writeUInt32LE(0xffffffff, 12);
    eocd.writeUInt32LE(0xffffffff, 16);
    writeFileSync(f, Buffer.concat([local, cd, rec, loc, eocd]));
    expect([...readZip(f)].map((e) => [e.name, e.data.toString()])).toEqual([["a.txt", "hello"]]);
  });

  it("skips entries over the cap, and rejects a corrupt local header", async () => {
    const f = writeZip(path.join(tmp(), "c.zip"), [{ name: "a", data: "12345" }, { name: "liar", data: "12345", claimSize: 1 }, { name: "b", data: "1" }]);
    expect([...readZip(f, { maxEntryBytes: 2 })].map((e) => e.name)).toEqual(["b"]);
    const b = readFileSync(f);
    b.writeUInt32LE(0, 0);
    writeFileSync(f, b);
    expect(() => [...readZip(f)]).toThrow(/bad local header for a/);
    await expect(extractEntry(f, "missing", path.join(tmp(), "o"), 10)).rejects.toThrow(/no usable entry missing/);
  });
});
