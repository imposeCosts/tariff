import { mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { deflateRawSync } from "node:zlib";
import { vi } from "vitest";

export const tmp = () => mkdtempSync(path.join(tmpdir(), "tariff-test-"));

interface Entry {
  name: string;
  data: Buffer | string;
  deflate?: boolean;
  symlink?: boolean;
  /** Lie about the uncompressed size in the headers. */
  claimSize?: number;
}

/** A minimal ZIP writer for tests (no zip64), so archives can be built with hostile entries. */
export function writeZip(file: string, entries: Entry[]): string {
  const parts: Buffer[] = [];
  const central: Buffer[] = [];
  let offset = 0;
  for (const e of entries) {
    const raw = Buffer.isBuffer(e.data) ? e.data : Buffer.from(e.data);
    const body = e.deflate ? deflateRawSync(raw) : raw;
    const name = Buffer.from(e.name);
    const size = e.claimSize ?? raw.length;
    const local = Buffer.alloc(30);
    local.writeUInt32LE(0x04034b50, 0);
    local.writeUInt16LE(20, 4);
    local.writeUInt16LE(e.deflate ? 8 : 0, 8);
    local.writeUInt32LE(0, 14); // crc not checked by the reader
    local.writeUInt32LE(body.length, 18);
    local.writeUInt32LE(size, 22);
    local.writeUInt16LE(name.length, 26);
    parts.push(local, name, body);
    const cen = Buffer.alloc(46);
    cen.writeUInt32LE(0x02014b50, 0);
    cen.writeUInt16LE((3 << 8) | 20, 4); // made by unix
    cen.writeUInt16LE(20, 6);
    cen.writeUInt16LE(e.deflate ? 8 : 0, 10);
    cen.writeUInt32LE(body.length, 20);
    cen.writeUInt32LE(size, 24);
    cen.writeUInt16LE(name.length, 28);
    cen.writeUInt32LE((e.symlink ? 0o120777 : 0o100644) * 0x10000, 38);
    cen.writeUInt32LE(offset, 42);
    central.push(cen, name);
    offset += local.length + name.length + body.length;
  }
  const cd = Buffer.concat(central);
  const eocd = Buffer.alloc(22);
  eocd.writeUInt32LE(0x06054b50, 0);
  eocd.writeUInt16LE(entries.length, 8);
  eocd.writeUInt16LE(entries.length, 10);
  eocd.writeUInt32LE(cd.length, 12);
  eocd.writeUInt32LE(offset, 16);
  writeFileSync(file, Buffer.concat([...parts, cd, eocd]));
  return file;
}

type Reply = Response | Buffer | string | object;

/**
 * Replace global fetch with a table of [url substring or regex, reply]. Nothing in the tests may
 * reach the network: a URL with no route throws. Returns the requests made.
 */
export function fakeFetch(routes: Array<[string | RegExp, Reply | ((url: string, init: RequestInit) => Reply)]>) {
  const calls: Array<{ url: string; headers: Record<string, string> }> = [];
  vi.stubGlobal("fetch", async (input: string, init: RequestInit = {}) => {
    const url = String(input);
    calls.push({ url, headers: (init.headers ?? {}) as Record<string, string> });
    const hit = routes.find(([m]) => (typeof m === "string" ? url.includes(m) : m.test(url)));
    if (!hit) throw new Error(`unexpected request: ${url}`);
    const r = typeof hit[1] === "function" ? (hit[1] as (u: string, i: RequestInit) => Reply)(url, init) : hit[1];
    if (r instanceof Response) return r;
    if (typeof r === "string") return new Response(r);
    if (Buffer.isBuffer(r)) return new Response(new Uint8Array(r));
    return new Response(JSON.stringify(r));
  });
  return calls;
}
