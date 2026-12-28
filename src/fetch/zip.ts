import { closeSync, createReadStream, createWriteStream, fstatSync, openSync, readSync } from "node:fs";
import { pipeline } from "node:stream/promises";
import { Transform } from "node:stream";
import { createInflateRaw, inflateRawSync } from "node:zlib";

/**
 * A small ZIP reader that works from the central directory, so archives of any size are read
 * without loading them whole. Entries are returned as data: nothing in an archive ever chooses
 * a path on disk. Symlinks, directories, unsafe names and unknown compression are skipped, and
 * every entry is size-capped (zip bombs stop at the cap).
 */

export interface ZipEntry {
  name: string;
  method: number;
  compressedSize: number;
  size: number;
  localOffset: number;
  isSymlink: boolean;
}

const SIG_EOCD = 0x06054b50;
const SIG_EOCD64 = 0x06064b50;
const SIG_EOCD64_LOC = 0x07064b50;
const SIG_CEN = 0x02014b50;
const SIG_LOC = 0x04034b50;

function read(fd: number, pos: number, len: number): Buffer {
  const b = Buffer.alloc(len);
  const n = readSync(fd, b, 0, len, pos);
  return b.subarray(0, n);
}

/** True for names that would be unsafe if anyone ever used them as paths. */
export function unsafeName(name: string): boolean {
  return name.includes("\0") || name.startsWith("/") || /^[A-Za-z]:/.test(name) || name.split(/[\\/]/).includes("..");
}

export function listZip(file: string): ZipEntry[] {
  const fd = openSync(file, "r");
  try {
    const size = fstatSync(fd).size;
    const tailLen = Math.min(size, 65_557);
    const tail = read(fd, size - tailLen, tailLen);
    let eocd = -1;
    for (let i = tail.length - 22; i >= 0; i--) {
      if (tail.readUInt32LE(i) === SIG_EOCD) {
        eocd = i;
        break;
      }
    }
    if (eocd < 0) throw new Error("not a zip file (no end of central directory)");
    let count = tail.readUInt16LE(eocd + 10);
    let cdSize = tail.readUInt32LE(eocd + 12);
    let cdOffset = tail.readUInt32LE(eocd + 16);
    if (count === 0xffff || cdSize === 0xffffffff || cdOffset === 0xffffffff) {
      const loc = eocd - 20;
      if (loc < 0 || tail.readUInt32LE(loc) !== SIG_EOCD64_LOC) throw new Error("zip64 locator missing");
      const rec64 = Number(tail.readBigUInt64LE(loc + 8));
      const r = read(fd, rec64, 56);
      if (r.readUInt32LE(0) !== SIG_EOCD64) throw new Error("zip64 end record missing");
      count = Number(r.readBigUInt64LE(32));
      cdSize = Number(r.readBigUInt64LE(40));
      cdOffset = Number(r.readBigUInt64LE(48));
    }
    if (cdOffset + cdSize > size) throw new Error("central directory is outside the file");
    const cd = read(fd, cdOffset, cdSize);
    const out: ZipEntry[] = [];
    let p = 0;
    for (let i = 0; i < count && p + 46 <= cd.length; i++) {
      if (cd.readUInt32LE(p) !== SIG_CEN) throw new Error("bad central directory entry");
      const method = cd.readUInt16LE(p + 10);
      let compressedSize = cd.readUInt32LE(p + 20);
      let uncompressed = cd.readUInt32LE(p + 24);
      const nameLen = cd.readUInt16LE(p + 28);
      const extraLen = cd.readUInt16LE(p + 30);
      const commentLen = cd.readUInt16LE(p + 32);
      const extAttr = cd.readUInt32LE(p + 38);
      let localOffset = cd.readUInt32LE(p + 42);
      const name = cd.subarray(p + 46, p + 46 + nameLen).toString("utf8");
      const extra = cd.subarray(p + 46 + nameLen, p + 46 + nameLen + extraLen);
      // ZIP64 extra field: only the fields that overflowed are present, in this order.
      for (let e = 0; e + 4 <= extra.length; ) {
        const id = extra.readUInt16LE(e);
        const len = extra.readUInt16LE(e + 2);
        if (id === 0x0001) {
          let q = e + 4;
          if (uncompressed === 0xffffffff) (uncompressed = Number(extra.readBigUInt64LE(q))), (q += 8);
          if (compressedSize === 0xffffffff) (compressedSize = Number(extra.readBigUInt64LE(q))), (q += 8);
          if (localOffset === 0xffffffff) localOffset = Number(extra.readBigUInt64LE(q));
        }
        e += 4 + len;
      }
      const mode = (extAttr >>> 16) & 0o170000;
      out.push({ name, method, compressedSize, size: uncompressed, localOffset, isSymlink: mode === 0o120000 });
      p += 46 + nameLen + extraLen + commentLen;
    }
    return out;
  } finally {
    closeSync(fd);
  }
}

function dataOffset(fd: number, e: ZipEntry): number {
  const h = read(fd, e.localOffset, 30);
  if (h.readUInt32LE(0) !== SIG_LOC) throw new Error(`bad local header for ${e.name}`);
  return e.localOffset + 30 + h.readUInt16LE(26) + h.readUInt16LE(28);
}

const usable = (e: ZipEntry) => !e.isSymlink && !e.name.endsWith("/") && !unsafeName(e.name) && (e.method === 0 || e.method === 8);

export interface ReadOptions {
  filter?: (name: string) => boolean;
  /** Per-entry cap (default 32 MiB). */
  maxEntryBytes?: number;
  /** Cap on all entries read in one pass (default 4 GiB). */
  maxTotalBytes?: number;
}

/** Yield matching entries as buffers, one at a time. */
export function* readZip(file: string, o: ReadOptions = {}): Generator<{ name: string; data: Buffer }> {
  const maxEntry = o.maxEntryBytes ?? 32 * 1024 * 1024;
  const maxTotal = o.maxTotalBytes ?? 4 * 1024 * 1024 * 1024;
  let total = 0;
  const entries = listZip(file).filter((e) => usable(e) && (!o.filter || o.filter(e.name)));
  const fd = openSync(file, "r");
  try {
    for (const e of entries) {
      if (e.size > maxEntry) continue;
      const raw = read(fd, dataOffset(fd, e), e.compressedSize);
      let data: Buffer;
      try {
        data = e.method === 0 ? raw : inflateRawSync(raw, { maxOutputLength: maxEntry });
      } catch {
        continue; // corrupt, or inflates past the cap whatever its header claims: skip it
      }
      if (data.length > maxEntry) continue;
      total += data.length;
      if (total > maxTotal) throw new Error(`zip ${file}: more than ${maxTotal} bytes uncompressed`);
      yield { name: e.name, data };
    }
  } finally {
    closeSync(fd);
  }
}

/** Stream one (large) entry to a file of the caller's choosing, capped at maxBytes. */
export async function extractEntry(file: string, name: string, outFile: string, maxBytes: number): Promise<number> {
  const e = listZip(file).find((x) => x.name === name && usable(x));
  if (!e) throw new Error(`zip ${file}: no usable entry ${name}`);
  const fd = openSync(file, "r");
  let start: number;
  try {
    start = dataOffset(fd, e);
  } finally {
    closeSync(fd);
  }
  let n = 0;
  const cap = new Transform({
    transform(chunk: Buffer, _enc, cb) {
      n += chunk.length;
      cb(n > maxBytes ? new Error(`zip entry ${name} is over ${maxBytes} bytes`) : null, chunk);
    },
  });
  const src = createReadStream(file, { start, end: start + e.compressedSize - 1 });
  if (e.method === 0) await pipeline(src, cap, createWriteStream(outFile));
  else await pipeline(src, createInflateRaw(), cap, createWriteStream(outFile));
  return n;
}
