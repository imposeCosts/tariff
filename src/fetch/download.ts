import { createHash } from "node:crypto";
import { createWriteStream, mkdirSync, renameSync, rmSync } from "node:fs";
import path from "node:path";

export const USER_AGENT = "tariff/0.1 (open security knowledge sync)";

export interface FetchOptions {
  /** Abort when the body grows past this (default 64 MiB). */
  maxBytes?: number;
  /** Whole-request timeout (default 120 s). */
  timeoutMs?: number;
  etag?: string;
  lastModified?: string;
  headers?: Record<string, string>;
}

export interface Fetched {
  notModified: boolean;
  body: Buffer;
  sha256: string;
  etag?: string;
  lastModified?: string;
}

const MiB = 1024 * 1024;

/** Only https, before and after redirects. */
function checkUrl(u: string): void {
  const url = new URL(u);
  if (url.protocol !== "https:") throw new Error(`refusing non-https URL: ${url.protocol}//${url.host}`);
}

function headersFor(url: string, o: FetchOptions): Record<string, string> {
  const h: Record<string, string> = { "user-agent": USER_AGENT, ...o.headers };
  if (o.etag) h["if-none-match"] = o.etag;
  if (o.lastModified) h["if-modified-since"] = o.lastModified;
  // A token raises GitHub's API rate limit; it is only ever sent to api.github.com.
  if (process.env.GITHUB_TOKEN && new URL(url).host === "api.github.com") h.authorization = `Bearer ${process.env.GITHUB_TOKEN}`;
  return h;
}

async function open(url: string, o: FetchOptions): Promise<Response> {
  checkUrl(url);
  const res = await fetch(url, { headers: headersFor(url, o), redirect: "follow", signal: AbortSignal.timeout(o.timeoutMs ?? 120_000) });
  checkUrl(res.url || url);
  if (res.status !== 304 && !res.ok) throw new Error(`GET ${new URL(url).host}${new URL(url).pathname}${new URL(url).search ? "?…" : ""}: HTTP ${res.status}`);
  const len = Number(res.headers.get("content-length") ?? 0);
  if (len && len > (o.maxBytes ?? 64 * MiB)) throw new Error(`GET ${url}: ${len} bytes is over the ${o.maxBytes ?? 64 * MiB} byte cap`);
  return res;
}

/** Download into memory with a size cap. */
export async function fetchBytes(url: string, o: FetchOptions = {}): Promise<Fetched> {
  const res = await open(url, o);
  const meta = { etag: res.headers.get("etag") ?? undefined, lastModified: res.headers.get("last-modified") ?? undefined };
  if (res.status === 304) return { notModified: true, body: Buffer.alloc(0), sha256: "", ...meta };
  const max = o.maxBytes ?? 64 * MiB;
  const chunks: Buffer[] = [];
  let n = 0;
  const hash = createHash("sha256");
  for await (const chunk of res.body as unknown as AsyncIterable<Uint8Array>) {
    n += chunk.byteLength;
    if (n > max) throw new Error(`GET ${url}: body is over the ${max} byte cap`);
    hash.update(chunk);
    chunks.push(Buffer.from(chunk));
  }
  return { notModified: false, body: Buffer.concat(chunks), sha256: hash.digest("hex"), ...meta };
}

export async function fetchText(url: string, o: FetchOptions = {}): Promise<string> {
  return (await fetchBytes(url, o)).body.toString("utf8");
}

export async function fetchJson<T = unknown>(url: string, o: FetchOptions = {}): Promise<T> {
  return JSON.parse(await fetchText(url, { ...o, headers: { accept: "application/json", ...o.headers } })) as T;
}

/** Stream a large download to a file (written to a temp name, renamed when complete). */
export async function fetchToFile(url: string, file: string, o: FetchOptions = {}): Promise<Omit<Fetched, "body"> & { bytes: number }> {
  const res = await open(url, { maxBytes: 2048 * MiB, timeoutMs: 30 * 60_000, ...o });
  const meta = { etag: res.headers.get("etag") ?? undefined, lastModified: res.headers.get("last-modified") ?? undefined };
  if (res.status === 304) return { notModified: true, sha256: "", bytes: 0, ...meta };
  const max = o.maxBytes ?? 2048 * MiB;
  mkdirSync(path.dirname(file), { recursive: true });
  const tmp = `${file}.part`;
  const out = createWriteStream(tmp);
  const hash = createHash("sha256");
  let n = 0;
  try {
    for await (const chunk of res.body as unknown as AsyncIterable<Uint8Array>) {
      n += chunk.byteLength;
      if (n > max) throw new Error(`GET ${url}: body is over the ${max} byte cap`);
      hash.update(chunk);
      if (!out.write(chunk)) await new Promise((r) => out.once("drain", r));
    }
    await new Promise<void>((resolve, reject) => out.end((e?: Error | null) => (e ? reject(e) : resolve())));
    renameSync(tmp, file);
  } catch (e) {
    out.destroy();
    rmSync(tmp, { force: true });
    throw e;
  }
  return { notModified: false, sha256: hash.digest("hex"), bytes: n, ...meta };
}
