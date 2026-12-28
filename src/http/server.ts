import { StreamableHTTPServerTransport } from "@modelcontextprotocol/sdk/server/streamableHttp.js";
import { type IncomingMessage, type ServerResponse, createServer } from "node:http";
import type { Store } from "../db/store.js";
import { buildServer } from "../mcp/tools.js";
import {
  QueryError,
  getDoc,
  policyTemplates,
  related,
  requirements,
  search,
  searchVulns,
  sources,
  vuln,
  vulnsForPackage,
  vulnsRecent,
} from "../query.js";
import { VERSION } from "../version.js";
import { openapi } from "./openapi.js";
import { RateLimiter } from "./ratelimit.js";

export interface ServeOptions {
  host: string;
  port: number;
  /** Trust X-Forwarded-For from a reverse proxy (only behind one). */
  trustProxy?: boolean;
  /** Requests per minute per client, and the burst allowed. */
  ratePerMinute?: number;
  burst?: number;
  /** Requests handled at once; more get 503. */
  maxInFlight?: number;
  /** Public base URL, for the OpenAPI document. */
  publicUrl?: string;
  log?: (line: string) => void;
}

const MAX_BODY = 64 * 1024;
const MAX_RESPONSE = 256 * 1024;

const SECURITY_HEADERS: Record<string, string> = {
  "x-content-type-options": "nosniff",
  "content-security-policy": "default-src 'none'; frame-ancestors 'none'",
  "referrer-policy": "no-referrer",
  "cross-origin-resource-policy": "cross-origin",
  "x-frame-options": "DENY",
};

class HttpError extends Error {
  constructor(
    readonly status: number,
    message: string,
    readonly headers: Record<string, string> = {},
  ) {
    super(message);
  }
}

type Handler = (q: URLSearchParams, params: string[]) => unknown;

function list(q: URLSearchParams, name: string): string[] | undefined {
  const v = q.getAll(name).flatMap((x) => x.split(",")).map((x) => x.trim()).filter(Boolean);
  return v.length ? v.slice(0, 20) : undefined;
}
const num = (q: URLSearchParams, name: string) => (q.has(name) ? Number(q.get(name)) || undefined : undefined);
const required = (q: URLSearchParams, name: string) => {
  const v = q.get(name);
  if (!v) throw new HttpError(400, `missing ?${name}=`);
  return v;
};

export function routes(store: Store): Array<[RegExp, Handler]> {
  return [
    [/^\/v1\/search$/, (q) => search(store, { query: required(q, "q"), kinds: list(q, "kind"), sources: list(q, "source"), limit: num(q, "limit") })],
    [/^\/v1\/docs\/([^/]+)\/related$/, (q, [id]) => related(store, id!, { depth: num(q, "depth"), kinds: list(q, "kind") })],
    [/^\/v1\/docs\/([^/]+)$/, (_q, [id]) => getDoc(store, id!)],
    [
      /^\/v1\/requirements$/,
      (q) => requirements(store, { cwe: q.get("cwe") ?? undefined, topic: q.get("topic") ?? undefined, standard: (q.get("standard") as never) ?? undefined, limit: num(q, "limit") }),
    ],
    [/^\/v1\/policies$/, (q) => policyTemplates(store, { topic: q.get("topic") ?? undefined, limit: num(q, "limit") })],
    [
      /^\/v1\/vulns\/recent$/,
      (q) =>
        vulnsRecent(store, {
          since: q.get("since") ?? undefined,
          kevOnly: q.get("kev") === "true" || q.get("kev") === "1",
          ecosystem: q.get("ecosystem") ?? undefined,
          severity: q.get("severity") ?? undefined,
          limit: num(q, "limit"),
        }),
    ],
    [/^\/v1\/vulns\/search$/, (q) => searchVulns(store, { query: required(q, "q"), limit: num(q, "limit") })],
    [/^\/v1\/vulns\/([^/]+)$/, (_q, [id]) => vuln(store, id!)],
    [/^\/v1\/vulns$/, (q) => vulnsForPackage(store, required(q, "purl"), { limit: num(q, "limit") })],
    [/^\/v1\/sources$/, () => ({ sources: sources(store) })],
  ];
}

class Metrics {
  private counts = new Map<string, number>();
  private durations = new Map<string, number>();
  started = Date.now();
  count(route: string, status: number, ms: number) {
    const k = `route="${route}",status="${status}"`;
    this.counts.set(k, (this.counts.get(k) ?? 0) + 1);
    this.durations.set(route, (this.durations.get(route) ?? 0) + ms);
  }
  render(store: Store): string {
    const lines = ["# TYPE tariff_requests_total counter"];
    for (const [k, v] of this.counts) lines.push(`tariff_requests_total{${k}} ${v}`);
    lines.push("# TYPE tariff_request_seconds_total counter");
    for (const [k, v] of this.durations) lines.push(`tariff_request_seconds_total{route="${k}"} ${(v / 1000).toFixed(3)}`);
    lines.push("# TYPE tariff_source_items gauge", "# TYPE tariff_source_age_seconds gauge", "# TYPE tariff_source_failing gauge");
    for (const s of sources(store)) {
      lines.push(`tariff_source_items{source="${s.id}"} ${s.items}`);
      if (s.lastOk) lines.push(`tariff_source_age_seconds{source="${s.id}"} ${Math.round((Date.now() - Date.parse(s.lastOk)) / 1000)}`);
      lines.push(`tariff_source_failing{source="${s.id}"} ${s.lastError ? 1 : 0}`);
    }
    lines.push(`tariff_uptime_seconds ${Math.round((Date.now() - this.started) / 1000)}`);
    return `${lines.join("\n")}\n`;
  }
}

function clientAddr(req: IncomingMessage, trustProxy: boolean): string {
  if (trustProxy) {
    const xff = req.headers["x-forwarded-for"];
    const first = (Array.isArray(xff) ? xff[0] : xff)?.split(",")[0]?.trim();
    if (first) return first;
  }
  return req.socket.remoteAddress ?? "unknown";
}

async function readBody(req: IncomingMessage): Promise<unknown> {
  const chunks: Buffer[] = [];
  let size = 0;
  for await (const c of req) {
    size += (c as Buffer).length;
    if (size > MAX_BODY) throw new HttpError(413, "request body too large");
    chunks.push(c as Buffer);
  }
  try {
    return JSON.parse(Buffer.concat(chunks).toString("utf8"));
  } catch {
    throw new HttpError(400, "body is not JSON");
  }
}

function send(res: ServerResponse, status: number, body: string, type: string, extra: Record<string, string> = {}) {
  if (Buffer.byteLength(body) > MAX_RESPONSE) {
    status = 413;
    body = JSON.stringify({ error: "response too large: narrow the query or lower the limit" });
    type = "application/json";
  }
  res.writeHead(status, { ...SECURITY_HEADERS, "content-type": `${type}; charset=utf-8`, ...extra });
  res.end(body);
}

const ROOT = `Tariff: open security knowledge over MCP and HTTP.

MCP (Streamable HTTP): POST /mcp
REST: /v1/search?q=  /v1/docs/{id}  /v1/docs/{id}/related  /v1/requirements?cwe=  /v1/policies
      /v1/vulns/{id}  /v1/vulns?purl=  /v1/vulns/recent  /v1/vulns/search?q=  /v1/sources
OpenAPI: /openapi.json · Health: /healthz

Content comes from OWASP, MITRE, NIST, CISA, FIRST, the CVE Program, OSV and others under their own licences: see /v1/sources.
This product uses data from the NVD API but is not endorsed or certified by the NVD.
`;

export function createHttpServer(store: Store, o: ServeOptions) {
  const limiter = new RateLimiter(o.ratePerMinute ?? 120, o.burst ?? 60);
  const metrics = new Metrics();
  const table = routes(store);
  const maxInFlight = o.maxInFlight ?? 64;
  let inFlight = 0;
  const log = o.log ?? ((l: string) => process.stdout.write(`${l}\n`));

  const server = createServer(async (req, res) => {
    const t0 = Date.now();
    const url = new URL(req.url ?? "/", "http://localhost");
    let route = "other";
    const done = (status: number) => {
      metrics.count(route, status, Date.now() - t0);
      // Route, status and time only: no query text, no addresses.
      log(`${new Date().toISOString()} ${req.method} ${route} ${status} ${Date.now() - t0}ms`);
    };
    try {
      if (req.method === "OPTIONS") {
        route = "preflight";
        res.writeHead(204, {
          ...SECURITY_HEADERS,
          "access-control-allow-origin": "*",
          "access-control-allow-methods": "GET, POST, OPTIONS",
          "access-control-allow-headers": "content-type, accept, mcp-protocol-version",
          "access-control-max-age": "86400",
        });
        res.end();
        return done(204);
      }
      if (url.pathname === "/healthz") {
        route = "healthz";
        store.q("SELECT 1").get();
        send(res, 200, JSON.stringify({ ok: true, version: VERSION }), "application/json");
        return done(200);
      }
      if (url.pathname === "/metrics") {
        route = "metrics";
        send(res, 200, metrics.render(store), "text/plain");
        return done(200);
      }
      const allowed = limiter.take(clientAddr(req, !!o.trustProxy));
      if (allowed !== true) throw new HttpError(429, "rate limit exceeded", { "retry-after": String(allowed) });
      if (inFlight >= maxInFlight) throw new HttpError(503, "busy, retry shortly", { "retry-after": "2" });
      inFlight++;
      try {
        if (url.pathname === "/mcp") {
          route = "mcp";
          if (req.method !== "POST") throw new HttpError(405, "this server is stateless: POST JSON-RPC to /mcp", { allow: "POST" });
          const body = await readBody(req);
          const mcp = buildServer(store, log);
          const transport = new StreamableHTTPServerTransport({ sessionIdGenerator: undefined, enableJsonResponse: true });
          res.on("close", () => {
            void transport.close();
            void mcp.close();
          });
          for (const [k, v] of Object.entries(SECURITY_HEADERS)) res.setHeader(k, v);
          res.setHeader("access-control-allow-origin", "*");
          await mcp.connect(transport);
          await transport.handleRequest(req, res, body);
          return done(res.statusCode);
        }
        if (req.method !== "GET" && req.method !== "HEAD") throw new HttpError(405, "read-only API: use GET", { allow: "GET" });
        if (url.pathname === "/" || url.pathname === "") {
          route = "root";
          send(res, 200, ROOT, "text/plain");
          return done(200);
        }
        if (url.pathname === "/openapi.json") {
          route = "openapi";
          send(res, 200, JSON.stringify(openapi(o.publicUrl ?? `http://${o.host}:${o.port}`)), "application/json", { "access-control-allow-origin": "*" });
          return done(200);
        }
        if (url.search.length > 1024) throw new HttpError(414, "query string too long");
        for (const [re, h] of table) {
          const m = re.exec(url.pathname);
          if (!m) continue;
          route = re.source.replace(/\\\//g, "/").replace(/\(\[\^\/\]\+\)/g, ":id").replace(/^\^|\$$/g, "");
          let params: string[];
          try {
            params = m.slice(1).map((p) => decodeURIComponent(p));
          } catch {
            throw new HttpError(400, "bad escape in path");
          }
          const result = h(url.searchParams, params);
          send(res, 200, JSON.stringify(result), "application/json", { "access-control-allow-origin": "*", "cache-control": "public, max-age=300" });
          return done(200);
        }
        throw new HttpError(404, "not found");
      } finally {
        inFlight--;
      }
    } catch (e) {
      const status = e instanceof HttpError ? e.status : e instanceof QueryError ? e.status : 500;
      const message = status === 500 ? "internal error" : (e as Error).message;
      if (status === 500) log(`error ${route}: ${(e as Error).stack?.split("\n").slice(0, 3).join(" | ")}`);
      if (!res.headersSent) send(res, status, JSON.stringify({ error: message }), "application/json", { "access-control-allow-origin": "*", ...(e instanceof HttpError ? e.headers : {}) });
      else res.end();
      done(status);
    }
  });
  server.requestTimeout = 15_000;
  server.headersTimeout = 10_000;
  server.keepAliveTimeout = 5_000;
  server.maxHeadersCount = 50;
  return server;
}
