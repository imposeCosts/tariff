#!/usr/bin/env node
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import { Command } from "commander";
import { existsSync, rmSync } from "node:fs";
import path from "node:path";
import { Store } from "./db/store.js";
import { createHttpServer } from "./http/server.js";
import { liveUrl } from "./live/cve-mcp.js";
import { buildServer } from "./mcp/tools.js";
import { QueryError, getDoc, related, search, sources, vuln, vulnsForPackage, vulnsRecent } from "./query.js";
import { renderDoc, renderHits, renderPackage, renderRecent, renderRelated, renderSources, renderVuln } from "./render.js";
import { SOURCES } from "./sources/registry.js";
import { acquireLock, runSync } from "./sync.js";
import { VERSION } from "./version.js";

const dataDir = () => path.resolve(process.env.TARIFF_DATA_DIR ?? "data");
const dbFile = () => path.join(dataDir(), "tariff.db");
const err = (s: string) => process.stderr.write(`${s}\n`);

function openRead(): Store {
  if (!existsSync(dbFile())) {
    err(`No database at ${dbFile()}. Run: tariff sync`);
    process.exit(1);
  }
  return new Store(dbFile(), { readOnly: true });
}

function run(fn: () => string) {
  try {
    process.stdout.write(`${fn()}\n`);
  } catch (e) {
    if (e instanceof QueryError) {
      err(e.message);
      process.exit(e.status === 404 ? 3 : 2);
    }
    throw e;
  }
}

const program = new Command().name("tariff").description("Open security knowledge over MCP and HTTP, kept current by cron.").version(VERSION);

program
  .command("sync")
  .description("Fetch sources into the database (the only writer; safe to run from cron)")
  .option("--due", "only sources whose refresh interval has passed")
  .option("-s, --source <ids...>", "only these sources")
  .option("--full", "ignore saved state and reload everything")
  .option("--cooldown-days <n>", "guide repos advance only to commits at least this old", process.env.TARIFF_COOLDOWN_DAYS ?? "7")
  .option("-q, --quiet", "print only failures")
  .action(async (o: { due?: boolean; source?: string[]; full?: boolean; cooldownDays: string; quiet?: boolean }) => {
    if (o.source) for (const s of o.source) if (!SOURCES.some((x) => x.id === s)) throw new Error(`unknown source ${s}; see: tariff licenses`);
    const release = acquireLock(path.join(dataDir(), "sync.lock"));
    const store = new Store(dbFile());
    try {
      const out = await runSync(store, SOURCES, {
        due: o.due,
        only: o.source,
        full: o.full,
        cacheDir: path.join(dataDir(), "cache"),
        cooldownDays: Number(o.cooldownDays),
        log: (m) => (o.quiet && !m.includes("FAILED") ? undefined : err(`${new Date().toISOString().slice(11, 19)} ${m}`)),
      });
      store.db.exec("PRAGMA wal_checkpoint(TRUNCATE); PRAGMA optimize;");
      const failed = out.filter((r) => r.status === "failed");
      if (!o.quiet) err(`done: ${out.filter((r) => r.status === "ok").length} updated, ${out.filter((r) => r.status === "unchanged").length} unchanged, ${out.filter((r) => r.status === "skipped").length} not due, ${failed.length} failed`);
      process.exitCode = failed.length ? 1 : 0;
    } finally {
      store.close();
      release();
    }
  });

program
  .command("serve")
  .description("Serve MCP and the REST API (read-only)")
  .option("--http [addr]", "listen on host:port", undefined)
  .option("--stdio", "MCP over stdio, for one local client")
  .option("--trust-proxy", "use X-Forwarded-For (only behind a reverse proxy you run)")
  .option("--rate <perMinute>", "requests per minute per client", process.env.TARIFF_RATE ?? "120")
  .option("--burst <n>", "burst size per client", process.env.TARIFF_BURST ?? "60")
  .option("--public-url <url>", "public base URL for /openapi.json", process.env.TARIFF_PUBLIC_URL)
  .action(async (o: { http?: string | true; stdio?: boolean; trustProxy?: boolean; rate: string; burst: string; publicUrl?: string }) => {
    liveUrl(); // a wrong TARIFF_CVE_MCP_URL stops the start, not the first request
    // A fresh deployment may start serving before the first sync: create the empty schema so
    // the server comes up (and reports every source as stale) instead of crash-looping.
    if (!existsSync(dbFile())) new Store(dbFile()).close();
    const store = openRead();
    if (o.stdio || !o.http) {
      await buildServer(store).connect(new StdioServerTransport());
      return;
    }
    const addr = o.http === true ? (process.env.TARIFF_LISTEN ?? "127.0.0.1:8787") : o.http;
    const i = addr.lastIndexOf(":");
    const host = (i > 0 ? addr.slice(0, i) : "127.0.0.1").replace(/^\[|\]$/g, "") || "0.0.0.0";
    const port = Number(i >= 0 ? addr.slice(i + 1) : addr);
    const server = createHttpServer(store, { host, port, trustProxy: o.trustProxy || process.env.TARIFF_TRUST_PROXY === "1", ratePerMinute: Number(o.rate), burst: Number(o.burst), publicUrl: o.publicUrl });
    server.listen(port, host, () => err(`tariff ${VERSION} on http://${host.includes(":") ? `[${host}]` : host}:${port}  (MCP: /mcp, REST: /v1, OpenAPI: /openapi.json)`));
    const stop = () => server.close(() => (store.close(), process.exit(0)));
    process.on("SIGTERM", stop);
    process.on("SIGINT", stop);
  });

program
  .command("search <query...>")
  .description("Search guidance and standards")
  .option("-k, --kind <kinds...>", "only these kinds")
  .option("-s, --source <ids...>", "only these sources")
  .option("-n, --limit <n>", "results", "10")
  .action((words: string[], o: { kind?: string[]; source?: string[]; limit: string }) =>
    run(() => renderHits(search(openRead(), { query: words.join(" "), kinds: o.kind, sources: o.source, limit: Number(o.limit) }))),
  );

program.command("get <id>").description("Show one document (cwe:89, CWE-89, asvs:5.0.0:V1.2.4, attack:T1190, …)").action((id: string) => run(() => renderDoc(getDoc(openRead(), id))));

program
  .command("related <id>")
  .description("Show the crosswalk for an id")
  .option("-d, --depth <n>", "1 or 2", "1")
  .action((id: string, o: { depth: string }) => run(() => renderRelated(related(openRead(), id, { depth: Number(o.depth) }))));

program
  .command("vuln <idOrPurl>")
  .description("Look up a CVE/GHSA id, or a package (pkg:npm/lodash@4.17.20)")
  .action((x: string) => run(() => (x.startsWith("pkg:") ? renderPackage(vulnsForPackage(openRead(), x)) : renderVuln(vuln(openRead(), x)))));

program
  .command("recent")
  .description("Recently published vulnerabilities")
  .option("--since <date>", "ISO date (default: 7 days ago)")
  .option("--kev", "recent CISA KEV additions")
  .option("--ecosystem <eco>", "OSV ecosystem")
  .option("-n, --limit <n>", "results", "20")
  .action((o: { since?: string; kev?: boolean; ecosystem?: string; limit: string }) =>
    run(() => renderRecent(vulnsRecent(openRead(), { since: o.since, kevOnly: o.kev, ecosystem: o.ecosystem, limit: Number(o.limit) }))),
  );

program
  .command("status")
  .description("Sources, item counts, last sync and errors ('!' = stale)")
  .option("--json", "as JSON")
  .action((o: { json?: boolean }) => {
    if (!existsSync(dbFile())) {
      err("No database yet. Run: tariff sync");
      return;
    }
    const s = sources(openRead());
    process.stdout.write(`${o.json ? JSON.stringify(s, null, 2) : renderSources(s)}\n`);
  });

program
  .command("licenses")
  .description("Every source's licence and attribution (--notice writes NOTICE.md content)")
  .option("--notice", "Markdown for NOTICE.md")
  .action((o: { notice?: boolean }) => {
    if (!o.notice) {
      for (const s of SOURCES) process.stdout.write(`${s.id.padEnd(20)} ${s.redistribute.padEnd(7)} ${s.license}\n    ${s.attribution}\n`);
      return;
    }
    const rows = SOURCES.map((s) => `| [${s.name}](${s.homepage}) | ${s.licenseUrl ? `[${s.license}](${s.licenseUrl})` : s.license} | ${s.redistribute} | ${s.attribution} |`);
    process.stdout.write(
      [
        "# NOTICE",
        "",
        "Tariff's code is licensed under the Apache License 2.0 (see LICENSE).",
        "",
        "The data Tariff serves is not covered by that licence. It comes from the sources below, each under its own terms. Tariff converts text to plain Markdown and builds links between ids; content served from share-alike sources (CC BY-SA) stays under that licence.",
        "",
        "**This product uses data from the NVD API but is not endorsed or certified by the NVD.**",
        "",
        "| Source | Licence / terms | Served as | Attribution |",
        "|---|---|---|---|",
        ...rows,
        "",
        "`full`: text is served. `summary`: a summary and a link. `link`: the title and a link only; the text is not redistributed.",
        "",
        "Generated by `tariff licenses --notice`.",
        "",
      ].join("\n"),
    );
  });

program
  .command("snapshot <out>")
  .description("Write a consistent copy of the database (for serve nodes or backups)")
  .action((out: string) => {
    const store = openRead();
    const file = path.resolve(out);
    if (existsSync(file)) rmSync(file);
    store.db.prepare("VACUUM INTO ?").run(file);
    err(`wrote ${file}`);
  });

program.parseAsync().catch((e: Error) => {
  err(`tariff: ${e.message}`);
  process.exit(1);
});
