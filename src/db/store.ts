import { mkdirSync } from "node:fs";
import path from "node:path";
import { DatabaseSync, type StatementSync } from "node:sqlite";
import { SCHEMA } from "./schema.js";

export const DOC_KINDS = ["guide", "requirement", "weakness", "attack-pattern", "technique", "control", "policy-template", "advisory"] as const;
export type DocKind = (typeof DOC_KINDS)[number];

export interface Doc {
  id: string;
  kind: DocKind;
  title: string;
  summary: string;
  /** Full text. Dropped by the store unless the source allows redistributing it. */
  body?: string | null;
  url?: string;
  version?: string;
  tags?: string[];
}

export interface Link {
  src: string;
  dst: string;
  /** e.g. "maps-to", "mitigated-by", "child-of", "uses", "references" */
  rel: string;
}

export interface AffectedPackage {
  ecosystem: string;
  name: string;
  ranges: unknown[];
  versions: string[];
}

export interface VulnRecord {
  id: string;
  source: string;
  aliases: string[];
  summary: string;
  details: string;
  published?: string;
  modified?: string;
  withdrawn?: string;
  severity?: string;
  cvssScore?: number;
  cvssVector?: string;
  cwes: string[];
  refs: string[];
  /** Vendor/product pairs (CVE records), for display. */
  products: Array<{ vendor?: string; product?: string; versions?: string }>;
  affected: AffectedPackage[];
  url?: string;
}

export type Redistribute = "full" | "summary" | "link";

const now = () => new Date().toISOString();

/**
 * The SQLite database. One writer (`tariff sync`, guarded by a lock file) and any number of
 * read-only readers (`tariff serve`); WAL mode lets readers see each commit without blocking.
 */
export class Store {
  readonly db: DatabaseSync;
  readonly readOnly: boolean;
  private stmts = new Map<string, StatementSync>();

  constructor(file: string, opts: { readOnly?: boolean } = {}) {
    this.readOnly = !!opts.readOnly;
    if (!this.readOnly && file !== ":memory:") mkdirSync(path.dirname(file), { recursive: true });
    this.db = new DatabaseSync(file, { readOnly: this.readOnly, timeout: 5000 });
    if (!this.readOnly) this.db.exec(SCHEMA);
    this.db.exec("PRAGMA query_only = " + (this.readOnly ? "ON" : "OFF"));
  }

  close(): void {
    this.db.close();
  }

  /** A cached prepared statement. */
  q(sql: string): StatementSync {
    let s = this.stmts.get(sql);
    if (!s) {
      s = this.db.prepare(sql);
      this.stmts.set(sql, s);
    }
    return s;
  }

  tx<T>(fn: () => T): T {
    this.db.exec("BEGIN IMMEDIATE");
    try {
      const out = fn();
      this.db.exec("COMMIT");
      return out;
    } catch (e) {
      this.db.exec("ROLLBACK");
      throw e;
    }
  }

  // -------------------------------------------------------------------------
  // Docs and links
  // -------------------------------------------------------------------------

  /** Replace everything one source owns. The body is kept only when the source allows redistributing it. */
  replaceSourceDocs(source: string, redistribute: Redistribute, docs: Doc[], links: Link[], version?: string): number {
    const at = now();
    return this.tx(() => {
      this.q("DELETE FROM docs WHERE source = ?").run(source);
      this.q("DELETE FROM links WHERE source = ?").run(source);
      const ins = this.q(
        "INSERT OR REPLACE INTO docs (id, source, kind, title, summary, body, url, version, tags, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
      );
      for (const d of docs) {
        ins.run(
          d.id,
          source,
          d.kind,
          d.title.slice(0, 500),
          redistribute === "link" ? "" : d.summary.slice(0, 2000),
          redistribute === "full" ? (d.body ?? null) : null,
          d.url ?? null,
          d.version ?? version ?? null,
          (d.tags ?? []).join(" "),
          at,
        );
      }
      this.insertLinks(source, links);
      return docs.length;
    });
  }

  insertLinks(source: string, links: Link[]): void {
    const ins = this.q("INSERT OR IGNORE INTO links (src, dst, rel, source) VALUES (?, ?, ?, ?)");
    for (const l of links) if (l.src !== l.dst) ins.run(l.src, l.dst, l.rel, source);
  }

  // -------------------------------------------------------------------------
  // Vulnerabilities
  // -------------------------------------------------------------------------

  /** Insert or replace one vulnerability with its aliases, affected packages and CWE links. Call inside tx(). */
  upsertVuln(v: VulnRecord): void {
    this.q(
      `INSERT INTO vulns (id, source, summary, details, published, modified, withdrawn, severity, cvss_score, cvss_vector, cwes, refs, products, url)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
       ON CONFLICT(id) DO UPDATE SET source = excluded.source, summary = excluded.summary, details = excluded.details,
         published = excluded.published, modified = excluded.modified, withdrawn = excluded.withdrawn, severity = excluded.severity,
         cvss_score = coalesce(excluded.cvss_score, vulns.cvss_score), cvss_vector = coalesce(excluded.cvss_vector, vulns.cvss_vector),
         cwes = excluded.cwes, refs = excluded.refs, products = excluded.products, url = excluded.url`,
    ).run(
      v.id,
      v.source,
      v.summary.slice(0, 1000),
      v.details.slice(0, 20_000),
      v.published ?? null,
      v.modified ?? null,
      v.withdrawn ?? null,
      v.severity ?? null,
      v.cvssScore ?? null,
      v.cvssVector ?? null,
      JSON.stringify([...new Set(v.cwes)]),
      JSON.stringify(v.refs.slice(0, 50)),
      JSON.stringify(v.products.slice(0, 50)),
      v.url ?? null,
    );
    this.q("DELETE FROM vuln_aliases WHERE vuln_id = ?").run(v.id);
    const alias = this.q("INSERT OR IGNORE INTO vuln_aliases (alias, vuln_id) VALUES (?, ?)");
    for (const a of new Set([v.id, ...v.aliases])) alias.run(a.toUpperCase(), v.id);
    this.q("DELETE FROM affected WHERE vuln_id = ?").run(v.id);
    const aff = this.q("INSERT INTO affected (vuln_id, ecosystem, name, ranges, versions) VALUES (?, ?, ?, ?, ?)");
    for (const a of v.affected) aff.run(v.id, a.ecosystem, a.name, JSON.stringify(a.ranges), JSON.stringify(a.versions.slice(0, 2000)));
    this.q("DELETE FROM links WHERE src = ? AND rel = 'weakness' AND source = ?").run(v.id, v.source);
    this.insertLinks(v.source, v.cwes.map((c) => ({ src: v.id, dst: `cwe:${Number(c.replace(/^CWE-/i, ""))}`, rel: "weakness" })));
  }

  // -------------------------------------------------------------------------
  // Sync bookkeeping
  // -------------------------------------------------------------------------

  sourceRow(id: string): { id: string; version: string | null; last_attempt: string | null; last_ok: string | null; last_error: string | null; items: number; cursor: string } | undefined {
    return this.q("SELECT * FROM sources WHERE id = ?").get(id) as never;
  }

  cursor<T extends object>(id: string): Partial<T> {
    try {
      return JSON.parse(this.sourceRow(id)?.cursor ?? "{}") as Partial<T>;
    } catch {
      return {};
    }
  }

  recordAttempt(id: string): number {
    const at = now();
    this.q("INSERT INTO sources (id, last_attempt) VALUES (?, ?) ON CONFLICT(id) DO UPDATE SET last_attempt = excluded.last_attempt").run(id, at);
    return Number(this.q("INSERT INTO sync_runs (source, started) VALUES (?, ?)").run(id, at).lastInsertRowid);
  }

  recordResult(id: string, run: number, r: { ok: boolean; items?: number; version?: string; cursor?: object; error?: string }): void {
    const at = now();
    if (r.ok) {
      this.q(
        `UPDATE sources SET last_ok = ?, last_error = NULL, items = coalesce(?, items), version = coalesce(?, version), cursor = coalesce(?, cursor) WHERE id = ?`,
      ).run(at, r.items ?? null, r.version ?? null, r.cursor ? JSON.stringify(r.cursor) : null, id);
    } else {
      this.q("UPDATE sources SET last_error = ? WHERE id = ?").run((r.error ?? "failed").slice(0, 1000), id);
    }
    this.q("UPDATE sync_runs SET finished = ?, ok = ?, items = ?, note = ? WHERE id = ?").run(at, r.ok ? 1 : 0, r.items ?? null, r.error?.slice(0, 1000) ?? null, run);
    this.q("DELETE FROM sync_runs WHERE id < (SELECT max(id) - 5000 FROM sync_runs)").run();
  }
}
