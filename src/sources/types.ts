import type { Doc, Link, Redistribute, Store } from "../db/store.js";

export type SourceGroup = "owasp" | "mitre" | "nist" | "vulns" | "policy" | "advisories" | "guides" | "regulation";

export interface SourceMeta {
  id: string;
  name: string;
  group: SourceGroup;
  homepage: string;
  /** SPDX id where there is one, otherwise the name of the terms. */
  license: string;
  licenseUrl: string;
  /** Shown with every result from this source. */
  attribution: string;
  /** full: text is served; summary: our summary and a link; link: title and link only. */
  redistribute: Redistribute;
  /** How often `tariff sync --due` refreshes it. */
  cadenceMinutes: number;
  /** Fast-changing feeds that update incrementally (vulnerability data). */
  incremental?: boolean;
}

export interface SyncContext {
  store: Store;
  /** Scratch space for downloads (archives, feeds). */
  cacheDir: string;
  log: (msg: string) => void;
  /** This source's saved state from the last successful run (ETags, commit pins, delta cursors). */
  cursor: Record<string, unknown>;
  /** Ignore cursors and reload everything. */
  full: boolean;
  /** Guide repos advance only to commits at least this old. */
  cooldownDays: number;
}

export interface SyncResult {
  items: number;
  version?: string;
  cursor?: Record<string, unknown>;
  /** Nothing changed upstream. */
  unchanged?: boolean;
}

export interface Source extends SourceMeta {
  sync(ctx: SyncContext): Promise<SyncResult>;
}

/** A stored docs row back to a Doc (the body survives; `summary`-mode sources never stored one). */
export function docFromRow(r: { id: string; kind: string; title: string; summary: string; body: string | null; url: string | null; version: string | null; tags: string }): Doc {
  return { id: r.id, kind: r.kind as Doc["kind"], title: r.title, summary: r.summary, body: r.body, url: r.url ?? undefined, version: r.version ?? undefined, tags: r.tags ? r.tags.split(" ") : [] };
}

/**
 * Replace one source's docs and links, keeping the stored ones for ids that `fresh` does not
 * touch and dropping `removed` (withdrawn upstream). For sources that only fetch what changed.
 */
export function mergeReplace(ctx: SyncContext, sourceId: string, redistribute: Redistribute, fresh: Array<{ doc: Doc; links: Link[] }>, removed: Iterable<string> = [], version?: string): number {
  const freshIds = new Set(fresh.map((f) => f.doc.id));
  const removedIds = new Set(removed);
  const keptDocs = (ctx.store.q("SELECT id, kind, title, summary, body, url, version, tags FROM docs WHERE source = ?").all(sourceId) as Array<Parameters<typeof docFromRow>[0]>)
    .filter((d) => !freshIds.has(d.id) && !removedIds.has(d.id))
    .map(docFromRow);
  const keptLinks = (ctx.store.q("SELECT src, dst, rel FROM links WHERE source = ?").all(sourceId) as Array<{ src: string; dst: string; rel: string }>)
    .filter((l) => !freshIds.has(l.src) && !freshIds.has(l.dst) && !removedIds.has(l.src) && !removedIds.has(l.dst));
  return ctx.store.replaceSourceDocs(sourceId, redistribute, [...keptDocs, ...fresh.map((f) => f.doc)], [...keptLinks, ...fresh.flatMap((f) => f.links)], version);
}

/** A source whose whole content is reloaded each time (guides, standards, catalogues). */
export function snapshotSource(
  meta: SourceMeta,
  load: (ctx: SyncContext) => Promise<{ docs: Doc[]; links: Link[]; version?: string; cursor?: Record<string, unknown> } | "unchanged">,
): Source {
  return {
    ...meta,
    async sync(ctx) {
      const r = await load(ctx);
      if (r === "unchanged") return { items: ctx.store.sourceRow(meta.id)?.items ?? 0, unchanged: true, cursor: ctx.cursor };
      if (r.docs.length === 0) throw new Error("upstream returned no documents; keeping the last good data");
      const n = ctx.store.replaceSourceDocs(meta.id, meta.redistribute, r.docs, r.links, r.version);
      return { items: n, version: r.version, cursor: r.cursor };
    },
  };
}
