import type { Doc, Link } from "../db/store.js";
import { fetchJson } from "../fetch/download.js";
import { clip } from "../util/text.js";
import { type Source, mergeReplace } from "./types.js";

const DAY = 24 * 60;

// ---------------------------------------------------------------------------
// Red Hat security advisories (RHSA), from the public Hydra API. Newest first,
// 1000 per page: a sync keeps the advisories released on or after the date it
// last saw (inclusive, so the boundary day is re-checked) and merges them with
// what is already stored. The cursor is the newest release date seen; after a
// first full run it moves forward day by day instead of re-walking the history.
// ---------------------------------------------------------------------------

interface RhAdvisory {
  RHSA: string;
  severity?: string;
  released_on?: string;
  CVEs?: string[];
  released_packages?: string[];
}

export function parseRhAdvisory(r: RhAdvisory): { doc: Doc; links: Link[] } {
  const id = `redhat:${r.RHSA}`;
  const cves = r.CVEs ?? [];
  const pkgs = (r.released_packages ?? []).slice(0, 3);
  const doc: Doc = {
    id,
    kind: "advisory",
    title: `${r.RHSA} (${r.severity ?? "unknown severity"})`,
    summary: clip(
      `Red Hat security advisory released ${(r.released_on ?? "?").slice(0, 10)}. Severity: ${r.severity ?? "unknown"}. ` +
        (cves.length
          ? `Covers ${cves.length} CVE${cves.length > 1 ? "s" : ""}: ${cves.slice(0, 5).join(", ")}${cves.length > 5 ? ", …" : ""}.`
          : "No CVE list.") +
        (pkgs.length ? ` Released packages: ${pkgs.join(", ")}.` : ""),
      600,
    ),
    url: `https://access.redhat.com/errata/${r.RHSA}`,
    tags: ["redhat", "advisory", ...(r.severity ? [r.severity.toLowerCase()] : []), ...((r.released_on ?? "").match(/^(\d{4})/) ? [r.released_on!.slice(0, 4)] : [])],
  };
  return { doc, links: cves.map((c) => ({ src: id, dst: c, rel: "covers" as const })) };
}

/** The Hydra API caps pages at 1000 and sorts newest first; stop when a page is fully older than `since`. */
const MAX_PAGES = 80;

export const redhatAdvisories: Source = {
  id: "redhat-advisories",
  name: "Red Hat Security Advisories",
  group: "advisories",
  homepage: "https://access.redhat.com/security/data/csaf/",
  license: "Red Hat security data",
  licenseUrl: "https://access.redhat.com/security/data",
  attribution: "Red Hat Product Security advisory data (RHSA), published for customers and researchers at access.redhat.com/security/data.",
  redistribute: "summary",
  cadenceMinutes: DAY,
  async sync(ctx) {
    const since = ctx.full ? "1999-01-01" : ((ctx.cursor.since as string) ?? "1999-01-01");
    const fresh: RhAdvisory[] = [];
    for (let page = 1; page <= MAX_PAGES; page++) {
      const rows = await fetchJson<RhAdvisory[]>(`https://access.redhat.com/hydra/rest/securitydata/csaf.json?page=${page}`, {
        maxBytes: 16 * 1024 * 1024,
        timeoutMs: 300_000,
      });
      if (!Array.isArray(rows) || !rows.length) break;
      for (const r of rows) if ((r.released_on ?? "") >= since) fresh.push(r);
      if ((rows[rows.length - 1]!.released_on ?? "") < since || rows.length < 1000) break;
    }
    const parsed = new Map<string, { doc: Doc; links: Link[] }>();
    for (const r of fresh) {
      const p = parseRhAdvisory(r);
      parsed.set(p.doc.id, p);
    }
    if (!parsed.size) {
      const stored = ctx.store.sourceRow("redhat-advisories")?.items ?? 0;
      if (!stored) throw new Error("Red Hat returned no advisories");
      return { items: stored, unchanged: true, cursor: ctx.cursor };
    }
    ctx.log(`${parsed.size} advisories released on or after ${since.slice(0, 10)}`);
    const items = mergeReplace(ctx, "redhat-advisories", "summary", [...parsed.values()], [], `as of ${since.slice(0, 10)}`);
    // The cursor is the newest release date seen; the next run re-visits that date (>= is
    // inclusive), so advisories published after this run started are still caught.
    const newest = fresh.map((r) => r.released_on ?? "").sort().at(-1)!;
    return { items, version: `as of ${newest.slice(0, 10)}`, cursor: { since: newest } };
  },
};

export const REDHAT_SOURCES: Source[] = [redhatAdvisories];