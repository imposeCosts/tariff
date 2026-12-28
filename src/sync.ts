import { closeSync, mkdirSync, openSync, readFileSync, rmSync, statSync, writeSync } from "node:fs";
import path from "node:path";
import type { Store } from "./db/store.js";
import type { Source } from "./sources/types.js";

export interface SyncOptions {
  /** Only sources whose cadence has elapsed (for cron). */
  due?: boolean;
  /** Only these source ids. */
  only?: string[];
  /** Ignore cursors and reload everything. */
  full?: boolean;
  cacheDir: string;
  cooldownDays?: number;
  log?: (msg: string) => void;
  now?: Date;
}

export interface SyncOutcome {
  source: string;
  status: "ok" | "unchanged" | "failed" | "skipped";
  items?: number;
  ms?: number;
  error?: string;
}

/** After a failure, retry sooner than the cadence (but not more often than this). */
const RETRY_MINUTES = 30;

export function isDue(store: Store, s: Source, now = new Date()): boolean {
  const row = store.sourceRow(s.id);
  if (!row?.last_attempt) return true;
  const since = (now.getTime() - Date.parse(row.last_attempt)) / 60_000;
  const failed = !!row.last_error;
  return since >= (failed ? Math.min(RETRY_MINUTES, s.cadenceMinutes) : s.cadenceMinutes);
}

/** One writer at a time: an exclusive lock file, taken over only if its process is gone. */
export function acquireLock(file: string): () => void {
  mkdirSync(path.dirname(file), { recursive: true });
  for (let attempt = 0; attempt < 2; attempt++) {
    try {
      const fd = openSync(file, "wx");
      writeSync(fd, String(process.pid));
      closeSync(fd);
      return () => rmSync(file, { force: true });
    } catch (e) {
      if ((e as NodeJS.ErrnoException).code !== "EEXIST") throw e;
      const pid = Number(readFileSync(file, "utf8").trim());
      const ageH = (Date.now() - statSync(file).mtimeMs) / 3_600_000;
      let alive = false;
      try {
        if (pid > 0) process.kill(pid, 0);
        alive = pid > 0;
      } catch {
        alive = false;
      }
      if (alive && ageH < 12) throw new Error(`another sync is running (pid ${pid}, lock ${file})`);
      rmSync(file, { force: true });
    }
  }
  throw new Error(`could not take the sync lock ${file}`);
}

export async function runSync(store: Store, sources: Source[], o: SyncOptions): Promise<SyncOutcome[]> {
  const log = o.log ?? (() => {});
  const out: SyncOutcome[] = [];
  const now = o.now ?? new Date();
  for (const s of sources) {
    if (o.only?.length && !o.only.includes(s.id)) continue;
    if (o.due && !isDue(store, s, now)) {
      out.push({ source: s.id, status: "skipped" });
      continue;
    }
    const t0 = Date.now();
    const run = store.recordAttempt(s.id);
    log(`${s.id}: syncing`);
    try {
      const r = await s.sync({
        store,
        cacheDir: path.join(o.cacheDir, s.id),
        log: (m) => log(`${s.id}: ${m}`),
        cursor: o.full ? {} : store.cursor<Record<string, unknown>>(s.id),
        full: !!o.full,
        cooldownDays: o.cooldownDays ?? 7,
      });
      store.recordResult(s.id, run, { ok: true, items: r.items, version: r.version, cursor: r.cursor });
      out.push({ source: s.id, status: r.unchanged ? "unchanged" : "ok", items: r.items, ms: Date.now() - t0 });
      log(`${s.id}: ${r.unchanged ? "unchanged" : `${r.items} items`} in ${((Date.now() - t0) / 1000).toFixed(1)}s`);
    } catch (e) {
      const error = (e as Error).message;
      store.recordResult(s.id, run, { ok: false, error });
      out.push({ source: s.id, status: "failed", error, ms: Date.now() - t0 });
      log(`${s.id}: FAILED: ${error} (last good data is kept)`);
    }
  }
  return out;
}
