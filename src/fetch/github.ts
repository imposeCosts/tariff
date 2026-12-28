import { existsSync } from "node:fs";
import path from "node:path";
import { fetchJson, fetchToFile } from "./download.js";

export interface Pin {
  sha: string;
  date: string;
}

/**
 * The newest commit on `branch` that is at least `cooldownDays` old. Serving content only after
 * a cooldown means a defaced or poisoned upstream commit is usually reverted before it reaches us.
 */
export async function resolvePin(repo: string, branch: string, cooldownDays: number, now = new Date()): Promise<Pin> {
  const until = new Date(now.getTime() - cooldownDays * 86_400_000).toISOString();
  const list = await fetchJson<Array<{ sha: string; commit: { committer: { date: string } } }>>(
    `https://api.github.com/repos/${repo}/commits?sha=${encodeURIComponent(branch)}&until=${encodeURIComponent(until)}&per_page=1`,
    { maxBytes: 1024 * 1024, timeoutMs: 30_000 },
  );
  const c = list[0];
  if (!c || !/^[0-9a-f]{40}$/.test(c.sha)) throw new Error(`${repo}: no commit on ${branch} older than ${cooldownDays} days`);
  return { sha: c.sha, date: c.commit.committer.date };
}

/** Download the repository archive at a commit (cached by sha). */
export async function repoArchive(repo: string, sha: string, cacheDir: string): Promise<string> {
  if (!/^[0-9a-f]{40}$/.test(sha)) throw new Error(`bad commit sha for ${repo}`);
  const file = path.join(cacheDir, `${repo.replace("/", "__")}-${sha}.zip`);
  if (!existsSync(file)) await fetchToFile(`https://codeload.github.com/${repo}/zip/${sha}`, file, { maxBytes: 512 * 1024 * 1024 });
  return file;
}

export const rawUrl = (repo: string, sha: string, file: string) => `https://raw.githubusercontent.com/${repo}/${sha}/${file.split("/").map(encodeURIComponent).join("/")}`;

/**
 * Pin handling for one source: keep the saved pin unless it is time to advance, and report
 * whether the content changed.
 */
export async function pinFor(
  repo: string,
  branch: string,
  ctx: { cursor: Record<string, unknown>; cooldownDays: number; full: boolean },
): Promise<{ pin: Pin; changed: boolean }> {
  const saved = ctx.cursor.pin as Pin | undefined;
  const pin = await resolvePin(repo, branch, ctx.cooldownDays);
  return { pin, changed: ctx.full || !saved || saved.sha !== pin.sha };
}

/** Archive entries are "<repo>-<sha>/path"; strip the first segment. */
export const inRepo = (name: string) => name.slice(name.indexOf("/") + 1);
