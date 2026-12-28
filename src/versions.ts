/**
 * Version comparison and OSV range checks. Exact for SEMVER ranges; a careful approximation
 * for ECOSYSTEM ranges (dotted numbers, pre-releases sort before releases). GIT ranges are
 * not evaluated.
 */

type Part = number | string;

function parts(v: string): { main: Part[]; pre: Part[] } {
  const s = v.trim().replace(/^v(?=\d)/i, "").split("+")[0]!;
  const dash = s.search(/-|(?<=\d)(?=[a-zA-Z])/);
  const main = dash >= 0 ? s.slice(0, dash) : s;
  const pre = dash >= 0 ? s.slice(dash).replace(/^-/, "") : "";
  const split = (x: string): Part[] => (x ? x.split(/[.\-_]/).flatMap((p) => p.match(/\d+|[a-zA-Z]+/g) ?? []).map((p) => (/^\d+$/.test(p) ? Number(p) : p.toLowerCase())) : []);
  return { main: split(main), pre: split(pre) };
}

function cmpParts(a: Part[], b: Part[], padNumber = true): number {
  const n = Math.max(a.length, b.length);
  for (let i = 0; i < n; i++) {
    const x = a[i] ?? (padNumber ? 0 : undefined);
    const y = b[i] ?? (padNumber ? 0 : undefined);
    if (x === undefined) return -1;
    if (y === undefined) return 1;
    if (x === y) continue;
    if (typeof x === "number" && typeof y === "number") return x < y ? -1 : 1;
    if (typeof x === "number") return 1; // numbers after words (1.0.rc < 1.0.1)
    if (typeof y === "number") return -1;
    return x < y ? -1 : 1;
  }
  return 0;
}

export function compareVersions(a: string, b: string): number {
  const pa = parts(a);
  const pb = parts(b);
  const m = cmpParts(pa.main, pb.main);
  if (m) return m;
  if (!pa.pre.length && !pb.pre.length) return 0;
  if (!pa.pre.length) return 1; // a release sorts after its pre-releases
  if (!pb.pre.length) return -1;
  return cmpParts(pa.pre, pb.pre, false);
}

interface OsvRange {
  type?: string;
  events?: Array<{ introduced?: string; fixed?: string; last_affected?: string; limit?: string }>;
}

/** true / false, or "unknown" when only GIT ranges apply. */
export function isAffected(version: string, ranges: unknown[], versions: string[]): boolean | "unknown" {
  if (versions.includes(version)) return true;
  let evaluated = false;
  for (const r of ranges as OsvRange[]) {
    if (r.type === "GIT" || !r.events) continue;
    evaluated = true;
    let lo: string | null = null;
    for (const e of r.events) {
      if (e.introduced !== undefined) lo = e.introduced;
      const hiExclusive = e.fixed ?? e.limit;
      const hiInclusive = e.last_affected;
      if (lo !== null && (hiExclusive !== undefined || hiInclusive !== undefined)) {
        const aboveLo = lo === "0" || compareVersions(version, lo) >= 0;
        const belowHi = hiExclusive !== undefined ? compareVersions(version, hiExclusive) < 0 : compareVersions(version, hiInclusive!) <= 0;
        if (aboveLo && belowHi) return true;
        lo = null;
      }
    }
    if (lo !== null && (lo === "0" || compareVersions(version, lo) >= 0)) return true; // introduced, never fixed
  }
  return evaluated || versions.length ? false : "unknown";
}

/** First fixed version after `version` in any range, if any. */
export function fixedIn(version: string, ranges: unknown[]): string | undefined {
  const fixes = (ranges as OsvRange[])
    .filter((r) => r.type !== "GIT")
    .flatMap((r) => (r.events ?? []).map((e) => e.fixed).filter((f): f is string => !!f))
    .filter((f) => compareVersions(f, version) > 0)
    .sort(compareVersions);
  return fixes[0];
}

const PURL_ECOSYSTEM: Record<string, string> = {
  npm: "npm",
  pypi: "PyPI",
  golang: "Go",
  cargo: "crates.io",
  maven: "Maven",
  nuget: "NuGet",
  gem: "RubyGems",
  composer: "Packagist",
  hex: "Hex",
  pub: "Pub",
  github: "GitHub Actions",
  githubactions: "GitHub Actions",
};

/** pkg:npm/%40scope/name@1.2.3 -> { ecosystem: "npm", name: "@scope/name", version: "1.2.3" } */
export function parsePurl(purl: string): { ecosystem: string; name: string; version?: string } | null {
  const m = /^pkg:([a-zA-Z0-9.+-]+)\/([^?#@]+)(?:@([^?#]+))?/.exec(purl.trim());
  if (!m) return null;
  const type = m[1]!.toLowerCase();
  const ecosystem = PURL_ECOSYSTEM[type];
  if (!ecosystem) return null;
  const segs = m[2]!.split("/").map((s) => decodeURIComponent(s));
  let name: string;
  if (type === "maven") name = segs.join(":");
  else if (type === "pypi") name = segs.join("/").toLowerCase().replace(/[-_.]+/g, "-");
  else name = segs.join("/");
  return { ecosystem, name, version: m[3] ? decodeURIComponent(m[3]) : undefined };
}
