import type { Attributed, DocFull, DocHit, PackageVuln, RecentVuln, Related, SourceStatus, VulnView } from "./query.js";

/** Plain-text renderings shared by the MCP tools and the CLI. */

function trailer(a: Attributed<unknown>): string {
  const lines = a.sources.map((s) => `- ${s.name}: ${s.license}${s.licenseUrl ? ` (${s.licenseUrl})` : ""}. ${s.attribution}`);
  return `\n---\n${a.notice}\n${lines.join("\n")}`;
}

export function renderHits(a: Attributed<DocHit[]>): string {
  if (!a.results.length) return `No matches.${trailer(a)}`;
  const items = a.results.map((h, i) => `${i + 1}. ${h.title}  [${h.id}] (${h.kind})\n   ${h.snippet}${h.url ? `\n   ${h.url}` : ""}`);
  return `${items.join("\n")}\n\nUse get with an id for the full text, related for the crosswalk.${trailer(a)}`;
}

export function renderDoc(a: Attributed<DocFull>): string {
  const d = a.results;
  const head = [`# ${d.title}`, `id: ${d.id} · kind: ${d.kind} · source: ${d.source}${d.version ? ` · version: ${d.version}` : ""}`, d.url ? `url: ${d.url}` : ""].filter(Boolean);
  const text = d.body ?? (d.summary ? `${d.summary}\n\n(Full text is not redistributed for this source: read it at the url.)` : "(Only the title and link are redistributed for this source: read it at the url.)");
  return `${head.join("\n")}\n\n${text}${d.truncated ? "\n\n[truncated]" : ""}${trailer(a)}`;
}

export function renderRelated(a: Attributed<{ id: string; title: string | null; related: Related[] }>): string {
  const r = a.results;
  if (!r.related.length) return `Nothing linked to ${r.id}.${trailer(a)}`;
  const byRel = new Map<string, Related[]>();
  for (const x of r.related) {
    const key = `${x.direction === "out" ? x.rel : `${x.rel} (from)`}${x.depth > 1 ? ` via ${x.via}` : ""}`;
    byRel.set(key, [...(byRel.get(key) ?? []), x]);
  }
  const blocks = [...byRel].map(([rel, xs]) => `${rel}:\n${xs.map((x) => `  - ${x.id}${x.title ? `  ${x.title}` : ""}${x.url ? `  ${x.url}` : ""}`).join("\n")}`);
  return `${r.title ? `${r.title} [${r.id}]` : r.id}\n\n${blocks.join("\n")}${trailer(a)}`;
}

export function renderVuln(a: Attributed<VulnView>): string {
  const v = a.results;
  const lines = [
    `# ${v.id}${v.withdrawn ? " (withdrawn / rejected)" : ""}`,
    v.aliases.length ? `aliases: ${v.aliases.join(", ")}` : "",
    v.summary && v.summary !== v.details ? `summary: ${v.summary}` : "",
    `severity: ${v.severity ?? "unknown"}${v.cvss ? ` · CVSS ${Number.isNaN(v.cvss.score) ? "?" : v.cvss.score}${v.cvss.vector ? ` (${v.cvss.vector})` : ""}` : ""}`,
    `known exploited (CISA KEV): ${v.kev ? `YES, added ${v.kev.dateAdded}, due ${v.kev.dueDate}${v.kev.ransomware === "Known" ? ", used in ransomware" : ""}. Required action: ${v.kev.action}` : "no"}`,
    `EPSS: ${v.epss ? `${(v.epss.score * 100).toFixed(3)}% probability of exploitation in the next 30 days (percentile ${(v.epss.percentile * 100).toFixed(2)}, ${v.epss.date})` : "no score"}`,
    v.published ? `published: ${v.published}${v.modified ? ` · modified: ${v.modified}` : ""}` : "",
    v.weaknesses.length ? `weaknesses: ${v.weaknesses.map((w) => (w.title ? `${w.title} [${w.id}]` : w.id)).join("; ")}` : "",
    "",
    v.details,
  ];
  if (v.affected.length) lines.push("", "Affected packages:", ...v.affected.slice(0, 20).map((x) => `  - ${x.ecosystem} ${x.name}`));
  if (v.products.length) lines.push("", "Affected products:", ...v.products.slice(0, 10).map((p) => `  - ${[p.vendor, p.product].filter(Boolean).join(" ")}${p.versions ? `: ${p.versions}` : ""}`));
  if (v.references.length) lines.push("", "References:", ...v.references.slice(0, 10).map((u) => `  - ${u}`));
  lines.push("", `Records: ${v.records.map((r) => `${r.id} (${r.source})`).join(", ")}`);
  if (v.weaknesses.length) lines.push(`For guidance: related ${v.weaknesses[0]!.id}`);
  return `${lines.filter((l, i, all) => l !== "" || all[i - 1] !== "").join("\n")}${trailer(a)}`;
}

export function renderPackage(a: Attributed<{ package: { ecosystem: string; name: string; version?: string }; vulns: PackageVuln[] }>): string {
  const { package: p, vulns } = a.results;
  const head = `${p.ecosystem} ${p.name}${p.version ? `@${p.version}` : ""}`;
  if (!vulns.length) return `${head}: no known vulnerabilities${p.version ? " affecting this version" : ""} in Tariff's data.${trailer(a)}`;
  const items = vulns.map(
    (v) =>
      `- ${v.malicious ? "MALICIOUS PACKAGE " : ""}${v.id}${v.aliases.length ? ` (${v.aliases.slice(0, 3).join(", ")})` : ""} ${v.severity ?? ""}${v.kev ? " KEV" : ""}${v.epss != null ? ` EPSS ${(v.epss * 100).toFixed(1)}%` : ""}${v.affected === "unknown" ? " (version match unknown)" : ""}${v.fixed ? ` · fixed in ${v.fixed}` : ""}\n  ${v.summary}`,
  );
  return `${head}: ${vulns.length} ${p.version ? "affecting this version" : "known"}\n${items.join("\n")}${trailer(a)}`;
}

export function renderRecent(a: Attributed<RecentVuln[]>): string {
  if (!a.results.length) return `None.${trailer(a)}`;
  return `${a.results
    .map((v) => `- ${v.id} ${v.severity ?? ""}${v.cvss != null ? ` ${v.cvss}` : ""}${v.kev ? " KEV" : ""}${v.epss != null ? ` EPSS ${(v.epss * 100).toFixed(1)}%` : ""} ${v.published?.slice(0, 10) ?? ""}\n  ${v.summary}`)
    .join("\n")}${trailer(a)}`;
}

export function renderSources(list: SourceStatus[]): string {
  return list
    .map(
      (s) =>
        `${s.stale ? "!" : " "} ${s.id.padEnd(20)} ${String(s.items).padStart(7)}  ${(s.lastOk ?? "never").slice(0, 16).padEnd(16)}  ${s.redistribute.padEnd(7)} ${s.license}${s.version ? `  [${s.version}]` : ""}${s.lastError ? `\n    last error: ${s.lastError}` : ""}`,
    )
    .join("\n");
}
