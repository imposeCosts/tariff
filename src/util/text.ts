/**
 * Upstream text is untrusted. Before it is stored it is reduced to plain Markdown: no HTML,
 * no scripts, no images, no template directives. What remains is still only data.
 */
export function cleanMarkdown(s: string): string {
  return s
    .replace(/\r\n?/g, "\n")
    .replace(/<!--[\s\S]*?-->/g, "")
    .replace(/<(script|style|iframe|object|embed)\b[\s\S]*?<\/\1\s*>/gi, "")
    .replace(/<br\s*\/?>/gi, "\n")
    .replace(/<\/?[a-zA-Z][^>]*>/g, "")
    .replace(/!\[[^\]]*\]\([^)]*\)(\{:[^}]*\})?/g, "")
    .replace(/\{:[^}]*\}/g, "")
    .replace(/\{%[\s\S]*?%\}|\{\{[\s\S]*?\}\}/g, "")
    .replace(/[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f\u200b-\u200f\u202a-\u202e\u2066-\u2069]/g, "")
    .replace(/[ \t]+\n/g, "\n")
    .replace(/\n{3,}/g, "\n\n")
    .trim();
}

/** Markdown to one line of plain text: link text kept, URLs and markup dropped. */
export function plain(md: string): string {
  return md
    .replace(/\[([^\]]*)\]\([^)]*\)/g, "$1")
    .replace(/\[([^\]]*)\]\[[^\]]*\]/g, "$1")
    .replace(/[*_`#>|]+/g, "")
    .replace(/\s+/g, " ")
    .trim();
}

/** The first prose paragraph (no headings, lists, tables or code), as plain text. */
export function firstParagraph(md: string, max = 400): string {
  for (const block of md.split(/\n\s*\n/)) {
    const b = block.trim();
    if (!b || /^(#|```|\||[-*+] |\d+\. |---|\[)/.test(b)) continue;
    const t = plain(b);
    if (t.length < 30) continue;
    return clip(t, max);
  }
  return "";
}

/** The text under a heading (any level) whose title matches, up to the next heading of the same or higher level. */
export function section(md: string, title: RegExp): string {
  const lines = md.split("\n");
  for (let i = 0; i < lines.length; i++) {
    const m = /^(#{1,6})\s+(.*)$/.exec(lines[i]!);
    if (!m || !title.test(m[2]!)) continue;
    const level = m[1]!.length;
    const out: string[] = [];
    for (let j = i + 1; j < lines.length; j++) {
      const n = /^(#{1,6})\s/.exec(lines[j]!);
      if (n && n[1]!.length <= level) break;
      out.push(lines[j]!);
    }
    return out.join("\n").trim();
  }
  return "";
}

export function firstHeading(md: string): string {
  const m = /^#{1,3}\s+(.+)$/m.exec(md);
  return m ? plain(m[1]!) : "";
}

export function clip(s: string, max: number): string {
  return s.length > max ? `${s.slice(0, max - 1).trimEnd()}…` : s;
}

export const slug = (s: string) =>
  s
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, "-")
    .replace(/^-|-$/g, "");

/** All CWE ids mentioned in a text, as "cwe:<n>". */
export function cwesIn(s: string): string[] {
  return [...new Set([...s.matchAll(/\bCWE-(\d{1,5})\b/g)].map((m) => `cwe:${Number(m[1])}`))];
}
