/** Readable ids people type, mapped to Tariff's stable ids. */
export type ResolvedId = { type: "doc"; id: string } | { type: "vuln"; id: string };

const VULN_ID = /^(CVE-\d{4}-\d{4,}|GHSA(-[23456789cfghjmpqrvwx]{4}){3}|(MAL|PYSEC|GO|RUSTSEC|OSV|DSA|USN|ALSA|BIT|DLA|GSD|EUVD)-[A-Za-z0-9._:-]+)$/i;

export function resolveId(raw: string): ResolvedId {
  const s = raw.trim();
  if (VULN_ID.test(s)) return { type: "vuln", id: s.toUpperCase().startsWith("GHSA") ? `GHSA${s.slice(4).toLowerCase()}` : s.toUpperCase() };
  let m: RegExpExecArray | null;
  if ((m = /^CWE[-:\s]?(\d{1,5})$/i.exec(s))) return { type: "doc", id: `cwe:${Number(m[1])}` };
  if ((m = /^CAPEC[-:\s]?(\d{1,5})$/i.exec(s))) return { type: "doc", id: `capec:${Number(m[1])}` };
  if ((m = /^(?:attack:)?(T\d{4}(?:\.\d{3})?)$/i.exec(s))) return { type: "doc", id: `attack:${m[1]!.toUpperCase()}` };
  if ((m = /^(?:asvs:(?:5\.0\.0:)?)?(V\d{1,2}\.\d{1,2}\.\d{1,2})$/i.exec(s))) return { type: "doc", id: `asvs:5.0.0:${m[1]!.toUpperCase()}` };
  if ((m = /^(?:nist-800-53:)?([A-Z]{2}-\d{1,2}(?:\(\d{1,2}\))?)$/i.exec(s))) return { type: "doc", id: `nist-800-53:${m[1]!.toUpperCase()}` };
  if ((m = /^(?:wstg:)?(WSTG-[A-Z]{2,6}-\d{2})$/i.exec(s))) return { type: "doc", id: `wstg:${m[1]!.toUpperCase()}` };
  if ((m = /^(?:masvs:)?(MASVS-[A-Z]+-\d+)$/i.exec(s))) return { type: "doc", id: `masvs:${m[1]!.toUpperCase()}` };
  if ((m = /^(A(?:0[1-9]|10)):?2025$/i.exec(s))) return { type: "doc", id: `owasp-top10:2025:${m[1]!.toUpperCase()}` };
  if ((m = /^(API(?:[1-9]|10)):?2023$/i.exec(s))) return { type: "doc", id: `owasp-api-top10:2023:${m[1]!.toUpperCase()}` };
  if ((m = /^(LLM(?:0[1-9]|10)):?2025$/i.exec(s))) return { type: "doc", id: `owasp-llm-top10:2025:${m[1]!.toUpperCase()}` };
  if ((m = /^(?:atlas:)?(AML\.(?:TA|M|T)\d{4}(?:\.\d{3})?)$/i.exec(s))) return { type: "doc", id: `atlas:${m[1]!.toUpperCase()}` };
  if ((m = /^(?:mastg:)?(MASTG-(?:TEST|BEST|TOOL|KNOW|TECH)-\d{4})$/i.exec(s))) return { type: "doc", id: `mastg:${m[1]!.toUpperCase()}` };
  if ((m = /^(?:maswe:)?(MASWE-\d{4})$/i.exec(s))) return { type: "doc", id: `maswe:${m[1]!.toUpperCase()}` };
  if ((m = /^(?:cisa:)?(ICSA-\d{2}-\d{3}-\d{2}[A-Z]?)$/i.exec(s))) return { type: "doc", id: `cisa:${m[1]!.toUpperCase()}` };
  if (/^RHSA-\d{4}:\d+(?:-\d+)?$/i.test(s)) return { type: "doc", id: `redhat:${s.toUpperCase()}` };
  // Already a Tariff id: lower-case the prefix, keep the rest.
  const colon = s.indexOf(":");
  return { type: "doc", id: colon > 0 ? s.slice(0, colon).toLowerCase() + s.slice(colon) : s };
}
