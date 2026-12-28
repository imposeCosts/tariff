import { CISA_SOURCES } from "./cisa.js";
import { MITRE_SOURCES } from "./mitre.js";
import { NIST_SOURCES } from "./nist.js";
import { OWASP_SOURCES } from "./owasp.js";
import { POLICY_SOURCES } from "./policy.js";
import { REDHAT_SOURCES } from "./redhat.js";
import { REGULATION_SOURCES } from "./regulation.js";
import type { Source, SourceMeta } from "./types.js";
import { VULN_SOURCES } from "./vulns.js";

/** Every source, in sync order: catalogues first, so CVE -> CWE links land on existing docs. */
export const SOURCES: Source[] = [...MITRE_SOURCES, ...OWASP_SOURCES, ...NIST_SOURCES, ...POLICY_SOURCES, ...CISA_SOURCES, ...REDHAT_SOURCES, ...REGULATION_SOURCES, ...VULN_SOURCES];

const byId = new Map<string, SourceMeta>(SOURCES.map((s) => [s.id, s]));

export function sourceMeta(id: string): SourceMeta | undefined {
  return byId.get(id);
}

/** Licence fields for a result, from its source. */
export function licenseOf(id: string): { source: string; name: string; license: string; licenseUrl: string; attribution: string } {
  const m = byId.get(id);
  return m
    ? { source: m.id, name: m.name, license: m.license, licenseUrl: m.licenseUrl, attribution: m.attribution }
    : { source: id, name: id, license: "unknown", licenseUrl: "", attribution: "" };
}
