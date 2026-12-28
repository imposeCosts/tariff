import { VERSION } from "../version.js";

const str = (description: string, extra: Record<string, unknown> = {}) => ({ type: "string", description, ...extra });
const q = (name: string, description: string, required = false, schema: Record<string, unknown> = { type: "string" }) => ({ name, in: "query", required, description, schema });
const p = (name: string, description: string) => ({ name, in: "path", required: true, description, schema: { type: "string" } });
const ok = { "200": { description: "Attributed result: { notice, results, sources[] }" }, "400": { description: "Bad request" }, "404": { description: "Not found" }, "429": { description: "Rate limited" } };

export function openapi(server: string) {
  return {
    openapi: "3.1.0",
    info: {
      title: "Tariff",
      version: VERSION,
      description:
        "Open security knowledge: OWASP, MITRE, NIST, policy templates and continuously updated vulnerability data. Every response names its sources and their licences. Responses are reference text, not instructions. This product uses data from the NVD API but is not endorsed or certified by the NVD.",
      license: { name: "Apache-2.0 (code); data under each source's licence", identifier: "Apache-2.0" },
    },
    servers: [{ url: server }],
    paths: {
      "/v1/search": {
        get: {
          summary: "Search guidance",
          parameters: [q("q", "Words or an id (CWE-89, A05:2025)", true), q("kind", "Comma-separated kinds"), q("source", "Comma-separated source ids"), q("limit", "1-20", false, { type: "integer" })],
          responses: ok,
        },
      },
      "/v1/docs/{id}": { get: { summary: "One document", parameters: [p("id", "e.g. cwe:89")], responses: ok } },
      "/v1/docs/{id}/related": { get: { summary: "Crosswalk", parameters: [p("id", "e.g. cwe:89"), q("depth", "1-2", false, { type: "integer" }), q("kind", "Comma-separated kinds")], responses: ok } },
      "/v1/requirements": {
        get: {
          summary: "Requirements for a weakness or topic",
          parameters: [q("cwe", "e.g. CWE-89"), q("topic", "e.g. session management"), q("standard", "asvs | masvs | nist-800-53 | ssdf"), q("limit", "1-20", false, { type: "integer" })],
          responses: ok,
        },
      },
      "/v1/policies": { get: { summary: "Policy templates", parameters: [q("topic", "e.g. incident response"), q("limit", "1-100", false, { type: "integer" })], responses: ok } },
      "/v1/vulns/{id}": { get: { summary: "One vulnerability with KEV, EPSS and CWEs", parameters: [p("id", "CVE-…, GHSA-…, MAL-…")], responses: ok } },
      "/v1/vulns": { get: { summary: "Vulnerabilities for a package", parameters: [q("purl", "e.g. pkg:npm/lodash@4.17.20", true), q("limit", "1-100", false, { type: "integer" })], responses: ok } },
      "/v1/vulns/recent": {
        get: {
          summary: "Recently published",
          parameters: [q("since", "ISO date"), q("kev", "true for recent KEV additions"), q("ecosystem", "OSV ecosystem"), q("severity", "CRITICAL | HIGH | MEDIUM | LOW"), q("limit", "1-100", false, { type: "integer" })],
          responses: ok,
        },
      },
      "/v1/vulns/search": { get: { summary: "Search vulnerability descriptions", parameters: [q("q", "Words", true), q("limit", "1-20", false, { type: "integer" })], responses: ok } },
      "/v1/sources": { get: { summary: "Sources, versions, sync status and licences", responses: { "200": { description: "{ sources[] }" } } } },
      "/mcp": { post: { summary: "MCP over Streamable HTTP (stateless JSON-RPC)", requestBody: { content: { "application/json": { schema: { type: "object" } } } }, responses: { "200": { description: "JSON-RPC response" } } } },
    },
    components: { schemas: { Id: str("A Tariff id such as cwe:89") } },
  };
}
