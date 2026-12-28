import { type Source, snapshotSource } from "./types.js";

const HALF_YEAR = 180 * 24 * 60;

// ---------------------------------------------------------------------------
// EU regulations that drive security work in Europe. The official texts are on
// EUR-Lex; Tariff serves a pointer (title, our summary, link), not the text.
// ---------------------------------------------------------------------------

const REGULATIONS: Array<[id: string, title: string, summary: string, url: string]> = [
  [
    "gdpr",
    "GDPR — General Data Protection Regulation",
    "Regulation (EU) 2016/679: the EU data protection law — how personal data of people in the EU may be collected, used and kept, and the rights people have over it.",
    "https://eur-lex.europa.eu/eli/reg/2016/679/oj",
  ],
  [
    "nis2",
    "NIS2 Directive",
    "Directive (EU) 2022/2555: a higher common level of cybersecurity and incident reporting for essential and important entities operating in the EU.",
    "https://eur-lex.europa.eu/eli/dir/2022/2555/oj",
  ],
  [
    "dora",
    "DORA — Digital Operational Resilience Act",
    "Regulation (EU) 2022/2554: digital operational resilience for EU financial entities, including ICT risk management, incident reporting and third-party oversight.",
    "https://eur-lex.europa.eu/eli/reg/2022/2554/oj",
  ],
  [
    "cra",
    "Cyber Resilience Act",
    "Regulation (EU) 2024/2847: horizontal cybersecurity requirements for products with digital elements placed on the EU market, including vulnerability handling duties.",
    "https://eur-lex.europa.eu/eli/reg/2024/2847/oj",
  ],
  [
    "ai-act",
    "AI Act",
    "Regulation (EU) 2024/1689: risk-based EU rules for artificial intelligence, from prohibited practices to obligations for high-risk systems and general-purpose AI models.",
    "https://eur-lex.europa.eu/eli/reg/2024/1689/oj",
  ],
];

export const euRegulations: Source = snapshotSource(
  {
    id: "eu-regulations",
    name: "EU security and data regulations (index)",
    group: "regulation",
    homepage: "https://eur-lex.europa.eu/",
    license: "EUR-Lex reuse policy",
    licenseUrl: "https://eur-lex.europa.eu/",
    attribution: "Official EU law texts via EUR-Lex; reuse of the texts is authorised provided the source is acknowledged. Tariff serves pointers, not the texts.",
    redistribute: "summary",
    cadenceMinutes: HALF_YEAR,
  },
  async () => ({
    docs: REGULATIONS.map(([id, title, summary, url]) => ({ id: `eur:${id}`, kind: "guide" as const, title, summary, url, tags: ["regulation", "eu"] })),
    links: [],
  }),
);

export const REGULATION_SOURCES: Source[] = [euRegulations];