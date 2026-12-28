/** The whole database. Applied on every open by the writer; every statement is idempotent. */
export const SCHEMA = `
PRAGMA journal_mode = WAL;
PRAGMA synchronous = NORMAL;

CREATE TABLE IF NOT EXISTS sources (
  id            TEXT PRIMARY KEY,
  version       TEXT,
  last_attempt  TEXT,
  last_ok       TEXT,
  last_error    TEXT,
  items         INTEGER NOT NULL DEFAULT 0,
  cursor        TEXT NOT NULL DEFAULT '{}'
);

-- Guides, requirements, weaknesses, attack patterns, techniques, controls, policy templates, advisories.
CREATE TABLE IF NOT EXISTS docs (
  id         TEXT PRIMARY KEY,
  source     TEXT NOT NULL,
  kind       TEXT NOT NULL,
  title      TEXT NOT NULL,
  summary    TEXT NOT NULL DEFAULT '',
  body       TEXT,
  url        TEXT,
  version    TEXT,
  tags       TEXT NOT NULL DEFAULT '',
  updated_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS docs_source ON docs(source);
CREATE INDEX IF NOT EXISTS docs_kind ON docs(kind);

CREATE VIRTUAL TABLE IF NOT EXISTS docs_fts USING fts5(
  title, summary, body, tags,
  content = 'docs', content_rowid = 'rowid', tokenize = 'porter unicode61'
);
CREATE TRIGGER IF NOT EXISTS docs_ai AFTER INSERT ON docs BEGIN
  INSERT INTO docs_fts(rowid, title, summary, body, tags) VALUES (new.rowid, new.title, new.summary, coalesce(new.body, ''), new.tags);
END;
CREATE TRIGGER IF NOT EXISTS docs_ad AFTER DELETE ON docs BEGIN
  INSERT INTO docs_fts(docs_fts, rowid, title, summary, body, tags) VALUES ('delete', old.rowid, old.title, old.summary, coalesce(old.body, ''), old.tags);
END;
CREATE TRIGGER IF NOT EXISTS docs_au AFTER UPDATE ON docs BEGIN
  INSERT INTO docs_fts(docs_fts, rowid, title, summary, body, tags) VALUES ('delete', old.rowid, old.title, old.summary, coalesce(old.body, ''), old.tags);
  INSERT INTO docs_fts(rowid, title, summary, body, tags) VALUES (new.rowid, new.title, new.summary, coalesce(new.body, ''), new.tags);
END;

-- Crosswalk between ids (docs and vulns): cwe:89 -> asvs:5.0.0:V1.2.4, capec:66 -> cwe:89, ...
CREATE TABLE IF NOT EXISTS links (
  src    TEXT NOT NULL,
  dst    TEXT NOT NULL,
  rel    TEXT NOT NULL,
  source TEXT NOT NULL,
  PRIMARY KEY (src, dst, rel)
);
CREATE INDEX IF NOT EXISTS links_dst ON links(dst);
CREATE INDEX IF NOT EXISTS links_source ON links(source);

-- Vulnerabilities: CVE records (cvelistV5), OSV/GHSA advisories.
CREATE TABLE IF NOT EXISTS vulns (
  id          TEXT PRIMARY KEY,
  source      TEXT NOT NULL,
  summary     TEXT NOT NULL DEFAULT '',
  details     TEXT NOT NULL DEFAULT '',
  published   TEXT,
  modified    TEXT,
  withdrawn   TEXT,
  severity    TEXT,
  cvss_score  REAL,
  cvss_vector TEXT,
  cwes        TEXT NOT NULL DEFAULT '[]',
  refs        TEXT NOT NULL DEFAULT '[]',
  products    TEXT NOT NULL DEFAULT '[]',
  url         TEXT
);
CREATE INDEX IF NOT EXISTS vulns_modified ON vulns(modified);
CREATE INDEX IF NOT EXISTS vulns_published ON vulns(published);

CREATE VIRTUAL TABLE IF NOT EXISTS vulns_fts USING fts5(
  id, summary, details,
  content = 'vulns', content_rowid = 'rowid', tokenize = 'porter unicode61'
);
CREATE TRIGGER IF NOT EXISTS vulns_ai AFTER INSERT ON vulns BEGIN
  INSERT INTO vulns_fts(rowid, id, summary, details) VALUES (new.rowid, new.id, new.summary, new.details);
END;
CREATE TRIGGER IF NOT EXISTS vulns_ad AFTER DELETE ON vulns BEGIN
  INSERT INTO vulns_fts(vulns_fts, rowid, id, summary, details) VALUES ('delete', old.rowid, old.id, old.summary, old.details);
END;
CREATE TRIGGER IF NOT EXISTS vulns_au AFTER UPDATE ON vulns BEGIN
  INSERT INTO vulns_fts(vulns_fts, rowid, id, summary, details) VALUES ('delete', old.rowid, old.id, old.summary, old.details);
  INSERT INTO vulns_fts(rowid, id, summary, details) VALUES (new.rowid, new.id, new.summary, new.details);
END;

-- Every alias resolves to the vulns rows that carry it (CVE-2021-44228 -> GHSA-jfh8-..., CVE-2021-44228).
CREATE TABLE IF NOT EXISTS vuln_aliases (
  alias   TEXT NOT NULL,
  vuln_id TEXT NOT NULL,
  PRIMARY KEY (alias, vuln_id)
);
CREATE INDEX IF NOT EXISTS vuln_aliases_vuln ON vuln_aliases(vuln_id);

-- Affected package versions (OSV): ranges and versions as JSON.
CREATE TABLE IF NOT EXISTS affected (
  vuln_id   TEXT NOT NULL,
  ecosystem TEXT NOT NULL,
  name      TEXT NOT NULL,
  ranges    TEXT NOT NULL DEFAULT '[]',
  versions  TEXT NOT NULL DEFAULT '[]'
);
CREATE INDEX IF NOT EXISTS affected_pkg ON affected(ecosystem, name);
CREATE INDEX IF NOT EXISTS affected_vuln ON affected(vuln_id);

CREATE TABLE IF NOT EXISTS kev (
  cve        TEXT PRIMARY KEY,
  vendor     TEXT,
  product    TEXT,
  name       TEXT,
  description TEXT,
  date_added TEXT,
  due_date   TEXT,
  ransomware TEXT,
  action     TEXT,
  cwes       TEXT NOT NULL DEFAULT '[]'
);

CREATE TABLE IF NOT EXISTS epss (
  cve        TEXT PRIMARY KEY,
  score      REAL NOT NULL,
  percentile REAL NOT NULL,
  date       TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS sync_runs (
  id       INTEGER PRIMARY KEY AUTOINCREMENT,
  source   TEXT NOT NULL,
  started  TEXT NOT NULL,
  finished TEXT,
  ok       INTEGER,
  items    INTEGER,
  note     TEXT
);
`;
