-- Holes of installed packages, as the agents report them. One row for each
-- machine, package and hole. A row that an update has closed stays for a while,
-- with the time in resolved. announced is 1 when an alert was raised about a
-- hole that is exploited, so that it is said once.
CREATE TABLE vulnerabilities (
  id             INTEGER PRIMARY KEY AUTOINCREMENT,
  agent          TEXT NOT NULL,
  host           TEXT NOT NULL COLLATE NOCASE,
  package        TEXT NOT NULL,
  version        TEXT NOT NULL,
  fixed          TEXT NOT NULL,
  cve            TEXT NOT NULL,
  score          REAL NOT NULL DEFAULT 0,
  epss           REAL NOT NULL DEFAULT 0,
  exploited      INTEGER NOT NULL DEFAULT 0,
  ransomware     INTEGER NOT NULL DEFAULT 0,
  urgency        INTEGER NOT NULL DEFAULT 2,
  first_seen     INTEGER NOT NULL,
  last_seen      INTEGER NOT NULL,
  resolved       INTEGER,
  announced      INTEGER NOT NULL DEFAULT 0,
  accepted_by    TEXT NOT NULL DEFAULT '',
  accepted_why   TEXT NOT NULL DEFAULT '',
  accepted_until INTEGER NOT NULL DEFAULT 0,
  UNIQUE (agent, package, cve)
);
CREATE INDEX vulnerabilities_order ON vulnerabilities(urgency DESC, epss DESC, score DESC) WHERE resolved IS NULL;
CREATE INDEX vulnerabilities_cve ON vulnerabilities(cve);
CREATE INDEX vulnerabilities_host ON vulnerabilities(host, exploited) WHERE resolved IS NULL;
CREATE INDEX vulnerabilities_pending ON vulnerabilities(host, package) WHERE exploited = 1 AND announced = 0 AND resolved IS NULL;
