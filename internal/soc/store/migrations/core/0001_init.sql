-- Times are milliseconds since 1970 in UTC. Lists and maps are JSON.

CREATE TABLE users (
  id           INTEGER PRIMARY KEY,
  name         TEXT NOT NULL UNIQUE COLLATE NOCASE,
  role         TEXT NOT NULL CHECK (role IN ('viewer','analyst','responder','admin')),
  password     TEXT NOT NULL,
  totp         BLOB,
  must_change  INTEGER NOT NULL DEFAULT 0,
  disabled     INTEGER NOT NULL DEFAULT 0,
  failed       INTEGER NOT NULL DEFAULT 0,
  locked_until INTEGER NOT NULL DEFAULT 0,
  created      INTEGER NOT NULL,
  last_login   INTEGER
);
CREATE TABLE sessions (
  hash    TEXT PRIMARY KEY,
  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  created INTEGER NOT NULL,
  seen    INTEGER NOT NULL,
  expires INTEGER NOT NULL,
  ip      TEXT NOT NULL,
  agent   TEXT NOT NULL
) WITHOUT ROWID;
CREATE INDEX sessions_user ON sessions(user_id);
CREATE TABLE api_keys (
  id         INTEGER PRIMARY KEY,
  name       TEXT NOT NULL,
  hash       TEXT NOT NULL UNIQUE,
  role       TEXT NOT NULL CHECK (role IN ('viewer','analyst','responder','admin','ingest','enforcer','gateway')),
  created_by TEXT NOT NULL,
  created    INTEGER NOT NULL,
  expires    INTEGER,
  last_used  INTEGER,
  revoked    INTEGER
);

CREATE TABLE enrollments (
  id         INTEGER PRIMARY KEY,
  name       TEXT NOT NULL,
  hash       TEXT NOT NULL UNIQUE,
  created_by TEXT NOT NULL,
  created    INTEGER NOT NULL,
  expires    INTEGER NOT NULL,
  uses_left  INTEGER NOT NULL
);
CREATE TABLE agents (
  id           TEXT PRIMARY KEY,
  name         TEXT NOT NULL,
  hash         TEXT NOT NULL UNIQUE,
  os           TEXT NOT NULL,
  arch         TEXT NOT NULL,
  version      TEXT NOT NULL,
  ip           TEXT NOT NULL,
  capabilities TEXT NOT NULL DEFAULT '[]',
  enrolled     INTEGER NOT NULL,
  last_seen    INTEGER NOT NULL,
  status       TEXT NOT NULL DEFAULT '{}',
  disabled     INTEGER NOT NULL DEFAULT 0
) WITHOUT ROWID;

CREATE TABLE sources (
  id         TEXT PRIMARY KEY,
  agent      TEXT NOT NULL,
  first_seen INTEGER NOT NULL,
  last_seen  INTEGER NOT NULL,
  events     INTEGER NOT NULL DEFAULT 0,
  bytes      INTEGER NOT NULL DEFAULT 0,
  failures   INTEGER NOT NULL DEFAULT 0,
  silence    INTEGER NOT NULL DEFAULT 0, -- seconds without an event that are unusual, 0 = not watched
  silent     INTEGER NOT NULL DEFAULT 0
) WITHOUT ROWID;

CREATE TABLE assets (
  id          INTEGER PRIMARY KEY,
  name        TEXT NOT NULL UNIQUE COLLATE NOCASE,
  kind        TEXT NOT NULL DEFAULT 'host',
  criticality INTEGER NOT NULL DEFAULT 2 CHECK (criticality BETWEEN 1 AND 4),
  owner       TEXT NOT NULL DEFAULT '',
  notes       TEXT NOT NULL DEFAULT '',
  os          TEXT NOT NULL DEFAULT '',
  agent       TEXT NOT NULL DEFAULT '',
  addresses   TEXT NOT NULL DEFAULT '[]',
  inventory   TEXT NOT NULL DEFAULT '{}',
  first_seen  INTEGER NOT NULL,
  last_seen   INTEGER NOT NULL
);

CREATE TABLE rules (
  id         TEXT PRIMARY KEY,
  origin     TEXT NOT NULL CHECK (origin IN ('builtin','custom')),
  enabled    INTEGER NOT NULL DEFAULT 1,
  version    INTEGER NOT NULL,
  updated    INTEGER NOT NULL,
  updated_by TEXT NOT NULL
) WITHOUT ROWID;
CREATE TABLE rule_versions (
  rule_id TEXT NOT NULL REFERENCES rules(id) ON DELETE CASCADE,
  version INTEGER NOT NULL,
  source  TEXT NOT NULL,
  sha256  TEXT NOT NULL,
  author  TEXT NOT NULL,
  created INTEGER NOT NULL,
  note    TEXT NOT NULL DEFAULT '',
  PRIMARY KEY (rule_id, version)
) WITHOUT ROWID;
CREATE TABLE decoders (
  name       TEXT PRIMARY KEY,
  source     TEXT NOT NULL,
  enabled    INTEGER NOT NULL DEFAULT 1,
  updated    INTEGER NOT NULL,
  updated_by TEXT NOT NULL
) WITHOUT ROWID;
CREATE TABLE exceptions (
  id         INTEGER PRIMARY KEY,
  rule_id    TEXT NOT NULL,
  match      TEXT NOT NULL,
  reason     TEXT NOT NULL,
  created_by TEXT NOT NULL,
  created    INTEGER NOT NULL,
  until      INTEGER
);

CREATE TABLE incidents (
  id         INTEGER PRIMARY KEY AUTOINCREMENT,
  title      TEXT NOT NULL,
  level      INTEGER NOT NULL,
  confidence REAL NOT NULL,
  risk       INTEGER NOT NULL,
  status     TEXT NOT NULL DEFAULT 'new' CHECK (status IN ('new','investigating','contained','closed')),
  verdict    TEXT NOT NULL DEFAULT '' CHECK (verdict IN ('','attack','false_positive','harmless')),
  assignee   TEXT NOT NULL DEFAULT '',
  escalated  INTEGER NOT NULL DEFAULT 0,
  first      INTEGER NOT NULL,
  last       INTEGER NOT NULL,
  created    INTEGER NOT NULL,
  updated    INTEGER NOT NULL,
  closed     INTEGER,
  alerts     INTEGER NOT NULL DEFAULT 0,
  events     INTEGER NOT NULL DEFAULT 0,
  tactics    TEXT NOT NULL DEFAULT '[]',
  techniques TEXT NOT NULL DEFAULT '[]',
  why        TEXT NOT NULL DEFAULT '[]'
);
CREATE INDEX incidents_open ON incidents(status, risk DESC, last DESC);
CREATE INDEX incidents_last ON incidents(last);
CREATE TABLE incident_entities (
  incident_id INTEGER NOT NULL REFERENCES incidents(id) ON DELETE CASCADE,
  kind        TEXT NOT NULL,
  value       TEXT NOT NULL,
  first       INTEGER NOT NULL,
  last        INTEGER NOT NULL,
  PRIMARY KEY (incident_id, kind, value)
) WITHOUT ROWID;
CREATE INDEX incident_entities_value ON incident_entities(kind, value, last);
CREATE TABLE incident_notes (
  id          INTEGER PRIMARY KEY,
  incident_id INTEGER NOT NULL REFERENCES incidents(id) ON DELETE CASCADE,
  author      TEXT NOT NULL,
  created     INTEGER NOT NULL,
  text        TEXT NOT NULL
);
CREATE INDEX incident_notes_incident ON incident_notes(incident_id);
CREATE TABLE incident_history (
  id          INTEGER PRIMARY KEY,
  incident_id INTEGER NOT NULL REFERENCES incidents(id) ON DELETE CASCADE,
  at          INTEGER NOT NULL,
  actor       TEXT NOT NULL,
  what        TEXT NOT NULL,
  detail      TEXT NOT NULL DEFAULT ''
);
CREATE INDEX incident_history_incident ON incident_history(incident_id);

CREATE TABLE alerts (
  id           TEXT PRIMARY KEY,
  rule_id      TEXT NOT NULL,
  rule_version INTEGER NOT NULL,
  title        TEXT NOT NULL,
  level        INTEGER NOT NULL,
  confidence   REAL NOT NULL,
  first        INTEGER NOT NULL,
  last         INTEGER NOT NULL,
  count        INTEGER NOT NULL,
  reason       TEXT NOT NULL,
  entities     TEXT NOT NULL,
  src          TEXT NOT NULL DEFAULT '',
  usr          TEXT NOT NULL DEFAULT '',
  host         TEXT NOT NULL DEFAULT '',
  tactics      TEXT NOT NULL,
  techniques   TEXT NOT NULL,
  intel        TEXT NOT NULL DEFAULT '[]',
  incident_id  INTEGER REFERENCES incidents(id) ON DELETE SET NULL
) WITHOUT ROWID;
CREATE INDEX alerts_last ON alerts(last);
CREATE INDEX alerts_rule ON alerts(rule_id, last);
CREATE INDEX alerts_incident ON alerts(incident_id);
CREATE INDEX alerts_src ON alerts(src, last) WHERE src <> '';
CREATE INDEX alerts_host ON alerts(host, last) WHERE host <> '';
-- Events that led to an alert are copied, so that they outlive the retention
-- of all other events.
CREATE TABLE evidence (
  alert_id TEXT NOT NULL REFERENCES alerts(id) ON DELETE CASCADE,
  event_id TEXT NOT NULL,
  time     INTEGER NOT NULL,
  event    TEXT NOT NULL,
  PRIMARY KEY (alert_id, event_id)
) WITHOUT ROWID;

CREATE TABLE feeds (
  id         INTEGER PRIMARY KEY,
  name       TEXT NOT NULL UNIQUE COLLATE NOCASE,
  kind       TEXT NOT NULL,
  url        TEXT NOT NULL,
  secret     BLOB,
  enabled    INTEGER NOT NULL DEFAULT 1,
  every      INTEGER NOT NULL,            -- seconds
  confidence INTEGER NOT NULL,            -- 1 to 100, for feeds that do not say
  lifetime   INTEGER NOT NULL,            -- seconds
  last_try   INTEGER,
  last_ok    INTEGER,
  failures   INTEGER NOT NULL DEFAULT 0,
  error      TEXT NOT NULL DEFAULT '',
  etag       TEXT NOT NULL DEFAULT '',
  count      INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE indicators (
  type       TEXT NOT NULL,
  value      TEXT NOT NULL,
  feed_id    INTEGER NOT NULL REFERENCES feeds(id) ON DELETE CASCADE,
  confidence INTEGER NOT NULL,
  first_seen INTEGER NOT NULL,
  last_seen  INTEGER NOT NULL,
  expires    INTEGER NOT NULL,
  about      TEXT NOT NULL DEFAULT '',
  link       TEXT NOT NULL DEFAULT '',
  PRIMARY KEY (type, value, feed_id)
) WITHOUT ROWID;
CREATE INDEX indicators_feed ON indicators(feed_id);
CREATE INDEX indicators_expires ON indicators(expires);
CREATE TABLE lookups (
  provider TEXT NOT NULL,
  value    TEXT NOT NULL,
  result   TEXT NOT NULL,
  at       INTEGER NOT NULL,
  PRIMARY KEY (provider, value)
) WITHOUT ROWID;

CREATE TABLE policies (
  id         INTEGER PRIMARY KEY,
  name       TEXT NOT NULL UNIQUE COLLATE NOCASE,
  enabled    INTEGER NOT NULL DEFAULT 1,
  mode       TEXT NOT NULL CHECK (mode IN ('propose','automatic')),
  spec       TEXT NOT NULL,
  updated    INTEGER NOT NULL,
  updated_by TEXT NOT NULL
);
CREATE TABLE actions (
  id           INTEGER PRIMARY KEY AUTOINCREMENT,
  incident_id  INTEGER REFERENCES incidents(id) ON DELETE SET NULL,
  policy_id    INTEGER,
  kind         TEXT NOT NULL,
  target       TEXT NOT NULL,
  agent        TEXT NOT NULL DEFAULT '',
  params       TEXT NOT NULL DEFAULT '{}',
  reason       TEXT NOT NULL,
  status       TEXT NOT NULL CHECK (status IN ('proposed','refused','rejected','queued','running','done','failed','undoing','undone','expired')),
  requested_by TEXT NOT NULL,
  requested    INTEGER NOT NULL,
  decided_by   TEXT NOT NULL DEFAULT '',
  decided      INTEGER,
  finished     INTEGER,
  until        INTEGER,
  result       TEXT NOT NULL DEFAULT '',
  attempts     INTEGER NOT NULL DEFAULT 0,
  next_try     INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX actions_status ON actions(status, next_try);
CREATE INDEX actions_incident ON actions(incident_id);
CREATE UNIQUE INDEX actions_once ON actions(incident_id, kind, target) WHERE status IN ('proposed','queued','running','done') AND incident_id IS NOT NULL;
-- What enforcers have to refuse. seq grows with every change, so that they can
-- ask for what is new.
CREATE TABLE decisions (
  id        INTEGER PRIMARY KEY AUTOINCREMENT,
  seq       INTEGER NOT NULL,
  kind      TEXT NOT NULL CHECK (kind IN ('ip','network','user','session')),
  value     TEXT NOT NULL,
  active    INTEGER NOT NULL DEFAULT 1,
  reason    TEXT NOT NULL,
  action_id INTEGER,
  created   INTEGER NOT NULL,
  until     INTEGER,
  ended     INTEGER,
  ended_by  TEXT NOT NULL DEFAULT ''
);
CREATE UNIQUE INDEX decisions_active ON decisions(kind, value) WHERE active = 1;
CREATE INDEX decisions_seq ON decisions(seq);
CREATE TABLE allowlist (
  id         INTEGER PRIMARY KEY,
  kind       TEXT NOT NULL CHECK (kind IN ('network','user','host')),
  value      TEXT NOT NULL,
  reason     TEXT NOT NULL,
  created_by TEXT NOT NULL,
  created    INTEGER NOT NULL,
  until      INTEGER,
  UNIQUE (kind, value)
);

CREATE TABLE channels (
  id        INTEGER PRIMARY KEY,
  name      TEXT NOT NULL UNIQUE COLLATE NOCASE,
  kind      TEXT NOT NULL CHECK (kind IN ('webhook','slack')),
  url       BLOB NOT NULL,
  secret    BLOB,
  min_level INTEGER NOT NULL,
  enabled   INTEGER NOT NULL DEFAULT 1,
  last_ok   INTEGER,
  error     TEXT NOT NULL DEFAULT ''
);
CREATE TABLE outbox (
  id         INTEGER PRIMARY KEY,
  channel_id INTEGER NOT NULL REFERENCES channels(id) ON DELETE CASCADE,
  subject    TEXT NOT NULL,
  body       TEXT NOT NULL,
  created    INTEGER NOT NULL,
  attempts   INTEGER NOT NULL DEFAULT 0,
  next_try   INTEGER NOT NULL,
  UNIQUE (channel_id, subject)
);

CREATE TABLE audit (
  id     INTEGER PRIMARY KEY,
  at     INTEGER NOT NULL,
  actor  TEXT NOT NULL,
  ip     TEXT NOT NULL,
  action TEXT NOT NULL,
  object TEXT NOT NULL,
  detail TEXT NOT NULL,
  hash   TEXT NOT NULL -- SHA-256 over this entry and the hash of the one before
);
CREATE INDEX audit_at ON audit(at);
CREATE TRIGGER audit_no_update BEFORE UPDATE ON audit BEGIN SELECT RAISE(ABORT, 'the audit log cannot be changed'); END;

CREATE TABLE dead_letters (
  id      INTEGER PRIMARY KEY,
  at      INTEGER NOT NULL,
  source  TEXT NOT NULL,
  agent   TEXT NOT NULL,
  format  TEXT NOT NULL,
  host    TEXT NOT NULL,
  reason  TEXT NOT NULL,
  data    TEXT NOT NULL,
  retried INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX dead_letters_at ON dead_letters(at);

CREATE TABLE settings (key TEXT PRIMARY KEY, value TEXT NOT NULL) WITHOUT ROWID;
CREATE TABLE partitions (
  name   TEXT PRIMARY KEY, -- day of arrival, YYYYMMDD
  first  INTEGER NOT NULL, -- earliest and latest event time inside
  last   INTEGER NOT NULL,
  events INTEGER NOT NULL
) WITHOUT ROWID;
CREATE TABLE checkpoint (
  id       INTEGER PRIMARY KEY CHECK (id = 1),
  position INTEGER NOT NULL,
  state    BLOB NOT NULL,
  at       INTEGER NOT NULL
);
CREATE TABLE counters (
  step   INTEGER NOT NULL, -- 60 or 3600 seconds
  bucket INTEGER NOT NULL, -- start, in seconds since 1970
  name   TEXT NOT NULL,
  label  TEXT NOT NULL,
  n      INTEGER NOT NULL,
  PRIMARY KEY (step, name, bucket, label)
) WITHOUT ROWID;
