-- One file for each day of arrival. The columns repeat what is searched for
-- most; fields holds everything.
CREATE TABLE events (
  n        INTEGER PRIMARY KEY,
  id       TEXT NOT NULL UNIQUE,
  time     INTEGER NOT NULL,
  received INTEGER NOT NULL,
  source   TEXT NOT NULL,
  agent    TEXT NOT NULL,
  host     TEXT NOT NULL,
  dataset  TEXT NOT NULL,
  category TEXT NOT NULL,
  action   TEXT NOT NULL,
  outcome  TEXT NOT NULL,
  src      TEXT NOT NULL,
  dst      TEXT NOT NULL,
  usr      TEXT NOT NULL,
  message  TEXT NOT NULL,
  log      TEXT NOT NULL,
  fields   TEXT NOT NULL
);
CREATE INDEX events_time ON events(time);
CREATE INDEX events_src ON events(src, time) WHERE src <> '';
CREATE INDEX events_dst ON events(dst, time) WHERE dst <> '';
CREATE INDEX events_usr ON events(usr, time) WHERE usr <> '';
CREATE INDEX events_host ON events(host, time) WHERE host <> '';
CREATE INDEX events_category ON events(category, time);
CREATE INDEX events_dataset ON events(dataset, time);
