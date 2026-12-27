-- The number of something that was removed is never given again. Policies, the
-- audit log, scripts and open pages refer to things by number, and must not
-- suddenly mean another one.
CREATE TABLE removed_ids (
  name TEXT PRIMARY KEY,
  id   INTEGER NOT NULL
) WITHOUT ROWID;
CREATE TRIGGER users_removed AFTER DELETE ON users BEGIN
  INSERT INTO removed_ids VALUES ('users', OLD.id) ON CONFLICT (name) DO UPDATE SET id = max(id, excluded.id);
END;
CREATE TRIGGER enrollments_removed AFTER DELETE ON enrollments BEGIN
  INSERT INTO removed_ids VALUES ('enrollments', OLD.id) ON CONFLICT (name) DO UPDATE SET id = max(id, excluded.id);
END;
CREATE TRIGGER assets_removed AFTER DELETE ON assets BEGIN
  INSERT INTO removed_ids VALUES ('assets', OLD.id) ON CONFLICT (name) DO UPDATE SET id = max(id, excluded.id);
END;
CREATE TRIGGER exceptions_removed AFTER DELETE ON exceptions BEGIN
  INSERT INTO removed_ids VALUES ('exceptions', OLD.id) ON CONFLICT (name) DO UPDATE SET id = max(id, excluded.id);
END;
CREATE TRIGGER feeds_removed AFTER DELETE ON feeds BEGIN
  INSERT INTO removed_ids VALUES ('feeds', OLD.id) ON CONFLICT (name) DO UPDATE SET id = max(id, excluded.id);
END;
CREATE TRIGGER policies_removed AFTER DELETE ON policies BEGIN
  INSERT INTO removed_ids VALUES ('policies', OLD.id) ON CONFLICT (name) DO UPDATE SET id = max(id, excluded.id);
END;
CREATE TRIGGER allowlist_removed AFTER DELETE ON allowlist BEGIN
  INSERT INTO removed_ids VALUES ('allowlist', OLD.id) ON CONFLICT (name) DO UPDATE SET id = max(id, excluded.id);
END;
CREATE TRIGGER channels_removed AFTER DELETE ON channels BEGIN
  INSERT INTO removed_ids VALUES ('channels', OLD.id) ON CONFLICT (name) DO UPDATE SET id = max(id, excluded.id);
END;

-- Exceptions of own rules that are gone would work for a new rule of that name.
DELETE FROM exceptions WHERE rule_id <> '*' AND rule_id NOT IN (SELECT id FROM rules);

-- Feeds that deliver only what is new are read completely from time to time.
-- batch numbers the complete answers: when the server says that nothing has
-- changed, only what was in the last of them stays valid for longer.
ALTER TABLE feeds ADD COLUMN last_full INTEGER;
ALTER TABLE feeds ADD COLUMN batch INTEGER NOT NULL DEFAULT 0;
ALTER TABLE feeds ADD COLUMN note TEXT NOT NULL DEFAULT '';
ALTER TABLE indicators ADD COLUMN batch INTEGER NOT NULL DEFAULT 0;
ALTER TABLE indicators ADD COLUMN ends INTEGER; -- the feed itself says so

-- What is asked every few seconds must not read what is done long ago.
CREATE INDEX actions_until ON actions(until) WHERE status = 'done' AND until IS NOT NULL;
CREATE INDEX outbox_due ON outbox(next_try) WHERE next_try > 0;
CREATE INDEX alerts_user ON alerts(usr, last) WHERE usr <> '';
CREATE INDEX incident_entities_any ON incident_entities(value);

-- Nobody is locked out for wrong passwords any more, addresses have to wait.
ALTER TABLE users DROP COLUMN locked_until;
