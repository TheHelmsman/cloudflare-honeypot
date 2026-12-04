CREATE TABLE IF NOT EXISTS hits (
  id          INTEGER PRIMARY KEY AUTOINCREMENT,
  ts          TEXT NOT NULL,
  event       TEXT NOT NULL,
  source_ip   TEXT,
  country     TEXT,
  asn         INTEGER,
  method      TEXT,
  path        TEXT,
  user_agent  TEXT,
  body        TEXT,
  raw         TEXT
);

CREATE INDEX IF NOT EXISTS idx_hits_ts    ON hits (ts);
CREATE INDEX IF NOT EXISTS idx_hits_ip    ON hits (source_ip);
CREATE INDEX IF NOT EXISTS idx_hits_event ON hits (event);
