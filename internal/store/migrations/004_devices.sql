-- pathwatch schema v4: devices that report their own problems (EndPlot on a laptop).
-- Timestamps are Unix microseconds (UTC). Problems and gaps are keyed by when the device says
-- they began, so sending the same report twice changes nothing.

CREATE TABLE devices (
    id          INTEGER PRIMARY KEY,
    name        TEXT NOT NULL UNIQUE COLLATE NOCASE,
    key_hash    BLOB NOT NULL UNIQUE,      -- SHA-256; the key itself is shown once and not kept
    app         TEXT NOT NULL DEFAULT '',  -- what reports, e.g. "EndPlot 1.0"
    created_at  INTEGER NOT NULL,
    last_report INTEGER                    -- NULL until the first report
);

CREATE TABLE device_problems (
    device_id  INTEGER NOT NULL,
    started_at INTEGER NOT NULL,
    ended_at   INTEGER,                    -- NULL while it goes on
    kind       TEXT NOT NULL,              -- outage | brief
    status     TEXT NOT NULL DEFAULT '',   -- fault | suspect | ''
    layer      TEXT NOT NULL DEFAULT '',   -- system | wifi | gateway | internet | dns | http | ''
    headline   TEXT NOT NULL DEFAULT '',
    PRIMARY KEY (device_id, started_at)
) WITHOUT ROWID;

-- Times the device was not watching.
CREATE TABLE device_gaps (
    device_id  INTEGER NOT NULL,
    started_at INTEGER NOT NULL,
    ended_at   INTEGER,
    reason     TEXT NOT NULL,              -- asleep | paused | not running
    PRIMARY KEY (device_id, started_at)
) WITHOUT ROWID;
