"""SQLite storage: exact indexes only, no probabilistic structures."""

from __future__ import annotations

import sqlite3
from pathlib import Path

from . import config

SCHEMA = """
CREATE TABLE IF NOT EXISTS files (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    path          TEXT NOT NULL,
    name          TEXT NOT NULL,
    sha256        TEXT NOT NULL UNIQUE,
    size          INTEGER NOT NULL,
    channel       TEXT,
    record_count  INTEGER NOT NULL DEFAULT 0,
    skipped_count INTEGER NOT NULL DEFAULT 0,
    imported_at   TEXT NOT NULL,
    parser        TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS events (
    uid               TEXT PRIMARY KEY,
    file_id           INTEGER NOT NULL REFERENCES files(id),
    file_sha256       TEXT NOT NULL,
    record_num        INTEGER,
    event_id          INTEGER NOT NULL,
    version           INTEGER,
    level             INTEGER,
    task              INTEGER,
    opcode            INTEGER,
    keywords          TEXT,
    channel           TEXT,
    provider          TEXT,
    provider_guid     TEXT,
    computer          TEXT,
    ts_utc            TEXT NOT NULL,
    ts_raw            TEXT,
    user_sid          TEXT,
    user_name         TEXT,
    user_domain       TEXT,
    src_ip            TEXT,
    src_host          TEXT,
    logon_type        INTEGER,
    logon_type_label  TEXT,
    logon_id          TEXT,
    process_name      TEXT,
    parent_process    TEXT,
    command_line      TEXT,
    target            TEXT,
    status            TEXT,
    status_label      TEXT,
    action            TEXT NOT NULL,
    action_label      TEXT NOT NULL,
    category          TEXT NOT NULL,
    outcome           TEXT NOT NULL,
    severity          INTEGER NOT NULL,
    raw_sha256        TEXT NOT NULL,
    raw_xml           TEXT NOT NULL,
    data_json         TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS ix_events_event_id   ON events(event_id, ts_utc);
CREATE INDEX IF NOT EXISTS ix_events_ts         ON events(ts_utc);
CREATE INDEX IF NOT EXISTS ix_events_user       ON events(user_name, ts_utc);
CREATE INDEX IF NOT EXISTS ix_events_src_ip     ON events(src_ip, ts_utc);
CREATE INDEX IF NOT EXISTS ix_events_computer   ON events(computer, ts_utc);
CREATE INDEX IF NOT EXISTS ix_events_action     ON events(action, ts_utc);
CREATE INDEX IF NOT EXISTS ix_events_category   ON events(category, ts_utc);
CREATE INDEX IF NOT EXISTS ix_events_severity   ON events(severity, ts_utc);
CREATE INDEX IF NOT EXISTS ix_events_provider   ON events(provider, event_id);
CREATE INDEX IF NOT EXISTS ix_events_logon_id   ON events(logon_id);
CREATE INDEX IF NOT EXISTS ix_events_channel    ON events(channel, ts_utc);
CREATE INDEX IF NOT EXISTS ix_events_outcome    ON events(outcome, ts_utc);
CREATE INDEX IF NOT EXISTS ix_events_file_id    ON events(file_id);
-- Partial index: the rules engine wants the newest command lines only.
-- Without it SQLite scans all 1.4M+ rows; with it the newest 5k are an
-- index-only backward walk plus 5k row lookups.
CREATE INDEX IF NOT EXISTS ix_events_cmdline    ON events(ts_utc)
    WHERE command_line IS NOT NULL AND command_line != '';
-- Wide covering index: lets the Event-ID page aggregate a large ID without
-- touching the table (which holds the multi-KB raw XML) for every row.
CREATE INDEX IF NOT EXISTS ix_events_eid_cover ON events(
    event_id, ts_utc, user_name, src_ip, computer, process_name,
    logon_type, logon_type_label, provider, channel, outcome,
    status, status_label, action, action_label, category, severity
);

CREATE VIRTUAL TABLE IF NOT EXISTS events_fts USING fts5(
    uid UNINDEXED,
    body,
    tokenize = 'trigram'
);

CREATE TABLE IF NOT EXISTS ai_cache (
    key         TEXT PRIMARY KEY,
    model       TEXT NOT NULL,
    prompt_ver  TEXT NOT NULL,
    response    TEXT NOT NULL,
    created_at  TEXT NOT NULL
);
"""

EVENT_COLUMNS = [
    "uid", "file_id", "file_sha256", "record_num", "event_id", "version", "level",
    "task", "opcode", "keywords", "channel", "provider", "provider_guid", "computer",
    "ts_utc", "ts_raw", "user_sid", "user_name", "user_domain", "src_ip", "src_host",
    "logon_type", "logon_type_label", "logon_id", "process_name", "parent_process",
    "command_line", "target", "status", "status_label", "action", "action_label",
    "category", "outcome", "severity", "raw_sha256", "raw_xml", "data_json",
]

_INSERT_EVENT = (
    f"INSERT OR IGNORE INTO events ({', '.join(EVENT_COLUMNS)}) "
    f"VALUES ({', '.join('?' for _ in EVENT_COLUMNS)})"
)
_INSERT_FTS = (
    "INSERT INTO events_fts (uid, body) VALUES (?, ?)"
)


def _fts_body(row: dict) -> str:
    parts = [
        row.get("data_json"),
        row.get("command_line"),
        row.get("user_name"),
        row.get("user_domain"),
        row.get("src_ip"),
        row.get("src_host"),
        row.get("computer"),
        row.get("process_name"),
        row.get("target"),
        row.get("action_label"),
        row.get("status_label"),
        str(row.get("event_id") or ""),
    ]
    return " ".join(str(p) for p in parts if p)


def connect(db_path: Path | str | None = None) -> sqlite3.Connection:
    path = Path(db_path or config.DB_PATH)
    path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(path), timeout=30, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA synchronous=NORMAL")
    conn.execute("PRAGMA foreign_keys=ON")
    conn.executescript(SCHEMA)
    return conn


def insert_batch(conn: sqlite3.Connection, rows: list[dict]) -> int:
    """Insert normalized records; returns number of genuinely new events."""
    if not rows:
        return 0
    uids = [row["uid"] for row in rows]
    existing: set[str] = set()
    for start in range(0, len(uids), 400):
        chunk = uids[start:start + 400]
        existing.update(
            r[0]
            for r in conn.execute(
                f"SELECT uid FROM events WHERE uid IN ({', '.join('?' for _ in chunk)})",
                chunk,
            )
        )
    new_rows = [row for row in rows if row["uid"] not in existing]
    if not new_rows:
        return 0
    payload = [tuple(row.get(col) for col in EVENT_COLUMNS) for row in new_rows]
    conn.executemany(_INSERT_EVENT, payload)
    conn.executemany(
        _INSERT_FTS,
        [(row["uid"], _fts_body(row)) for row in new_rows],
    )
    return len(new_rows)
