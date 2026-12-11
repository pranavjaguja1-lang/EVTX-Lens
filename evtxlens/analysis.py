"""Deterministic analytics: summaries, pivots, timelines, correlation, rules."""

from __future__ import annotations

import bisect
import json
from datetime import datetime, timezone

from . import query

LIST_COLUMNS = [
    "uid", "event_id", "ts_utc", "computer", "user_name", "user_domain", "src_ip",
    "src_host", "logon_type", "logon_type_label", "process_name", "command_line",
    "target", "status", "status_label", "action", "action_label", "category",
    "outcome", "severity", "channel", "provider", "logon_id",
]

DETAIL_COLUMNS = LIST_COLUMNS + ["record_num", "file_id", "file_sha256", "raw_sha256",
                                 "ts_raw", "user_sid", "parent_process", "keywords",
                                 "version", "level", "task", "opcode", "provider_guid",
                                 "data_json"]

SORTS = {
    "ts_desc": "ts_utc DESC, uid ASC",
    "ts_asc": "ts_utc ASC, uid ASC",
    "severity_desc": "severity DESC, ts_utc DESC, uid ASC",
    "event_id": "event_id ASC, ts_utc DESC, uid ASC",
}

# Corpus-level facet cache. Keyed by the files table plus the newest event
# rowid, so any ingest (including --force) invalidates it.
_STATS_CACHE: dict = {"key": None, "value": None}
_CACHE_LIMIT = 128
_EID_CACHE: dict = {}
_RELATED_CACHE: dict = {}
_RULES_CACHE: dict = {}


def _corpus_key(conn) -> tuple:
    row = conn.execute(
        "SELECT COUNT(*) AS files, COALESCE(SUM(size), 0) AS size, "
        "COALESCE(SUM(record_count), 0) AS records, COALESCE(MAX(id), 0) AS max_id, "
        "(SELECT COALESCE(MAX(rowid), 0) FROM events) AS max_rowid "
        "FROM files"
    ).fetchone()
    return tuple(row)


def _cache_put(cache: dict, key, value):
    if len(cache) >= _CACHE_LIMIT:
        cache.pop(next(iter(cache)))
    cache[key] = value
    return value


def _rows(conn, sql: str, params=()) -> list[dict]:
    return [dict(row) for row in conn.execute(sql, params)]


def _one(conn, sql: str, params=()):
    row = conn.execute(sql, params).fetchone()
    return row[0] if row else None


def _epoch(ts: str | None) -> float:
    if not ts:
        return 0.0
    try:
        return datetime.strptime(ts, "%Y-%m-%dT%H:%M:%S.%fZ").replace(tzinfo=timezone.utc).timestamp()
    except ValueError:
        return 0.0


# --------------------------------------------------------------------- search
def search(conn, q: str = "", *, limit: int = 100, offset: int = 0,
           sort: str = "ts_desc", with_total: bool = True) -> dict:
    compiled = query.compile_query(q)
    order = SORTS.get(sort, SORTS["ts_desc"])
    limit = max(1, min(int(limit), 500))
    offset = max(0, int(offset))
    rows = _rows(
        conn,
        f"SELECT {', '.join(LIST_COLUMNS)} FROM events WHERE {compiled.where} "
        f"ORDER BY {order} LIMIT ? OFFSET ?",
        compiled.params + [limit, offset],
    )
    total = None
    if with_total:
        total = _one(conn, f"SELECT COUNT(*) FROM events WHERE {compiled.where}", compiled.params)
    return {"query": q or None, "where": compiled.where, "total": total,
            "limit": limit, "offset": offset, "sort": sort, "events": rows}


# ------------------------------------------------------------------ summaries
def _breakdown(conn, where: str, params: list, column: str, limit: int = 50) -> list[dict]:
    return _rows(
        conn,
        f"SELECT {column} AS value, COUNT(*) AS count, "
        f"MIN(ts_utc) AS first_seen, MAX(ts_utc) AS last_seen "
        f"FROM events WHERE {where} AND {column} IS NOT NULL AND {column} != '' "
        f"GROUP BY {column} ORDER BY count DESC, value ASC LIMIT ?",
        params + [limit],
    )


def eventid_summary(conn, event_id: int, extra_q: str = "") -> dict:
    cache_key = (_corpus_key(conn), event_id, extra_q)
    cached = _EID_CACHE.get(cache_key)
    if cached is not None:
        return cached
    extra = query.compile_query(extra_q) if extra_q else query.Compiled("1=1", [])
    where = f"event_id = ? AND ({extra.where})"
    params = [event_id] + extra.params
    base = _rows(
        conn,
        "SELECT COUNT(*) AS total, MIN(ts_utc) AS first_seen, MAX(ts_utc) AS last_seen, "
        "COUNT(DISTINCT computer) AS unique_hosts, COUNT(DISTINCT user_name) AS unique_users, "
        "COUNT(DISTINCT src_ip) AS unique_ips, AVG(severity) AS avg_severity, "
        "SUM(CASE WHEN outcome = 'failure' THEN 1 ELSE 0 END) AS failures "
        f"FROM events WHERE {where}",
        params,
    )[0]
    actions = _rows(
        conn,
        "SELECT action, action_label, outcome, category, severity, COUNT(*) AS count, "
        "MIN(ts_utc) AS first_seen, MAX(ts_utc) AS last_seen "
        f"FROM events WHERE {where} GROUP BY action, action_label, outcome, category, severity "
        "ORDER BY count DESC, action ASC",
        params,
    )
    return _cache_put(_EID_CACHE, cache_key, {
        "event_id": event_id,
        **base,
        "actions": actions,
        "users": _breakdown(conn, where, params, "user_name"),
        "ips": _breakdown(conn, where, params, "src_ip"),
        "hosts": _breakdown(conn, where, params, "computer"),
        "processes": _breakdown(conn, where, params, "process_name", 25),
        "logon_types": _rows(
            conn,
            "SELECT logon_type AS value, logon_type_label AS label, COUNT(*) AS count "
            f"FROM events WHERE {where} AND logon_type IS NOT NULL "
            "GROUP BY logon_type, logon_type_label ORDER BY count DESC, logon_type ASC",
            params,
        ),
        "providers": _breakdown(conn, where, params, "provider"),
        "channels": _breakdown(conn, where, params, "channel"),
        "outcomes": _breakdown(conn, where, params, "outcome"),
        "statuses": _rows(
            conn,
            "SELECT status, status_label, COUNT(*) AS count "
            f"FROM events WHERE {where} AND status IS NOT NULL AND status != '' "
            "GROUP BY status, status_label ORDER BY count DESC, status ASC LIMIT 25",
            params,
        ),
    })


def eventid_related(conn, event_id: int, *, window_minutes: int = 15, limit: int = 25) -> dict:
    cache_key = (_corpus_key(conn), event_id, window_minutes, limit)
    cached = _RELATED_CACHE.get(cache_key)
    if cached is not None:
        return cached
    shadow = max(1, int(window_minutes)) * 60
    # Precompute the time bounds per anchor so the join can range-scan
    # ix_events_user / ix_events_src_ip instead of comparing julianday()
    # for every row of every anchor.
    anchors = _rows(
        conn,
        "SELECT uid, ts_utc, user_name, src_ip FROM events WHERE event_id = ? "
        "ORDER BY ts_utc DESC LIMIT 500",
        (event_id,),
    )
    conn.execute("DROP TABLE IF EXISTS temp._related_anchors")
    conn.execute(
        "CREATE TEMP TABLE _related_anchors ("
        "uid TEXT, lo TEXT, hi TEXT, user_name TEXT, src_ip TEXT)"
    )
    conn.executemany(
        "INSERT INTO _related_anchors VALUES (?, ?, ?, ?, ?)",
        [(r["uid"], _shift(r["ts_utc"], -shadow), _shift(r["ts_utc"], shadow),
          r["user_name"], r["src_ip"]) for r in anchors],
    )
    co = _rows(
        conn,
        """
        SELECT e2.event_id,
               COUNT(DISTINCT e2.uid) AS count,
               MAX(e2.action_label) AS action_label,
               MAX(e2.category) AS category,
               MIN(e2.ts_utc) AS first_seen,
               MAX(e2.ts_utc) AS last_seen
        FROM _related_anchors a
        JOIN events e2
          ON e2.uid != a.uid
         AND e2.event_id != ?
         AND e2.ts_utc >= a.lo
         AND e2.ts_utc <= a.hi
         AND (
              (a.user_name IS NOT NULL AND a.user_name != '' AND e2.user_name = a.user_name)
           OR (a.src_ip IS NOT NULL AND a.src_ip != '' AND e2.src_ip = a.src_ip)
         )
        GROUP BY e2.event_id
        ORDER BY count DESC, e2.event_id ASC
        LIMIT ?
        """,
        (event_id, limit),
    )
    links = _rows(
        conn,
        """
        SELECT a.uid AS anchor_uid,
               COUNT(DISTINCT e2.uid) AS linked,
               COUNT(DISTINCT e2.computer) AS hosts
        FROM _related_anchors a
        JOIN events e2
          ON e2.uid != a.uid
         AND e2.ts_utc >= a.lo
         AND e2.ts_utc <= a.hi
         AND (
              (a.user_name IS NOT NULL AND a.user_name != '' AND e2.user_name = a.user_name)
           OR (a.src_ip IS NOT NULL AND a.src_ip != '' AND e2.src_ip = a.src_ip)
         )
        GROUP BY a.uid
        ORDER BY linked DESC, a.uid ASC LIMIT 25
        """,
    )
    conn.execute("DROP TABLE IF EXISTS temp._related_anchors")
    return _cache_put(_RELATED_CACHE, cache_key, {
        "event_id": event_id, "window_minutes": window_minutes,
        "co_events": co, "busiest_anchors": links,
    })


def event_detail(conn, uid: str) -> dict | None:
    rows = _rows(conn, f"SELECT {', '.join(DETAIL_COLUMNS)} FROM events WHERE uid = ?", (uid,))
    if not rows:
        return None
    event = rows[0]
    event["file"] = dict(
        conn.execute(
            "SELECT id, name, path, sha256, channel, record_count, imported_at "
            "FROM files WHERE id = ?", (event["file_id"],)
        ).fetchone()
        or {}
    )
    event["raw_xml"] = _one(conn, "SELECT raw_xml FROM events WHERE uid = ?", (uid,))
    event["counts"] = {
        "same_user": _one(conn, "SELECT COUNT(*) FROM events WHERE user_name = ? AND uid != ?",
                          (event["user_name"], uid)) if event["user_name"] else 0,
        "same_ip": _one(conn, "SELECT COUNT(*) FROM events WHERE src_ip = ? AND uid != ?",
                        (event["src_ip"], uid)) if event["src_ip"] else 0,
        "same_host": _one(conn, "SELECT COUNT(*) FROM events WHERE computer = ? AND uid != ?",
                          (event["computer"], uid)) if event["computer"] else 0,
        "same_logon": _one(conn, "SELECT COUNT(*) FROM events WHERE logon_id = ? AND uid != ?",
                           (event["logon_id"], uid)) if event["logon_id"] else 0,
    }
    event["neighbors"] = _neighbors(conn, event)
    return event


def _neighbors(conn, event: dict, limit: int = 25) -> list[dict]:
    clauses, params = [], []
    if event.get("user_name"):
        clauses.append("user_name = ?")
        params.append(event["user_name"])
    if event.get("src_ip"):
        clauses.append("src_ip = ?")
        params.append(event["src_ip"])
    if not clauses:
        return []
    ts = event["ts_utc"]
    sql = (
        f"SELECT {', '.join(LIST_COLUMNS)} FROM events "
        f"WHERE uid != ? AND ({' OR '.join(clauses)}) "
        "AND ts_utc BETWEEN ? AND ? ORDER BY ts_utc ASC, uid ASC LIMIT 200"
    )
    lo = _shift(ts, -3600)
    hi = _shift(ts, 3600)
    rows = _rows(conn, sql, [event["uid"]] + params + [lo, hi])
    return sorted(rows, key=lambda r: (abs(_epoch(r["ts_utc"]) - _epoch(ts)), r["uid"]))[:limit]


def _shift(ts: str, seconds: int) -> str:
    from datetime import timedelta

    try:
        dt = datetime.strptime(ts, "%Y-%m-%dT%H:%M:%S.%fZ")
    except ValueError:
        return ts
    return (dt + timedelta(seconds=seconds)).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def pivot(conn, field: str, value: str, *, limit: int = 100) -> dict:
    if field not in query.SQL_FIELDS:
        raise ValueError(f"unknown pivot field: {field}")
    column, data_type = query.SQL_FIELDS[field]
    if data_type == "int":
        bind = int(value)
    else:
        bind = value
    where = f"{column} = ? COLLATE NOCASE"
    total = _one(conn, f"SELECT COUNT(*) FROM events WHERE {where}", (bind,))
    events = _rows(
        conn,
        f"SELECT {', '.join(LIST_COLUMNS)} FROM events WHERE {where} "
        "ORDER BY ts_utc DESC, uid ASC LIMIT ?",
        (bind, max(1, min(limit, 500))),
    )
    return {"field": field, "value": value, "total": total, "events": events}


def stats(conn) -> dict:
    # The corpus is static between ingests, so cache the (expensive) facet
    # computation and key it on the files table + the highest event rowid.
    cache_key = _corpus_key(conn)
    if _STATS_CACHE["key"] == cache_key and _STATS_CACHE["value"] is not None:
        return _STATS_CACHE["value"]
    files_count = conn.execute("SELECT COUNT(*) FROM files").fetchone()[0]

    # Separate scalar subqueries let SQLite use index-only GROUP BY scans;
    # a single SELECT with five COUNT(DISTINCT ...) builds temp b-trees and
    # is an order of magnitude slower on multi-million-row logs.
    overview = dict(_rows(
        conn,
        "SELECT "
        "(SELECT COUNT(*) FROM events) AS events, "
        "(SELECT COUNT(*) FROM (SELECT event_id FROM events GROUP BY event_id)) AS event_ids, "
        "(SELECT COUNT(*) FROM (SELECT computer FROM events GROUP BY computer)) AS hosts, "
        "(SELECT COUNT(*) FROM (SELECT user_name FROM events GROUP BY user_name)) AS users, "
        "(SELECT COUNT(*) FROM (SELECT src_ip FROM events GROUP BY src_ip)) AS ips, "
        "(SELECT MIN(ts_utc) FROM events) AS first_seen, "
        "(SELECT MAX(ts_utc) FROM events) AS last_seen",
    )[0])
    overview["files"] = files_count
    overview["db_bytes"] = _one(conn, "PRAGMA page_count") * _one(conn, "PRAGMA page_size")

    # Counting per event_id is index-only and fast; pull one representative
    # label row per ID instead of aggregating MAX() over every event.
    event_ids = _rows(
        conn,
        "SELECT event_id, COUNT(*) AS count FROM events "
        "GROUP BY event_id ORDER BY count DESC, event_id ASC LIMIT 25",
    )
    for row in event_ids:
        meta = conn.execute(
            "SELECT action_label, category, severity FROM events WHERE event_id = ? LIMIT 1",
            (row["event_id"],),
        ).fetchone()
        row["action_label"] = meta["action_label"] if meta else "Unknown event"
        row["category"] = meta["category"] if meta else "unknown"
        row["severity"] = meta["severity"] if meta else 0

    value = {
        "overview": overview,
        "event_ids": event_ids,
        "users": _breakdown(conn, "1=1", [], "user_name", 15),
        "ips": _breakdown(conn, "1=1", [], "src_ip", 15),
        "hosts": _breakdown(conn, "1=1", [], "computer", 15),
        "actions": _rows(
            conn,
            "SELECT action, action_label, category, outcome, COUNT(*) AS count "
            "FROM events GROUP BY action ORDER BY count DESC, action ASC LIMIT 20",
        ),
        "channels": _breakdown(conn, "1=1", [], "channel", 15),
        "severity": _rows(
            conn,
            "SELECT severity, COUNT(*) AS count FROM events GROUP BY severity ORDER BY severity",
        ),
        "outcomes": _breakdown(conn, "1=1", [], "outcome", 10),
    }
    _STATS_CACHE["key"] = cache_key
    _STATS_CACHE["value"] = value
    return value


def timeline(conn, q: str = "", bucket: str = "hour", limit: int = 2000) -> dict:
    compiled = query.compile_query(q)
    expr = {
        "minute": "substr(ts_utc, 1, 16)",
        "hour": "substr(ts_utc, 1, 13)",
        "day": "substr(ts_utc, 1, 10)",
    }.get(bucket, "substr(ts_utc, 1, 13)")
    rows = _rows(
        conn,
        f"SELECT {expr} AS bucket, COUNT(*) AS count, "
        "SUM(CASE WHEN outcome = 'failure' THEN 1 ELSE 0 END) AS failures, "
        "SUM(CASE WHEN severity >= 3 THEN 1 ELSE 0 END) AS high_severity "
        f"FROM events WHERE {compiled.where} GROUP BY bucket ORDER BY bucket ASC LIMIT ?",
        compiled.params + [max(1, min(limit, 5000))],
    )
    return {"bucket": bucket, "buckets": rows}


_EVENT_COUNT_CACHE: dict = {"key": None, "value": 0}


def event_count(conn) -> int:
    """Cheap health check: COUNT(*) is cached until the corpus changes."""
    key = _corpus_key(conn)
    if _EVENT_COUNT_CACHE["key"] == key:
        return _EVENT_COUNT_CACHE["value"]
    value = _one(conn, "SELECT COUNT(*) FROM events")
    _EVENT_COUNT_CACHE["key"] = key
    _EVENT_COUNT_CACHE["value"] = value
    return value


def files(conn) -> list[dict]:
    return _rows(
        conn,
        "SELECT f.id, f.name, f.path, f.sha256, f.size, f.channel, f.record_count, "
        "f.skipped_count, f.imported_at, "
        "(SELECT COUNT(*) FROM events e WHERE e.file_id = f.id) AS stored_events "
        "FROM files f ORDER BY f.imported_at DESC, f.id DESC",
    )


# --------------------------------------------------------------- deterministic
# Rules. Each finding cites the exact event uids that produced it.
# --------------------------------------------------------------------------
def rules(conn, *, window_minutes: int = 10, limit_per_rule: int = 10) -> dict:
    cache_key = (_corpus_key(conn), max(1, int(window_minutes)), limit_per_rule)
    cached = _RULES_CACHE.get(cache_key)
    if cached is not None:
        return cached
    window = max(1, int(window_minutes)) * 60
    findings: list[dict] = []

    # R-001 password spray: >= 5 failures from one source in the window.
    failures = _rows(
        conn,
        "SELECT uid, ts_utc, src_ip, user_name FROM events "
        "WHERE event_id = 4625 AND src_ip IS NOT NULL AND src_ip != '' "
        "ORDER BY ts_utc ASC, uid ASC",
    )
    by_ip: dict[str, list[dict]] = {}
    for row in failures:
        by_ip.setdefault(row["src_ip"], []).append(row)
    for ip, rows in sorted(by_ip.items()):
        start = 0
        for i, row in enumerate(rows):
            if _epoch(row["ts_utc"]) - _epoch(rows[start]["ts_utc"]) > window:
                start += 1
            if i - start + 1 >= 5:
                group = rows[start:i + 1]
                findings.append({
                    "rule_id": "R-001", "title": "Password spray suspected",
                    "severity": 3, "count": len(group),
                    "explanation": f"{len(group)} failed logons from {ip} within "
                                   f"{window // 60} minutes, targeting "
                                   f"{len({r['user_name'] for r in group})} account(s).",
                    "entities": {"src_ip": ip},
                    "evidence": [r["uid"] for r in group][:50],
                    "first_seen": group[0]["ts_utc"], "last_seen": group[-1]["ts_utc"],
                })
                start = i + 1
                if sum(1 for f in findings if f["rule_id"] == "R-001") >= limit_per_rule:
                    break
        if sum(1 for f in findings if f["rule_id"] == "R-001") >= limit_per_rule:
            break

    # R-002 success right after failures for the same user + source.
    # Only the (user, source) pairs that failed are probed, so this is a
    # handful of index lookups instead of a 540k-row scan.
    failures_by_pair: dict[tuple, list[float]] = {}
    first_ts_by_pair: dict[tuple, str] = {}
    for row in failures:
        key = (row["user_name"], row["src_ip"])
        failures_by_pair.setdefault(key, []).append(_epoch(row["ts_utc"]))
        first_ts_by_pair.setdefault(key, row["ts_utc"])
    candidates: list[dict] = []
    for (user, ip), times in failures_by_pair.items():
        candidates.extend(_rows(
            conn,
            "SELECT uid, ts_utc, src_ip, user_name FROM events INDEXED BY ix_events_user "
            "WHERE event_id = 4624 AND user_name = ? AND src_ip = ? AND ts_utc >= ? "
            "ORDER BY ts_utc ASC, uid ASC LIMIT 500",
            (user, ip, first_ts_by_pair[(user, ip)]),
        ))
    candidates.sort(key=lambda r: (r["ts_utc"], r["uid"]))
    emitted = 0
    for row in candidates:
        key = (row["user_name"], row["src_ip"])
        times = failures_by_pair.get(key)
        if not times:
            continue
        idx = bisect.bisect_right(times, _epoch(row["ts_utc"]))
        prior = [t for t in times[max(0, idx - 20):idx] if _epoch(row["ts_utc"]) - t <= window]
        if prior:
            findings.append({
                "rule_id": "R-002", "title": "Successful logon after repeated failures",
                "severity": 3, "count": len(prior) + 1,
                "explanation": f"{row['user_name']} logged on successfully from {row['src_ip']} "
                               f"after {len(prior)} failure(s) within {window // 60} minutes.",
                "entities": {"user_name": row["user_name"], "src_ip": row["src_ip"]},
                "evidence": [row["uid"]],
                "first_seen": row["ts_utc"], "last_seen": row["ts_utc"],
            })
            emitted += 1
            if emitted >= limit_per_rule:
                break

    # R-003 rare source: a single logon from an address used once by this user.
    # Two index-only passes: (1) user -> distinct source count, (2) user+source
    # pairs seen exactly once. Only the handful of findings hit the table.
    src_counts = {
        row["user_name"]: row["n"]
        for row in _rows(
            conn,
            "SELECT user_name, COUNT(DISTINCT src_ip) AS n FROM events "
            "WHERE event_id IN (4624, 4648) AND src_ip IS NOT NULL AND src_ip != '' "
            "AND user_name IS NOT NULL AND user_name != '' GROUP BY user_name",
        )
    }
    rare = _rows(
        conn,
        "SELECT user_name, src_ip, COUNT(*) AS hits, MIN(ts_utc) AS ts, MIN(rowid) AS rid "
        "FROM events "
        "WHERE event_id IN (4624, 4648) AND src_ip IS NOT NULL AND src_ip != '' "
        "AND user_name IS NOT NULL AND user_name != '' "
        "GROUP BY user_name, src_ip HAVING COUNT(*) = 1 "
        "ORDER BY ts DESC, rid ASC LIMIT ?",
        (max(limit_per_rule * 4, 40),),
    )
    emitted = 0
    for row in rare:
        if src_counts.get(row["user_name"], 0) < 2:
            continue
        meta = _rows(conn, "SELECT uid, computer FROM events WHERE rowid = ?", (row["rid"],))
        meta = meta[0] if meta else None
        if not meta or not meta["uid"]:
            continue
        findings.append({
            "rule_id": "R-003", "title": "First-seen logon source",
            "severity": 2, "count": 1,
            "explanation": f"{row['user_name']} used {row['src_ip']} exactly once; "
                           "this account has logged on from other addresses.",
            "entities": {"user_name": row["user_name"], "src_ip": row["src_ip"]},
            "evidence": [meta["uid"]],
            "first_seen": row["ts"], "last_seen": row["ts"],
        })
        emitted += 1
        if emitted >= limit_per_rule:
            break

    # R-004 account created then added to a privileged group.
    created = _rows(
        conn,
        "SELECT uid, ts_utc, target, user_name, computer FROM events WHERE event_id = 4720 "
        "ORDER BY ts_utc ASC, uid ASC",
    )
    group_changes = _rows(
        conn,
        "SELECT uid, ts_utc, target, user_name, computer FROM events "
        "WHERE event_id IN (4728, 4732, 4756) ORDER BY ts_utc ASC, uid ASC",
    )
    emitted = 0
    for create in created:
        new_account = create["target"] or create["user_name"]
        if not new_account:
            continue
        for change in group_changes:
            if change["ts_utc"] < create["ts_utc"]:
                continue
            if _epoch(change["ts_utc"]) - _epoch(create["ts_utc"]) > 300:
                break
            if (change["target"] or "").lower() == (new_account or "").lower() and \
                    change["computer"] == create["computer"]:
                findings.append({
                    "rule_id": "R-004", "title": "Account created then privileged",
                    "severity": 4, "count": 2,
                    "explanation": f"Account {new_account} was created and then added to a group "
                                   "within 5 minutes.",
                    "entities": {"target": new_account, "computer": create["computer"]},
                    "evidence": [create["uid"], change["uid"]],
                    "first_seen": create["ts_utc"], "last_seen": change["ts_utc"],
                })
                emitted += 1
                break
        if emitted >= limit_per_rule:
            break

    # R-005 suspicious command line.
    patterns = [
        "-enc", "-encodedcommand", "-nop", "-noprofile", " -w hidden", "downloadstring",
        "frombase64string", "invoke-expression", "iex(", "bitsadmin", "certutil -urlcache",
        "mshta http", "rundll32 javascript", "regsvr32 /s /u /i", "comsvcs.dll, minidump",
    ]
    suspicious = _rows(
        conn,
        "SELECT uid, ts_utc, user_name, computer, process_name, command_line, event_id "
        "FROM events WHERE command_line IS NOT NULL AND command_line != '' "
        "ORDER BY ts_utc DESC, uid ASC LIMIT 5000",
    )
    emitted = 0
    for row in suspicious:
        lowered = row["command_line"].lower()
        hit = next((p for p in patterns if p in lowered), None)
        if not hit:
            continue
        findings.append({
            "rule_id": "R-005", "title": "Suspicious command line",
            "severity": 3, "count": 1,
            "explanation": f"Command line matched indicator {hit!r} on {row['computer']}.",
            "entities": {"user_name": row["user_name"], "computer": row["computer"],
                         "process": row["process_name"]},
            "evidence": [row["uid"]],
            "first_seen": row["ts_utc"], "last_seen": row["ts_utc"],
        })
        emitted += 1
        if emitted >= limit_per_rule:
            break

    # R-006 audit log cleared.
    for row in _rows(
        conn,
        "SELECT uid, ts_utc, user_name, computer, event_id FROM events "
        "WHERE event_id IN (1102, 104) ORDER BY ts_utc DESC, uid ASC LIMIT ?",
        (limit_per_rule,),
    ):
        findings.append({
            "rule_id": "R-006", "title": "Event log cleared",
            "severity": 4, "count": 1,
            "explanation": f"The event log was cleared on {row['computer'] or 'unknown host'} "
                           f"(event {row['event_id']}).",
            "entities": {"computer": row["computer"], "user_name": row["user_name"]},
            "evidence": [row["uid"]],
            "first_seen": row["ts_utc"], "last_seen": row["ts_utc"],
        })

    # R-007 service installed.
    for row in _rows(
        conn,
        "SELECT uid, ts_utc, user_name, computer, target, process_name FROM events "
        "WHERE event_id = 7045 ORDER BY ts_utc DESC, uid ASC LIMIT ?",
        (limit_per_rule,),
    ):
        findings.append({
            "rule_id": "R-007", "title": "Service installed",
            "severity": 3, "count": 1,
            "explanation": f"Service {row['target'] or row['process_name'] or 'unknown'} was "
                           f"installed on {row['computer'] or 'unknown host'}.",
            "entities": {"computer": row["computer"], "user_name": row["user_name"]},
            "evidence": [row["uid"]],
            "first_seen": row["ts_utc"], "last_seen": row["ts_utc"],
        })

    order = {"R-001": 0, "R-002": 1, "R-004": 2, "R-006": 3, "R-005": 4, "R-007": 5, "R-003": 6}
    findings.sort(key=lambda f: (order.get(f["rule_id"], 99), f["first_seen"], f["evidence"][0]))
    summary: dict[str, int] = {}
    for finding in findings:
        summary[finding["rule_id"]] = summary.get(finding["rule_id"], 0) + 1
    return _cache_put(_RULES_CACHE, cache_key, {
        "window_minutes": window // 60, "count": len(findings),
        "by_rule": summary, "findings": findings,
    })


# --------------------------------------------------------------------- export
def export_rows(conn, q: str = "", limit: int = 10000) -> list[dict]:
    compiled = query.compile_query(q)
    rows = _rows(
        conn,
        f"SELECT {', '.join(LIST_COLUMNS)} FROM events WHERE {compiled.where} "
        "ORDER BY ts_utc ASC, uid ASC LIMIT ?",
        compiled.params + [limit],
    )
    return rows


def envelope(payload: dict, conn, q: str = "") -> dict:
    import hashlib

    from . import __version__

    files_meta = [
        {"name": f["name"], "sha256": f["sha256"]}
        for f in _rows(conn, "SELECT name, sha256 FROM files ORDER BY id ASC")
    ]
    body = json.dumps(payload, sort_keys=True, default=str)
    return {
        "engine": "evtxlens",
        "version": __version__,
        "query": q or None,
        "inputs": files_meta,
        "result_sha256": hashlib.sha256(body.encode("utf-8")).hexdigest(),
        "data": payload,
    }
