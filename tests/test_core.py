"""Determinism and normalization tests. No real .evtx file required."""

from __future__ import annotations

import json

import pytest

from evtxlens import ai, analysis, catalog, db, normalize, query

BASE = """<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
  <System>
    <Provider Name="{provider}" Guid="{{00000000-0000-0000-0000-000000000000}}"/>
    <EventID>{event_id}</EventID>
    <Version>0</Version>
    <Level>0</Level>
    <Task>1</Task>
    <Opcode>0</Opcode>
    <Keywords>0x8000000000000000</Keywords>
    <TimeCreated SystemTime="{ts}"/>
    <EventRecordID>{record}</EventRecordID>
    <Correlation/>
    <Execution ProcessID="4" ThreadID="8"/>
    <Channel>{channel}</Channel>
    <Computer>HOST1</Computer>
    <Security UserID="S-1-5-18"/>
  </System>
  <EventData>{eventdata}</EventData>
</Event>"""


def make_xml(*, event_id, provider="Microsoft-Windows-Security-Auditing", channel="Security",
             ts="2026-12-10T10:00:00.1234567Z", record=1, data=""):
    return BASE.format(event_id=event_id, provider=provider, channel=channel, ts=ts,
                       record=record, eventdata=data)


def test_failed_logon_extraction():
    xml = make_xml(event_id=4625, data="""
        <Data Name="TargetUserName">alice</Data>
        <Data Name="TargetDomainName">CORP</Data>
        <Data Name="IpAddress">10.1.2.3</Data>
        <Data Name="WorkstationName">WS01</Data>
        <Data Name="LogonType">3</Data>
        <Data Name="Status">0xC000006D</Data>
        <Data Name="SubStatus">0xC000006A</Data>
    """)
    rec = normalize.normalize(xml)
    assert rec["event_id"] == 4625
    assert rec["action"] == "logon_denied"
    assert rec["category"] == "authentication"
    assert rec["outcome"] == "failure"
    assert rec["user_name"] == "alice"
    assert rec["user_domain"] == "CORP"
    assert rec["src_ip"] == "10.1.2.3"
    assert rec["src_host"] == "WS01"
    assert rec["logon_type"] == 3
    assert rec["logon_type_label"] == "Network"
    assert rec["ts_utc"] == "2026-12-10T10:00:00.123456Z"
    assert rec["status_label"] == "Bad password"
    json.loads(rec["data_json"])


def test_rdp_logon_label_and_target_user_precedence():
    xml = make_xml(event_id=4624, data="""
        <Data Name="SubjectUserName">HOST1$</Data>
        <Data Name="TargetUserName">bob</Data>
        <Data Name="LogonType">10</Data>
        <Data Name="IpAddress">192.168.1.50</Data>
        <Data Name="TargetLogonId">0x1a2b3c</Data>
    """)
    rec = normalize.normalize(xml)
    assert rec["user_name"] == "bob"
    assert rec["action"] == "logon_granted"
    assert rec["logon_type_label"] == "RemoteInteractive"
    assert rec["logon_id"] == "0x1a2b3c"


def test_sysmon_process_uses_provider_specific_entry():
    xml = make_xml(
        event_id=1, provider="Microsoft-Windows-Sysmon",
        channel="Microsoft-Windows-Sysmon/Operational",
        data="""
        <Data Name="Image">C:\\Windows\\System32\\cmd.exe</Data>
        <Data Name="ParentImage">C:\\Windows\\explorer.exe</Data>
        <Data Name="CommandLine">cmd.exe /c whoami</Data>
        <Data Name="User">CORP\\bob</Data>
    """)
    rec = normalize.normalize(xml)
    assert rec["action"] == "process_created"
    assert rec["category"] == "process"
    assert rec["process_name"].endswith("cmd.exe")
    assert rec["command_line"] == "cmd.exe /c whoami"


def test_unknown_event_is_kept_with_fallback():
    rec = normalize.normalize(make_xml(event_id=99999, data='<Data Name="Foo">bar</Data>'))
    assert rec["event_id"] == 99999
    assert rec["action"] == "other"
    assert rec["category"] == "unknown"
    assert json.loads(rec["data_json"])["Foo"] == "bar"


def test_timezone_offset_is_converted_to_utc():
    ts, _ = normalize.normalize_timestamp("2026-12-10T12:00:00.5000000+02:00")
    assert ts == "2026-12-10T10:00:00.500000Z"


def test_non_ip_address_field_falls_back_to_source_host():
    xml = make_xml(event_id=4625, data="""
        <Data Name="TargetUserName">alice</Data>
        <Data Name="IpAddress">WORKSTATION-07</Data>
    """)
    rec = normalize.normalize(xml)
    assert rec["src_ip"] is None
    assert rec["src_host"] == "WORKSTATION-07"


def test_invalid_ip_literals_are_rejected():
    xml = make_xml(event_id=4625, data="""
        <Data Name="TargetUserName">alice</Data>
        <Data Name="IpAddress">0x7ffdeadbeef</Data>
    """)
    rec = normalize.normalize(xml)
    assert rec["src_ip"] is None


def test_normalization_is_deterministic():
    xml = make_xml(event_id=4625, data='<Data Name="TargetUserName">alice</Data>')
    assert normalize.normalize(xml) == normalize.normalize(xml)


def test_catalog_entries_are_complete():
    events = catalog.load()["events"]
    assert len(events) > 80
    for entry in events:
        for key in ("event_id", "action", "action_label", "category", "outcome", "severity"):
            assert key in entry, entry
        assert isinstance(entry["severity"], int)
        assert entry.get("channel") or entry.get("provider"), entry


def test_catalog_has_no_duplicate_keys():
    seen = set()
    for entry in catalog.load()["events"]:
        key = (entry.get("channel"), entry.get("provider"), entry["event_id"])
        assert key not in seen, key
        seen.add(key)


def test_query_dsl_uses_bound_parameters():
    compiled = query.compile_query('user:"a b" AND event_id:4625')
    assert "?" in compiled.where
    assert "a b" not in compiled.where
    assert compiled.params == ["a b", 4625]


def test_query_dsl_rejects_injection_as_sql():
    compiled = query.compile_query('user:"x\' OR 1=1 --"')
    assert "OR 1=1" not in compiled.where
    assert any("OR 1=1" in str(p) for p in compiled.params)


def test_query_enum_synonym_normalization():
    compiled = query.compile_query("outcome=Failed")
    assert compiled.params == ["failure"]
    compiled = query.compile_query("outcome:successful")
    assert compiled.params == ["success"]


def test_query_boolean_and_time_parsing():
    compiled = query.compile_query("ts>=2026-12-01 AND (severity>=3 OR event_id:1102)")
    assert "ts_utc >=" in compiled.where
    assert "2026-12-01T00:00:00.000000Z" in compiled.params
    assert "severity" in compiled.where


def _row(uid, event_id, ts, **kw):
    row = {col: None for col in db.EVENT_COLUMNS}
    row.update(
        uid=uid, file_id=1, file_sha256="f" * 64, record_num=1, event_id=event_id,
        ts_utc=ts, action="logon_denied", action_label="Logon denied",
        category="authentication", outcome="failure", severity=3,
        raw_sha256="a" * 64, raw_xml="<Event/>", data_json="{}",
    )
    row.update(kw)
    return row


@pytest.fixture()
def conn(tmp_path):
    connection = db.connect(tmp_path / "test.db")
    connection.execute(
        "INSERT INTO files (id, path, name, sha256, size, record_count, skipped_count, "
        "imported_at, parser) VALUES (1, 'x', 'x.evtx', 'f', 1, 0, 0, 'now', 'test')"
    )
    connection.commit()
    yield connection
    connection.close()


def test_insert_is_idempotent(conn):
    rows = [_row("u1", 4625, "2026-12-10T10:00:00.000000Z", user_name="alice",
                 src_ip="10.0.0.1")]
    assert db.insert_batch(conn, rows) == 1
    assert db.insert_batch(conn, rows) == 0
    assert conn.execute("SELECT COUNT(*) FROM events").fetchone()[0] == 1
    assert conn.execute("SELECT COUNT(*) FROM events_fts").fetchone()[0] == 1


def test_summary_and_related_are_stable(conn):
    rows = [
        _row("u1", 4625, "2026-12-10T10:00:00.000000Z", user_name="alice", src_ip="10.0.0.1"),
        _row("u2", 4625, "2026-12-10T10:01:00.000000Z", user_name="alice", src_ip="10.0.0.1"),
        _row("u3", 4624, "2026-12-10T10:02:00.000000Z", user_name="alice", src_ip="10.0.0.1",
             action="logon_granted", outcome="success", severity=1),
    ]
    db.insert_batch(conn, rows)
    first = analysis.eventid_summary(conn, 4625)
    second = analysis.eventid_summary(conn, 4625)
    assert first == second
    assert first["total"] == 2
    assert first["users"][0]["value"] == "alice"
    assert first["unique_users"] == 1
    related = analysis.eventid_related(conn, 4625)
    assert any(item["event_id"] == 4624 for item in related["co_events"])


def test_ai_question_with_colon_is_not_a_filter_error(conn, monkeypatch):
    """Natural-language questions must never become a 500 in the advisory AI."""
    db.insert_batch(conn, [_row("u1", 4625, "2026-12-10T10:00:00.000000Z",
                                user_name="alice", src_ip="10.0.0.1")])
    bundle = ai.build_bundle(conn, "logons: what failed?")
    assert bundle["question"] == "logons: what failed?"
    assert bundle["events"]

    monkeypatch.setattr(ai.config, "AI_MODE", "auto")
    monkeypatch.setattr(ai, "status", lambda: {
        "enabled": True, "loopback_only": True, "available": True,
        "model_installed": True, "detail": "ready",
    })
    monkeypatch.setattr(ai, "_chat", lambda messages, timeout=240.0, schema=None: {
        "summary": "One failed logon.",
        "key_findings": [{"claim": "alice failed", "evidence_uids": ["u1"],
                          "severity": "medium"}],
        "gaps": [], "confidence": "low",
    })
    result = ai.analyze(conn, "logons: what failed?")
    assert result["available"] is True
    assert result["key_findings"][0]["evidence_uids"] == ["u1"]


def test_substring_search_matches_inside_xml(conn):
    db.insert_batch(conn, [
        _row("u1", 7045, "2026-12-10T10:00:00.000000Z", user_name="SYSTEM",
             process_name="C:\\Program Files\\PolyStudio\\agent.exe",
             raw_xml="<Event><Data>PolyStudio</Data></Event>"),
    ])
    result = analysis.search(conn, '"PolyStudio"')
    assert result["total"] == 1


def test_ingest_job_reports_progress_and_result(tmp_path, monkeypatch):
    import time

    from evtxlens import web

    dbp = tmp_path / "jobs.db"
    original_connect = db.connect

    def fake_connect(*_args, **_kwargs):
        return original_connect(dbp)

    def fake_ingest(conn, path, *, force=False, display_path=None, progress=None):
        if progress:
            progress(2500, 2400)
        return {"status": "ingested", "file": "x.evtx", "sha256": "a" * 64,
                "records": 2500, "inserted": 2400, "skipped": 100}

    monkeypatch.setattr(web.db, "connect", fake_connect)
    monkeypatch.setattr(web.parser, "ingest_file", fake_ingest)
    job = web._start_job(tmp_path / "x.evtx", False, None)
    snapshot = None
    for _ in range(200):
        snapshot = web._job_snapshot(job["job_id"])
        if snapshot and snapshot["state"] in ("done", "error"):
            break
        time.sleep(0.01)
    assert snapshot is not None
    assert snapshot["state"] == "done"
    assert snapshot["result"]["inserted"] == 2400
    assert snapshot["records"] == 2500
