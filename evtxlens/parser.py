"""EVTX reading and ingestion. Streaming, hash-addressed, idempotent."""

from __future__ import annotations

import hashlib
import pathlib
import sqlite3
from datetime import datetime, timezone
from typing import Callable

from . import config, db, normalize

BATCH = 1000


def sha256_file(path: pathlib.Path, chunk_size: int = 1 << 20) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(chunk_size), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _records(path: pathlib.Path):
    """Yield (record_num, xml_text) using pyevtx-rs, else python-evtx."""
    try:
        from evtx import PyEvtxParser
    except ImportError:  # pragma: no cover - fallback for unusual installs
        PyEvtxParser = None

    if PyEvtxParser is not None:
        parser = PyEvtxParser(str(path))
        for record in parser.records():
            yield record.get("event_record_id"), record["data"]
        return

    from Evtx.Evtx import Evtx  # type: ignore

    with Evtx(str(path)) as log:
        for record in log.records():
            yield record.record_num(), record.xml()


def evtx_magic_ok(path: pathlib.Path) -> bool:
    try:
        with open(path, "rb") as fh:
            return fh.read(8) == config.EVTX_MAGIC
    except OSError:
        return False


def _uid(file_sha: str, channel: str | None, record_num: int | None, raw_sha: str) -> str:
    payload = f"{file_sha}|{channel or ''}|{record_num}|{raw_sha}"
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()[:32]


def ingest_file(
    conn: sqlite3.Connection,
    path: pathlib.Path | str,
    *,
    force: bool = False,
    display_path: str | None = None,
    progress: Callable[[int, int], None] | None = None,
) -> dict:
    path = pathlib.Path(path).resolve()
    if not path.is_file():
        raise FileNotFoundError(f"not a file: {path}")
    if not evtx_magic_ok(path):
        raise ValueError("not an EVTX file (missing ElfFile header)")

    file_sha = sha256_file(path)
    existing = conn.execute(
        "SELECT id, record_count, skipped_count FROM files WHERE sha256 = ?", (file_sha,)
    ).fetchone()
    if existing and not force:
        return {
            "status": "already_ingested",
            "file": path.name,
            "sha256": file_sha,
            "records": existing["record_count"],
            "inserted": 0,
            "skipped": existing["skipped_count"],
        }
    if existing and force:
        old = existing["id"]
        conn.execute("DELETE FROM events_fts WHERE uid IN (SELECT uid FROM events WHERE file_id = ?)", (old,))
        conn.execute("DELETE FROM events WHERE file_id = ?", (old,))
        conn.execute("DELETE FROM files WHERE id = ?", (old,))
        conn.commit()

    records = 0
    inserted = 0
    skipped = 0
    channel = None
    batch: list[dict] = []

    cursor = conn.execute(
        "INSERT INTO files (path, name, sha256, size, channel, record_count, skipped_count, imported_at, parser) "
        "VALUES (?, ?, ?, ?, ?, 0, 0, ?, ?)",
        (
            display_path or str(path),
            path.name,
            file_sha,
            path.stat().st_size,
            None,
            datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "pyevtx-rs",
        ),
    )
    file_id = cursor.lastrowid
    conn.commit()

    try:
        for record_num, xml_text in _records(path):
            records += 1
            try:
                rec = normalize.normalize(xml_text)
            except Exception:
                skipped += 1
                continue
            if channel is None:
                channel = rec.get("channel")
            raw_sha = hashlib.sha256(xml_text.encode("utf-8", "ignore")).hexdigest()
            rec.update(
                uid=_uid(file_sha, rec.get("channel"), record_num, raw_sha),
                file_id=file_id,
                file_sha256=file_sha,
                record_num=record_num,
                raw_sha256=raw_sha,
                raw_xml=xml_text,
            )
            batch.append(rec)
            if len(batch) >= BATCH:
                inserted += db.insert_batch(conn, batch)
                conn.commit()
                batch.clear()
                if progress is not None:
                    progress(records, inserted)
    except Exception:
        # A corrupt or truncated file must not leave phantom rows behind.
        conn.execute(
            "DELETE FROM events_fts WHERE uid IN (SELECT uid FROM events WHERE file_id = ?)",
            (file_id,),
        )
        conn.execute("DELETE FROM events WHERE file_id = ?", (file_id,))
        conn.execute("DELETE FROM files WHERE id = ?", (file_id,))
        conn.commit()
        raise

    inserted += db.insert_batch(conn, batch)
    if progress is not None:
        progress(records, inserted)
    conn.execute(
        "UPDATE files SET channel = ?, record_count = ?, skipped_count = ? WHERE id = ?",
        (channel, records, skipped, file_id),
    )
    conn.commit()

    return {
        "status": "ingested",
        "file": path.name,
        "sha256": file_sha,
        "channel": channel,
        "records": records,
        "inserted": inserted,
        "skipped": skipped,
    }
