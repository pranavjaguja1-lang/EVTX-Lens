"""Command line interface."""

from __future__ import annotations

import argparse
import json
import sys
import webbrowser
from pathlib import Path

from . import __version__, analysis, config, db, parser

LOOPBACK = {"127.0.0.1", "localhost", "::1"}


def _print(payload) -> None:
    print(json.dumps(payload, indent=2, sort_keys=True, default=str))


def cmd_ingest(args) -> int:
    config.ensure_dirs()
    conn = db.connect()
    try:
        result = parser.ingest_file(conn, Path(args.path), force=args.force)
    except (FileNotFoundError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    finally:
        conn.close()
    _print(result)
    return 0


def cmd_serve(args) -> int:
    if args.host not in LOOPBACK:
        print(
            "refusing to bind outside loopback: this tool is offline by design "
            "(use --host 127.0.0.1)",
            file=sys.stderr,
        )
        return 2
    config.ensure_dirs()
    import uvicorn

    if args.open:
        webbrowser.open(f"http://{args.host}:{args.port}/")
    uvicorn.run("evtxlens.web:app", host=args.host, port=args.port, log_level=args.log_level)
    return 0


def cmd_search(args) -> int:
    conn = db.connect()
    try:
        result = analysis.search(conn, args.query, limit=args.limit, offset=args.offset,
                                 sort=args.sort)
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    finally:
        conn.close()
    _print(result)
    return 0


def cmd_eventid(args) -> int:
    conn = db.connect()
    try:
        summary = analysis.eventid_summary(conn, args.event_id)
        summary["related"] = analysis.eventid_related(conn, args.event_id)
    finally:
        conn.close()
    _print(summary)
    return 0


def cmd_rules(args) -> int:
    conn = db.connect()
    try:
        result = analysis.rules(conn, window_minutes=args.window)
    finally:
        conn.close()
    _print(result)
    return 0


def cmd_files(args) -> int:
    conn = db.connect()
    try:
        _print({"files": analysis.files(conn)})
    finally:
        conn.close()
    return 0


def cmd_export(args) -> int:
    conn = db.connect()
    try:
        rows = analysis.export_rows(conn, args.query, limit=args.limit)
        payload = analysis.envelope({"events": rows}, conn, args.query)
    finally:
        conn.close()
    if args.out:
        Path(args.out).write_text(json.dumps(payload, indent=2, default=str), encoding="utf-8")
        print(f"wrote {len(rows)} events to {args.out}")
    else:
        _print(payload)
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="evtxlens",
        description="Local, offline, deterministic Windows EVTX explorer",
    )
    parser.add_argument("--version", action="version", version=f"evtxlens {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    ingest = sub.add_parser("ingest", help="ingest one .evtx file")
    ingest.add_argument("path")
    ingest.add_argument("--force", action="store_true", help="re-ingest even if hash is known")
    ingest.set_defaults(func=cmd_ingest)

    serve = sub.add_parser("serve", help="start the local web host")
    serve.add_argument("--host", default="127.0.0.1")
    serve.add_argument("--port", type=int, default=8765)
    serve.add_argument("--open", action="store_true", help="open the browser")
    serve.add_argument("--log-level", default="info")
    serve.set_defaults(func=cmd_serve)

    search = sub.add_parser("search", help="query the index")
    search.add_argument("query", nargs="?", default="")
    search.add_argument("--limit", type=int, default=50)
    search.add_argument("--offset", type=int, default=0)
    search.add_argument("--sort", default="ts_desc", choices=sorted(analysis.SORTS))
    search.set_defaults(func=cmd_search)

    eventid = sub.add_parser("eventid", help="summarize one event id")
    eventid.add_argument("event_id", type=int)
    eventid.set_defaults(func=cmd_eventid)

    rules = sub.add_parser("rules", help="run deterministic detection rules")
    rules.add_argument("--window", type=int, default=10)
    rules.set_defaults(func=cmd_rules)

    files = sub.add_parser("files", help="list ingested files")
    files.set_defaults(func=cmd_files)

    export = sub.add_parser("export", help="export matching events")
    export.add_argument("query", nargs="?", default="")
    export.add_argument("--limit", type=int, default=10000)
    export.add_argument("--out")
    export.set_defaults(func=cmd_export)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
