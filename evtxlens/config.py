"""Runtime configuration.

Everything is local. There is no telemetry, no remote endpoint and no
filesystem crawling: ingestion only ever reads a file path the caller
explicitly supplies (or an upload written into ``data/inbox``).
"""

from __future__ import annotations

import os
import pathlib

PACKAGE_DIR = pathlib.Path(__file__).resolve().parent
PROJECT_DIR = PACKAGE_DIR.parent

DATA_DIR = pathlib.Path(os.environ.get("EVTXLENS_DATA_DIR", PROJECT_DIR / "data")).resolve()
INBOX_DIR = DATA_DIR / "inbox"
DB_PATH = pathlib.Path(os.environ.get("EVTXLENS_DB", DATA_DIR / "evtxlens.db")).resolve()
WEBUI_DIR = PACKAGE_DIR / "webui"
CATALOG_PATH = pathlib.Path(os.environ.get("EVTXLENS_CATALOG", PACKAGE_DIR / "catalog.yaml"))

# Web ingestion may only read from these roots. CLI ingestion accepts any
# explicit path the operator types, because that is an explicit action.
ALLOWED_ROOTS = [
    pathlib.Path(p).resolve()
    for p in os.environ.get(
        "EVTXLENS_ALLOWED_ROOTS",
        os.pathsep.join([str(INBOX_DIR), str(DATA_DIR)]),
    ).split(os.pathsep)
    if p.strip()
]

# Local AI is optional and only ever talks to a loopback endpoint.
AI_MODE = os.environ.get("EVTXLENS_AI", "auto").strip().lower()  # auto | off
OLLAMA_URL = os.environ.get("EVTXLENS_OLLAMA_URL", "http://127.0.0.1:11434").rstrip("/")
OLLAMA_MODEL = os.environ.get("EVTXLENS_MODEL", "nemotron-3-nano:4b")

MAX_UPLOAD_BYTES = int(os.environ.get("EVTXLENS_MAX_UPLOAD", str(4 * 1024 * 1024 * 1024)))
EVTX_MAGIC = b"ElfFile\x00"

PROMPT_VERSION = "evtxlens-ai-3"


def ensure_dirs() -> None:
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    INBOX_DIR.mkdir(parents=True, exist_ok=True)


def is_allowed_path(path: pathlib.Path) -> bool:
    """True when *path* resolves inside one of the configured roots."""
    try:
        resolved = path.resolve()
    except OSError:
        return False
    for root in ALLOWED_ROOTS:
        try:
            resolved.relative_to(root)
            return True
        except ValueError:
            continue
    return False
