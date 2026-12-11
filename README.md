# EVTX Lens

A **local, offline, deterministic** Windows event-log explorer for one question:

> *"For this Event ID, who was involved, from which source IP, and what action was taken?"*

Inspired by two small tools — `search_evtx` (Python substring search over EVTX XML) and
`evtxsearch-bof` (C/BOF substring search over `<EventData>`) — but adds parsing,
normalization, an indexed store, correlation, deterministic detections and a local web UI.

```
ingest .evtx  →  normalize  →  SQLite (exact indexes + FTS5)  →  web UI / JSON API
```

---

## Offline guarantees

| Guarantee | How |
|---|---|
| No outbound network | The app makes **no** external requests. There is no telemetry, no CDN, no font/script download; all UI assets are served from `webui/`. |
| Loopback only | `evtxlens serve` refuses any bind address other than `127.0.0.1`, `localhost`, `::1`. |
| No filesystem crawling | Files are ingested only when you name one explicitly, or upload one through the UI. No folder walking, no auto-discovery. |
| Web host path allowlist | The browser-facing ingest endpoint only accepts paths inside `data/` (`EVTXLENS_ALLOWED_ROOTS`). |
| AI is local and optional | The only model endpoint ever contacted is loopback Ollama (`127.0.0.1:11434`). Non-loopback URLs are refused at runtime. The deterministic core works with AI disabled. |
| No data leaves the box | Your EVTX never leaves the machine; the model receives a small JSON evidence bundle generated locally. |

---

## Install

```powershell
cd evtx-lens
..\.venv\Scripts\python.exe -m pip install -e .
```

Dependencies: `evtx` (pyevtx-rs), `pyyaml`, `fastapi`, `uvicorn`, `httpx`.

## Use

```powershell
# ingest one file (idempotent: same SHA-256 is not re-ingested)
python -m evtxlens ingest C:\cases\Security.evtx

# inspect
python -m evtxlens files
python -m evtxlens eventid 4625
python -m evtxlens search "event_id:4625 AND src_ip:10.0.0.5"
python -m evtxlens rules

# start the local web host
python -m evtxlens serve --port 8765 --open
# or double-click / run the helper:
.\run.ps1
```

Open <http://127.0.0.1:8765/>.

The index starts **empty** — nothing is preloaded and no log is read until you
upload one. Choose **Upload EVTX** in the header (or drop a file on the Overview
tab). Large files upload with a progress bar and are parsed in a background job;
the overview, Event ID chips and file list refresh as soon as it finishes.

Or upload through the UI (drag and drop). Uploaded files are stored in
`data/inbox/<sha256-prefix>_<name>.evtx`.

---

## Web UI

| Tab | What it does |
|---|---|
| **Overview** | Corpus stats, ingest, top event IDs, severity mix, hourly timeline, top users/source IPs, local-AI panel. |
| **Search** | Filter DSL, sorting, pagination, click-through to full event detail, JSON/CSV/NDJSON export. |
| **Event ID** | The main feature: counts, **usernames**, **source IPs**, **actions taken**, hosts, related event IDs (±15 min correlation on user/IP), and the event list. |
| **Rules** | Deterministic detections with exact evidence UIDs. |
| **Files** | Ingested files, SHA-256, record counts. |

Event detail shows normalized fields, EventData key/values, neighbors (±1 h sharing user or
IP), correlation counts and the raw XML.

---

## Query syntax

```
event_id:4625 AND src_ip:10.0.0.5
user:"alice smith" OR action:logon_granted
severity>=3 AND ts>=2026-12-01
cmdline:"-enc" AND NOT user:SYSTEM
"PolyStudio"
```

Supported fields: `event_id, user, username, user_name, account, domain, ip, src_ip,
source_ip, host, computer, src_host, action, category, outcome, channel, provider,
process, cmdline, command_line, target, status, logon_type, logon_id, severity, level, uid`
plus `ts/time/timestamp/date` with `: = > < >= <=`.

Bare text and quoted text use a **trigram FTS5** index, so substrings inside
`EventData`, command lines and paths match (`PolyStudio` finds
`PolyStudioWindowsUpdateService.exe`).

All values are bound SQL parameters; the DSL parser never evaluates code and the
language model is never allowed to emit SQL.

---

## Deterministic engine

- **Stable event identity**: `sha256(file_sha256 | channel | record_num | raw_sha256)` — re-ingest is a no-op.
- **Stable ordering**: every result is `ORDER BY ts_utc, uid` (or an explicit deterministic sort).
- **UTC only**, canonical `YYYY-MM-DDTHH:MM:SS.ffffffZ` timestamps.
- **Declarative catalog** (`evtxlens/catalog.yaml`): `(channel/provider, event_id) → action,
  action_label, category, outcome, severity`, plus field aliases, logon-type labels and
  NTSTATUS labels. Unmapped events are kept as `action=other`, fully searchable.
- **Exports** include engine version, input file hashes and a `result_sha256`.
- **Exact indexes only** — no probabilistic structures. Dedup is a `UNIQUE(uid)` B-tree.

### Bundled rules

| ID | Detection |
|---|---|
| R-001 | Password spray: ≥5 × 4625 from one source IP within the window |
| R-002 | Successful logon (4624) shortly after failures for the same user + IP |
| R-003 | First-seen logon source: an IP used exactly once by a user who uses others |
| R-004 | Account created (4720) then added to a group (4728/4732/4756) within 5 min |
| R-005 | Suspicious command line (encoded PowerShell, `IEX`, `certutil -urlcache`, …) |
| R-006 | Event log cleared (1102 / 104) |
| R-007 | Service installed (7045) |

---

## Local AI (optional)

Tested target: **`nemotron-3-nano:4b`** (NVIDIA Nemotron 3 Nano 4B, ~2.9 GB Q4_K_M) via Ollama.

```powershell
ollama pull nemotron-3-nano:4b
```

The engine auto-detects it. Two uses:

1. **Summarize a result set / an Event ID** — the model receives a compact evidence bundle
   (top events, counts, rule hits) and must return JSON. Any claim whose `evidence_uids`
   are not present in the bundle is **dropped before display**.
2. **Natural language → filter** — the "Ask AI" button next to search turns
   *"failed logons from 10.0.0.5 yesterday"* into the deterministic DSL. The generated
   filter is parsed and validated locally; the model never writes SQL.

Determinism hygiene: `temperature=0`, `seed=42`, fixed `num_ctx`, strict JSON schema,
and a SQLite cache keyed by `sha256(bundle + model + prompt_version)` so the same question
on the same corpus returns the same answer.

AI can be disabled entirely:

```powershell
$env:EVTXLENS_AI = "off"
```

Verified end-to-end with `nemotron-3-nano:4b`: it returns a summary plus findings
whose evidence UIDs are all present in the bundle; any claim citing a UID outside
the bundle is dropped before display (`dropped_claims` reports how many).

---

## Configuration

| Variable | Default | Meaning |
|---|---|---|
| `EVTXLENS_DATA_DIR` | `./data` | data + inbox directory |
| `EVTXLENS_DB` | `data/evtxlens.db` | SQLite path |
| `EVTXLENS_ALLOWED_ROOTS` | `data` | roots the web ingest may read (`;` separated) |
| `EVTXLENS_AI` | `auto` | `auto` or `off` |
| `EVTXLENS_OLLAMA_URL` | `http://127.0.0.1:11434` | must be loopback |
| `EVTXLENS_MODEL` | `nemotron-3-nano:4b` | Ollama model tag |
| `EVTXLENS_MAX_UPLOAD` | `4294967296` | upload cap (bytes, 4 GiB) |

---

## JSON API

```
GET  /api/health
GET  /api/stats
GET  /api/files
POST /api/ingest/path          {"path": "...", "force": false}
POST /api/ingest/upload?filename=Security.evtx   → {"job_id": "...", ...}
GET  /api/ingest/job/{job_id}
GET  /api/ingest/jobs
GET  /api/events?q=&limit=&offset=&sort=
GET  /api/event/{uid}
GET  /api/eventid/{id}/summary
GET  /api/eventid/{id}/related?window=15
GET  /api/pivot?field=user&value=alice
GET  /api/timeline?q=&bucket=hour
GET  /api/rules?window=10
GET  /api/export?format=json|csv|ndjson&q=
GET  /api/ai/status
POST /api/ai/analyze           {"question": "...", "event_id": 4625}
POST /api/ai/query             {"text": "failed logons yesterday"}
```

---

## Tests

```powershell
python -m pytest -q
```

17 tests covering normalization, timezone conversion, IP validation and
host fallback, catalog completeness/duplicates, DSL parameter binding,
injection handling, enum synonyms, idempotent inserts, summary stability,
correlation and trigram substring search.

---

## Limits

- **Files only.** No live channel import; export first with
  `wevtutil epl Security C:\cases\Security.evtx`.
- Security events require the Security channel to have been exported/audited.
- Unmapped Event IDs stay raw (`action=other`); add entries to `catalog.yaml` to enrich them.
- Raw XML is stored verbatim for the detail view, so the index is roughly 3–4× the EVTX size.
