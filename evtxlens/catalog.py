"""Load and query the declarative normalization catalog."""

from __future__ import annotations

import functools
from typing import Any

import yaml

from . import config

UNKNOWN = {
    "action": "other",
    "action_label": "Unmapped event",
    "category": "unknown",
    "outcome": "unknown",
    "severity": 0,
}


@functools.lru_cache(maxsize=1)
def load() -> dict[str, Any]:
    with open(config.CATALOG_PATH, "r", encoding="utf-8") as fh:
        data = yaml.safe_load(fh)
    index: dict[int, list[dict]] = {}
    for entry in data.get("events", []):
        index.setdefault(int(entry["event_id"]), []).append(entry)
    data["_index"] = index
    data["field_aliases"] = {
        field: [str(a).lower() for a in aliases]
        for field, aliases in (data.get("fields") or {}).items()
    }
    return data


def _score(entry: dict) -> int:
    return (2 if entry.get("provider") else 0) + (1 if entry.get("channel") else 0)


def lookup(event_id: int, channel: str | None, provider: str | None) -> dict:
    """Most specific catalog entry for this event, else a stable fallback."""
    data = load()
    best: dict | None = None
    best_score = -1
    chan = (channel or "").lower()
    prov = (provider or "").lower()
    for entry in data["_index"].get(int(event_id), []):
        want_chan = (entry.get("channel") or "").lower()
        want_prov = (entry.get("provider") or "").lower()
        if want_chan and want_chan != chan:
            continue
        if want_prov and want_prov not in prov:
            continue
        score = _score(entry)
        if score > best_score:
            best, best_score = entry, score
    if best is None:
        return dict(UNKNOWN)
    return {
        "action": best.get("action", "other"),
        "action_label": best.get("action_label", best.get("action", "Other")),
        "category": best.get("category", "unknown"),
        "outcome": best.get("outcome", "unknown"),
        "severity": int(best.get("severity", 0)),
    }


def logon_type_label(value: int | None) -> str | None:
    if value is None:
        return None
    return load().get("logon_types", {}).get(int(value))


def status_label(value: str | None) -> str | None:
    """Decode a Status/SubStatus/ResultCode value to a fixed human label."""
    if not value:
        return None
    text = str(value).strip()
    if not text:
        return None
    table = load().get("status_codes", {})
    candidates = [text]
    if text.upper().startswith("0X"):
        candidates.append(text.upper())
    else:
        try:
            candidates.append(hex(int(text, 10)).upper().replace("0X", "0x"))
        except ValueError:
            pass
    for cand in candidates:
        for key, label in table.items():
            if str(key).lower() == cand.lower():
                return label
    return None


def catalog_version() -> int:
    return int(load().get("version", 1))
