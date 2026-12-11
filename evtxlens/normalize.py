"""Deterministic XML -> canonical event record normalization.

Pure functions only: same XML in, same dict out. No clock, no randomness,
no environment reads.
"""

from __future__ import annotations

import ipaddress
import json
import re
import xml.etree.ElementTree as ET
from datetime import datetime, timezone

from . import catalog

_TS_RE = re.compile(r"^(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})(?:\.(\d+))?(Z|[+-]\d{2}:\d{2})?$")
_EPOCH = "1970-01-01T00:00:00.000000Z"


def _local(tag: str) -> str:
    return tag.rsplit("}", 1)[-1]


def normalize_timestamp(raw: str | None) -> tuple[str, str | None]:
    """Return (canonical UTC 'YYYY-mm-ddTHH:MM:SS.ffffffZ', original)."""
    if not raw:
        return _EPOCH, None
    text = str(raw).strip()
    # pyevtx appends the literal ' UTC'
    text = re.sub(r"\s+UTC$", "", text, flags=re.IGNORECASE)
    match = _TS_RE.match(text)
    if not match:
        return _EPOCH, raw
    base, frac, zone = match.groups()
    frac = (frac or "0")[:6].ljust(6, "0")
    iso = f"{base}.{frac}"
    try:
        naive = datetime.strptime(iso, "%Y-%m-%dT%H:%M:%S.%f")
        if zone in (None, "Z"):
            dt = naive.replace(tzinfo=timezone.utc)
        else:
            from datetime import timedelta

            sign = 1 if zone[0] == "+" else -1
            offset = timedelta(hours=int(zone[1:3]), minutes=int(zone[4:6])) * sign
            dt = naive.replace(tzinfo=timezone(offset)).astimezone(timezone.utc)
    except ValueError:
        return _EPOCH, raw
    return dt.strftime("%Y-%m-%dT%H:%M:%S.%fZ"), raw


def _int_or_none(value: str | None) -> int | None:
    if value is None:
        return None
    try:
        return int(str(value).strip(), 0)
    except (TypeError, ValueError):
        return None


def _attr(elem: ET.Element, name: str) -> str | None:
    for key, value in elem.attrib.items():
        if _local(key) == name:
            return value
    return None


def _flatten(element: ET.Element, into: dict[str, str]) -> None:
    """Flatten nested UserData/EventXML payloads into name -> value."""
    children = list(element)
    if not children:
        text = (element.text or "").strip()
        if text:
            into[_local(element.tag)] = text
        return
    for child in children:
        _flatten(child, into)


def _parse_system(system: ET.Element) -> dict[str, str | None]:
    out: dict[str, str | None] = {}
    for child in system:
        name = _local(child.tag)
        if name == "Provider":
            out["provider"] = _attr(child, "Name")
            out["provider_guid"] = _attr(child, "Guid")
        elif name == "EventID":
            out["event_id"] = (child.text or "").strip()
        elif name == "TimeCreated":
            out["ts_raw"] = _attr(child, "SystemTime")
        elif name in ("Execution", "Security", "Correlation"):
            for key, value in child.attrib.items():
                out[_local(key).lower()] = value
        elif name == "Channel":
            out["channel"] = (child.text or "").strip()
        elif name == "Computer":
            out["computer"] = (child.text or "").strip()
        else:
            out[name.lower()] = (child.text or "").strip()
    return out


def _parse_eventdata(eventdata: ET.Element) -> dict[str, str]:
    out: dict[str, str] = {}
    for child in eventdata:
        name = _attr(child, "Name") or _local(child.tag)
        value = (child.text or "").strip()
        if name in out and value:
            out[name] = f"{out[name]} | {value}" if out[name] else value
        elif name not in out:
            out[name] = value
    return out


def _get(fields: dict[str, str], aliases: list[str]) -> str | None:
    if not fields:
        return None
    lowered = {k.lower(): v for k, v in fields.items() if k is not None}
    for alias in aliases:
        value = lowered.get(alias)
        if value is not None and value.strip() and value.strip() != "-":
            return value.strip()
    return None


def _valid_ip(value: str | None) -> str | None:
    """Accept only real IPv4/IPv6 literals; reject the junk that some
    providers put in address-shaped fields (memory addresses, hex blobs)."""
    if not value:
        return None
    candidate = value.strip()
    if not candidate or candidate == "-":
        return None
    probe = candidate.split("%", 1)[0]
    try:
        ipaddress.ip_address(probe)
        return candidate
    except ValueError:
        return None


def normalize(xml_text: str) -> dict:
    """Turn one rendered event XML string into a canonical record dict."""
    root = ET.fromstring(xml_text)
    system: dict[str, str | None] = {}
    eventdata: dict[str, str] = {}
    userdata: dict[str, str] = {}
    rendering: dict[str, str] = {}
    for child in root:
        name = _local(child.tag)
        if name == "System":
            system = _parse_system(child)
        elif name == "EventData":
            eventdata = _parse_eventdata(child)
        elif name == "UserData":
            _flatten(child, userdata)
        elif name == "RenderingInfo":
            for sub in child:
                if _local(sub.tag) == "Message" and sub.text:
                    rendering["message"] = sub.text.strip()

    combined: dict[str, str] = {}
    combined.update(userdata)
    combined.update(eventdata)

    event_id = _int_or_none(system.get("event_id")) or 0
    channel = system.get("channel")
    provider = system.get("provider")
    meta = catalog.lookup(event_id, channel, provider)

    aliases = catalog.load()["field_aliases"]
    user = _get(combined, aliases.get("user", []))
    src_ip = _valid_ip(_get(combined, aliases.get("src_ip", [])))
    src_host = _get(combined, aliases.get("src_host", []))
    if not src_ip and src_host is None:
        # Some providers put a hostname in the address field; keep it as a host.
        candidate = _get(combined, aliases.get("src_ip", []))
        if candidate and re.match(r"^[A-Za-z0-9][A-Za-z0-9._-]{1,253}$", candidate):
            src_host = candidate
    logon_type = _int_or_none(_get(combined, aliases.get("logon_type", [])))
    status_raw = _get(combined, aliases.get("status", []))
    ts_utc, ts_original = normalize_timestamp(system.get("ts_raw"))

    system_time = system.get("ts_raw")
    return {
        "record_num": _int_or_none(system.get("eventrecordid")),
        "event_id": event_id,
        "version": _int_or_none(system.get("version")),
        "level": _int_or_none(system.get("level")),
        "task": _int_or_none(system.get("task")),
        "opcode": _int_or_none(system.get("opcode")),
        "keywords": system.get("keywords"),
        "channel": channel,
        "provider": provider,
        "provider_guid": system.get("provider_guid"),
        "computer": system.get("computer"),
        "ts_utc": ts_utc,
        "ts_raw": ts_original or system_time,
        "user_sid": system.get("userid"),
        "user_name": user,
        "user_domain": _get(combined, aliases.get("domain", [])),
        "src_ip": src_ip,
        "src_host": src_host,
        "logon_type": logon_type,
        "logon_type_label": catalog.logon_type_label(logon_type),
        "logon_id": _get(combined, aliases.get("logon_id", [])),
        "process_name": _get(combined, aliases.get("process", [])),
        "parent_process": _get(combined, aliases.get("parent_process", [])),
        "command_line": _get(combined, aliases.get("command_line", [])),
        "target": _get(combined, aliases.get("target", [])),
        "status": status_raw,
        "status_label": catalog.status_label(status_raw),
        **meta,
        "data_json": json.dumps(combined, sort_keys=True, ensure_ascii=False),
    }


def parse_header(xml_text: str) -> tuple[int, str | None, str | None]:
    """Cheap (event_id, channel, provider) read used before full normalize."""
    record = normalize(xml_text)
    return record["event_id"], record["channel"], record["provider"]
