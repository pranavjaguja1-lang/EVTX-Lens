"""Optional local-only AI layer.

Guarantees:
  * only a loopback endpoint is ever contacted;
  * the model sees a compact deterministic evidence bundle, never a file;
  * any claim whose evidence uids are not in the bundle is discarded;
  * responses are cached by content hash so repeat questions are stable;
  * the model never produces SQL - only a filter string that is parsed by the
    same deterministic DSL and executed with bound parameters.
"""

from __future__ import annotations

import hashlib
import json
import sqlite3
from datetime import datetime, timezone
from urllib.parse import urlparse

import httpx

from . import analysis, config, query

SYSTEM_ANALYST = """You are a Windows event-log analyst embedded in a local, offline tool.
You receive a JSON evidence bundle. Return ONLY the requested JSON object.
RULES:
- Use ONLY facts present in the bundle. Never invent users, IPs, IDs, hosts, times or counts.
- Write your OWN short key_findings. Do NOT copy or echo the bundle's rule_findings
  objects into the output; they are background context only.
- Every key_finding must cite one or more event uids copied verbatim from
  bundle.events[].uid (or from a rule_findings[].evidence entry). Uncited
  claims are discarded. Omit a finding if you cannot cite it.
- At most 2 findings, one short sentence each. No speculation about intent.
- Keep the summary under 40 words. Do not add gaps, recommendations,
  rule_ids or any field outside the schema.
- Output must validate against the provided JSON schema; no markdown."""

ANALYST_SCHEMA = {
    "type": "object",
    "properties": {
        "summary": {"type": "string"},
        "key_findings": {
            "type": "array",
            "maxItems": 2,
            "items": {
                "type": "object",
                "properties": {
                    "claim": {"type": "string"},
                    "evidence_uids": {"type": "array", "maxItems": 3,
                                      "items": {"type": "string"}},
                },
                "required": ["claim", "evidence_uids"],
            },
        },
        "confidence": {"type": "string", "enum": ["low", "medium", "high"]},
    },
    "required": ["summary", "key_findings", "confidence"],
}

SYSTEM_QUERY = """You translate a natural-language request into a filter for a local
event-log search engine. The filter grammar supports:
  field:value, field>=value, AND, OR, NOT, parentheses, "quoted text"
Fields: event_id, user, src_ip, host, src_host, action, category, outcome,
channel, provider, process, cmdline, target, status, logon_type, logon_id,
severity, ts.
Enum values to use verbatim: outcome is one of success|failure; category is
one of authentication|process|persistence|execution|system|network|unknown.
Use event_id:4625 for failed logons, event_id:4624 for successful logons.
Return a single JSON object, no markdown:
  {"filter": string, "explanation": string}
If the request is not about event logs, return {"filter": "", "explanation": "..."}.
Never write SQL. Never invent values not implied by the request."""


def _is_loopback(url: str) -> bool:
    try:
        host = (urlparse(url).hostname or "").lower()
    except ValueError:
        return False
    return host in {"127.0.0.1", "localhost", "::1", "0:0:0:0:0:0:0:1"}


def status() -> dict:
    result = {
        "enabled": config.AI_MODE != "off",
        "url": config.OLLAMA_URL,
        "model": config.OLLAMA_MODEL,
        "loopback_only": _is_loopback(config.OLLAMA_URL),
        "available": False,
        "detail": "disabled",
    }
    if not result["enabled"]:
        return result
    if not result["loopback_only"]:
        result["detail"] = "refused: endpoint is not loopback"
        return result
    try:
        with httpx.Client(timeout=1.5) as client:
            response = client.get(f"{config.OLLAMA_URL}/api/tags")
            response.raise_for_status()
            names = {m.get("name", "") for m in response.json().get("models", [])}
        wanted = config.OLLAMA_MODEL
        installed = wanted in names or any(n.split(":")[0] == wanted.split(":")[0] for n in names)
        result["available"] = True
        result["model_installed"] = installed
        result["detail"] = "ready" if installed else "ollama reachable, model not pulled"
    except Exception as exc:  # noqa: BLE001 - status must never raise
        result["detail"] = f"unreachable: {type(exc).__name__}"
    return result


def _chat(messages: list[dict], timeout: float = 600.0,
          schema: dict | None = None) -> dict:
    payload = {
        "model": config.OLLAMA_MODEL,
        "messages": messages,
        "stream": False,
        # A JSON schema makes Ollama enforce the shape, so the model cannot
        # echo the evidence bundle back as its answer.
        "format": schema or "json",
        # Disable chain-of-thought for models that support toggling it; the
        # evidence bundle already carries the reasoning inputs and we want a
        # compact JSON answer. Non-thinking models ignore this flag.
        "think": False,
        "options": {"temperature": 0, "seed": 42, "num_ctx": 4096,
                    "num_predict": 180, "top_p": 0.9},
    }
    with httpx.Client(timeout=timeout) as client:
        response = client.post(f"{config.OLLAMA_URL}/api/chat", json=payload)
        response.raise_for_status()
        body = response.json()
    message = body.get("message")
    content = message.get("content") if isinstance(message, dict) else None
    if not isinstance(content, str):
        raise ValueError("model returned no text content")
    try:
        parsed = json.loads(content)
    except json.JSONDecodeError:
        start, end = content.find("{"), content.rfind("}")
        if start >= 0 and end > start:
            try:
                parsed = json.loads(content[start:end + 1])
            except json.JSONDecodeError as exc:
                raise ValueError("model returned truncated or invalid JSON") from exc
        else:
            raise ValueError("model did not return JSON")
    if not isinstance(parsed, dict):
        raise ValueError("model did not return a JSON object")
    return parsed


def _cache_get(conn: sqlite3.Connection, key: str) -> dict | None:
    row = conn.execute(
        "SELECT model, prompt_ver, response FROM ai_cache WHERE key = ?", (key,)
    ).fetchone()
    if not row:
        return None
    if row["model"] != config.OLLAMA_MODEL or row["prompt_ver"] != config.PROMPT_VERSION:
        return None
    return json.loads(row["response"])


def _cache_put(conn: sqlite3.Connection, key: str, response: dict) -> None:
    conn.execute(
        "INSERT OR REPLACE INTO ai_cache (key, model, prompt_ver, response, created_at) "
        "VALUES (?, ?, ?, ?, ?)",
        (
            key,
            config.OLLAMA_MODEL,
            config.PROMPT_VERSION,
            json.dumps(response, sort_keys=True, ensure_ascii=False),
            datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        ),
    )
    conn.commit()


def _as_list(value) -> list:
    """Models sometimes return a bare string where the schema says list."""
    if value is None:
        return []
    if isinstance(value, str):
        return [value] if value.strip() else []
    if isinstance(value, (list, tuple)):
        return list(value)
    return [value]


def _compact_event(row: dict) -> dict:
    keys = ["uid", "event_id", "ts_utc", "computer", "user_name", "src_ip", "src_host",
            "action", "action_label", "category", "outcome", "severity", "process_name",
            "command_line", "status_label", "logon_type_label", "target"]
    return {k: row.get(k) for k in keys if row.get(k) not in (None, "")}


def build_bundle(conn: sqlite3.Connection, question: str, event_id: int | None = None) -> dict:
    # Questions are natural language, not filter syntax. The separate
    # /api/ai/query endpoint translates natural language into the DSL; here
    # the question is only context for the model, never a SQL predicate.
    # Parsing prose as DSL made ordinary text like "logons: what failed?"
    # either fail outright or silently match zero events.
    events = analysis._rows(
        conn,
        f"SELECT {', '.join(analysis.LIST_COLUMNS)} FROM events "
        "ORDER BY severity DESC, ts_utc DESC, uid ASC LIMIT 8",
    )
    bundle: dict = {
        "focus_event_id": event_id,
        "question": question or None,
        "events": [_compact_event(row) for row in events],
    }
    if event_id is not None:
        summary = analysis.eventid_summary(conn, event_id)
        bundle["event_id_summary"] = {
            "event_id": summary["event_id"],
            "total": summary["total"],
            "first_seen": summary["first_seen"],
            "last_seen": summary["last_seen"],
            "users": summary["users"][:5],
            "ips": summary["ips"][:5],
            "actions": summary["actions"][:5],
            "statuses": summary["statuses"][:3],
        }
        bundle["related"] = analysis.eventid_related(conn, event_id)["co_events"][:5]
    else:
        stats = analysis.stats(conn)
        bundle["overview"] = stats["overview"]
        bundle["top_event_ids"] = stats["event_ids"][:5]
        bundle["top_users"] = stats["users"][:5]
        bundle["top_ips"] = stats["ips"][:5]
    findings = analysis.rules(conn)
    # Compact summaries only: feeding the full rule objects made the model
    # echo them back (and blow the token budget) instead of answering.
    bundle["rule_findings"] = [
        {
            "rule_id": f["rule_id"],
            "summary": f["explanation"],
            "evidence": f["evidence"][:3],
        }
        for f in findings["findings"][:3]
    ]
    return bundle


def _deterministic_fallback(bundle: dict) -> dict:
    """Keep the advisory panel useful when Ollama emits malformed output."""
    events = bundle.get("events") or []
    findings = []
    for rule in bundle.get("rule_findings") or []:
        evidence = [str(uid) for uid in rule.get("evidence", []) if uid]
        if evidence:
            findings.append({
                "claim": str(rule.get("summary") or rule.get("rule_id") or "Rule finding"),
                "evidence_uids": evidence[:3],
                "severity": "medium",
            })
        if len(findings) >= 2:
            break
    if findings:
        summary = "Deterministic rules identified evidence-backed findings; local model output was unavailable."
    elif bundle.get("event_id_summary"):
        s = bundle["event_id_summary"]
        summary = (
            f"Event ID {s.get('event_id')} contains {s.get('total', 0)} events "
            f"between {s.get('first_seen') or 'unknown'} and {s.get('last_seen') or 'unknown'}."
        )
    elif events:
        summary = f"The evidence bundle contains {len(events)} representative events."
    else:
        summary = "No representative events were available for analysis."
    return {
        "summary": summary,
        "key_findings": findings,
        "gaps": ["The local model returned malformed JSON; no uncited model claims were used."],
        "confidence": "low",
        "dropped_claims": 0,
        "advisory": True,
        "fallback": True,
    }


def analyze(conn: sqlite3.Connection, question: str, event_id: int | None = None) -> dict:
    state = status()
    if not state["enabled"]:
        return {"available": False, "reason": "local AI is disabled (EVTXLENS_AI=off)"}
    if not state["loopback_only"]:
        return {"available": False, "reason": "AI endpoint must be loopback-only"}
    if not state.get("available"):
        return {"available": False, "reason": state["detail"]}
    if not state.get("model_installed"):
        return {"available": False,
                "reason": f"model not pulled: run `ollama pull {config.OLLAMA_MODEL}`"}

    bundle = build_bundle(conn, question, event_id)
    key = hashlib.sha256(json.dumps(
        {"model": config.OLLAMA_MODEL, "pv": config.PROMPT_VERSION, "bundle": bundle},
        sort_keys=True, default=str,
    ).encode("utf-8")).hexdigest()
    cached = _cache_get(conn, key)
    if cached:
        return {"available": True, "cached": True, "model": config.OLLAMA_MODEL, **cached}

    messages = [
        {"role": "system", "content": SYSTEM_ANALYST},
        {"role": "user", "content": json.dumps(bundle, sort_keys=True, default=str)},
    ]
    try:
        raw = _chat(messages, schema=ANALYST_SCHEMA)
    except Exception as exc:  # noqa: BLE001
        # A malformed model response must not make the local application look
        # broken. Return deterministic, cited evidence instead.
        fallback = _deterministic_fallback(bundle)
        fallback["model_error"] = f"{type(exc).__name__}: {exc}"
        return {"available": True, "cached": False, "model": config.OLLAMA_MODEL,
                **fallback}

    allowed = {e["uid"] for e in bundle["events"]}
    for finding in bundle.get("rule_findings", []):
        allowed.update(str(u) for u in finding.get("evidence", []))
    findings = []
    for item in _as_list(raw.get("key_findings"))[:10]:
        if not isinstance(item, dict):
            continue
        claim = str(item.get("claim", "")).strip()
        uids = [u for u in _as_list(item.get("evidence_uids")) if u in allowed]
        if claim and uids:
            findings.append({
                "claim": claim,
                "evidence_uids": uids,
                "severity": item.get("severity") if item.get("severity") in ("low", "medium", "high") else "medium",
            })
    guarded = {
        "summary": str(raw.get("summary", "")).strip(),
        "key_findings": findings,
        "gaps": [str(g) for g in _as_list(raw.get("gaps"))][:10],
        "confidence": raw.get("confidence") if raw.get("confidence") in ("low", "medium", "high") else "low",
        "dropped_claims": len(_as_list(raw.get("key_findings"))) - len(findings),
        "advisory": True,
    }
    _cache_put(conn, key, guarded)
    return {"available": True, "cached": False, "model": config.OLLAMA_MODEL, **guarded}


def nl_to_query(conn: sqlite3.Connection, text: str) -> dict:
    state = status()
    if not state["enabled"] or not state.get("available"):
        return {"available": False, "reason": state["detail"]}
    if not state.get("model_installed"):
        return {"available": False,
                "reason": f"model not pulled: run `ollama pull {config.OLLAMA_MODEL}`"}
    if not state["loopback_only"]:
        return {"available": False, "reason": "AI endpoint must be loopback-only"}
    messages = [
        {"role": "system", "content": SYSTEM_QUERY},
        {"role": "user", "content": text},
    ]
    try:
        raw = _chat(messages, timeout=60.0)
    except Exception as exc:  # noqa: BLE001
        return {"available": False, "reason": f"model call failed: {type(exc).__name__}"}
    filter_text = str(raw.get("filter", "")).strip()
    try:
        compiled = query.compile_query(filter_text)
        total = conn.execute(
            f"SELECT COUNT(*) FROM events WHERE {compiled.where}", compiled.params
        ).fetchone()[0]
    except Exception as exc:  # noqa: BLE001
        return {"available": False, "reason": f"model produced an invalid filter: {exc}"}
    return {
        "available": True,
        "filter": filter_text,
        "explanation": str(raw.get("explanation", "")),
        "matches": total,
    }
