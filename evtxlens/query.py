"""A small, safe filter DSL. Never eval(), never model-generated SQL.

    event_id:4625 AND user:alice AND src_ip:10.0.0.5 AND ts>=2026-12-01
    "failed password" OR action:logon_denied
"""

from __future__ import annotations

import re
from dataclasses import dataclass

TOKEN_RE = re.compile(
    r"""\s*(?:
        (?P<lparen>\() |
        (?P<rparen>\)) |
        (?P<op>>=|<=|!=|:|=|>|<) |
        (?P<str>"(?:[^"\\]|\\.)*") |
        (?P<word>[^\s()=:<>!"]+)
    )""",
    re.VERBOSE,
)

SQL_FIELDS: dict[str, tuple[str, str]] = {
    "event_id": ("event_id", "int"),
    "eventid": ("event_id", "int"),
    "user": ("user_name", "text"),
    "username": ("user_name", "text"),
    "user_name": ("user_name", "text"),
    "account": ("user_name", "text"),
    "domain": ("user_domain", "text"),
    "ip": ("src_ip", "text"),
    "src_ip": ("src_ip", "text"),
    "source_ip": ("src_ip", "text"),
    "host": ("computer", "text"),
    "computer": ("computer", "text"),
    "src_host": ("src_host", "text"),
    "action": ("action", "text"),
    "category": ("category", "text"),
    "outcome": ("outcome", "text"),
    "channel": ("channel", "text"),
    "provider": ("provider", "text"),
    "process": ("process_name", "text"),
    "cmdline": ("command_line", "text"),
    "command_line": ("command_line", "text"),
    "target": ("target", "text"),
    "status": ("status", "text"),
    "logon_type": ("logon_type", "int"),
    "logon_id": ("logon_id", "text"),
    "severity": ("severity", "int"),
    "level": ("level", "int"),
    "uid": ("uid", "text"),
}
TS_FIELDS = {"ts", "time", "timestamp", "date"}
INT_LITERAL = re.compile(r"^-?\d+$")

# The model (or a human) may use a synonym for a canonical enum value.
# Normalize deterministically so `outcome=Failed` still matches `failure`.
ENUM_ALIASES: dict[str, dict[str, str]] = {
    "outcome": {
        "failed": "failure", "fail": "failure", "denied": "failure",
        "success": "success", "successful": "success", "succeeded": "success",
        "granted": "success",
    },
    "category": {
        "auth": "authentication", "logon": "authentication",
        "authentication": "authentication",
    },
}


@dataclass
class Compiled:
    where: str
    params: list

    def and_with(self, extra: str, extra_params: list | None = None) -> "Compiled":
        return Compiled(f"({self.where}) AND ({extra})", self.params + list(extra_params or []))


def _tokens(text: str) -> list[tuple[str, str]]:
    tokens: list[tuple[str, str]] = []
    pos = 0
    while pos < len(text):
        match = TOKEN_RE.match(text, pos)
        if not match:
            if text[pos:].strip() == "":
                break
            raise ValueError(f"cannot parse near: {text[pos:pos + 20]!r}")
        pos = match.end()
        kind = match.lastgroup
        assert kind is not None
        value = match.group(kind)
        if kind == "str":
            value = re.sub(r"\\(.)", r"\1", value[1:-1])
        tokens.append((kind, value))
    return tokens


class _Parser:
    def __init__(self, tokens: list[tuple[str, str]]):
        self.tokens = tokens
        self.pos = 0

    def peek(self) -> tuple[str, str] | None:
        return self.tokens[self.pos] if self.pos < len(self.tokens) else None

    def next(self) -> tuple[str, str]:
        token = self.peek()
        if token is None:
            raise ValueError("unexpected end of query")
        self.pos += 1
        return token

    def parse(self):
        node = self.parse_or()
        if self.pos != len(self.tokens):
            raise ValueError(f"unexpected token: {self.tokens[self.pos][1]!r}")
        return node

    def parse_or(self):
        nodes = [self.parse_and()]
        while True:
            token = self.peek()
            if token and token[0] == "word" and token[1].upper() == "OR":
                self.pos += 1
                nodes.append(self.parse_and())
            else:
                break
        return nodes[0] if len(nodes) == 1 else ("or", nodes)

    def parse_and(self):
        nodes = [self.parse_not()]
        while True:
            token = self.peek()
            if token is None or token[0] == "rparen":
                break
            if token[0] == "word" and token[1].upper() == "OR":
                break
            if token[0] == "word" and token[1].upper() == "AND":
                self.pos += 1
                continue
            nodes.append(self.parse_not())
        return nodes[0] if len(nodes) == 1 else ("and", nodes)

    def parse_not(self):
        token = self.peek()
        if token and token[0] == "word" and token[1].upper() == "NOT":
            self.pos += 1
            return ("not", self.parse_not())
        if token and token[0] == "lparen":
            self.pos += 1
            node = self.parse_or()
            close = self.peek()
            if not close or close[0] != "rparen":
                raise ValueError("missing closing parenthesis")
            self.pos += 1
            return node
        return self.parse_term()

    def parse_term(self):
        token = self.next()
        if token[0] not in ("word", "str"):
            raise ValueError(f"expected a value, got {token[1]!r}")
        following = self.peek()
        if token[0] == "word" and following and following[0] == "op":
            op = self.next()[1]
            value_token = self.peek()
            if value_token is None or value_token[0] not in ("word", "str"):
                raise ValueError(f"missing value after {token[1]}{op}")
            self.pos += 1
            return ("term", token[1].lower(), op, value_token[1])
        return ("term", None, ":", token[1])


def parse(text: str):
    text = (text or "").strip()
    if not text:
        return None
    return _Parser(_tokens(text)).parse()


def _canonical_ts(value: str, upper: bool) -> str:
    value = value.strip().replace(" ", "T", 1) if re.match(r"^\d{4}-\d{2}-\d{2} ", value) else value
    if re.match(r"^\d{4}-\d{2}-\d{2}$", value):
        return f"{value}T23:59:59.999999Z" if upper else f"{value}T00:00:00.000000Z"
    if re.match(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}$", value):
        return f"{value}:00.000000Z"
    if re.match(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}$", value):
        return f"{value}.000000Z"
    if re.match(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d+$", value):
        value = value.rstrip("Z")
        head, frac = value.split(".")
        return f"{head}.{frac[:6].ljust(6, '0')}Z"
    if value.endswith("Z"):
        return value
    return value


def _fts_clause(value: str) -> tuple[str, list]:
    value = (value or "").strip()
    if len(value) < 3:
        return (
            "uid IN (SELECT uid FROM events WHERE raw_xml LIKE ? ESCAPE '\\' COLLATE NOCASE)",
            [f"%{value}%"],
        )
    phrase = '"' + value.replace('"', '""') + '"'
    return "uid IN (SELECT uid FROM events_fts WHERE events_fts MATCH ?)", [phrase]


def _compile_node(node, params: list) -> str:
    kind = node[0]
    if kind == "or":
        return "(" + " OR ".join(_compile_node(child, params) for child in node[1]) + ")"
    if kind == "and":
        return "(" + " AND ".join(_compile_node(child, params) for child in node[1]) + ")"
    if kind == "not":
        return "NOT (" + _compile_node(node[1], params) + ")"

    _, field, op, value = node
    if field is None:
        sql, values = _fts_clause(value)
        params.extend(values)
        return sql

    if field in TS_FIELDS:
        if op not in (":", "=", ">", "<", ">=", "<="):
            raise ValueError(f"unsupported time operator: {op}")
        sql_op = "=" if op == ":" else op
        canonical = _canonical_ts(value, upper=op in ("<", "<="))
        params.append(canonical)
        return f"ts_utc {sql_op} ?"

    if field not in SQL_FIELDS:
        # Unknown field: treat the whole thing as a literal phrase.
        sql, values = _fts_clause(f"{field}:{value}")
        params.extend(values)
        return sql

    column, data_type = SQL_FIELDS[field]
    sql_op = "=" if op == ":" else op

    if sql_op == "=" and column in ENUM_ALIASES:
        value = ENUM_ALIASES[column].get(value.strip().lower(), value)

    if data_type == "int":
        if not INT_LITERAL.match(value):
            raise ValueError(f"{field} expects a number, got {value!r}")
        params.append(int(value))
        return f"{column} {sql_op} ?"

    if column == "provider" and sql_op == "=" and "*" not in value:
        params.append(f"%{value}%")
        return f"{column} LIKE ? COLLATE NOCASE"

    if "*" in value or "?" in value:
        pattern = value.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
        pattern = pattern.replace("*", "%").replace("?", "_")
        params.append(pattern)
        if sql_op == "!=":
            return f"(COALESCE({column}, '') NOT LIKE ? ESCAPE '\\' COLLATE NOCASE)"
        return f"COALESCE({column}, '') LIKE ? ESCAPE '\\' COLLATE NOCASE"

    params.append(value)
    if sql_op == "!=":
        return f"(COALESCE({column}, '') != ? COLLATE NOCASE)"
    if sql_op == "=":
        return f"({column} = ? COLLATE NOCASE)"
    return f"({column} {sql_op} ? COLLATE NOCASE)"


def compile_query(text: str) -> Compiled:
    node = parse(text)
    if node is None:
        return Compiled("1=1", [])
    params: list = []
    return Compiled(_compile_node(node, params), params)


def quote_fts(word: str) -> str:
    return '"' + word.replace('"', '""') + '"'
