"""Shared Zeek observation, fixed-window and evidence semantics."""
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from decimal import Decimal, InvalidOperation
from hashlib import sha256
from ipaddress import ip_address
import json

from src.evaluation.normalize_http_alerts import read_json_lines

MICROS = 1_000_000
EPOCH = datetime(1970, 1, 1, tzinfo=timezone.utc)
PROTOCOLS = {"tcp", "udp"}
DIRECTION = "scoped_originator_to_responder"
SCHEMA_VERSION = "section4-v1"


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False)


def digest(value):
    return sha256(canonical(value).encode()).hexdigest()


def utc(micros):
    return (EPOCH + timedelta(microseconds=micros)).isoformat(timespec="microseconds").replace("+00:00", "Z")


def number(value):
    if type(value) in (float, int) and 0 <= value < 1e18:
        return value
    return None


def count(value):
    return value if type(value) is int and number(value) is not None else None


def epoch_micros(value):
    if number(value) is None:
        raise ValueError("Missing or invalid ts")
    try:
        timestamp = round(Decimal(str(value)) * MICROS)
        utc(timestamp)
    except (InvalidOperation, OverflowError) as exc:
        raise ValueError("Timestamp outside UTC range") from exc
    return timestamp


def proportion(numerator, denominator):
    return numerator / denominator if denominator else None


def measure(records, field, parse):
    """Return usable values and counts of missing and invalid observations."""
    values = []
    missing = invalid = 0
    for record in records:
        raw = record.data.get(field)
        value = parse(raw)
        if value is not None:
            values.append(value)
        elif raw is None:
            missing += 1
        else:
            invalid += 1
    return values, missing, invalid


@dataclass(frozen=True)
class Observation:
    line: int
    ts: int
    data: dict


@dataclass
class Group:
    source: str
    destination: str
    port: int
    protocol: str
    start: int
    end: int
    records: list[Observation] = field(default_factory=list)
    duplicate_lines: list[int] = field(default_factory=list)


@dataclass(frozen=True)
class Decision:
    status: str
    reason: str


def evaluate(predicate, hit, miss):
    return Decision("ALERT", hit) if predicate else Decision("NO_ALERT", miss)


def group_observations(path, window_seconds, networks, resolver_ports=None):
    groups = {}
    diagnostics = Counter()
    seen = defaultdict(set)
    span = window_seconds * MICROS
    for line, data in read_json_lines(path):
        diagnostics["input_rows"] += 1
        proto = data.get("proto")
        if not isinstance(proto, str) or not proto:
            diagnostics["invalid_identity_rows"] += 1
            continue
        if proto not in PROTOCOLS:
            diagnostics[f"unsupported_protocol:{proto}"] += 1
            continue
        try:
            src = ip_address(data["id.orig_h"])
            dst = ip_address(data["id.resp_h"])
            port = data["id.resp_p"]
            if not isinstance(data["id.orig_h"], str) or not isinstance(data["id.resp_h"], str):
                raise ValueError("Invalid endpoint")
            if type(port) is not int or not 0 <= port <= 65535:
                raise ValueError("Invalid responder port")
            if resolver_ports is not None and port not in resolver_ports:
                diagnostics["outside_resolver_ports"] += 1
                continue
            if networks and not any(src in net for net in networks):
                diagnostics["outside_originator_scope"] += 1
                continue
            ts = epoch_micros(data.get("ts"))
            start = ts // span * span
            utc(start + span)
            row_key = canonical(data)
        except (KeyError, ValueError, TypeError, OverflowError):
            diagnostics["invalid_identity_rows"] += 1
            continue

        key = (str(src), str(dst), port, proto, start)
        if key not in groups:
            groups[key] = Group(*key, start + span)
        group = groups[key]
        if row_key in seen[key]:
            group.duplicate_lines.append(line)
            diagnostics["duplicate_rows"] += 1
            continue
        seen[key].add(row_key)
        group.records.append(Observation(line, ts, data))
        diagnostics["retained_rows"] += 1
    return [groups[key] for key in sorted(groups)], dict(sorted(diagnostics.items()))


def validate_parameters(params, *, integers, numbers=(), fractions=(), ports=None):
    expected = set(integers) | set(numbers) | set(fractions)
    if ports:
        expected.add(ports)
    if not isinstance(params, dict) or set(params) != expected:
        raise ValueError(f"Expected configuration fields {sorted(expected)}")
    for key in integers:
        if count(params[key]) is None or params[key] < 1:
            raise ValueError(f"{key} must be a positive integer")
    if params["window_seconds"] > 86_400:
        raise ValueError("window_seconds must be at most one day")
    for key in numbers:
        if number(params[key]) is None or params[key] <= 0:
            raise ValueError(f"{key} must be positive")
    for key in fractions:
        if number(params[key]) is None or params[key] > 1:
            raise ValueError(f"{key} must be in [0, 1]")
    if ports:
        values = params[ports]
        if (not isinstance(values, list) or not values
                or any(type(port) is not int or not 1 <= port <= 65535 for port in values)
                or len(values) != len(set(values))):
            raise ValueError(f"{ports} must be a list of distinct, valid ports")
