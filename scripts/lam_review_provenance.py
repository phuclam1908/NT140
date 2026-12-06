"""Portable source-lock checks and evidence references for Lam's review."""
import hashlib
import math
import re
from datetime import datetime
from pathlib import Path


def locked_bytes(path, expected, kind):
    """Accept only the pinned content, including a reversible EOL conversion."""
    raw = path.read_bytes()
    lf = raw.replace(b"\r\n", b"\n")
    for data in dict.fromkeys((raw, lf, lf.replace(b"\n", b"\r\n"))):
        digest = (hashlib.sha1(b"blob " + str(len(data)).encode() + b"\0" + data).hexdigest()
                  if kind == "git_blob_sha" else hashlib.sha256(data).hexdigest())
        if digest == expected:
            return data
    raise ValueError("Source content differs from pinned input: " + str(path))


def input_name(path, root, report, handoff, source_root, pinned_paths):
    path = path.resolve()
    if source_root:
        try:
            relative = path.relative_to(source_root.resolve()).as_posix()
        except ValueError:
            relative = None
        if relative in pinned_paths:
            return "source-root/" + relative
    try:
        return path.relative_to(root.resolve()).as_posix()
    except ValueError:
        for prefix, base in (("report-root", report), ("handoff-root", handoff)):
            try:
                return prefix + "/" + path.relative_to(base.resolve()).as_posix()
            except ValueError:
                pass
    raise ValueError("Input has no portable root: " + str(path))


def frame_errors(case, transaction, reference):
    if reference is None:
        return ["Missing packet reference"] if case["request_frame"] else []
    errors = []
    for field in ("request_frame", "response_frame", "tcp_stream"):
        if str(case[field]) != str(reference[field]):
            errors.append(field + ": expected " + reference[field] + ", got " + case[field])
    columns = {"src_ip": "src_ip", "src_port": "src_port", "dst_ip": "dst_ip", "dst_port": "dst_port",
               "http_method": "method", "http_host": "host", "uri_path": "uri_path"}
    for field, target in columns.items():
        if transaction[field] != reference[target]:
            errors.append("Packet association differs: " + field)
    stamp = lambda value: datetime.fromisoformat(value.replace("Z", "+00:00")).timestamp()
    if not math.isclose(stamp(transaction["http_ts_utc"]), stamp(reference["http_ts_utc"]), rel_tol=0, abs_tol=1e-6):
        errors.append("Packet request timestamp differs")
    # UID/FUID are local to a Zeek run; the independently supplied packet table
    # was produced by another run and is joined by tuple/time/HTTP fields.
    return errors


def catalog_collisions(registry, aliases, catalogs):
    occupied = {}
    for path in catalogs:
        match = re.search(r"S\d{2}", path.name) or re.search(r"S\d{2}", path.parent.name)
        if not match:
            raise ValueError("Catalog scenario missing: " + str(path))
        scenario = match.group()
        content = path.read_text(encoding="utf-8-sig")
        identifiers = set(re.findall(r"^\|\s*(EVD-\d{3})\s*\|", content, re.M))
        identifiers.update(re.findall(r"^##\s+(EVD-\d{3})\b", content, re.M))
        for identifier in identifiers:
            occupied.setdefault(identifier, set()).add(scenario)
    shared = {r["canonical_id"] for r in aliases if r["source_namespace"] == "thuong:s01" and r["legacy_id"] == r["canonical_id"]}
    conflicts = []
    for row in registry:
        identifier = row["canonical_id"]
        scenarios = occupied.get(identifier, set())
        if scenarios and (identifier not in shared or scenarios != {row["scenario_id"]}):
            conflicts.append(dict(evidence_id=identifier, local_scenario=row["scenario_id"], catalog_scenarios=sorted(scenarios)))
    duplicates = sorted(identifier for identifier, scenarios in occupied.items() if len(scenarios) != 1)
    return dict(conflicts=conflicts, duplicate_catalog_ids=duplicates,
                allocated_ids=sorted(r["canonical_id"] for r in registry if int(r["canonical_id"][4:]) >= 26),
                upstream_ids=sorted(occupied))
