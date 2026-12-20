#!/usr/bin/env python3
"""Evaluate independently adjudicated units; never turn rule matches into truth."""
from __future__ import annotations

import argparse
import csv
import hashlib
import json
import math
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
LABELS = {"POSITIVE", "NEGATIVE", "UNKNOWN", "NOT_APPLICABLE"}
UNITS = {"http_transaction", "flow", "endpoint", "time_window", "UNSPECIFIED"}
ASSOCIATIONS = {"direct", "overlap", "ambiguous", "unknown"}
LEDGER_FIELDS = [
    "cohort_id", "scenario", "dataset_id", "dataset_sha256", "source_path", "source_sha256",
    "source_record", "source_event_id", "rule_id", "rule_lock_id", "detection_unit", "event_id",
    "timestamp_utc", "end_timestamp_utc", "direction", "alert_status", "ground_truth_label",
    "ground_truth_unit", "truth_source_path", "truth_source_sha256", "verdict", "evidence_id",
    "frame_ref", "flow_ref", "association_status", "flow_association_status", "original_flow_label",
    "packet_validation", "feature_values", "rationale", "reviewer", "split", "independent_verification",
    "truth_source_record",
]
METRIC_FIELDS = ["cohort_id", "scenario", "rule_id", "rule_lock_id", "detection_unit", "split",
                 "status", "generalization", "queued_units", "unknown_units", "duplicate_alert_rows",
                 "tp", "fp", "tn", "fn", "precision", "recall", "f1", "fpr",
                 "precision_reason", "recall_reason", "f1_reason", "fpr_reason",
                 "decision_coverage", "abstention_rate", "abstained_units", "positive_decision_coverage",
                 "negative_decision_coverage", "positive_abstentions", "negative_abstentions",
                 "selective_recall", "selective_fpr", "selective_f1"]
READY_FIELDS = ["cohort_id", "scenario", "rule_id", "detection_unit", "applicability", "status",
                "reported_observed_units", "queued_units", "confirmed_labels", "unknown_units",
                "direct", "overlap", "ambiguous", "unknown_association", "alert_universe_complete",
                "positive_universe_complete", "negative_universe_complete", "missing_inputs"]
MATRIX_FIELDS = ["cohort_id", "scenario", "rule_id", "split", "tp", "fp", "tn", "fn", "scope"]


def digest(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def canonical_hash(value: object) -> str:
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()).hexdigest()


def read_csv(path: Path) -> list[dict[str, str]]:
    with path.open(encoding="utf-8-sig", newline="") as handle:
        reader = csv.DictReader(handle)
        rows = list(reader)
    if any(None in row or any(v is None for v in row.values()) for row in rows):
        raise ValueError(f"Malformed CSV: {path.name}")
    return rows


def write_csv(path: Path, fields: list[str], rows: list[dict]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fields, extrasaction="ignore", lineterminator="\n")
        writer.writeheader()
        writer.writerows(rows)


def write_json(path: Path, value: object) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value, indent=2, sort_keys=True, ensure_ascii=False, allow_nan=False) + "\n", encoding="utf-8")


def verified_path(repo: Path, name: str, expected: str) -> Path:
    path = (repo / name).resolve()
    if not name or not path.is_relative_to(repo.resolve()) or not path.is_file():
        raise ValueError(f"Evidence source missing or outside repo-root: {name}")
    if len(expected) != 64 or digest(path) != expected:
        raise ValueError(f"Evidence source hash mismatch: {name}")
    return path


def rule_lock(rule: dict) -> str:
    return canonical_hash({k: v for k, v in rule.items() if k != "lock_id"})


def validate_rules(rules: list[dict], repo: Path) -> dict[str, dict]:
    by_id = {}
    for rule in rules:
        rid = rule["rule_id"]
        if rid in by_id or rule.get("detection_unit") not in UNITS or rule.get("lock_id") != rule_lock(rule):
            raise ValueError(f"Invalid or duplicate rule contract: {rid}")
        if rid == "T1071.001_R2_V2" and (rule.get("source_adapter") != "normalized_csv"
                or rule.get("output_version") != "r2-v2" or "alert_field" in rule):
            raise ValueError("R2-v2 requires a versioned normalized output; baseline HTTP flags are forbidden")
        if rule.get("status") == "AVAILABLE":
            if rule["detection_unit"] == "UNSPECIFIED" or not rule.get("sources") or not rule.get("target"):
                raise ValueError(f"Incomplete module contract: {rid}")
            for name, expected in rule["sources"].items():
                verified_path(repo, name, expected)
            if rule["detection_unit"] in {"endpoint", "time_window"} and not rule.get("aggregation_scope"):
                raise ValueError(f"Aggregation scope required: {rid}")
            if rule["detection_unit"] in {"endpoint", "time_window"}:
                seconds = rule.get("window_seconds")
                if type(seconds) not in (int, float) or not math.isfinite(seconds) or seconds <= 0:
                    raise ValueError(f"Positive frozen window_seconds required: {rid}")
        by_id[rid] = rule
    return by_id


def timestamp(value: str) -> datetime:
    try:
        stamp = datetime.fromisoformat(value.replace("Z", "+00:00"))
        if stamp.tzinfo is None or stamp.utcoffset().total_seconds() != 0:
            raise ValueError("Timestamp must explicitly use UTC")
        return stamp
    except (ValueError, AttributeError) as exc:
        raise ValueError(f"Invalid UTC timestamp: {value}") from exc


def verdict(label: str, alert: str) -> str:
    if label == "NOT_APPLICABLE":
        return "NOT_APPLICABLE"
    if label == "UNKNOWN" or alert == "UNKNOWN":
        return "UNKNOWN"
    return {("POSITIVE", "ALERT"): "TP", ("NEGATIVE", "ALERT"): "FP",
            ("NEGATIVE", "NO_ALERT"): "TN", ("POSITIVE", "NO_ALERT"): "FN"}[label, alert]


def validate_row(row: dict, cohort: dict, rule: dict, repo: Path, source_cache: dict) -> None:
    if set(LEDGER_FIELDS) - row.keys():
        raise ValueError("Ledger is missing required columns")
    for key in ("scenario", "dataset_id", "dataset_sha256", "split"):
        if row[key] != cohort[key]:
            raise ValueError(f"Cohort identity mismatch: {key}")
    if row["rule_id"] != rule["rule_id"] or row["rule_lock_id"] != rule["lock_id"]:
        raise ValueError("Rule/config version mismatch")
    if row["detection_unit"] != rule["detection_unit"] or row["detection_unit"] == "UNSPECIFIED":
        raise ValueError("Flow/transaction/aggregation unit mismatch")
    if row["ground_truth_label"] not in LABELS or row["alert_status"] not in {"ALERT", "NO_ALERT", "UNKNOWN"}:
        raise ValueError("Invalid label or alert status; CTU labels are not binary rule truth")
    if row["association_status"] not in ASSOCIATIONS or row["split"] not in {"development", "validation", "hold-out"}:
        raise ValueError("Invalid association or split")
    start = timestamp(row["timestamp_utc"])
    end = timestamp(row["end_timestamp_utc"]) if row["end_timestamp_utc"] else start
    if end < start or (row["detection_unit"] == "time_window" and end == start):
        raise ValueError("Invalid evaluation interval")
    if row["detection_unit"] == "flow" and (not row["end_timestamp_utc"] or not row["flow_ref"]):
        raise ValueError("Flow unit requires a bounded interval and flow reference")
    if row["detection_unit"] in {"endpoint", "time_window"}:
        if not row["end_timestamp_utc"] or not math.isclose((end - start).total_seconds(), rule["window_seconds"], rel_tol=0, abs_tol=1e-6):
            raise ValueError("Interval differs from frozen aggregation window")
    if row["direction"] != rule["direction"] or not row["event_id"] or not row["source_record"]:
        raise ValueError("Direction, event identity or source record missing")
    features = json.loads(row["feature_values"], parse_constant=lambda s: (_ for _ in ()).throw(ValueError(s)))
    if not isinstance(features, dict):
        raise ValueError("Feature values must be an object")
    types = {"string": str, "integer": int, "number": (int, float), "boolean": bool}
    for name, kind in rule.get("feature_schema", {}).items():
        value = features.get(name)
        if kind not in types or not isinstance(value, types[kind]) or (isinstance(value, bool) and kind != "boolean"):
            raise ValueError(f"Feature schema mismatch: {name}")
        if isinstance(value, float) and not math.isfinite(value):
            raise ValueError(f"Non-finite feature: {name}")
    for name, sha in ((row["source_path"], row["source_sha256"]),):
        if (name, sha) not in source_cache:
            source_cache[(name, sha)] = read_csv(verified_path(repo, name, sha))
    try:
        record = int(row["source_record"].removeprefix("csv_record:")) - 2
        if record < 0:
            raise IndexError
        original = source_cache[(row["source_path"], row["source_sha256"])][record]
    except (ValueError, IndexError) as exc:
        raise ValueError("Invalid source CSV record reference") from exc
    if rule.get("source_adapter") == "http_matrix":
        flag = original[rule["alert_field"]]
        if flag not in {"0", "1"}:
            raise ValueError("Invalid binary detector flag")
        expected_features = {"src_ip": original["src_ip"], "dst_ip": original["dst_ip"],
            "src_port": int(original["src_port"]), "dst_port": int(original["dst_port"]),
            "method": original["http_method"], "http_host": original["http_host"], "uri_path": original["uri_path"],
            "http_status": original["http_status"], "response_body_len": original["response_body_len"]}
        if not cohort.get("origin_hosts") or original["src_ip"] not in cohort["origin_hosts"]:
            raise ValueError("HTTP origin is outside the registered evaluated-host cohort")
        if (row["source_event_id"] != original["transaction_id"]
                or row["event_id"] != f"{row['scenario']}:HTTP-L{int(original['http_log_line']):06d}"
                or timestamp(row["timestamp_utc"]) != timestamp(original["http_ts_utc"])
                or row["alert_status"] != ("ALERT" if flag == "1" else "NO_ALERT")
                or any(features.get(k) != v for k, v in expected_features.items())):
            raise ValueError("Ledger timestamp, features or alert disagree with detector source")
    elif rule.get("source_adapter") == "normalized_csv":
        for key in ("event_id", "timestamp_utc", "end_timestamp_utc", "direction", "detection_unit", "alert_status", "rule_lock_id"):
            if original.get(key) != row[key]:
                raise ValueError(f"Behavioral output binding mismatch: {key}")
        if canonical_hash(json.loads(original["feature_values"])) != canonical_hash(features):
            raise ValueError("Behavioral feature values differ from source")
    else:
        raise ValueError("Unsupported module output adapter")
    label = row["ground_truth_label"]
    if label in {"POSITIVE", "NEGATIVE"}:
        if (row["ground_truth_unit"] != row["detection_unit"] or row["association_status"] != "direct"
                or row["independent_verification"] != "CONFIRMED" or not row["reviewer"].strip()
                or not row["rationale"].strip() or not (row["evidence_id"] or row["frame_ref"] or row["flow_ref"])):
            raise ValueError("Known verdict needs independent truth at the same unit and a direct evidence association")
        truth_key = (row["truth_source_path"], row["truth_source_sha256"])
        if truth_key not in source_cache:
            source_cache[truth_key] = read_csv(verified_path(repo, *truth_key))
        try:
            record = int(row["truth_source_record"].removeprefix("csv_record:")) - 2
            if record < 0:
                raise IndexError
            truth = source_cache[truth_key][record]
        except (ValueError, IndexError) as exc:
            raise ValueError("Missing independent ground-truth record") from exc
        for key in ("event_id", "dataset_sha256", "rule_id", "rule_lock_id", "ground_truth_label",
                    "ground_truth_unit", "reviewer", "independent_verification"):
            if truth.get(key) != row[key]:
                raise ValueError(f"Ground-truth source disagrees with ledger: {key}")
        if row["reviewer"].strip().casefold() == rule.get("rule_author", "").strip().casefold():
            raise ValueError("Independent adjudication must identify a reviewer other than the rule author")
    if row["verdict"] != verdict(label, row["alert_status"]):
        raise ValueError("Verdict disagrees with independent label and alert status")


def population(cohort: dict, rule: dict, repo: Path, cache: dict, dataset: dict) -> tuple[dict, str]:
    """Bind an independently certified population to every in-scope source record.

    The population CSV uses LEDGER_FIELDS, but is a separate exhaustive input,
    not a list inferred from the possibly selective adjudication queue.
    """
    reference = cohort.get("population_manifest", {})
    if not reference:
        return {}, "INDEPENDENT_POPULATION_MANIFEST_MISSING"
    manifest = json.loads(verified_path(repo, reference.get("source_path", ""),
                                      reference.get("source_sha256", "")).read_text(encoding="utf-8"))
    for key in ("scenario", "dataset_id", "dataset_sha256", "split", "rule_id"):
        if manifest.get(key) != cohort[key]:
            raise ValueError(f"Independent population scope mismatch: {key}")
    for key, value in (("rule_lock_id", rule["lock_id"]), ("detection_unit", rule["detection_unit"]),
                       ("direction", rule["direction"])):
        if manifest.get(key) != value:
            raise ValueError(f"Independent population scope mismatch: {key}")
    if (manifest.get("schema_version") != "lam-evaluation-population-v1"
            or manifest.get("complete") is not True or manifest.get("independent") is not True
            or manifest.get("independent_verification") != "CONFIRMED"
            or not str(manifest.get("reviewer", "")).strip() or not manifest.get("rationale")
            or manifest["reviewer"].strip().casefold() == rule.get("rule_author", "").strip().casefold()):
        raise ValueError("Independent population certification is incomplete")
    start, end = timestamp(manifest["start_timestamp_utc"]), timestamp(manifest["end_timestamp_utc"])
    if start >= end:
        raise ValueError("Invalid independent population time scope")
    sources = manifest.get("sources", {})
    if not sources or (dataset and sources != dataset.get("sources")):
        raise ValueError("Independent population must enumerate the registered extraction sources")
    expected_records = set()
    for path, sha in sources.items():
        if (path, sha) not in cache:
            cache[path, sha] = read_csv(verified_path(repo, path, sha))
        for number, original in enumerate(cache[path, sha], 2):
            if rule["source_adapter"] == "http_matrix":
                selected = original.get("src_ip") in cohort.get("origin_hosts", [])
                stamp = original.get("http_ts_utc")
            else:
                selected = (original.get("rule_lock_id") == rule["lock_id"]
                            and original.get("scenario", cohort["scenario"]) == cohort["scenario"])
                stamp = original.get("timestamp_utc")
            if selected and start <= timestamp(stamp) < end:
                expected_records.add((path, sha, f"csv_record:{number}"))
    records = read_csv(verified_path(repo, manifest.get("events_source_path", ""),
                                    manifest.get("events_source_sha256", "")))
    size = manifest.get("population_size")
    if type(size) is not int or size < 0 or size != len(records) or size != cohort.get("reported_observed_units"):
        raise ValueError("Independent population size differs from registered observation population")
    events, references = {}, set()
    for row in records:
        validate_row(row, cohort, rule, repo, cache)
        if row["cohort_id"] != cohort["cohort_id"] or not start <= timestamp(row["timestamp_utc"]) < end:
            raise ValueError("Independent population event outside certified scope")
        identity = (row["source_path"], row["source_sha256"], row["source_record"])
        if row["event_id"] in events or identity in references:
            raise ValueError("Duplicate independent population event or source record")
        events[row["event_id"]] = row
        references.add(identity)
    if references != expected_records:
        raise ValueError("Independent population omits or adds in-scope extraction source records")
    return events, ""


def coverage(cohort: dict, name: str, rows: dict[str, dict], repo: Path,
             population_rows: dict, population_reason: str) -> tuple[bool, set[str], str]:
    item = cohort.get(name + "_universe", {})
    if item.get("complete") is not True:
        return False, set(), f"{name.upper()}_UNIVERSE_NOT_VERIFIED"
    ids = item.get("event_ids", [])
    if not isinstance(ids, list) or any(not isinstance(i, str) for i in ids) or len(ids) != len(set(ids)):
        raise ValueError(f"Invalid {name} universe event IDs")
    if (not item.get("reviewer") or not item.get("rationale") or item.get("independent") is not True):
        return False, set(ids), f"{name.upper()}_COVERAGE_REVIEW_PENDING"
    verified_path(repo, item.get("source_path", ""), item.get("source_sha256", ""))
    missing = set(ids) - rows.keys()
    if missing:
        return False, set(ids), f"{name.upper()}_UNIVERSE_MISSING_LEDGER_UNITS"
    required_label = {"positive": "POSITIVE", "negative": "NEGATIVE"}.get(name)
    for event in ids:
        row = rows[event]
        if (row["ground_truth_label"] not in {"POSITIVE", "NEGATIVE"}
                or (required_label and row["ground_truth_label"] != required_label)
                or (name == "alert" and row["alert_status"] != "ALERT")):
            return False, set(ids), f"{name.upper()}_UNIVERSE_HAS_UNKNOWN_OR_INCOMPATIBLE_LABELS"
    observed = {r["event_id"] for r in rows.values()
                if r["alert_status"] == "ALERT"} if name == "alert" else {
                    r["event_id"] for r in rows.values() if r["ground_truth_label"] == required_label}
    if observed - set(ids):
        raise ValueError(f"Certified {name} universe excludes known units")
    if population_reason:
        return False, set(ids), population_reason
    if name != "alert" and any(r["ground_truth_label"] not in {"POSITIVE", "NEGATIVE"}
                               for r in population_rows.values()):
        return False, set(ids), "INDEPENDENT_POPULATION_HAS_UNKNOWN_LABELS"
    expected = {event for event, row in population_rows.items()
                if (row["alert_status"] == "ALERT" if name == "alert"
                    else row["ground_truth_label"] == required_label)}
    if set(ids) != expected:
        raise ValueError(f"Certified {name} universe differs from independent population")
    for event, row in rows.items():
        original = population_rows.get(event)
        if original is None or any(original[k] != row[k] for k in LEDGER_FIELDS
                                   if k not in {"rationale", "evidence_id", "frame_ref", "flow_ref"}):
            raise ValueError("Ledger disagrees with independent population record")
    return True, set(ids), ""


def ratio(numerator: int, denominator: int) -> float | str:
    return round(numerator / denominator, 12) if denominator else "N/A"


def score(config: dict, cohorts: list[dict], ledger: list[dict], repo: Path) -> dict:
    rules = validate_rules(config["rules"], repo)
    by_cohort = {c["cohort_id"]: c for c in cohorts}
    if len(by_cohort) != len(cohorts):
        raise ValueError("Duplicate cohort IDs")
    for cohort in cohorts:
        if cohort["rule_id"] not in rules or cohort["split"] not in {"development", "validation", "hold-out"}:
            raise ValueError("Invalid cohort rule or split")
        if cohort["applicability"] not in {"APPLICABLE", "NOT_APPLICABLE", "PENDING"}:
            raise ValueError("Invalid applicability")
        registry = config.get("datasets", {})
        if registry:
            dataset = registry.get(cohort["dataset_id"], {})
            if dataset.get("sha256") != cohort["dataset_sha256"] or dataset.get("scenario") != cohort["scenario"]:
                raise ValueError("Cohort dataset identity differs from registered provenance")
    grouped = defaultdict(dict)
    duplicates = Counter()
    used_splits = defaultdict(set)
    source_cache = {}
    for row in ledger:
        if row["cohort_id"] not in by_cohort:
            raise ValueError("Ledger refers to unknown cohort")
        cohort = by_cohort[row["cohort_id"]]
        if cohort["rule_id"] not in rules:
            raise ValueError("Unknown rule contract")
        rule = rules[cohort["rule_id"]]
        dataset = config.get("datasets", {}).get(row["dataset_id"], {})
        if dataset and dataset.get("sources", {}).get(row["source_path"]) != row["source_sha256"]:
            raise ValueError("Extraction source is not registered for this dataset")
        validate_row(row, cohort, rule, repo, source_cache)
        key = (row["cohort_id"], row["event_id"])
        previous = grouped[key[0]].get(key[1])
        if previous:
            if previous != row:
                raise ValueError("Conflicting duplicate alert/adjudication unit")
            duplicates[key[0]] += 1
        grouped[key[0]][key[1]] = row
        used_splits[(row["rule_id"], row["dataset_sha256"], row["event_id"])].add(row["split"])
    metrics, readiness, matrices, cases = [], [], [], []
    for cid in sorted(by_cohort):
        cohort = by_cohort[cid]
        rule = rules[cohort["rule_id"]]
        rows = grouped[cid]
        label_counts = Counter(r["ground_truth_label"] for r in rows.values())
        associations = Counter(r["association_status"] for r in rows.values())
        guard = ""
        if cohort["applicability"] == "NOT_APPLICABLE":
            guard = "NOT_APPLICABLE: " + cohort["reason"]
            if rows:
                raise ValueError("NOT_APPLICABLE cohort must not contain scored units")
        elif rule.get("status") != "AVAILABLE":
            guard = "MODULE_OUTPUT_AND_CONTRACT_PENDING"
        elif cohort["split"] != "development" and cohort["dataset_sha256"] in rule.get("development_dataset_sha256", []):
            guard = "LEAKAGE: evaluation dataset was used to develop the rule"
        elif any(len(used_splits[(r["rule_id"], r["dataset_sha256"], r["event_id"])]) > 1 for r in rows.values()):
            guard = "LEAKAGE: same unit appears in multiple splits"
        elif cohort.get("output_status") != "VERIFIED_ARTIFACT":
            guard = "DETECTOR_OUTPUT_NOT_RECEIVED"
        elif rule["rule_id"] == "T1071.001_R2_V2" and (
                cohort.get("output_version") != "r2-v2" or cohort.get("output_rule_lock_id") != rule["lock_id"]):
            guard = "R2_V2_VERSIONED_OUTPUT_NOT_VERIFIED"
        population_rows, population_reason = ({}, "") if guard else population(
            cohort, rule, repo, source_cache, config.get("datasets", {}).get(cohort["dataset_id"], {}))
        coverage_results = {name: coverage(cohort, name, rows, repo, population_rows, population_reason)
                            if not guard else (False, set(), guard)
                            for name in ("alert", "positive", "negative")}
        if coverage_results["positive"][0] and coverage_results["negative"][0]:
            positive_ids, negative_ids = coverage_results["positive"][1], coverage_results["negative"][1]
            if positive_ids & negative_ids or positive_ids | negative_ids != rows.keys():
                raise ValueError("Certified positive/negative universes do not partition the ledger cohort")
            if len(rows) != cohort.get("reported_observed_units"):
                raise ValueError("Complete ground-truth cohort differs from registered observation population")
        counts = {key: "N/A" for key in ("tp", "fp", "tn", "fn")}
        for name, (ok, ids, _) in coverage_results.items():
            if ok:
                tally = Counter(rows[event]["verdict"].lower() for event in ids)
                keys = {"alert": ("tp", "fp"), "positive": ("tp", "fn"), "negative": ("fp", "tn")}[name]
                for key in keys:
                    if counts[key] != "N/A" and counts[key] != tally[key]:
                        raise ValueError("Confusion counts disagree across certified universes")
                    counts[key] = tally[key]
        values = {key: "N/A" for key in ("precision", "recall", "f1", "fpr")}
        reasons = {}
        for name, metric, a, b in (("alert", "precision", "tp", "fp"),
                                    ("positive", "recall", "tp", "fn"), ("negative", "fpr", "fp", "tn")):
            ok, _, why = coverage_results[name]
            if ok and counts[a] + counts[b] > 0:
                values[metric] = round(counts[a] / (counts[a] + counts[b]), 12)
                reasons[metric + "_reason"] = "MEASURED_ON_" + cohort["split"].upper().replace("-", "_")
            else:
                reasons[metric + "_reason"] = why if not ok else "ZERO_DENOMINATOR"
        abstentions = sum(r["alert_status"] == "UNKNOWN" for r in population_rows.values())
        selective = {
            "abstained_units": abstentions if not population_reason and not guard else "N/A",
            "decision_coverage": ratio(len(population_rows) - abstentions, len(population_rows)),
            "abstention_rate": ratio(abstentions, len(population_rows)),
        }
        for name, metric in (("positive", "recall"), ("negative", "fpr")):
            ok, ids, _ = coverage_results[name]
            abstained = sum(rows[event]["alert_status"] == "UNKNOWN" for event in ids) if ok else 0
            selective[name + "_abstentions"] = abstained if ok else "N/A"
            selective[name + "_decision_coverage"] = ratio(len(ids) - abstained, len(ids)) if ok else "N/A"
            selective["selective_" + metric] = values[metric]
            if abstained:
                values[metric] = "N/A"
                reasons[metric + "_reason"] = name.upper() + "_PREDICTION_ABSTENTIONS"
        selective["selective_f1"] = "N/A"
        if values["precision"] != "N/A" and selective["selective_recall"] != "N/A":
            selective["selective_f1"] = ratio(2 * counts["tp"], 2 * counts["tp"] + counts["fp"] + counts["fn"])
        if values["recall"] != "N/A":
            values["f1"] = selective["selective_f1"]
        reasons["f1_reason"] = ("MEASURED_ON_" + cohort["split"].upper().replace("-", "_")) if values["f1"] != "N/A" else (
            guard or "PRECISION_OR_RECALL_UNSUPPORTED_OR_ZERO_DENOMINATOR")
        measured = any(value != "N/A" for value in values.values()) or any(
            selective[key] != "N/A" for key in ("selective_recall", "selective_fpr"))
        status = "NOT_APPLICABLE" if cohort["applicability"] == "NOT_APPLICABLE" else (
            "VALIDATED" if all(value != "N/A" for value in values.values()) and cohort["split"] == "hold-out"
            else "PARTIALLY_VALIDATED" if measured else "BLOCKED_BY_DATA")
        base = {"cohort_id": cid, "scenario": cohort["scenario"], "rule_id": rule["rule_id"],
                "rule_lock_id": rule["lock_id"], "detection_unit": rule["detection_unit"], "split": cohort["split"]}
        metrics.append(base | {"status": status, "generalization": "IN_SAMPLE" if cohort["split"] == "development" else (
            "UNSUPPORTED" if guard else "INDEPENDENT_COHORT"), "queued_units": len(rows),
            "unknown_units": label_counts["UNKNOWN"], "duplicate_alert_rows": duplicates[cid]} | counts | values | reasons | selective)
        missing = sorted({why for ok, _, why in coverage_results.values() if not ok})
        readiness.append(base | {"applicability": cohort["applicability"], "status": status,
            "reported_observed_units": cohort.get("reported_observed_units", "UNKNOWN"),
            "queued_units": len(rows), "confirmed_labels": label_counts["POSITIVE"] + label_counts["NEGATIVE"],
            "unknown_units": label_counts["UNKNOWN"], **{s: associations[s] for s in ("direct", "overlap", "ambiguous")},
            "unknown_association": associations["unknown"],
            **{name + "_universe_complete": coverage_results[name][0] for name in coverage_results},
            "missing_inputs": "; ".join(missing + cohort.get("missing_inputs", []))})
        if all(ok for ok, _, _ in coverage_results.values()):
            positives, negatives = coverage_results["positive"][1], coverage_results["negative"][1]
            if positives & negatives:
                raise ValueError("Positive and negative universes overlap")
            if positives | negatives == rows.keys() and len(rows) == cohort.get("reported_observed_units"):
                matrices.append(base | counts | {"scope": "SELECTIVE_DECISIONS_ONLY" if abstentions else "COMPLETE_INDEPENDENTLY_ADJUDICATED_COHORT"})
        for event in sorted(rows):
            row = rows[event]
            if row["verdict"] in {"FP", "FN", "UNKNOWN"}:
                cases.append({k: row[k] for k in ("cohort_id", "event_id", "verdict", "alert_status", "evidence_id",
                    "frame_ref", "flow_ref", "packet_validation", "rationale", "reviewer", "independent_verification")})
    return {"metrics": metrics, "readiness": readiness, "matrices": matrices, "cases": cases}


def run(config_path: Path, cohorts_path: Path, ledger_path: Path, repo: Path, out: Path) -> dict:
    config = json.loads(config_path.read_text(encoding="utf-8"))
    cohorts = json.loads(cohorts_path.read_text(encoding="utf-8"))["cohorts"]
    result = score(config, cohorts, read_csv(ledger_path), repo)
    write_csv(out / "evaluation_readiness.csv", READY_FIELDS, result["readiness"])
    write_csv(out / "evaluation_metrics.csv", METRIC_FIELDS, result["metrics"])
    write_csv(out / "confusion_matrices.csv", MATRIX_FIELDS, result["matrices"])
    case_fields = ["cohort_id", "event_id", "verdict", "alert_status", "evidence_id", "frame_ref", "flow_ref",
                   "packet_validation", "rationale", "reviewer", "independent_verification"]
    write_csv(out / "case_review.csv", case_fields, result["cases"])
    sources = {r["source_path"]: r["source_sha256"] for r in read_csv(ledger_path)}
    manifest = {"engine_sha256": digest(Path(__file__)), "config_sha256": digest(config_path),
        "cohorts_sha256": digest(cohorts_path), "ledger_sha256": digest(ledger_path),
        "evidence_sources": dict(sorted(sources.items())), "rule_locks": {r["rule_id"]: r["lock_id"] for r in config["rules"]}}
    manifest["truth_sources"] = dict(sorted({r["truth_source_path"]: r["truth_source_sha256"]
        for r in read_csv(ledger_path) if r["ground_truth_label"] in {"POSITIVE", "NEGATIVE"}}.items()))
    manifest["coverage_sources"] = dict(sorted({u["source_path"]: u["source_sha256"]
        for c in cohorts for name in ("alert", "positive", "negative")
        if (u := c.get(name + "_universe", {})).get("complete") and u.get("source_path")}.items()))
    manifest["population_manifests"] = dict(sorted({p["source_path"]: p["source_sha256"]
        for c in cohorts if (p := c.get("population_manifest"))}.items()))
    manifest["population_sources"] = {}
    for name, sha in manifest["population_manifests"].items():
        certified = json.loads(verified_path(repo, name, sha).read_text(encoding="utf-8"))
        manifest["population_sources"].update(certified["sources"])
        manifest["population_sources"][certified["events_source_path"]] = certified["events_source_sha256"]
    write_json(out / "evaluation_input_manifest.json", manifest)
    summary = {"cohort_statuses": dict(Counter(r["status"] for r in result["metrics"])),
               "eligible_confusion_matrices": len(result["matrices"]), "source_kind": config.get("source_kind", "UNDECLARED")}
    write_json(out / "evaluation_summary.json", summary)
    lines = ["# Mục 5 — Final detection validation", "",
        "Kết quả được tạo từ rule/config khóa hash, ledger và cohort attestations; số hits và packet-supported không được dùng làm TP.", "",
        f"- Cohorts: {len(result['metrics'])}; trạng thái: `{json.dumps(summary['cohort_statuses'], sort_keys=True)}`.",
        f"- Confusion matrices đủ nhãn: {len(result['matrices'])}. CSV chỉ có header nếu chưa có cohort đủ điều kiện.",
        "- VALIDATED của một cohort hold-out không chứng minh generalization ngoài phạm vi dataset và target đã đăng ký.",
        "- Kiểm thử engine bằng fixture được lưu riêng trong tests; không trộn vào số đo thực.", "",
        "| Cohort | Status | Precision | Recall | F1 | FPR | Generalization |",
        "|---|---|---|---|---|---|---|"]
    for row in result["metrics"]:
        lines.append("| " + " | ".join(str(row[k]) for k in ("cohort_id", "status", "precision", "recall", "f1", "fpr", "generalization")) + " |")
    abstaining = [row for row in result["metrics"] if row["abstained_units"] not in (0, "N/A")]
    if abstaining:
        lines += ["", "### Kết quả trên các unit có quyết định", "",
                  "| Cohort | Abstentions | Decision coverage | Positive coverage | Negative coverage | Selective recall | Selective FPR | Selective F1 |",
                  "|---|---|---|---|---|---|---|---|"]
        for row in abstaining:
            columns = ("cohort_id", "abstained_units", "decision_coverage", "positive_decision_coverage",
                       "negative_decision_coverage", "selective_recall", "selective_fpr", "selective_f1")
            lines.append("| " + " | ".join(str(row[k]) for k in columns) + " |")
    lines += ["", "Chi tiết lý do riêng từng metric: [evaluation_metrics.csv](evaluation_metrics.csv). "
              "Đầu vào cần bổ sung: [evaluation_readiness.csv](evaluation_readiness.csv), "
              "[dataset_inventory.csv](dataset_inventory.csv). Protocol và tiến độ nhóm: "
              "[evaluation_protocol.md](evaluation_protocol.md), [team_progress.md](team_progress.md).", "",
              "**Kết luận hiện tại:** chỉ xác nhận phần mà các trường status/coverage thực sự hỗ trợ. "
              "Thiếu độc lập, thiếu positive/negative universe hoặc leakage giữ N/A; không tuyên bố full scientific validation."]
    (out / "final_validation.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
    case_lines = ["# False-positive / false-negative case analysis", "",
        "Một case chỉ mang TP/FP/TN/FN khi có nguồn ground truth độc lập đúng đơn vị và liên kết trực tiếp. "
        "UNKNOWN và NOT_APPLICABLE không được biến thành ô confusion matrix.", ""]
    candidate_counts = Counter()
    for row in read_csv(ledger_path):
        features = json.loads(row["feature_values"])
        if row["rule_id"] == "T1071.001" and features.get("uri_path") == "/ajax.php":
            candidate_counts["/ajax.php: C2 chưa được xác nhận, missing UA khác blank UA"] += 1
        if "360safe" in features.get("http_host", ""):
            candidate_counts["down.360safe.com/inst.exe: cần review benign installer/signature"] += 1
        if row["rule_id"] == "T1105":
            candidate_counts["Executable-like transfers: MIME/MZ không chứng minh maliciousness hoặc execution"] += 1
        if row["rule_id"] == "T1071.001" and features.get("dst_port") == 6667:
            candidate_counts["CB2 không có R2-v1 alert: candidate missed event, chưa là FN"] += 1
        if "Google/update context" in row["rationale"]:
            candidate_counts["Google/update candidates trên infected VM: chưa phải benign controls"] += 1
    if candidate_counts:
        case_lines += ["## Các nhóm cần adjudication (số cặp event/rule, có thể chồng lấp)", "",
                       "| Nhóm candidate | Số dòng ledger |", "|---|---:|"]
        case_lines += [f"| {name} | {count} |" for name, count in sorted(candidate_counts.items())]
        case_lines += [""]
    for label in ("FP", "FN", "UNKNOWN"):
        selected = [r for r in result["cases"] if r["verdict"] == label]
        case_lines += [f"## {label}: {len(selected)} case trong ledger", ""]
        if not selected:
            case_lines += ["Chưa có case được adjudicate ở lớp này; đây không phải bằng chứng tỉ lệ lỗi bằng 0.", ""]
        for row in selected[:6]:
            case_lines.append(f"- `{row['cohort_id']}` / `{row['event_id']}`: {row['rationale']} "
                              f"Evidence `{row['evidence_id']}`, `{row['frame_ref']}`; review `{row['independent_verification']}`.")
        case_lines.append("")
    case_lines += ["Danh sách đầy đủ, gồm AJAX, CB2 không alert, MZ/installer và Google/update candidates: "
                   "[adjudication_ledger.csv](adjudication_ledger.csv), [case_review.csv](case_review.csv). "
                   "HTTP trong reverse tunnel, IRC, UDP và DNS ngoài phạm vi HTTP được nêu riêng trong "
                   "[evaluation_protocol.md](evaluation_protocol.md); không tạo FN trên đơn vị không tương thích."]
    (out / "case_analysis.md").write_text("\n".join(case_lines) + "\n", encoding="utf-8")
    return result


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo-root", type=Path, default=ROOT)
    parser.add_argument("--config", type=Path, default=ROOT / "configs/lam_evaluation.json")
    parser.add_argument("--cohorts", type=Path, default=ROOT / "reports/validation/lam/cohorts.json")
    parser.add_argument("--ledger", type=Path, default=ROOT / "reports/validation/lam/adjudication_ledger.csv")
    parser.add_argument("--out", type=Path, default=ROOT / "reports/validation/lam/generated")
    args = parser.parse_args()
    result = run(args.config, args.cohorts, args.ledger, args.repo_root.resolve(), args.out)
    print(json.dumps({"cohorts": len(result["metrics"]), "confusion_matrices": len(result["matrices"])}))


if __name__ == "__main__":
    main()
