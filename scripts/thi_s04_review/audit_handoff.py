"""Verify S04 frozen artifact bindings without using them as ground truth."""

import csv
import hashlib
import importlib.util
import json
import sys
from collections import Counter
from pathlib import Path


def sha(path):
    with path.open("rb") as source:
        return hashlib.file_digest(source, "sha256").hexdigest()


def records(path):
    with path.open(encoding="utf-8-sig", newline="") as source:
        return list(csv.DictReader(source))


def read_json(path):
    return json.loads(path.read_text(encoding="utf-8"))


def main(repo, handoff):
    sums = (handoff / "SHA256SUMS").read_text(encoding="utf-8").splitlines()
    for entry in sums:
        expected, relative = entry.split("  ", 1)
        assert sha(handoff / relative) == expected, relative
    print(f"Packaged SHA256SUMS: {len(sums)}/{len(sums)}")
    directory = repo / "reports/validation/lam/independent_review"
    manifest = read_json(directory / "population_manifest.json")
    ledger_path = repo / manifest["events_source_path"]
    assert sha(ledger_path) == manifest["events_source_sha256"]
    for relative, expected in manifest["sources"].items():
        assert sha(handoff / relative) == expected, relative
    relative = manifest["enumeration_checked_against"]
    units_path = handoff / relative
    units = records(units_path)
    contracts = {
        rule["rule_id"]: rule
        for rule in read_json(units_path.with_name("rule_contracts.json"))["rules"]
    }
    cli = repo / "scripts/lam_evaluation.py"
    spec = importlib.util.spec_from_file_location("lam_evaluation", cli)
    engine = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(engine)
    contract_cfg = read_json(handoff / "reports/section4/quy/results_v1_1/capture_pr17_config.json")
    registered_rules = contract_cfg["rules"]
    if isinstance(registered_rules, list):
        registered_rules = {rule["rule_id"]: rule for rule in registered_rules}
    for rule in contracts.values():
        registered = registered_rules[rule["rule_id"]]
        assert rule["lock_id"] == registered["lock_id"]
        for source_path, expected in rule["sources"].items():
            assert sha(handoff / source_path) == expected, source_path
    expected_records = {
        f"csv_record:{record}": row for record, row in enumerate(units, 2)
        if row["rule_lock_id"] == manifest["rule_lock_id"]
        and manifest["start_timestamp_utc"] <= row["timestamp_utc"] < manifest["end_timestamp_utc"]
    }
    ledger = records(ledger_path)
    assert len(ledger) == len(expected_records) == manifest["population_size"] == 28
    assert len({row["event_id"] for row in ledger}) == len(ledger)
    assert {row["source_record"] for row in ledger} == expected_records.keys()
    for row in ledger:
        linked = expected_records[row["source_record"]]
        assert row["source_path"] == relative and row["source_sha256"] == manifest["sources"][relative]
        for field in ("rule_id", "event_id", "timestamp_utc", "end_timestamp_utc",
                      "direction", "detection_unit", "alert_status"):
            assert row[field] == linked[field], (field, row["source_record"])
        assert row["dataset_sha256"] == manifest["dataset_sha256"]
    print("Prediction:", dict(Counter(row["alert_status"] for row in ledger)))
    print("Truth:", dict(Counter(row["ground_truth_label"] for row in ledger)))
    print("Prediction UNKNOWN records:", [row["source_record"] for row in ledger if row["alert_status"] == "UNKNOWN"])
    crosswalk = {
        row["event_id"]: row for row in records(handoff / "evaluation/capture_evidence_crosswalk.csv")
    }
    mapping_fields = ("rule_id", "event_id", "timestamp_utc", "end_timestamp_utc",
                      "direction", "detection_unit", "alert_status")
    for record, rule_id in ((56, "RULE-006"), (57, "RULE-007")):
        ref = f"csv_record:{record}"
        unit = units[record - 2]
        row, = (x for x in records(directory / "review_decisions.csv") if x["source_record"] == ref)
        assert all(row[key] == unit[key] for key in mapping_fields)
        assert row["source_path"] == relative and row["source_sha256"] == manifest["sources"][relative]
        assert unit["rule_id"] == rule_id and unit["rule_lock_id"] == contracts[rule_id]["lock_id"]
        assert (unit["timestamp_utc"], unit["end_timestamp_utc"], unit["direction"]) == (
            "2011-08-15T10:32:00.000000Z", "2011-08-15T10:33:00.000000Z",
            "scoped_originator_to_responder",
        )
        assert (unit["source"], unit["destination"], unit["destination_port"], unit["protocol"]) == (
            "147.32.84.165", "147.32.96.69", "161", "udp"
        )
        assert json.loads(unit["feature_values"])["first_observation_utc"] == "2011-08-15T10:32:37.252098Z"
        source = json.loads(unit["evidence_reference"])
        assert source["record_lines"] == [176]
        evidence = crosswalk[unit["event_id"]]
        assert evidence["adapter_record"] == ref
        assert evidence["adapter_path"] == relative
        assert evidence["adapter_sha256"] == manifest["sources"][relative]
        assert evidence["behavioral_v1_1_alert_id"] == unit["alert_id"]
        assert evidence["unit_id"] == "U-91f2aaabcf0199960e2a8caee83709ca722a7ba3de123d9d4aa35f386d3c8008"
        assert evidence["sample_stream_ids"] == "S04-UDP8"
        assert evidence["sample_stream_first_frames"] == "451"
        assert evidence["source"] == unit["source"] and evidence["destination"] == unit["destination"]
        assert evidence["destination_port"] == unit["destination_port"] and evidence["protocol"] == unit["protocol"]
        print(rule_id, ref, unit["event_id"], unit["rule_lock_id"], unit["alert_id"])
        print("  Crosswalk unit:", evidence["unit_id"], "stream:", evidence["sample_stream_ids"])
    cohort = {key: manifest[key] for key in ("scenario", "dataset_id", "dataset_sha256", "split", "rule_id")}
    manifest_path = directory / "population_manifest.json"
    cohort["population_manifest"] = {
        "source_path": manifest_path.relative_to(repo).as_posix(),
        "source_sha256": sha(manifest_path),
    }
    try:
        engine.population(cohort, contracts["RULE-006"], repo, {}, {})
    except ValueError as exc:
        assert str(exc) == "Independent population certification is incomplete"
        print("Evaluator direct manifest registration:", str(exc))
    else:
        raise AssertionError("Expected provisional manifest to fail evaluator certification")
    assert not records(directory / "independent_truth.csv")
    metrics = records(directory / "evaluation_metrics.csv")
    assert len(metrics) == 26 and all(row["precision"] == "N/A" for row in metrics)
    first_pass = [row for path in (directory / "first_pass_497").glob("*.csv") for row in records(path)]
    assert len(first_pass) == len({(row["cohort_id"], row["event_id"]) for row in first_pass}) == 497
    print("PR #20 metric rows:", dict(Counter(row["status"] for row in metrics)))
    print("First-pass proposals:", dict(Counter(row["lam_proposal"] for row in first_pass)))


if __name__ == "__main__":
    main(*(Path(arg).resolve() for arg in sys.argv[1:]))
