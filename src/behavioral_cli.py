"""Run the Section 4 detectors over existing Zeek JSON Lines logs."""
import argparse
from collections import Counter
from ipaddress import ip_network
import json
from pathlib import Path
import re

from src.analysis.week3_detection import fingerprint
from src.detection.behavioral import beaconing, dns_anomaly, outbound_flow
from src.detection.behavioral.common import DIRECTION, SCHEMA_VERSION, canonical, digest, group_observations, utc
from src.evaluation.normalize_http_alerts import write_csv

ROOT = Path(__file__).resolve().parents[1]
MODULES = {module.NAME: module for module in (beaconing, dns_anomaly, outbound_flow)}
MODULE_DEPS = {
    "beaconing": ["src/analysis/week3_traffic.py"],
    "dns_anomaly": ["scripts/forensics_extract.py"],
    "outbound_flow": [],
}
COMMON_SOURCES = ["src/behavioral_cli.py", "src/detection/behavioral/common.py",
                  "src/evaluation/normalize_http_alerts.py", "src/analysis/week3_detection.py"]
MATRIX_FIELDS = ("scenario", "module", "status", "units", "alerts", "no_alert", "unknown",
                 "alerted_units", "input_rows", "reason")
ADAPTER_FIELDS = ("event_id", "timestamp_utc", "end_timestamp_utc", "direction", "detection_unit",
                  "alert_status", "rule_lock_id", "feature_values", "scenario", "rule_id", "alert_id",
                  "source", "destination", "destination_port", "protocol", "verification_status",
                  "evidence_reference")


def write_json(path, value):
    path.write_text(json.dumps(value, indent=2, sort_keys=True, allow_nan=False) + "\n", encoding="utf-8")


def read_config(path):
    config = json.loads(path.read_text(encoding="utf-8"))
    if (not isinstance(config, dict) or set(config) != {"version", *MODULES}
            or not isinstance(config["version"], str) or not config["version"].strip()):
        raise ValueError("Expected a version and the three module configurations")
    for name, module in MODULES.items():
        module.validate(config[name])
    return config


def rule_contracts(module, config, config_file, sources, networks):
    src = f"src/detection/behavioral/{module.NAME}.py"
    params = config[module.NAME]
    dependencies = [*COMMON_SOURCES, src, *MODULE_DEPS[module.NAME]]
    revised_dns = module is dns_anomaly and dns_anomaly.PAIR_GAP in params
    locks = {}
    for rule_id, target in module.RULES.items():
        rule = {
            "rule_id": rule_id, "module_id": module.NAME,
            "version": config["version"],
            "feature_schema_version": dns_anomaly.FEATURE_VERSION if revised_dns else SCHEMA_VERSION,
            "status": "AVAILABLE", "rule_author": "Nguyễn Đình Quý",
            "target": target, "source_adapter": "normalized_csv",
            "detection_unit": "time_window", "direction": DIRECTION,
            "window_seconds": params["window_seconds"],
            "aggregation_scope": "UTC fixed window by originator IP, responder IP/port and transport protocol",
            "feature_schema": module.REQUIRED_FEATURES,
            "parameters": params, "originator_networks": [str(net) for net in networks],
            "config_sha256": config_file["sha256"],
            "sources": {path: sources[path]["sha256"] for path in dependencies},
        }
        if not Path(config_file["path"]).is_absolute():
            rule["sources"][config_file["path"]] = config_file["sha256"]
        locks[rule_id] = {**rule, "lock_id": digest(rule)}
    return locks


def make_rows(scenario, module, groups, locks, source):
    params = next(iter(locks.values()))["parameters"]
    for group in groups:
        identity = [SCHEMA_VERSION, scenario, module.NAME, source["sha256"], group.source,
                    group.destination, group.port, group.protocol, group.start, group.end]
        unit_id = "U-" + digest(identity)
        evidence = {
            "input_path": source["path"], "input_sha256": source["sha256"],
            "record_lines": sorted(row.line for row in group.records),
            "exact_duplicate_lines": sorted(group.duplicate_lines),
        }
        if module is dns_anomaly:
            features, decisions = module.analyze(group, params, evidence=evidence)
        else:
            features, decisions = module.analyze(group, params)
        features["exact_duplicate_rows"] = len(group.duplicate_lines)
        features["first_observation_utc"] = utc(min(row.ts for row in group.records))
        features["last_observation_utc"] = utc(max(row.ts for row in group.records))
        for rule, decision in decisions.items():
            lock = locks[rule]
            event_id = "E-" + digest([unit_id, rule])
            alert_id = "A-" + digest([event_id, lock["lock_id"]]) if decision.status == "ALERT" else None
            yield {
                "schema_version": SCHEMA_VERSION, "scenario": scenario, "module": module.NAME,
                "rule_id": rule, "alert_id": alert_id, "unit_id": unit_id, "event_id": event_id,
                "detection_unit": "time_window", "direction": DIRECTION, "source": group.source,
                "destination": group.destination, "destination_port": group.port, "protocol": group.protocol,
                "window_start": utc(group.start), "window_end": utc(group.end),
                "features": features, "thresholds": lock["parameters"], "reason": decision.reason,
                "alert_status": decision.status, "rule_lock_id": lock["lock_id"],
                "verification_status": "UNVERIFIED", "evidence_reference": evidence,
            }


def adapter_rows(rows):
    for row in rows:
        yield {
            **row,
            "timestamp_utc": row["window_start"],
            "end_timestamp_utc": row["window_end"],
            "feature_values": canonical(row["features"]),
            "evidence_reference": canonical(row["evidence_reference"]),
        }


def execute(scenario, module, path, locks, networks, out, lineage_error=None):
    result = dict.fromkeys(MATRIX_FIELDS)
    result.update(scenario=scenario, module=module.NAME)
    params = next(iter(locks.values()))["parameters"]
    rows, source, diagnostics = [], None, {}
    try:
        if path is None or not path.exists():
            result.update(status="INPUT_MISSING", reason="Required Zeek log is absent")
        else:
            source = fingerprint(path, ROOT)
            if source is None:
                raise OSError("Input is not a regular file")
            if lineage_error:
                result.update(status="EXTRACTION_INCOMPLETE", reason=lineage_error)
            else:
                result, rows, diagnostics = evaluate_log(result, scenario, module, source, path, params, networks, locks)
    except (OSError, ValueError, TypeError, OverflowError) as exc:
        result.update(status="EXECUTION_FAILED", reason=f"{type(exc).__name__}: {exc}")

    out.mkdir(parents=True)
    with (out / "units.jsonl").open("w", encoding="utf-8") as stream:
        for row in rows:
            stream.write(canonical(row) + "\n")
    write_csv(out / "units.csv", ADAPTER_FIELDS, adapter_rows(rows), lineterminator="\n")
    write_json(out / "rule_contracts.json", {"rules": list(locks.values())})
    return result, {
        "requested_input": str(path.relative_to(ROOT) if path and path.is_relative_to(ROOT) else path) if path else None,
        "input": source, "diagnostics": diagnostics,
        "output": [fingerprint(out / name, ROOT) for name in ("units.jsonl", "units.csv", "rule_contracts.json")],
        "per_rule_decisions": {rule: dict(Counter(row["alert_status"] for row in rows if row["rule_id"] == rule))
                               for rule in locks},
    }


def evaluate_log(result, scenario, module, source, path, params, networks, locks):
    try:
        groups, diagnostics = group_observations(path, params["window_seconds"], networks,
                                                 params.get("resolver_ports"))
    except ValueError as exc:
        result.update(status="EXTRACTION_INCOMPLETE", reason=f"Malformed Zeek JSON Lines: {exc}")
        return result, [], {}
    result["input_rows"] = diagnostics.get("input_rows", 0)
    if fingerprint(path, ROOT) != source:
        result.update(status="EXECUTION_FAILED", reason="Input changed while it was being read")
    elif diagnostics.get("invalid_identity_rows") or not result["input_rows"]:
        result.update(status="EXTRACTION_INCOMPLETE", reason="Empty input or malformed observation identities")
    elif not groups:
        result.update(status="NOT_APPLICABLE", reason="No records within the supported protocol and originator scope")
    else:
        rows = list(make_rows(scenario, module, groups, locks, source))
        decisions = Counter(row["alert_status"] for row in rows)
        result.update(units=len(groups), no_alert=decisions["NO_ALERT"], unknown=decisions["UNKNOWN"])
        if not (decisions["ALERT"] or decisions["NO_ALERT"]):
            result.update(status="EXTRACTION_INCOMPLETE", reason="No rule could evaluate the available metadata")
        else:
            status = "SUCCESS_WITH_ALERTS" if decisions["ALERT"] else "SUCCESS_NO_ALERTS"
            result.update(status=status, alerts=decisions["ALERT"],
                          alerted_units=len({row["unit_id"] for row in rows if row["alert_id"]}),
                          reason="Evaluated available metadata. UNKNOWN decisions remain outside alert totals")
        return result, rows, diagnostics
    return result, [], diagnostics


def capture_provenance(scenario, logs):
    """Inspect local identity records for the versioned scenario paths."""
    expected = scenario.get("pcap_sha256")
    slug, name = scenario.get("slug"), scenario.get("pcap_file")
    paths = [ROOT / base / slug / "pcap" / name for base in ("data/raw", "datasets")] if slug and name else []
    capture = next((fingerprint(path, ROOT) for path in paths if path.is_file()), None)
    sidecars = {}
    for name in ("pcap.sha256", "extraction_complete.txt", "capture_info.txt", "zeek_version.txt"):
        path = logs / name
        if path.is_file():
            sidecars[name] = fingerprint(path, ROOT)
    reported = (logs / "pcap.sha256").read_text(encoding="utf-8").split() if "pcap.sha256" in sidecars else []
    complete = (logs / "extraction_complete.txt").read_text(encoding="utf-8").strip() if "extraction_complete.txt" in sidecars else ""
    return {
        "pcap": capture, "expected_pcap_sha256": expected,
        "pcap_matches_project_hash": capture["sha256"] == expected if capture and expected else None,
        "extraction_reported_pcap_sha256": reported[0] if reported else None,
        "extraction_reported_complete": complete or None, "sidecars": sidecars,
    }


def lineage_error(provenance):
    if provenance["pcap_matches_project_hash"] is False:
        return "Local capture hash differs from scenario metadata"
    if provenance["sidecars"] and (
            not provenance["extraction_reported_complete"]
            or not provenance["extraction_reported_pcap_sha256"]
            or provenance["extraction_reported_pcap_sha256"] != provenance["expected_pcap_sha256"]):
        return "Extraction sidecars do not establish completeness and matching capture identity"
    return None


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--scenario", action="append", required=True)
    parser.add_argument("--module", action="append", choices=MODULES, help="Repeat to select modules. Default: all")
    parser.add_argument("--zeek-dir", type=Path)
    parser.add_argument("--conn-log", type=Path)
    parser.add_argument("--dns-log", type=Path)
    parser.add_argument("--source-network", type=ip_network, action="append", help="Replace scenario observation CIDRs")
    parser.add_argument("--input-kind", choices=("capture-derived", "synthetic"), default="capture-derived")
    parser.add_argument("--config", type=Path, default=ROOT / "configs/behavioral_v1_1.json")
    parser.add_argument("--out", type=Path, required=True, help="Fresh output directory")
    args = parser.parse_args(argv)
    scenarios = sorted(set(args.scenario))
    overrides = (args.zeek_dir, args.conn_log, args.dns_log)
    if any(overrides) and len(scenarios) != 1:
        parser.error("Input overrides require exactly one scenario")
    scenario_file = ROOT / "configs/scenarios.json"
    metadata = json.loads(scenario_file.read_text(encoding="utf-8"))
    config_path = args.config.expanduser().resolve()
    try:
        config = read_config(config_path)
    except (OSError, ValueError) as exc:
        parser.error(f"Invalid behavioral configuration: {exc}")
    for scenario in scenarios:
        if (not re.fullmatch(r"[A-Za-z0-9_-]+", scenario)
                or (scenario not in metadata["scenarios"] and not any(overrides))):
            parser.error(f"Unknown or invalid scenario {scenario}. Unregistered scenarios require explicit inputs")
    if args.input_kind == "synthetic" and not any(overrides):
        parser.error("Synthetic runs require explicit inputs")

    modules = [module for name, module in MODULES.items() if not args.module or name in args.module]
    files = set(COMMON_SOURCES)
    for module in modules:
        files.update([f"src/detection/behavioral/{module.NAME}.py", *MODULE_DEPS[module.NAME]])
    sources = {path: fingerprint(ROOT / path, ROOT) for path in sorted(files)}
    config_file = fingerprint(config_path, ROOT)
    out = args.out.expanduser().resolve()
    try:
        out.mkdir(parents=True)
    except OSError as exc:
        parser.error(f"Cannot create fresh output directory: {exc}")

    manifest = {"schema_version": SCHEMA_VERSION, "config_version": config["version"],
                "config": config_file, "scenario_config": fingerprint(scenario_file, ROOT),
                "input_kind": args.input_kind, "sources": sources, "scenarios": {}}
    matrix = []
    for scenario in scenarios:
        details = metadata["scenarios"].get(scenario, {})
        nets = args.source_network or [ip_network(net) for net in details.get(
            "internal_networks", metadata["defaults"]["internal_networks"] if details else [])]
        nets = sorted(set(nets), key=str)
        default_logs = ROOT / details["zeek_dir"] if "zeek_dir" in details else None
        logs = args.zeek_dir.expanduser().resolve() if args.zeek_dir else default_logs
        capture = capture_provenance(details, default_logs) if default_logs and not args.zeek_dir else None
        info = {"capture_id": details.get("capture"), "identity": details.get("display_name", details.get("botnet")),
                "originator_networks": [str(net) for net in nets],
                "capture_provenance": capture,
                "modules": {}}
        manifest["scenarios"][scenario] = info
        for module in modules:
            override = args.conn_log if module.LOG == "conn" else args.dns_log
            path = override.expanduser().resolve() if override else logs / f"{module.LOG}.log" if logs else None
            locks = rule_contracts(module, config, config_file, sources, nets)
            use_default = capture is not None and override is None
            error = lineage_error(capture) if use_default else None
            result, provenance = execute(scenario, module, path, locks, nets, out / scenario / module.NAME, error)
            provenance["input_binding"] = "scenario_default" if use_default else "explicit_override"
            info["modules"][module.NAME] = provenance
            matrix.append(result)
            print(scenario, module.NAME, result["status"], result["alerts"] if result["alerts"] is not None else "")
    write_csv(out / "execution_matrix.csv", MATRIX_FIELDS, matrix, lineterminator="\n")
    write_json(out / "execution_matrix.json", matrix)
    write_json(out / "run_manifest.json", manifest)
    return int(any(row["status"] in {"INPUT_MISSING", "EXTRACTION_INCOMPLETE", "EXECUTION_FAILED"} for row in matrix))


if __name__ == "__main__":
    raise SystemExit(main())
