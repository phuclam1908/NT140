#!/usr/bin/env python3
"""Import a review queue from locked artifacts; all initial truth labels stay UNKNOWN."""
from __future__ import annotations

import argparse
import hashlib
import json
from collections import Counter
from pathlib import Path
from urllib.parse import urlsplit

if __package__:
    from .lam_evaluation import LEDGER_FIELDS, digest, read_csv, rule_lock, run, timestamp, write_csv, write_json
    from .lam_review_provenance import locked_bytes
else:
    from lam_evaluation import LEDGER_FIELDS, digest, read_csv, rule_lock, run, timestamp, write_csv, write_json
    from lam_review_provenance import locked_bytes

ROOT = Path(__file__).resolve().parents[1]
BASE = "c541a4038ed1f570f6944b23447c7b33ae7c0ac7"
REPORT = ROOT / "reports/validation/lam"
SOURCES = {
    "S01": "reports/week2/lam/sources/handoff/http_transaction_alert_matrix.csv",
    "S13": "analysis/network-forensics/detector_validation/S13/detector_outputs_S13/http_transaction_alert_matrix.csv",
}
FLAGS = {"T1571": "t1571", "T1071.001": "t1071_001", "T1105": "t1105"}


def empty_universe() -> dict:
    return {"complete": False, "event_ids": [], "independent": False, "reviewer": "",
            "rationale": "Independent rule-specific ground truth has not been handed over",
            "source_path": "", "source_sha256": ""}


def packet_for(row: dict, candidate: dict | None) -> dict | None:
    if not candidate:
        return None
    pairs = {"src_ip": "src_ip", "dst_ip": "dst_ip", "src_port": "src_port", "dst_port": "dst_port",
             "http_method": "method", "http_host": "host"}
    if any(str(row[a]).lower() != str(candidate[b]).lower() for a, b in pairs.items()):
        return None
    if (urlsplit(candidate["uri"]).path or "/") != row["uri_path"]:
        return None
    if abs((timestamp(row["http_ts_utc"]) - timestamp(candidate["ts_utc"])).total_seconds()) > 2:
        return None
    if candidate["mapping_basis"] != "uri+time":
        return None
    return candidate


def import_queue(repo: Path, config: dict, report: Path) -> tuple[list[dict], list[dict]]:
    scenarios = json.loads((repo / "configs/scenarios.json").read_text(encoding="utf-8"))["scenarios"]
    rules = {r["rule_id"]: r for r in config["rules"]}
    ledger, cohorts = [], []
    association_path = "reports/week2/lam/sources/handoff/http_argus_alignment_review.csv"
    assoc = {r["transaction_id"]: r for r in read_csv(repo / association_path)}
    evidence = {(r["transaction_id"], {"R1": "T1571", "R2": "T1071.001", "R3": "T1105"}[r["rule"]]): r
                for r in read_csv(repo / "reports/week2/lam/artifacts/alert_review.csv")}
    for sid in ("S01", "S04", "S13"):
        path = SOURCES.get(sid)
        matrix = read_csv(repo / path) if path else []
        packets = {(r["transaction_id"], r["rule"]): r for r in read_csv(
            repo / f"analysis/network-forensics/detector_validation/{sid}/alert_packet_validation.csv")} if path else {}
        controls = {r["transaction_id"] for r in matrix if "google" in r["http_host"].lower()}
        controls = set(sorted(controls)[:2])
        for rid, flag in FLAGS.items():
            rule = rules[rid]
            cid = f"{sid}:{rid}:baseline:development"
            alerts = []
            for index, row in enumerate(matrix, 2):
                selected = row[flag] == "1"
                cb2 = rid == "T1071.001" and row["dst_port"] == "6667"
                ajax = rid == "T1071.001" and row["uri_path"] == "/ajax.php" and row["dst_ip"] == "91.220.0.52"
                if not (selected or cb2 or ajax or row["transaction_id"] in controls):
                    continue
                event_id = f"{sid}:HTTP-L{int(row['http_log_line']):06d}"
                if selected:
                    alerts.append(event_id)
                a = assoc.get(row["transaction_id"], {}) if sid == "S01" else {}
                flow_status = a.get("match_status", "unknown")
                association = {"direct_unique_start": "direct", "overlap_association_only": "overlap"}.get(
                    flow_status, "ambiguous" if flow_status.startswith("ambiguous") else "unknown")
                pkt = packet_for(row, packets.get((row["transaction_id"], rid)))
                ev = evidence.get((row["transaction_id"], rid), {}) if sid == "S01" else {}
                rationale = ("Alert metadata and packet check do not independently establish the rule's malicious target."
                             if selected else "Non-alerted review candidate; absence of an alert is not TN/FN truth.")
                if ajax:
                    rationale += " /ajax.php remains a C2 candidate; missing UA is not an explicitly blank UA."
                if "360safe" in row["http_host"]:
                    rationale += " Possible benign installer /inst.exe; maliciousness and signature adjudication pending."
                if row["transaction_id"] in controls:
                    rationale += " Google/update context on an infected VM is not an independently confirmed benign control."
                features = {"src_ip": row["src_ip"], "dst_ip": row["dst_ip"], "src_port": int(row["src_port"]),
                    "dst_port": int(row["dst_port"]), "method": row["http_method"], "http_host": row["http_host"],
                    "uri_path": row["uri_path"], "http_status": row["http_status"], "response_body_len": row["response_body_len"]}
                ledger.append(dict(zip(LEDGER_FIELDS, [
                    cid, sid, scenarios[sid]["capture"], scenarios[sid]["pcap_sha256"], path, digest(repo / path),
                    f"csv_record:{index}", row["transaction_id"], rid, rule["lock_id"], "http_transaction", event_id,
                    row["http_ts_utc"], "", "request_origin_http", "ALERT" if selected else "NO_ALERT", "UNKNOWN",
                    "UNDETERMINED", "", "", "UNKNOWN", ev.get("evidence_ids", "") or (
                        "EVD-035" if ajax else "EVD-034" if cb2 and sid == "S13" else "EVD-024" if cb2 else "EVD-058"),
                    (f"request={pkt['frame']};response={pkt['response_frame']}" if pkt else ""),
                    (f"tcp.stream={pkt['tcp_stream']};" if pkt else "") + f"Zeek UID={row['zeek_uid']}" + (
                        f";Argus row={a['argus_row_number']}" if a else ""),
                    association, flow_status, a.get("argus_label_for_review", ""),
                    pkt["verdict"] if pkt else "NOT_PACKET_ADJUDICATED",
                    json.dumps(features, sort_keys=True, separators=(",", ":")), rationale,
                    "Lâm: technical import; independent truth review pending", "development", "PENDING", "",
                ])))
            cohort = {"cohort_id": cid, "rule_id": rid, "scenario": sid,
                "dataset_id": scenarios[sid]["capture"], "dataset_sha256": scenarios[sid]["pcap_sha256"],
                "split": "development", "applicability": "NOT_APPLICABLE" if sid == "S04" else "APPLICABLE",
                "output_status": "VERIFIED_ARTIFACT", "reported_observed_units": len(matrix),
                "origin_hosts": scenarios[sid]["infected"],
                "reason": "Verified absence of HTTP; IRC/UDP must be evaluated with separate module units" if sid == "S04" else "",
                "missing_inputs": [] if sid == "S04" else ["independent transaction adjudication", "verified positive universe including non-alerted events",
                    "benign HTTP controls with the same feature schema", "full S13 Argus and independently verified timezone" if sid == "S13" else "transaction truth beyond CTU flow association"],
                **{name + "_universe": empty_universe() for name in ("alert", "positive", "negative")}}
            if path:
                cohort["alert_universe"] = {"complete": True, "event_ids": sorted(alerts), "independent": True,
                    "reviewer": "Lâm: independent enumeration of pinned detector flags; not a maliciousness verdict",
                    "rationale": "Every alert for this rule in the pinned full HTTP matrix is included; labels still UNKNOWN",
                    "source_path": path, "source_sha256": digest(repo / path)}
            cohorts.append(cohort)
        for number in (1, 2, 3):
            rid = f"BEHAVIORAL_PENDING_{number}"
            cohorts.append({"cohort_id": f"{sid}:{rid}:development", "rule_id": rid, "scenario": sid,
                "dataset_id": scenarios[sid]["capture"], "dataset_sha256": scenarios[sid]["pcap_sha256"],
                "split": "development", "applicability": "PENDING", "output_status": "NOT_RECEIVED",
                "reported_observed_units": "UNKNOWN", "reason": "Module identities/units are not supplied on dev",
                "missing_inputs": ["Quý module rule_id, code/config hashes and evaluation unit", "normalized outputs including non-alerted events and evidence references", "independent ground truth and cohort coverage reviews"],
                **{name + "_universe": empty_universe() for name in ("alert", "positive", "negative")}})
    for sid in ("S01", "S13"):
        cohorts.append({"cohort_id": f"{sid}:T1071.001_R2_V2:development", "rule_id": "T1071.001_R2_V2", "scenario": sid,
            "dataset_id": scenarios[sid]["capture"], "dataset_sha256": scenarios[sid]["pcap_sha256"],
            "split": "development", "applicability": "APPLICABLE", "output_status": "SOURCE_REPORTED_COUNTS_ONLY",
            "reported_observed_units": "UNKNOWN", "reason": "83/57 are reported in-sample hits, not adjudicated output or precision",
            "missing_inputs": ["versioned R2-v2 transaction-level outputs and extraction identity", "independent positive/negative verdicts and hold-out"],
            **{name + "_universe": empty_universe() for name in ("alert", "positive", "negative")}})
    ledger.sort(key=lambda r: (r["cohort_id"], r["event_id"]))
    return ledger, sorted(cohorts, key=lambda c: c["cohort_id"])


def inventory(repo: Path, extra_roots: list[Path]) -> list[dict]:
    rows = []
    roots = list(dict.fromkeys(p.resolve() for p in [repo, ROOT, *extra_roots]))
    for sid, filename, expected_size in (("S01", "capture20110810.binetflow", 386629271),
                                        ("S13", "capture20110815-3.binetflow", 262668288)):
        found = set()
        for root in roots:
            for top in (root / "data/raw", root / "datasets"):
                if top.is_dir():
                    found.update(p.resolve() for p in top.rglob(filename) if p.is_file())
        for p in sorted(found) or [None]:
            size = p.stat().st_size if p else "UNKNOWN"
            rows.append({"input": "full_argus", "scenario": sid,
                "status": "PRESENT_UNVERIFIED" if p and size == expected_size else "BLOCKED_BY_DATA", "expected_filename": filename,
                "expected_size_bytes_source_reported": expected_size, "observed_size_bytes": size,
                "sha256": digest(p) if p else "UNAVAILABLE", "hash_verification": "NO_AUTHORITATIVE_HASH_REFERENCE" if p else "NOT_RUN_MISSING_FILE",
                "timezone_status": "UNVERIFIED" if sid == "S13" else "SOURCE_REPORTED_PRAGUE_HYPOTHESIS_NOT_REVERIFIED",
                "evidence": "reports/week3/quy/dataset_inventory.md; repository/workspace data/raw and datasets scan"
                + ("; exact-name file has unexpected size; do not treat as full Argus" if p and size != expected_size else ""),
                "need": "full file, independent reference checksum, directed 5-tuple + connection-start UTC clock adjudication"})
    for name, scope, need in (
        ("benign_http_controls", "S01;S04;S13", "verified benign events with matching Zeek/MIME/timing schema and fixed rule outputs"),
        ("positive_universe", "S01;S04;S13", "independently reviewed target-positive list including events with no detector alert"),
        ("transaction_adjudication", "S01;S13", "independent exact-unit labels for AJAX, installers, MZ transfers and C2 candidates"),
        ("behavioral_outputs", "S01;S04;S13", "three module identities, units, code/config locks, all-event outputs and evidence mapping"),
        ("s04_icmp_capture", "S04", "botnet-capture-20110815-rbot-dos-icmp.pcap with source hash"),
        ("hold_out", "S01;S04;S13", "independent untouched dataset; split registration and pre-frozen thresholds"),
    ):
        rows.append({"input": name, "scenario": scope, "status": "BLOCKED_BY_DATA",
            "expected_filename": "NOT_DELIVERED_IN_PINNED_REPOSITORY", "expected_size_bytes_source_reported": "UNKNOWN",
            "observed_size_bytes": "UNKNOWN", "sha256": "UNAVAILABLE", "hash_verification": "NOT_RUN_MISSING_INPUT",
            "timezone_status": "NOT_VERIFIED", "evidence": "dev tree c541a40 + published handoffs + local workspace inventory", "need": need})
    associations = read_csv(repo / "reports/week2/lam/sources/handoff/http_argus_alignment_review.csv")
    normal = sum("From-Normal" in r["argus_label_for_review"] for r in associations)
    next(r for r in rows if r["input"] == "benign_http_controls")["evidence"] += (
        f"; S01 supplied HTTP associations: {normal}/{len(associations)} From-Normal; labels remain flow-level")
    return rows


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo-root", type=Path, default=ROOT)
    parser.add_argument("--report-root", type=Path, default=REPORT)
    parser.add_argument("--config", type=Path, default=ROOT / "configs/lam_evaluation.json")
    parser.add_argument("--data-root", type=Path, action="append", default=[])
    args = parser.parse_args()
    repo, report = args.repo_root.resolve(), args.report_root.resolve()
    lock = json.loads((REPORT / "source_lock.json").read_text(encoding="utf-8"))
    if lock["base_commit"] != BASE:
        raise ValueError("Unexpected source snapshot")
    inputs = []
    for path, sha in sorted(lock["git_blobs"].items()):
        data = locked_bytes(repo / path, sha, "git_blob_sha")
        inputs.append({"path": path, "git_blob_sha": sha, "size_bytes": len(data),
                       "sha256": hashlib.sha256(data).hexdigest()})
    config = json.loads(args.config.read_text(encoding="utf-8"))
    for rule in config["rules"]:
        if rule["lock_id"] != rule_lock(rule):
            raise ValueError("Rule lock changed without explicit re-registration")
    ledger, cohorts = import_queue(repo, config, report)
    existing = report / "adjudication_ledger.csv"
    if existing.exists() and read_csv(existing) != ledger:
        raise ValueError("Refusing to replace a modified/reviewed ledger; run lam_evaluation.py or choose a fresh --report-root")
    write_csv(report / "adjudication_ledger.csv", LEDGER_FIELDS, ledger)
    write_json(report / "cohorts.json", {"cohorts": cohorts})
    data_inventory = inventory(repo, args.data_root)
    write_csv(report / "dataset_inventory.csv", list(data_inventory[0]), data_inventory)
    write_json(report / "source_manifest.json", {"base_commit": BASE, "hash_scope": "pinned artifact bytes, not a raw-PCAP rerun",
        "inputs": inputs, "preparer_sha256": digest(Path(__file__)), "ledger_rows": len(ledger),
        "truth_labels": dict(Counter(r["ground_truth_label"] for r in ledger)),
        "source_id_policy": "scenario + source hash + source record; legacy S13 S01-HTTP IDs are never global IDs"})
    result = run(args.config, report / "cohorts.json", report / "adjudication_ledger.csv", repo, report)
    print(json.dumps({"ledger_rows": len(ledger), "cohorts": len(cohorts), "measured_confusion_matrices": len(result["matrices"])}))


if __name__ == "__main__":
    main()
