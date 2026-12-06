#!/usr/bin/env python3
"""Audit the supplied S01 handoff; never assign malware truth or TP/FP labels.

Uses only the Python standard library. Optional --source-root runs existing
upstream tests and local R2 boundary tests against the pinned dev source tree.
"""
from __future__ import annotations

import argparse
import csv
import hashlib
import json
import math
import os
import re
import statistics
import subprocess
import sys
from collections import Counter, defaultdict
from pathlib import Path

if __package__:
    from .lam_review_provenance import catalog_collisions, frame_errors, input_name, locked_bytes
else:
    from lam_review_provenance import catalog_collisions, frame_errors, input_name, locked_bytes

DEV_COMMIT = "4c084785baf200cba5547b4e7e5e207cd8ad2ca2"
RULES = ("t1571", "t1071_001", "t1105")
ROOT = Path(__file__).resolve().parents[1]


def read_csv(path):
    with path.open(encoding="utf-8-sig", newline="") as handle:
        return list(csv.DictReader(handle))


def write_csv(path, rows, fields):
    with path.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=fields, lineterminator="\n")
        writer.writeheader()
        writer.writerows(rows)


def dump(path, data):
    path.write_text(json.dumps(data, ensure_ascii=False, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def handoff_paths(handoff):
    """Accept the committed flat snapshot or the original external package."""
    if (handoff / "http_transaction_alert_matrix.csv").is_file():
        return handoff, handoff
    return handoff / "reports/week2/quy/generated", handoff / "reports/week2/quy"


def default_handoff(report):
    snapshot = report / "sources/handoff"
    return snapshot if snapshot.is_dir() else ROOT / "NT140_S01_WEEK1_WEEK2_HANDOFF_LAM"


def lam_review_tables(matrix, audit, frame_references=None):
    """Document Lam's decisions on supplied evidence, without rerunning detectors."""
    associated = {row["transaction_id"]: row for row in audit}
    samples = []
    for row in matrix:
        for rule, name in zip(RULES, ("R1", "R2", "R3")):
            if row[rule] != "1":
                continue
            if rule == "t1571":
                observation = "HTTP_ON_NONSTANDARD_PORT"
                evidence = "EVD-054"
                note = "Protocol/port observation supported; malicious C2 role needs separate truth."
                if row["dst_port"] == "6667":
                    evidence = "EVD-024;EVD-054"
            elif rule == "t1071_001" and row["uri_path"] == "/sn.php":
                observation = "REPEATED_LONG_HEX_QUERY"
                evidence = "EVD-008;EVD-055"
                note = "FND-002 remains provisional; periodic beaconing/C2 not confirmed by this alert."
            elif rule == "t1071_001" and row["http_host"] == "finalcortex.com":
                observation = "REPEATED_POST_GROUP"
                evidence = "EVD-011;EVD-050;EVD-054"
                note = "Dataset C2 association retained; transaction-specific C2 verdict not established."
            elif rule == "t1105":
                observation = "EXECUTABLE_RESPONSE_CANDIDATE"
                evidence = "EVD-010;EVD-054"
                note = "Executable-like transfer supported by team inventory; malware/execution not established."
            else:
                observation = "REQUIRES_CONTEXT_REVIEW"
                evidence = "EVD-054"
                note = "No additional behavioral decision is available for this cohort."
            association = associated[row["transaction_id"]]
            samples.append(dict(
                transaction_id=row["transaction_id"], rule=name,
                zeek_uid=row["zeek_uid"], http_ts_utc=row["http_ts_utc"],
                dst_ip=row["dst_ip"], dst_port=row["dst_port"],
                http_host=row["http_host"], uri_path=row["uri_path"],
                match_status=association["match_status"],
                argus_row_number=association["argus_row_number"],
                dataset_label=association["argus_label_for_review"],
                label_family=association["label_family"], observation=observation,
                evidence_ids=evidence, malware_verdict="UNADJUDICATED",
                confusion_class="N/A", review_note=note,
            ))

    # Frames below are source-reported. In particular, frame 4491 is the
    # 09:13:36.790287 request (L000076), not the first /sn.php transaction.
    definitions = [
        ("LAM-TC-01", "S01-HTTP-L000029", "2294", "2297", "88", "100", "EVD-001;EVD-024", "HTTP CB2 on 6667; R1 observation, R2 gap retained"),
        ("LAM-TC-02", "S01-HTTP-L000076", "4491", "4495", "208", "110", "EVD-003;EVD-008;EVD-055", "Repeated hex query on 888; periodicity unconfirmed"),
        ("LAM-TC-03", "S01-HTTP-L000015", "", "", "", "010", "EVD-008;EVD-055", "Repeated hex query on port 80; frame not joined"),
        ("LAM-TC-04", "S01-HTTP-L000021", "", "", "", "000", "EVD-011;EVD-054", "finalcortex GET control is outside repeated POST group"),
        ("LAM-TC-05", "S01-HTTP-L000014", "718", "899", "13", "001", "EVD-004;EVD-009", "Executable-like response /temp/3425.exe"),
        ("LAM-TC-06", "S01-HTTP-L000022", "1744", "1918", "63", "001", "EVD-010", "Executable-like response /bl/client.exe"),
        ("LAM-TC-07", "S01-HTTP-L000026", "2024", "2241", "81", "001", "EVD-010", "Executable-like response /sv/fjuivgfhurew.exe"),
        ("LAM-TC-08", "S01-HTTP-L000070", "3820", "3895", "196", "101", "EVD-025", "MZ body reported despite image suffix and MIME"),
        ("LAM-TC-09", "S01-HTTP-L000003", "171", "251", "3", "101", "EVD-053", "Manual MZ ledger with UID/FUID; execution unproven"),
        ("LAM-TC-10", "S01-HTTP-L000001", "45", "48", "0", "000", "EVD-016", "Google Update control; not independently verified Normal"),
        ("LAM-TC-11", "S01-HTTP-L000512", "63228", "63231", "3405", "010", "EVD-012;EVD-054", "First source-port-2275 HTTP POST: direct association"),
        ("LAM-TC-12", "S01-HTTP-L000656", "81166", "81169", "4302", "010", "EVD-012;EVD-054", "Later source-port-2275 HTTP POST: overlap-only association"),
    ]
    index = {row["transaction_id"]: row for row in matrix}
    cases = []
    for case, transaction, request, response, stream, expected, evidence, purpose in definitions:
        row = index[transaction]
        actual = "".join(row[rule] for rule in RULES)
        case_row = dict(
            case_id=case, transaction_id=transaction, zeek_uid=row["zeek_uid"],
            http_ts_utc=row["http_ts_utc"], request_frame=request,
            response_frame=response, tcp_stream=stream, evidence_ids=evidence,
            expected_r1=expected[0], expected_r2=expected[1], expected_r3=expected[2],
            actual_r1=actual[0], actual_r2=actual[1], actual_r3=actual[2],
            status="PASS_ARTIFACT" if actual == expected else "FAIL",
            frame_basis="SOURCE_REPORTED" if request else "NOT_JOINED",
            confusion_class="N/A", purpose=purpose,
        )
        reference = (frame_references or {}).get(transaction)
        errors = frame_errors(case_row, row, reference)
        case_row.update(frame_status="FAIL" if errors else "PASS_REFERENCE" if reference else "NOT_JOINED",
                        frame_reference=reference["reference_source"] if reference else "",
                        frame_errors="; ".join(errors))
        if errors:
            case_row["status"] = "FAIL"
        cases.append(case_row)

    targets = (
        ("R1", "Malicious C2 using HTTP on a nonstandard port", "Independently reviewed C2 transaction plus protocol/port evidence", "Legitimate HTTP on standard and nonstandard ports with compatible features"),
        ("R2", "Malicious HTTP C2 communication", "Independently reviewed C2 transaction/group with event-level membership", "Reviewed legitimate repeated HTTP/telemetry/update traffic"),
        ("R3", "Malware/tool ingress over HTTP", "Reviewed executable content and incident context establishing malicious/tool transfer", "Reviewed benign executable downloads and non-executable HTTP responses"),
    )
    readiness = []
    for rule, (name, target, positive, negative) in zip(RULES, targets):
        group = [row for row in samples if row["rule"] == name]
        readiness.append(dict(
            rule=name, source_flag=rule, target=target,
            positive_requirement=positive, negative_requirement=negative,
            primary_direct_transactions=sum(row["match_status"] == "direct_unique_start" for row in audit),
            alerted_transactions=len(group),
            alerted_direct=sum(row["match_status"] == "direct_unique_start" for row in group),
            alerted_overlap=sum(row["match_status"] == "overlap_association_only" for row in group),
            verified_normal_http_associations=sum(row["argus_label_for_review"].startswith("flow=From-Normal-") for row in audit),
            unadjudicated_alerts=len(group), tp="N/A", fp="N/A", tn="N/A", fn="N/A",
            precision="N/A", recall="N/A", f1="N/A", fpr="N/A",
            decision="DOCUMENTED_NA", reason="Rule-specific truth/adjudication and compatible negatives are incomplete; label coverage is descriptive.",
        ))

    decisions = [
        ("LAM-DEC-01", "Unique identifiers", "DECIDED", "Use canonical FND/EVD/IOC registries; resolve legacy IDs with source namespace.", "id_registry.md;finding_registry.csv;evidence_registry.csv"),
        ("LAM-DEC-02", "/sn.php finding status", "DECIDED", "FND-002 PROVISIONAL; irregular timing observed; periodic beaconing/C2 not confirmed; 8 requests per endpoint, CV 2.3546368614 and 1.1964383336.", "validation_report.md;artifacts/review_summary.json"),
        ("LAM-DEC-03", "Alignment policy", "DECIDED", "HTTP transaction is the alert unit; 1336 direct transactions form the primary descriptive cohort; 41 overlap transactions remain separate; raw association unverified.", "detection_metrics.md;artifacts/label_coverage.csv"),
        ("LAM-DEC-04", "Positive and negative policy", "POLICY_DEFINED_TRUTH_INCOMPLETE", "Use rule-specific targets; From-Botnet is not automatic C2 and HTTP-Ad/WEB/Background are not Normal.", "artifacts/metric_readiness.csv;artifacts/alert_review.csv"),
        ("LAM-DEC-05", "Benign availability", "REVIEWED_NOT_AVAILABLE", "The supplied HTTP association set contains zero From-Normal records; no compatible independent negative cohort is available.", "artifacts/review_checks.csv;data_requirements.md"),
        ("LAM-DEC-06", "Test matrix and metrics", "DELIVERED_WITH_DOCUMENTED_NA", "Twelve concrete transaction cases reviewed; Precision/Recall/F1/FPR remain N/A with per-rule reasons.", "test_matrix.md;detection_metrics.md;artifacts/lam_test_cases.csv"),
        ("LAM-DEC-07", "Evidence and label integration", "ARTIFACT_REVIEW_COMPLETE", "Retain team-reported frames and body inventory separately from computed CSV checks; all 137 alerted transaction/rule pairs have evidence context and preserved label association.", "artifacts/alert_review.csv;evidence_registry.csv;ioc_report.csv"),
        ("LAM-DEC-08", "HTTP-over-6667 gap", "RECORDED", "31 CB2 transactions: R1=31, R2=0; record the gap and recommend review to Quy; no automatic assignment of 31 false negatives.", "test_matrix.md;validation_report.md;artifacts/review_checks.csv"),
    ]
    decisions = [dict(decision_id=key, review_request=request, status=status, decision=value, references=references) for key, request, status, value, references in decisions]
    return samples, cases, readiness, decisions


def review(handoff, report, out, source_root=None):
    out.mkdir(parents=True, exist_ok=True)
    inputs = [Path(__file__), Path(__file__).with_name("lam_review_provenance.py"), report / "source_lock.json"]
    canonical_inputs = {}
    lock = json.loads((report / "source_lock.json").read_text(encoding="utf-8"))
    if lock["commit"] != DEV_COMMIT:
        raise ValueError("Source lock does not match the reviewed commit")
    for relative, metadata in {**lock["source_snapshots"], **lock.get("integration_snapshots", {})}.items():
        snapshot = report / relative
        kind = "git_blob_sha" if "git_blob_sha" in metadata else "sha256"
        canonical_inputs[snapshot] = locked_bytes(snapshot, metadata[kind], kind)
        inputs.append(snapshot)
    if source_root:
        for relative, expected in lock["git_blobs"].items():
            source = source_root / relative
            canonical_inputs[source] = locked_bytes(source, expected, "git_blob_sha")
            inputs.append(source)

    def load(path):
        inputs.append(path)
        return read_csv(path)

    generated, evidence_root = handoff_paths(handoff)
    for name, metadata in lock.get("handoff_snapshots", {}).items():
        path = (generated if name in ("http_transaction_alert_matrix.csv", "http_argus_alignment_review.csv", "label_audit_for_lam.csv", "http_alerts_long.csv", "sn_php_http_events.csv", "sn_php_beaconing_summary.csv", "executable_ingress_events.csv") else evidence_root) / name
        canonical_inputs[path] = locked_bytes(path, metadata["sha256"], "sha256")
        inputs.append(path)
    matrix = load(generated / "http_transaction_alert_matrix.csv")
    alignment = load(generated / "http_argus_alignment_review.csv")
    audit = load(generated / "label_audit_for_lam.csv")
    alerts = load(generated / "http_alerts_long.csv")
    events = load(generated / "sn_php_http_events.csv")
    sn_summary = load(generated / "sn_php_beaconing_summary.csv")
    exe = load(generated / "executable_ingress_events.csv")
    ledger = load(evidence_root / "packet_mz_evidence.csv")
    pe = load(report / "sources/http_pe_responses.csv")
    finding_registry = load(report / "finding_registry.csv")
    evidence_registry = load(report / "evidence_registry.csv")
    finding_aliases = load(report / "finding_aliases.csv")
    evidence_aliases = load(report / "evidence_aliases.csv")
    frame_references = {r["transaction_id"]: r for r in load(report / "sources/frame_reference.csv")}
    catalogs = sorted((report / "sources/catalogs").glob("S??_packet_evidence.md"))
    id_audit = catalog_collisions(evidence_registry, evidence_aliases, catalogs)
    checks = []

    def check(case, description, expected, actual, source):
        passed = expected == actual
        checks.append(dict(case_id=case, description=description, expected=json.dumps(expected, ensure_ascii=False, sort_keys=True), actual=json.dumps(actual, ensure_ascii=False, sort_keys=True), status="PASS_ARTIFACT" if passed else "FAIL", source=source))

    def flags(row):
        return tuple(int(row[key]) for key in RULES)

    ids = [r["transaction_id"] for r in matrix]
    check("DATA-01", "HTTP transaction universe and unique IDs", [1377, 1377], [len(matrix), len(set(ids))], "http_transaction_alert_matrix.csv")
    check("DATA-02", "Binary flags and single infected originator", True, all(r[k] in ("0", "1") for r in matrix for k in RULES) and {r["src_ip"] for r in matrix} == {"147.32.84.165"}, "http_transaction_alert_matrix.csv")
    check("DATA-03", "Transaction IDs agree across matrix/alignment/audit", True, set(ids) == {r["transaction_id"] for r in alignment} == {r["transaction_id"] for r in audit} and len(alignment) == len(audit) == len(set(ids)), "matrix + alignment + audit")
    index = {r["transaction_id"]: r for r in matrix}
    check("DATA-04", "Flags unchanged during alignment and label audit", True, all(flags(r) == flags(index[r["transaction_id"]]) for r in alignment + audit), "matrix + alignment + audit")
    aligned_index = {r["transaction_id"]: r for r in alignment}
    check("DATA-07", "Audit preserves association and recomputes any-alert correctly", True, all(r["match_status"] == aligned_index[r["transaction_id"]]["match_status"] and r["argus_label_for_review"] == aligned_index[r["transaction_id"]]["argus_label_for_review"] and int(r["any_alert"]) == int(any(flags(r))) for r in audit), "alignment + label_audit_for_lam.csv")
    counts = {key: sum(int(r[key]) for r in matrix) for key in RULES}
    check("DATA-05", "Rule-hit and transaction totals", {"hits": 137, "alerted": 122, "unalerted": 1255, "double": 15}, {"hits": sum(counts.values()), "alerted": sum(any(flags(r)) for r in matrix), "unalerted": sum(not any(flags(r)) for r in matrix), "double": sum(sum(flags(r)) == 2 for r in matrix)}, "http_transaction_alert_matrix.csv")
    long_hits = Counter((r["transaction_id"], r["rule"]) for r in alerts)
    expected_hits = Counter((r["transaction_id"], name) for r in matrix for key, name in zip(RULES, ("T1571", "T1071.001", "T1105")) if int(r[key]))
    check("DATA-06", "Long alert table preserves every transaction/rule pair once", True, long_hits == expected_hits, "http_alerts_long.csv")
    check("R1-01", "Nonstandard HTTP port flag matches configured allowlist", {"hits": 52, "mismatches": 0}, {"hits": counts["t1571"], "mismatches": sum(int(r["t1571"]) != (int(r["dst_port"]) not in {80, 443, 8080}) for r in matrix)}, "http_transaction_alert_matrix.csv")
    port6667 = [r for r in matrix if r["dst_port"] == "6667"]
    check("R1-02", "HTTP-over-6667 cohort", [31, 17, 31], [len(port6667), len({r["dst_ip"] for r in port6667}), sum(int(r["t1571"]) for r in port6667)], "matrix; EVD-024")
    post = [r for r in matrix if r["http_host"] == "finalcortex.com" and r["http_method"] == "POST" and r["uri_path"] == "/snapbn/gate.php"]
    check("R2-01", "Repeated finalcortex POST cohort triggers R2", [53, 53], [len(post), sum(int(r["t1071_001"]) for r in post)], "matrix; EVD-011/EVD-050")
    get = [r for r in matrix if r["http_host"] == "finalcortex.com" and r["uri_path"] == "/snapbn/ip.php"]
    check("R2-02", "Initial GET does not satisfy repeated POST rule", [1, [[0, 0, 0]]], [len(get), [list(flags(r)) for r in get]], "matrix; EVD-011")
    sn = [r for r in matrix if r["uri_path"] == "/sn.php"]
    check("R2-03", "Long-hex HTTP cohorts trigger independently of low CV", [16, 16, 8], [len(sn), sum(int(r["t1071_001"]) for r in sn), sum(int(r["t1571"]) for r in sn)], "matrix; EVD-008/EVD-055")
    check("GAP-01", "Current R2 has no alert for the distributed CB2 cohort", [31, 0], [len(port6667), sum(int(r["t1071_001"]) for r in port6667)], "matrix; EVD-024; coverage gap, no FN assignment")
    bd = [r for r in matrix if r["uri_path"] == "/bd.jpg"]
    check("R3-01", "JPEG-named executable-like response alerts on R1 and R3", [1, [[1, 0, 1]]], [len(bd), [list(flags(r)) for r in bd]], "matrix; EVD-025")
    exe_keys = {(r["zeek_uid"], r["dst_ip"], r["dst_port"], r["uri_path"], r["timestamp_utc"]) for r in exe}
    flagged_keys = {(r["zeek_uid"], r["dst_ip"], r["dst_port"], r["uri_path"], r["http_ts_utc"]) for r in matrix if r["t1105"] == "1"}
    check("R3-02", "Executable candidate events equal normalized R3 events", [16, True], [len(exe), exe_keys == flagged_keys], "executable_ingress_events.csv + matrix")
    check("R3-03", "Supplied executable metadata has success/body/FUID/zero missing bytes", True, all(200 <= int(r["http_status"]) < 300 and int(r["response_body_len"]) > 0 and r["response_fuids"] == r["files_log_matched_fuids"] != "" and float(r["files_seen_bytes"]) == float(r["files_total_bytes"]) and float(r["files_missing_bytes"]) == 0 for r in exe), "executable_ingress_events.csv; raw files.log not re-read")
    check("R3-04", "Detector metadata keeps packet verification and execution separate", True, all(r["raw_mz_verified"] == r["download_complete_verified"] == r["execution_verified"] == "no" for r in exe), "executable_ingress_events.csv")
    evidence_keys = {(r["zeek_uid"], r["dst_ip"], r["dst_port"], r["uri_path"]) for r in ledger}
    ledger_keys = {(r["zeek_uid"], r["dst_ip"], r["dst_port"], r["uri_path"]) for r in matrix if r["mz_packet_verified"] == "yes"}
    check("R3-05", "Manual two-response MZ ledger joins without expanding scope", [2, True, [251, 60954]], [len(ledger), evidence_keys == ledger_keys, sorted(int(r["response_frame"]) for r in ledger)], "packet_mz_evidence.csv + matrix; EVD-053")
    check("R3-06", "Forensic response inventory has 16 bodies and 12 reported hashes", [16, 12, True], [len(pe), len({r["body_sha256"] for r in pe}), all(r["is_mz"].lower() == "true" and r["body_prefix_hex"].lower().startswith("4d5a") and r["body_bytes_observed"] == r["content_length"] for r in pe)], "sources/http_pe_responses.csv; body bytes not recomputed")
    statuses = Counter(r["match_status"] for r in alignment)
    check("GT-01", "Direct and overlap transaction cohorts stay separate", {"direct_unique_start": 1336, "overlap_association_only": 41}, dict(statuses), "http_argus_alignment_review.csv")
    by_uid = {}
    for row in alignment:
        identity = (row["match_status"], row["argus_row_number"])
        if row["zeek_uid"] in by_uid and by_uid[row["zeek_uid"]] != identity:
            raise ValueError("Inconsistent connection association for " + row["zeek_uid"])
        by_uid[row["zeek_uid"]] = identity
    check("GT-02", "Transaction count is not connection count", [1236, 1195, 41], [len(by_uid), sum(v[0] == "direct_unique_start" for v in by_uid.values()), sum(v[0] == "overlap_association_only" for v in by_uid.values())], "alignment; one connection may hold multiple HTTP transactions")
    direct_claims = [value[1] for value in by_uid.values() if value[0] == "direct_unique_start"]
    check("GT-03", "Each direct Argus row is claimed by one Zeek connection", True, len(direct_claims) == len(set(direct_claims)), "http_argus_alignment_review.csv")
    reuse = [r for r in alignment if r["src_port"] == "2275" and r["dst_ip"] == "31.192.109.167"]
    check("GT-04", "Source-port reuse keeps later POST as overlap association", [2, ["direct_unique_start", "overlap_association_only"], 1], [len(reuse), sorted(r["match_status"] for r in reuse), len({r["argus_row_number"] for r in reuse})], "alignment; EVD-012")
    check("GT-05", "Actual handoff contains zero From-Normal HTTP associations", [1377, 0], [sum(r["argus_label_for_review"].startswith("flow=From-Botnet-") for r in alignment), sum(r["argus_label_for_review"].startswith("flow=From-Normal-") for r in alignment)], "alignment; dataset labels are not rule-specific truth")
    cv_results = []
    for row in sn_summary:
        times = sorted(float(r["ts"]) for r in events if (r["dst_ip"], r["dst_port"], r["host"]) == (row["dst_ip"], row["dst_port"], row["host"]))
        intervals = [b - a for a, b in zip(times, times[1:]) if b > a]
        cv = statistics.pstdev(intervals) / statistics.mean(intervals)
        cv_results.append(dict(dst_ip=row["dst_ip"], dst_port=row["dst_port"], requests=len(times), positive_intervals=len(intervals), cv=cv, interpretation=row["interpretation"]))
        check("TIME-" + row["dst_port"], "Recompute /sn.php CV at " + row["dst_ip"], True, len(times) == int(row["request_count"]) == 8 and math.isclose(cv, float(row["cv_population"]), rel_tol=1e-12) and row["interpretation"] == "insufficient_observations", "sn_php_http_events.csv + sn_php_beaconing_summary.csv")
    for kind, rows, field in [("FND", finding_registry, "canonical_id"), ("EVD", evidence_registry, "canonical_id")]:
        check("ID-" + kind, "Unique canonical registry IDs", True, len(rows) == len({r[field] for r in rows}), kind + " registry")
    for kind, aliases, registry in [("FND", finding_aliases, finding_registry), ("EVD", evidence_aliases, evidence_registry)]:
        valid = {r["canonical_id"] for r in registry}
        check("ALIAS-" + kind, "Namespace + legacy ID resolves uniquely to known canonical ID", True, len(aliases) == len({(r["source_namespace"], r["legacy_id"]) for r in aliases}) and all(r["canonical_id"] in valid for r in aliases), kind + " aliases")
    known_findings = {r["canonical_id"] for r in finding_registry}
    known_evidence = {r["canonical_id"] for r in evidence_registry}
    check("ID-LINKS", "Finding/evidence references are complete", True, all(set(r["evidence_ids"].split(";")) <= known_evidence for r in finding_registry) and all(set(r["finding_ids"].split(";")) <= known_findings for r in evidence_registry), "finding_registry.csv + evidence_registry.csv")
    check("ID-CATALOG", "Lam allocations do not collide with merged S01/S04/S13 catalogs", [[], []], [id_audit["conflicts"], id_audit["duplicate_catalog_ids"]], "sources/catalogs/*_packet_evidence.md; integration_commit=" + lock["integration_commit"])
    if (report / "ioc_report.csv").is_file():
        iocs = load(report / "ioc_report.csv")
        check("IOC-IDS", "IOC IDs unique and original 14 IDs preserved", True, len(iocs) == len({r["ioc_id"] for r in iocs}) and {f"IOC-{i:03d}" for i in range(1, 15)} <= {r["ioc_id"] for r in iocs}, "ioc_report.csv")
        check("IOC-LINKS", "IOC references resolve through canonical registries", True, all(set(r["related_finding_id"].split(";")) <= known_findings and set(r["related_evidence_id"].split(";")) <= known_evidence for r in iocs), "ioc_report.csv")
        check("IOC-CORRECTION", "Corrected payload domain is used in values", True, all("nomcom.com" not in r["ioc_value"] for r in iocs) and any(r["ioc_value"] == "nocomcom.com" for r in iocs), "ioc_report.csv")
    coverage = []
    for name, cohort in [("ALL_ASSOCIATIONS", audit), ("DIRECT_ONLY", [r for r in audit if r["match_status"] == "direct_unique_start"])]:
        for family in sorted({r["label_family"] for r in cohort}):
            group = [r for r in cohort if r["label_family"] == family]
            hit = sum(any(flags(r)) for r in group)
            coverage.append(dict(cohort=name, label_family=family, transactions=len(group), any_alert=hit, **{k: sum(int(r[k]) for r in group) for k in RULES}, coverage_pct=round(100 * hit / len(group), 2)))
    def findings(row):
        result = []
        if row["dst_port"] == "6667": result.append("FND-001")
        if row["uri_path"] == "/sn.php": result.append("FND-002")
        if row["t1105"] == "1": result.append("FND-003")
        if row["http_host"] == "finalcortex.com": result.append("FND-004")
        if row["http_host"] == "cr-tools.clients.google.com": result.append("NOTE-002")
        return ";".join(result)
    vectors = [dict(transaction_id=r["transaction_id"], zeek_uid=r["zeek_uid"], http_ts_utc=r["http_ts_utc"], dst_ip=r["dst_ip"], dst_port=r["dst_port"], http_host=r["http_host"], uri_path=r["uri_path"], **{k:r[k] for k in RULES}, canonical_findings=findings(r), evidence_basis="supplied_artifacts", scoring_status="NOT_SCORED") for r in matrix if any(flags(r)) or r in get or r["http_host"] == "cr-tools.clients.google.com"]
    sample_review, lam_cases, readiness, decisions = lam_review_tables(matrix, audit, frame_references)
    inputs.extend(evidence_root / name for name in ("handoff_to_lam.md", "review_with_lam.md"))
    check("LAM-CASES", "Twelve Lam cases match rule flags and independent HTTP frame references", [12, 0], [len(lam_cases), sum(row["status"] == "FAIL" for row in lam_cases)], "artifacts/lam_test_cases.csv + sources/frame_reference.csv")
    check("LAM-ALERTS", "Every alerted transaction/rule pair has one contextual review entry", True, {(row["transaction_id"], row["rule"]) for row in sample_review} == {(row["transaction_id"], name) for row in matrix for key, name in zip(RULES, ("R1", "R2", "R3")) if row[key] == "1"} and len(sample_review) == 137, "artifacts/alert_review.csv + HTTP matrix")
    check("LAM-FRAME", "Frame 4491 joins by request timestamp and endpoints to L000076", True, any(row["frame"] == "4491" and row["timestamp_utc"] == index["S01-HTTP-L000076"]["http_ts_utc"].replace("+00:00", "Z") and row["source"] == index["S01-HTTP-L000076"]["src_ip"] and row["destination"] == index["S01-HTTP-L000076"]["dst_ip"] for row in read_csv(report / "sources/thi_malware_timeline.csv")), "sources/thi_malware_timeline.csv + HTTP matrix")
    test_results = []
    lam_test_results = []
    if source_root:
        env = dict(os.environ, PYTHONDONTWRITEBYTECODE="1")
        logs = []
        for pattern in ("test_align_http_argus.py", "test_executable_ingress_detector.py", "test_normalize_http_alerts.py"):
            test_path = source_root / "tests" / pattern
            if not test_path.is_file(): raise FileNotFoundError(test_path)
            command = [sys.executable, "-m", "unittest", "discover", "-s", str(source_root / "tests"), "-p", pattern, "-v"]
            result = subprocess.run(command, cwd=source_root, env=env, text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=60)
            logs.append(pattern + "\n" + result.stdout)
            test_results.append(dict(test_file=pattern, status="PASS_SYNTHETIC" if result.returncode == 0 else "FAIL", tests_run=int(re.search(r"Ran (\d+) tests?", result.stdout).group(1)) if re.search(r"Ran (\d+) tests?", result.stdout) else 0))
            inputs.append(test_path)
        inputs.extend(source_root / p for p in ("src/detection/executable_ingress_detector.py", "src/evaluation/align_http_argus.py", "src/evaluation/normalize_http_alerts.py"))
        (out / "synthetic_tests.log").write_text("\n".join(logs), encoding="utf-8")
        boundary_test = ROOT / "tests/test_http_web_behavior_detector.py"
        inputs.append(boundary_test)
        boundary_env = dict(env, NT140_SOURCE_ROOT=str(source_root))
        command = [sys.executable, "-m", "unittest", "discover", "-s", str(boundary_test.parent), "-p", boundary_test.name, "-v"]
        result = subprocess.run(command, cwd=ROOT, env=boundary_env, text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=60)
        count_match = re.search(r"Ran (\d+) tests?", result.stdout)
        tests_run = int(count_match.group(1)) if count_match else 0
        lam_test_results.append(dict(test_file=boundary_test.name, status="PASS_SYNTHETIC" if result.returncode == 0 and tests_run > 0 else "FAIL", tests_run=tests_run))
        (out / "lam_synthetic_tests.log").write_text(result.stdout, encoding="utf-8")
    else:
        test_results.append(dict(status="NOT_RUN", reason="Pass --source-root for pinned dev checkout"))
        lam_test_results.append(dict(status="NOT_RUN", reason="Pass --source-root for pinned dev source tree"))
    summary = dict(source_commit=DEV_COMMIT, analysis_basis="Supplied CSVs and optional synthetic fixtures; no raw PCAP/Zeek/Argus rerun", http_transactions=len(matrix), zeek_connection_uids=len(by_uid), rule_hits=counts, distinct_alerted_transactions=sum(any(flags(r)) for r in matrix), transactions_by_alert_count=dict(sorted(Counter(sum(flags(r)) for r in matrix).items())), alignment_transactions=dict(statuses), alerted_alignment=dict(Counter(r["match_status"] for r in alignment if any(flags(r)))), verified_normal_http_associations=0, sn_php=cv_results, artifact_checks=dict(Counter(c["status"] for c in checks)), upstream_synthetic_tests=test_results, metrics_status="DOCUMENTED_NA: supplied alert CSVs reviewed; rule-specific truth, event adjudication, and compatible negative evidence are incomplete")
    summary["lam_synthetic_tests"] = lam_test_results
    summary["lam_role_review"] = dict(review_requests=len(decisions), concrete_test_cases=len(lam_cases), reviewed_alert_rule_pairs=len(sample_review), distinct_alerted_transactions=len({row["transaction_id"] for row in sample_review}), metric_decision="DOCUMENTED_NA", scope="Review supplied team evidence; no dataset preparation, detector changes, or raw pipeline run")
    summary["evidence_catalog_review"] = dict(integration_commit=lock["integration_commit"], **id_audit)
    manifest = []
    for path in sorted(set(inputs)):
        data = canonical_inputs[path] if path in canonical_inputs else path.read_bytes().replace(b"\r\n", b"\n")
        name = input_name(path, ROOT, report, handoff, source_root, lock["git_blobs"])
        manifest.append(dict(path=name, size_bytes=len(data), sha256=hashlib.sha256(data).hexdigest(), hash_basis="source-lock" if path in canonical_inputs else "lf-normalized-utf8"))
    manifest.sort(key=lambda entry: entry["path"])
    write_csv(out / "review_checks.csv", checks, ["case_id", "description", "expected", "actual", "status", "source"])
    write_csv(out / "test_vectors.csv", vectors, list(vectors[0]))
    write_csv(out / "label_coverage.csv", coverage, list(coverage[0]))
    for name, rows in (("alert_review.csv", sample_review), ("lam_test_cases.csv", lam_cases), ("metric_readiness.csv", readiness), ("review_decisions.csv", decisions)):
        write_csv(out / name, rows, list(rows[0]))
    dump(out / "review_summary.json", summary)
    dump(out / "input_manifest.json", dict(source_commit=DEV_COMMIT, integration_commit=lock["integration_commit"], path_format="POSIX relative; source-root/ maps to --source-root; report-root/ and handoff-root/ map to external overrides", hash_policy="Pinned bytes for source-lock inputs; CRLF-to-LF normalization for other UTF-8 text inputs", inputs=manifest))
    failed = [r["case_id"] for r in checks if r["status"] == "FAIL"] + [r["test_file"] for r in test_results + lam_test_results if r["status"] == "FAIL"]
    print(json.dumps(dict(artifact_checks=summary["artifact_checks"], synthetic_tests=test_results, lam_synthetic_tests=lam_test_results, output=str(out), failed=failed), ensure_ascii=False))
    return 1 if failed else 0


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--handoff-root", type=Path)
    parser.add_argument("--report-root", type=Path, default=ROOT / "reports/week2/lam")
    parser.add_argument("--out", type=Path)
    parser.add_argument("--source-root", type=Path)
    args = parser.parse_args()
    return review((args.handoff_root or default_handoff(args.report_root)).resolve(), args.report_root.resolve(), (args.out or args.report_root / "generated").resolve(), args.source_root.resolve() if args.source_root else None)


if __name__ == "__main__":
    raise SystemExit(main())
