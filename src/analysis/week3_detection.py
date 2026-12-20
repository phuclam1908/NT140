"""Run the Week 2 HTTP detectors with scenario-specific inputs and outputs."""
import argparse
from collections import Counter
from contextlib import redirect_stdout
import hashlib
import ipaddress
import json
from pathlib import Path
from shutil import copyfile
import subprocess
import sys
from tempfile import TemporaryDirectory
from zoneinfo import ZoneInfo

from src.detection import executable_ingress_detector, http_nonstandard_port, http_web_behavior_detector
from src.evaluation import align_http_argus as argus, label_coverage_report, normalize_http_alerts
from src.evaluation.normalize_http_alerts import WEB_STANDARD_PORTS, normalize, read_json_lines, write_csv
from src import week3_cli
from src.analysis import week3_traffic

MIN_BODY_BYTES = 1
RULES = {"t1571": "T1571", "t1071_001": "T1071.001", "t1105": "T1105"}
TOTAL_FIELDS = ["scenario", "version", "status", "reason", "http_transactions", "http_uids", "files_log_available",
                *RULES, "rule_hits", "unique_alerted", "mz_matches"]
MATRIX_FIELDS = ["scenario", "rule", "status", "http_transactions", "hits", "alert_coverage_pct",
                 "direct_hits", "overlap_hits", "precision", "recall", "f1", "fpr", "reason"]
ALIGNMENT_FIELDS = ["scenario", "version", "status", "direct_transactions", "overlap_transactions",
                    "other_transactions", "direct_connection_uids", "overlap_connection_uids"]


def dump(path, data):
    path.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")


def fingerprint(path, repo):
    if not path or not path.is_file():
        return None
    with path.open("rb") as stream:
        return {"path": str(path.relative_to(repo) if path.is_relative_to(repo) else path),
                "sha256": hashlib.file_digest(stream, "sha256").hexdigest(),
                "size": path.stat().st_size}


def route(repo, path):
    return repo / path.expanduser() if path is not None else None


def absence_confirmed(scenario, logs):
    marker, sha, capture, requests = (logs / name for name in (
        "extraction_complete.txt", "pcap.sha256", "capture_info.txt", "tshark_http_frames.txt"))
    return (all(path.is_file() for path in (marker, sha, capture, requests))
            and marker.read_text().strip()
            and capture.read_text().strip()
            and sha.read_text().split()[:1] == [scenario["pcap_sha256"]]
            and not requests.read_text().strip())


def run_scenario(repo, sid, scenario, args, out, experiment):
    hosts = sorted({str(ipaddress.ip_address(host)) for host in (args.source_ip or scenario["infected"])})
    logs = route(repo, args.zeek_dir) or repo / scenario["zeek_dir"]
    label_paths = sorted((repo / "data/raw" / scenario["slug"] / "labeled-flows").glob("*.binetflow*"))
    labels = route(repo, args.argus) or (label_paths[0] if len(label_paths) == 1 else None)
    default_mz = repo / "reports/week2/quy/packet_mz_evidence.csv"
    ledger = route(repo, args.mz_ledger)
    # The Week 2 ledger identifies the original Zeek extraction's UIDs.
    if ledger is None and sid == "S01" and args.zeek_dir is None and default_mz.is_file():
        ledger = default_mz
    zone = args.argus_timezone or ("Europe/Prague" if sid == "S01" and args.argus is None else None)
    result = {"scenario": sid, "version": args.version}
    provenance = {"hosts": hosts, "zeek_dir": str(logs), "argus_timezone": zone}
    alignment = {"scenario": sid, "version": args.version, "status": "NOT_APPLICABLE"}
    per_rule = {}
    out.mkdir()
    with (out / "execution.log").open("w", encoding="utf-8") as log, redirect_stdout(log):
        try:
            provenance["inputs"] = [fingerprint(p, repo) for p in (labels, ledger) if p]
            provenance["zeek_inputs"] = [fingerprint(p, repo) for p in sorted(logs.iterdir())
                                         if p.is_file()] if logs.is_dir() else []
            conn, http = logs / "conn.log", logs / "http.log"
            if not conn.is_file():
                result.update(status="INPUT_MISSING", reason="conn.log missing")
                return result, provenance, alignment, per_rule
            conn_records = {row["uid"]: row.get("service", "") for _, row in read_json_lines(conn)}
            if not conn_records:
                result.update(status="EXTRACTION_INCOMPLETE", reason="conn.log has no connection records")
                return result, provenance, alignment, per_rule
            sha = logs / "pcap.sha256"
            if sha.is_file():
                if sha.read_text().split()[:1] != [scenario["pcap_sha256"]]:
                    result.update(status="EXTRACTION_INCOMPLETE", reason="PCAP hash does not match scenario")
                    return result, provenance, alignment, per_rule
                marker = logs / "extraction_complete.txt"
                if not marker.is_file() or not marker.read_text().strip():
                    result.update(status="EXTRACTION_INCOMPLETE", reason="Extraction completion marker missing or empty")
                    return result, provenance, alignment, per_rule
            http_uids = {row["uid"] for _, row in read_json_lines(http)} if http.is_file() else set()
            if http_uids - conn_records.keys():
                result.update(status="EXTRACTION_INCOMPLETE", reason="HTTP UIDs missing from conn.log")
                return result, provenance, alignment, per_rule
            has_http = bool(http_uids)
            if not has_http and any("http" in service.split(",") for service in conn_records.values()):
                result.update(status="EXTRACTION_INCOMPLETE", reason="Zeek identified HTTP service but has no HTTP records")
                return result, provenance, alignment, per_rule
            if not has_http and not absence_confirmed(scenario, logs):
                status = "EXTRACTION_INCOMPLETE" if http.is_file() else "INPUT_MISSING"
                result.update(status=status, reason="Empty or missing HTTP log without verified extraction and packet cross-check")
                return result, provenance, alignment, per_rule
            with TemporaryDirectory(prefix="http-input-", dir=out) as tmp:
                detector_logs = logs
                if not has_http and not http.is_file():
                    detector_logs = Path(tmp)
                    copyfile(conn, detector_logs / "conn.log")
                    (detector_logs / "http.log").touch()
                    if (logs / "files.log").is_file():
                        copyfile(logs / "files.log", detector_logs / "files.log")
                http_nonstandard_port.run(repo, hosts, WEB_STANDARD_PORTS, logs=detector_logs, outdir=out)
                http_web_behavior_detector.detect(repo, hosts, **http_web_behavior_detector.WEEK2_PARAMETERS,
                                                  logs=detector_logs, outdir=out, experiment=experiment)
                executable_ingress_detector.run(repo, hosts, MIN_BODY_BYTES, logs=detector_logs, outdir=out)
                rows, alerts = normalize(repo, hosts, scenario=sid, logs=detector_logs, outdir=out, mz_ledger=ledger)
        except (OSError, ValueError, KeyError, TypeError, OverflowError) as exc:
            print(f"{type(exc).__name__}: {exc}")
            result.update(status="EXECUTION_FAILED", reason=f"{type(exc).__name__}; see execution.log")
            return result, provenance, alignment, per_rule

        result.update(files_log_available=(logs / "files.log").is_file(), http_transactions=len(rows), http_uids=len({r["zeek_uid"] for r in rows}),
                      rule_hits=len(alerts), unique_alerted=len({r["transaction_id"] for r in alerts}),
                      mz_matches=sum(r["mz_packet_verified"] == "yes" for r in rows),
                      **{rule: sum(r[rule] for r in rows) for rule in RULES})
        if not rows:
            result.update(status="NOT_APPLICABLE", reason="No HTTP transactions in selected origin cohort")
        else:
            result.update(status="SUCCESS_WITH_ALERTS" if alerts else "SUCCESS_NO_ALERTS", reason="")
        if rows and not (labels and labels.is_file() and zone):
            alignment["status"] = "INPUT_MISSING" if not labels or not labels.is_file() else "TIMEZONE_UNVERIFIED"
        elif rows:
            try:
                ZoneInfo(zone)
                conns = argus.load_zeek_connections(conn, {r["zeek_uid"] for r in rows})
                flows, bykey, starts = argus.load_argus(labels, {c["key"] for c in conns.values()}, zone)
                matches = argus.classify_connections(conns, bykey, starts, 2.0)
                associated = argus.align(rows, conns, matches, use_s01_policy=sid == "S01")
                write_csv(out / "http_argus_alignment_review.csv", argus.OUTPUT_FIELDS, associated)
                summary = argus.analyze(associated, matches, len(flows), scenario=sid, timezone_name=zone)
                dump(out / "http_argus_alignment_summary.json", summary)
                label_coverage_report.summarize_alignment(associated, out / "label_coverage_summary.csv")
                per_rule = summary["per_rule"]
                tx, conn_counts = (Counter(summary[f"alignment_status_{unit}"])
                                   for unit in ("transactions", "unique_zeek_connections"))
                alignment.update(status="ASSOCIATED_FOR_REVIEW",
                                 direct_transactions=tx["direct_unique_start"],
                                 overlap_transactions=tx["overlap_association_only"],
                                 other_transactions=len(rows) - tx["direct_unique_start"] - tx["overlap_association_only"],
                                 direct_connection_uids=conn_counts["direct_unique_start"],
                                 overlap_connection_uids=conn_counts["overlap_association_only"])
            except (OSError, ValueError, KeyError, TypeError, OverflowError) as exc:
                print(f"Alignment {type(exc).__name__}: {exc}")
                alignment["status"] = "EXECUTION_FAILED"
    return result, provenance, alignment, per_rule


def rule_matrix(result, alignment, review):
    sid = result["scenario"]
    for key, rule in RULES.items():
        n, hits = result.get("http_transactions"), result.get(key)
        status = result["status"]
        if n:
            status = "SUCCESS_WITH_ALERTS" if hits else "SUCCESS_NO_ALERTS"
        metric_reasons = {
            "t1571": "Independent benign and malicious non-standard HTTP verdicts unavailable",
            "t1071_001": "Independently adjudicated C2 and non-C2 HTTP transactions unavailable",
            "t1105": "Independently adjudicated malicious/benign transfers and missed-transfer cohort unavailable",
        }
        reason = result["reason"] or metric_reasons[key]
        if alignment["status"] in {"INPUT_MISSING", "TIMEZONE_UNVERIFIED", "EXECUTION_FAILED"}:
            reason += f". Argus association: {alignment['status']}"
        label_counts = review.get(key, {})
        yield {"scenario": sid, "rule": rule, "status": status, "http_transactions": n,
                       "hits": hits, "alert_coverage_pct": round(100 * hits / n, 6) if n else "",
                       "direct_hits": label_counts.get("direct_start_matches", ""),
                       "overlap_hits": label_counts.get("overlap_associations", ""),
                       "precision": "N/A", "recall": "N/A", "f1": "N/A", "fpr": "N/A",
                       "reason": reason}


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--repo", type=Path, default=Path.cwd())
    p.add_argument("--scenario", action="append")
    p.add_argument("--version", choices=("baseline", "experimental"), default="baseline")
    p.add_argument("--out", type=Path, default=Path("reports/week3/quy/generated"))
    p.add_argument("--zeek-dir", type=Path)
    p.add_argument("--source-ip", action="append", help="Repeat to select multiple originators")
    p.add_argument("--argus", type=Path)
    p.add_argument("--argus-timezone", help="Verified IANA timezone for Argus StartTime")
    p.add_argument("--mz-ledger", type=Path)
    args = p.parse_args()
    repo = args.repo.expanduser().resolve()
    scenarios = json.loads((repo / "configs/scenarios.json").read_text())["scenarios"]
    if unknown := set(args.scenario or ()) - scenarios.keys():
        p.error(f"Unknown scenario(s): {sorted(unknown)}")
    selected = list(dict.fromkeys(args.scenario or scenarios))
    if len(selected) > 1 and any((args.zeek_dir, args.source_ip, args.argus, args.argus_timezone, args.mz_ledger)):
        p.error("Input overrides require exactly one scenario")
    experiment = load_experiment(repo) if args.version == "experimental" else None
    git_status = subprocess.check_output(["git", "status", "--porcelain=v1", "--untracked-files=all"],
                                         cwd=repo, text=True).splitlines()
    out = route(repo, args.out) / args.version
    try:
        out.mkdir(parents=True)
    except FileExistsError:
        p.error(f"Output already exists: {out}. Choose a fresh --out.")
    manifest = {"python": sys.version, "version": args.version, "argv": sys.argv[1:],
                "commit": subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=repo, text=True).strip(),
                "config": fingerprint(repo / "configs/scenarios.json", repo), "experimental_parameters": experiment,
                "git_dirty": bool(git_status), "git_status": git_status,
                "experimental_config": fingerprint(repo / "configs/week3_http_experimental.json", repo) if experiment is not None else None,
                "week2_rule_parameters": {"standard_ports": sorted(WEB_STANDARD_PORTS),
                    "min_body_bytes": MIN_BODY_BYTES, **http_web_behavior_detector.WEEK2_PARAMETERS},
                "sources": [fingerprint(Path(module.__file__), repo) for module in
                            (http_nonstandard_port, http_web_behavior_detector, executable_ingress_detector, argus,
                             normalize_http_alerts, label_coverage_report, week3_traffic, week3_cli, sys.modules[__name__])],
                "dataset_manifest": fingerprint(repo / "datasets/dataset_manifest.csv", repo), "scenarios": {}}
    totals, matrix, alignment_rows = [], [], []
    for sid in selected:
        result, provenance, alignment, review = run_scenario(repo, sid, scenarios[sid], args, out / sid, experiment)
        totals.append(result)
        alignment_rows.append(alignment)
        manifest["scenarios"][sid] = {**provenance, "result": result, "alignment": alignment}
        matrix.extend(rule_matrix(result, alignment, review))
        print(sid, result["status"], alignment["status"])
    dump(out / "run_manifest.json", manifest)
    write_csv(out / f"cross_scenario_{args.version}.csv", TOTAL_FIELDS, totals, lineterminator="\n")
    write_csv(out / "cross_scenario_rule_matrix.csv", MATRIX_FIELDS, matrix, lineterminator="\n")
    write_csv(out / "alignment_summary.csv", ALIGNMENT_FIELDS, alignment_rows, lineterminator="\n")
    return int(any(r["status"] in {"INPUT_MISSING", "EXTRACTION_INCOMPLETE", "EXECUTION_FAILED"}
                   for r in totals) or any(r["status"] == "EXECUTION_FAILED" for r in alignment_rows))


def load_experiment(repo):
    config = json.loads((repo / "configs/week3_http_experimental.json").read_text())
    if config is None:
        raise ValueError("Experimental config must be a JSON object")
    http_web_behavior_detector.validate_experiment(config)
    return config


if __name__ == "__main__":
    raise SystemExit(main())
