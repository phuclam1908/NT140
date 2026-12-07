import json
from pathlib import Path
import subprocess
import sys

import pytest

from src.analysis.week3_detection import rule_matrix, run_scenario
from src.analysis.week3_traffic import analyze, compare_versions
from src.detection.http_web_behavior_detector import WEEK2_PARAMETERS, detect, query_features
from src.evaluation.normalize_http_alerts import COLUMNS, LONG_COLUMNS, read_csv, write_csv

REPO = Path(__file__).resolve().parents[1]
HOST = "192.0.2.1"
CONN = {"uid": "uid", "id.orig_h": HOST, "id.orig_p": 1234, "id.resp_h": "192.0.2.2",
        "id.resp_p": 888, "proto": "tcp", "ts": 100.0}


@pytest.fixture
def logs(tmp_path):
    folder = tmp_path / "zeek"
    folder.mkdir()
    write_log(folder / "conn.log", [CONN])
    return folder


def write_log(path, rows):
    path.write_text("".join(json.dumps(row) + "\n" for row in rows))


@pytest.mark.parametrize("case,expected", [
    ("irregular", True), ("browser", False), ("small", False),
    ("invalid_size", False), ("coincident", False), ("invalid_status", False),
    ("absent_ua", False), ("absent_status", False), ("absent_size", False),
    ("few_posts", False), ("post_fraction", False),
])
def test_irregular_post_evidence(tmp_path, logs, case, expected):
    stamps = [100] * 12 if case == "coincident" else [*range(100, 111), 400]
    size = {"small": 100, "invalid_size": "invalid"}.get(case, 200000)
    events = [{"uid": "uid", "ts": stamp, "method": "POST", "uri": "/submit",
               "response_body_len": size, "status_code": 2000 if case == "invalid_status" else 200,
               "user_agent": "Browser" if case == "browser" else ""} for stamp in stamps]
    absent = {"absent_ua": "user_agent", "absent_status": "status_code", "absent_size": "response_body_len"}
    if case in absent:
        for event in events:
            del event[absent[case]]
    if case == "few_posts":
        events = events[:8] + events[-1:]
    if case == "post_fraction":
        for event in events[:3]:
            event["method"] = "GET"
    write_log(logs / "http.log", events)
    config = json.loads((REPO / "configs/week3_http_experimental.json").read_text())
    rows = detect(tmp_path, HOST, **WEEK2_PARAMETERS, logs=logs, outdir=tmp_path, experiment=config)
    assert bool(rows) is expected
    if expected:
        assert not detect(tmp_path, HOST, **WEEK2_PARAMETERS, logs=logs, outdir=tmp_path / "baseline")
        assert rows[0]["triggered_signals"] == "irregular_post_with_large_successful_responses_and_blank_ua"


def test_experiment_config_and_bare_token_names(tmp_path, logs):
    with pytest.raises(ValueError, match="threshold keys"):
        detect(tmp_path, HOST, **WEEK2_PARAMETERS, logs=logs, experiment={})
    assert query_features("/?debug&" + "a" * 64, 64, include_bare=True)[2] == ["debug", "(bare)"]


def test_nonempty_http_rejects_wrong_capture(tmp_path, logs):
    from argparse import Namespace
    write_log(logs / "http.log", [{"uid": "uid", "ts": 100.0}])
    (logs / "pcap.sha256").write_text("wrong  input.pcap\n")
    (logs / "extraction_complete.txt").write_text("zeek\n")
    args = Namespace(source_ip=None, zeek_dir=logs, argus=None, mz_ledger=None,
                     argus_timezone=None, version="baseline")
    scenario = {"infected": [HOST], "slug": "fixture", "pcap_sha256": "expected"}
    result, _, _, _ = run_scenario(tmp_path, "S04", scenario, args, tmp_path / "run", None)
    assert result["status"] == "EXTRACTION_INCOMPLETE"
    assert result["reason"] == "PCAP hash does not match scenario"


def test_external_logs_and_host_specific_timing(tmp_path, logs):
    repo = tmp_path / "repo"
    repo.mkdir()
    run = repo / "run"
    capture = logs / "capture_info.txt"
    capture.write_text("Capture duration: 3600 seconds\n")
    matrix = run / "S99" / "http_transaction_alert_matrix.csv"
    rows = [{"src_ip": HOST, "dst_ip": "192.0.2.2", "dst_port": 888, "proto": "tcp",
             "uri_path": "/", "http_host": host, "http_ts_utc": f"2020-01-01T00:00:{t:02d}+00:00"}
            for host, times in [("a.example", [0, 2, 4, 6]), ("b.example", [1, 5, 9, 13])]
            for t in times]
    write_csv(matrix, COLUMNS, rows)
    scenario = {"zeek_dir": "missing", "out": "missing", "infected": ["192.0.2.9"]}
    prov = {"zeek_dir": str(logs), "hosts": [HOST], "result": {"status": "SUCCESS_WITH_ALERTS"}}
    traffic, dists, timing = analyze(repo, "S99", scenario, run, prov)
    assert traffic["metadata_source"] == str(capture)
    assert {d["direction"] for d in dists} == {"outbound"}
    assert {r["http_host"]: r["iat_mean"] for r in timing} == {"a.example": 2.0, "b.example": 4.0}
    capture.write_text("Capture duration: 0 seconds\n")
    assert analyze(repo, "S99", scenario, run, prov)[0]["status"] == "INVALID_CAPTURE_DURATION"
    capture.unlink()
    assert analyze(repo, "S99", scenario, run, prov)[0]["status"] == "INPUT_MISSING"


def test_before_after_status_and_deltas(tmp_path):
    baseline, exp = tmp_path / "before", tmp_path / "after"
    status = {"hosts": [HOST], "zeek_inputs": [],
              "result": {"status": "SUCCESS_WITH_ALERTS"}}
    data = {"S99": status, "S04": {"result": {"status": "NOT_APPLICABLE"}}}
    for root, ids in [(baseline, ["one", "two"]), (exp, ["two", "three"])]:
        write_csv(root / "S99/http_alerts_long.csv", LONG_COLUMNS,
                  [{"transaction_id": tx, "rule": "T1571"} for tx in ids])
    compare_versions(baseline, exp, data, data)
    output = exp / "before_after.csv"
    rows = read_csv(output)
    alert = next(r for r in rows if r["scenario"] == "S99" and r["rule"] == "T1571")
    assert (alert["added"], alert["removed"]) == ("1", "1")
    assert all(r["baseline_hits"] == "" and r["baseline_status"] == "NOT_APPLICABLE"
               for r in rows if r["scenario"] == "S04")
    assert b"\r\n" not in output.read_bytes()
    experimental_other_host = {**data, "S99": status | {"hosts": ["192.0.2.9"]}}
    with pytest.raises(ValueError, match="origin cohort"):
        compare_versions(baseline, exp, data, experimental_other_host)


def test_alignment_failure_reason():
    result = {"scenario": "S99", "status": "SUCCESS_NO_ALERTS", "reason": "", "http_transactions": 1,
              "t1571": 0, "t1071_001": 0, "t1105": 0}
    assert all("EXECUTION_FAILED" in row["reason"] for row in
               rule_matrix(result, {"status": "EXECUTION_FAILED"}, {}))


def test_standalone_pipeline_routes_all_six_clis(tmp_path, logs):
    out = tmp_path / "output"
    write_log(logs / "http.log", [{"uid": "uid", "ts": 100.0, "method": "GET", "uri": "/test"}])
    argus = tmp_path / "argus.csv"
    argus.write_text("StartTime,Dur,Proto,SrcAddr,Sport,DstAddr,Dport,Label\n"
                     "1970/01/01 00:01:40.000000,1,tcp,192.0.2.1,1234,192.0.2.2,888,example\n")
    for script, flags in [
        ("detection/http_nonstandard_port.py", []),
        ("detection/http_web_behavior_detector.py", []),
        ("detection/executable_ingress_detector.py", []),
        ("evaluation/normalize_http_alerts.py", []),
        ("evaluation/align_http_argus.py", ["--argus", str(argus), "--argus-timezone", "UTC"]),
        ("evaluation/label_coverage_report.py", []),
    ]:
        run = subprocess.run([sys.executable, str(REPO / "src" / script), "--repo", str(tmp_path),
                              "--scenario", "S99", "--zeek-dir", str(logs), "--outdir", str(out),
                              "--source-ip", HOST, "--source-ip", "192.0.2.5", *flags],
                             capture_output=True, text=True)
        assert run.returncode == 0, (script, run.stdout, run.stderr)
    [tx] = read_csv(out / "http_transaction_alert_matrix.csv")
    assert tx["transaction_id"] == "S99-HTTP-L000001"
    [association] = read_csv(out / "label_coverage_summary.csv")
    assert association["match_status"] == "direct_unique_start"
    assert not (tmp_path / "reports").exists()


def test_label_coverage_accepts_explicit_alignment_for_unconfigured_scenario(tmp_path):
    source = tmp_path / "alignment.csv"
    out = tmp_path / "summary"
    row = {"transaction_id": "S99-HTTP-L000001", "src_ip": HOST,
           "match_status": "direct_unique_start", "argus_label_for_review": "example",
           "argus_row_number": "2", "t1571": "1", "t1071_001": "0", "t1105": "0"}
    write_csv(source, list(row), [row])
    command = [sys.executable, str(REPO / "src/evaluation/label_coverage_report.py"),
               "--repo", str(tmp_path), "--scenario", "S99", "--outdir", str(out)]
    rejected = subprocess.run(command, capture_output=True, text=True)
    assert rejected.returncode == 2
    assert "Unknown scenario S99" in rejected.stderr
    accepted = subprocess.run([*command, "--input", str(source)], capture_output=True, text=True)
    assert accepted.returncode == 0, accepted.stderr
    [coverage] = read_csv(out / "label_coverage_summary.csv")
    assert coverage["transactions"] == "1"
    assert coverage["t1571"] == "1"


@pytest.mark.parametrize("query", ["a" * 63, "a" * 63 + "G", "a" * 64 + "%zz",
                                   "a" * 32 + "\t" + "a" * 32])
def test_invalid_bare_hex(query):
    assert query_features("/?" + query, 64, include_bare=True)[1] == []


@pytest.mark.parametrize("count,unique,named,expected", [
    (3, 3, False, False), (4, 2, False, False),
    (4, 3, False, True), (4, 3, True, True),
])
def test_hex_group_thresholds(tmp_path, logs, count, unique, named, expected):
    config = json.loads((REPO / "configs/week3_http_experimental.json").read_text())
    key = "id=" if named else ""
    write_log(logs / "http.log",
              [{"uid": "uid", "ts": 100 + i, "method": "POST",
                "uri": f"/?{key}{i % unique:064x}"} for i in range(count)])
    experimental = detect(tmp_path, HOST, **WEEK2_PARAMETERS, logs=logs, outdir=tmp_path,
                          experiment=config)
    baseline = detect(tmp_path, HOST, **WEEK2_PARAMETERS, logs=logs, outdir=tmp_path / "baseline")
    assert bool(experimental) is expected
    assert bool(baseline) is (expected and named)

def test_argus_alignment_accepts_complete_explicit_inputs_for_unknown_scenario(tmp_path, logs):
    matrix = tmp_path / "matrix.csv"
    argus = tmp_path / "argus.csv"
    out = tmp_path / "review"
    write_csv(matrix, COLUMNS, [
        {"transaction_id": "S99-HTTP-L000001", "zeek_uid": "uid", "src_ip": HOST,
         "src_port": 1234, "dst_ip": "192.0.2.2", "dst_port": 888, "proto": "tcp",
         "t1571": "1", "t1071_001": "0", "t1105": "0"},
    ])
    argus.write_text("StartTime,Dur,Proto,SrcAddr,Sport,DstAddr,Dport,Label\n"
                     "1970/01/01 00:01:40.000000,1,tcp,192.0.2.1,1234,192.0.2.2,888,example\n")
    command = [sys.executable, str(REPO / "src/evaluation/align_http_argus.py"),
               "--repo", str(tmp_path), "--scenario", "S99", "--outdir", str(out)]
    inputs = {"--matrix": matrix.name, "--conn": "zeek/conn.log",
              "--argus": argus.name, "--argus-timezone": "UTC"}
    for missing in inputs:
        flags = [item for flag, value in inputs.items() if flag != missing for item in (flag, value)]
        rejected = subprocess.run([*command, *flags], capture_output=True, text=True)
        assert rejected.returncode == 2
        assert "Unknown scenario S99" in rejected.stderr
        assert not out.exists()
    flags = [item for pair in inputs.items() for item in pair]
    accepted = subprocess.run([*command, *flags], capture_output=True, text=True)
    assert accepted.returncode == 0, accepted.stderr
    [association] = read_csv(out / "http_argus_alignment_review.csv")
    assert association["transaction_id"] == "S99-HTTP-L000001"
    assert association["match_status"] == "direct_unique_start"
