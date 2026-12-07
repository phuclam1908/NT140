from argparse import Namespace
import csv
import json
from pathlib import Path
import tempfile
import unittest

from src.analysis.week3_detection import load_experiment, rule_matrix, run_scenario
from src.detection.http_web_behavior_detector import query_features
from src.evaluation.align_http_argus import classify_connections
from src.evaluation.normalize_http_alerts import COLUMNS, LONG_COLUMNS, read_csv


class Week3DetectionTest(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.repo = Path(directory.name)
        self.logs = self.repo / "logs"
        self.logs.mkdir()
        self.scenario = {"infected": ["192.0.2.1"], "slug": "fixture", "zeek_dir": "logs",
                         "pcap_sha256": "fixture"}
        self.args = Namespace(source_ip=None, zeek_dir=None, argus=None, mz_ledger=None,
                              argus_timezone=None, version="baseline")
        self.conn = {"uid": "connection", "id.orig_h": "192.0.2.1", "id.resp_h": "192.0.2.2",
                     "id.orig_p": 23411, "id.resp_p": 6667, "proto": "tcp", "ts": 10.0}
        self.write_log("conn.log", [self.conn])

    def write_log(self, name, rows):
        (self.logs / name).write_text("".join(json.dumps(row) + "\n" for row in rows))

    def scenario_run(self, sid, directory, experiment=None):
        out = self.repo / directory
        result, _, alignment, _ = run_scenario(self.repo, sid, self.scenario, self.args, out, experiment)
        return result, alignment, out

    def test_scenario_ids_overlap_and_file_mime(self):
        self.write_log("http.log", [{"uid": "connection", "ts": 10.0, "method": "GET", "uri": "/resource",
                                     "status_code": 200, "resp_fuids": ["f2"], "response_body_len": 500}])
        self.write_log("files.log", [{"fuid": "f1", "mime_type": "text/plain"},
                                     {"fuid": "f2", "mime_type": "application/x-dosexec"}])
        ids = set()
        for sid in ("S01", "S13"):
            r, a, out = self.scenario_run(sid, sid)
            tx = read_csv(out / "http_transaction_alert_matrix.csv")[0]
            ev = read_csv(out / "executable_ingress_events.csv")[0]
            self.assertEqual(r["rule_hits"], 2)
            self.assertEqual(r["unique_alerted"], 1)
            self.assertEqual(a["status"], "INPUT_MISSING")
            self.assertEqual(ev["files_log_matched_fuids"], "f2")
            self.assertEqual(tx["mz_packet_verified"], "not_reviewed")
            ids.add(tx["transaction_id"])
        self.assertEqual(ids, {"S01-HTTP-L000001", "S13-HTTP-L000001"})

    def test_empty_missing_invalid_and_confirmed(self):
        r, _, _ = self.scenario_run("S04", "missing")
        self.assertEqual(r["status"], "INPUT_MISSING")
        self.write_log("http.log", [])
        r, _, _ = self.scenario_run("S04", "unproven")
        self.assertEqual(r["status"], "EXTRACTION_INCOMPLETE")
        for name, content in {"extraction_complete.txt": "image", "pcap.sha256": "fixture  pcap",
                              "capture_info.txt": "fixture", "tshark_http_frames.txt": ""}.items():
            (self.logs / name).write_text(content)
        r, a, out = self.scenario_run("S04", "confirmed")
        self.assertEqual((r["status"], a["status"]), ("NOT_APPLICABLE", "NOT_APPLICABLE"))
        self.assertEqual(r["http_transactions"], 0)
        for filename, columns in (("http_alerts_long.csv", LONG_COLUMNS),
                                  ("http_transaction_alert_matrix.csv", COLUMNS)):
            with (out / filename).open(newline="") as stream:
                self.assertEqual(list(csv.reader(stream)), [columns])
        (self.logs / "http.log").write_text("{invalid")
        r, _, _ = self.scenario_run("S04", "invalid")
        self.assertEqual(r["status"], "EXECUTION_FAILED")

    def test_undefined_denominator_is_not_zero_performance(self):
        r = {"scenario": "S04", "status": "NOT_APPLICABLE", "reason": "Empty cohort",
             "http_transactions": 0, "t1571": 0, "t1071_001": 0, "t1105": 0}
        matrix = list(rule_matrix(r, {"status": "NOT_APPLICABLE"}, {}))
        self.assertEqual(len(matrix), 3)
        for row in matrix:
            self.assertEqual(row["alert_coverage_pct"], "")
            self.assertTrue(all(row[metric] == "N/A" for metric in ("precision", "recall", "f1", "fpr")))

    def test_bare_hex_respects_exact_group_boundaries(self):
        hex_value = "a" * 64
        self.assertEqual(query_features("/?" + hex_value, 64)[1], [])
        self.assertEqual(query_features("/?" + hex_value, 64, include_bare=True), ("/", [("(bare)", hex_value)], ["(bare)"]))
        self.write_log("conn.log", [self.conn, self.conn | {"uid": "second", "id.resp_h": "192.0.2.3"}])
        groups = [("connection", "target.example", 4), ("connection", "other.example", 3),
                  ("second", "target.example", 3)]
        events = [{"uid": uid, "host": host, "method": "POST", "ts": float(index),
                   "uri": "/?" + f"{index:064x}"}
                  for uid, host, count in groups for index in range(1, count + 1)]
        events += [{"uid": "connection", "host": "target.example", "method": "GET", "ts": float(index),
                    "uri": f"/health?build={index}"} for index in range(20)]
        self.write_log("http.log", events)
        baseline, _, _ = self.scenario_run("S13", "baseline")
        config = load_experiment(Path(__file__).resolve().parents[1])
        experimental, _, out = self.scenario_run("S13", "experimental", config)
        self.assertEqual((baseline["t1071_001"], experimental["t1071_001"]), (0, 4))
        [group] = read_csv(out / "web_behavior_alerts.csv")
        self.assertEqual((group["http_host"], group["uri_path"]), ("target.example", "/"))
        alerted = [row for row in read_csv(out / "http_transaction_alert_matrix.csv") if row["t1071_001"] == "1"]
        self.assertEqual([row["http_log_line"] for row in alerted], ["1", "2", "3", "4"])
        self.assertNotIn(f"{1:064x}", (out / "web_behavior_alerts.csv").read_text())

    def test_ambiguous_zeek_claim_blocks_other_direct_claim(self):
        key = ("192.0.2.1", 2312, "192.0.2.2", 80, "tcp")
        conns = {"ambiguous": {"key": key, "start": 12, "end": 13},
                 "unique": {"key": key, "start": 9, "end": 10}}
        flows = [{"id": 1, "start": 10, "end": 11}, {"id": 2, "start": 14, "end": 15}]
        result = classify_connections(conns, {key: flows}, {key: [10, 14]}, 2)
        self.assertEqual(result["ambiguous"]["status"], "ambiguous_start")
        self.assertEqual(result["unique"]["status"], "ambiguous_multi_claim")
