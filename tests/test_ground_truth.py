import csv
import gzip
import json
import random
import sys
import unittest
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
GT = ROOT / "ground_truth"
sys.path.insert(0, str(GT))

import build_ground_truth as build  # noqa: E402
import evaluate as ev  # noqa: E402

FLOW = {"min_high_volume_payload_bytes": 10485760, "min_flood_originator_packets": 500, "min_flood_duration_seconds": 1,
        "min_flood_packets_per_second": 100, "max_flood_response_packet_ratio": .05, "min_exfil_payload_bytes": 1048576,
        "min_exfil_transfer_payload_bytes": 65536, "min_exfil_transfers": 3, "min_exfil_outbound_fraction": .9}


def req(frame, t, src="147.32.84.165", uri="/a"):
    return dict(frame=frame, t=t, src=src, sport="1", dst="9.9.9.9", dport="80", method="GET", host="h", uri=uri)


def row(i, t, src="147.32.84.165", path="/a"):
    return dict(transaction_id=f"T{i}", http_ts_utc=ev.datetime.fromtimestamp(t, ev.timezone.utc).isoformat(), src_ip=src, src_port="1",
                dst_ip="9.9.9.9", dst_port="80", http_method="GET", http_host="h:80", uri_path=path)


def conn(op=1, rp=0, ob=0, rb=0, d=10.):
    return dict(op=op, rp=rp, ob=ob, rb=rb, t0=0., t1=d)


class MetricTests(unittest.TestCase):
    def test_unknown_prediction_is_abstention_not_true_negative(self):
        m = ev.metrics("s", "S04", "RULE-006", [("POSITIVE", "ALERT")] + [("NEGATIVE", "NO_ALERT")] * 21 + [("NEGATIVE", "UNKNOWN")] * 6)
        self.assertEqual((m["tp"], m["tn"], m["abstain"], m["decision_coverage"]), (1, 21, 6, "0.7857"))

    def test_unresolved_alerts_widen_precision(self):
        m = ev.metrics("s", "S", "T1105", [("POSITIVE", "ALERT")] * 34 + [("UNKNOWN", "ALERT")] * 2)
        self.assertEqual((m["precision_known"], m["precision_min"], m["precision_max"], m["truth_complete"]), ("1.0000", "0.9444", "1.0000", "no"))


class CrosswalkTests(unittest.TestCase):
    def test_source_ip_is_part_of_identity(self):
        self.assertEqual(ev.crosswalk([row(1, 100)], [req(5, 100, src="212.117.171.138")]), {})

    def test_record_order_does_not_change_result(self):
        matrix = [row(i, 100 + i * 3) for i in range(5)] + [row(9, 500, path="/v2/*http://x")]
        reqs = [req(10 + i, 100.15 + i * 3) for i in range(5)] + [req(90, 500, uri="/v2/*http%3A//x?q=1")]
        want = {f"T{i}": 10 + i for i in range(5)} | {"T9": 90}
        for seed in range(20):
            random.Random(seed).shuffle(matrix)
            random.Random(seed + 99).shuffle(reqs)
            self.assertEqual({k: v[0] for k, v in ev.crosswalk(matrix, reqs).items()}, want)

    def test_unequal_cluster_is_left_unjoined(self):
        self.assertEqual(ev.crosswalk([row(1, 100)], [req(1, 100), req(2, 100.1)]), {})
        self.assertEqual(ev.crosswalk([row(1, 100), row(2, 100.1)], [req(1, 100)]), {})

    def test_ambiguous_pairs_do_not_get_an_order_based_match(self):
        for delta in (0, .2):
            matrix = [row(1, 100), row(2, 100 + delta), row(3, 105)]
            requests = [req(10, 100.15), req(11, 100.15 + delta), req(12, 105)]
            for ordered in (requests, requests[::-1]):
                self.assertEqual(ev.crosswalk(matrix, ordered), {"T3": (12, 0.)})

    def test_duplicate_ids_or_frames_across_keys_are_excluded(self):
        matrix = [row(1, 100), row(2, 110, path="/b")]
        requests = [req(10, 100), req(10, 110, uri="/b")]
        self.assertEqual(ev.crosswalk(matrix, requests), {})
        requests[1]["frame"] = 11
        matrix[1]["transaction_id"] = "T1"
        self.assertEqual(ev.crosswalk(matrix, requests), {})


class WindowTests(unittest.TestCase):
    def label(self, *conns):
        return ev.outbound_truth(list(conns), FLOW)[1]

    def test_volume_is_summed_over_window(self):
        self.assertEqual(self.label(*[conn(ob=3_000_000)] * 4)["RULE-006"], "POSITIVE")
        self.assertEqual(self.label(conn(ob=3_000_000))["RULE-006"], "NEGATIVE")

    def test_near_threshold_is_unknown(self):
        self.assertEqual(self.label(conn(ob=10_400_000))["RULE-006"], "UNKNOWN")

    def test_flood_needs_rate_count_and_silence(self):
        self.assertEqual(self.label(conn(op=5000))["RULE-007"], "POSITIVE")
        self.assertEqual(self.label(conn(op=5000, rp=4000))["RULE-007"], "NEGATIVE")
        self.assertEqual(self.label(conn(op=499, d=1.5))["RULE-007"], "NEGATIVE")


class BeaconTests(unittest.TestCase):
    P = {"min_connections": 10, "min_positive_intervals": 5, "min_observation_seconds": 120, "burst_gap_seconds": 1, "min_burst_gap_fraction": .6,
         "min_median_iat_seconds": 5, "max_median_iat_seconds": 900, "max_iat_cv": .3, "min_response_fraction": .5}

    def test_syn_retransmission_is_not_a_new_start(self):
        conns = [dict(t0=i * 300., rp=1, syns=[(i * 300., "1"), (i * 300. + 3, "1")]) for i in range(12)]
        self.assertEqual(ev.beacon_truth(conns, self.P)[1], "POSITIVE")
        for c in conns:
            c["syns"][1] = (c["t0"] + 3, "2")  # sequence number mới: hai cách đếm mâu thuẫn
        self.assertEqual(ev.beacon_truth(conns, self.P)[1], "UNKNOWN")


class DecoderTests(unittest.TestCase):
    def test_retransmission_adds_no_payload(self):
        state = {}
        self.assertEqual([build.new_bytes(state, True, s, n) for s, n in ((2**32 - 50, 100), (2**32 - 50, 100), (50, 10), (0, 0))], [100, 0, 10, 0])

    def test_cb2(self):
        plain = b"c=8&p=1&u=2&v=3425&b=0&d=1&s=9&e=C:\\a.exe&g=init\0"
        self.assertIn("v=3425", build.cb2_decode("/?" + bytes(x ^ 0x5A for x in plain).hex()))
        self.assertIsNone(build.cb2_decode("/?" + "41" * 40))

    def test_truncated_pe(self):
        ok = [(1, 0., "1.1.1.1", b"HTTP/1.1 200 OK\r\nContent-Length: 9\r\n\r\nMZ\x90")]
        self.assertTrue(build.partial_pe(ok))
        self.assertFalse(build.partial_pe([(1, 0., "1.1.1.1", b"HTTP/1.1 404 Not Found\r\n\r\nMZ")]))


class PublishedOutputTests(unittest.TestCase):
    def test_one_request_frame_per_event_and_unmatched_truth_is_unknown(self):
        rows = ev.read_csv(GT / "rule_truth_http.csv")
        owners = {}
        for r in rows:
            if not r["request_frame"]:
                self.assertEqual((r["truth"], r["verdict"]), ("UNKNOWN", "TRUTH_UNKNOWN"))
                continue
            key = r["scenario"], r["request_frame"]
            self.assertEqual(owners.setdefault(key, r["event_id"]), r["event_id"])

    def test_s04_population(self):
        rows = [r for r in ev.read_csv(GT / "window_truth.csv") if r["scenario"] == "S04" and r["rule"] in ("RULE-006", "RULE-007") and r["prediction"] != "NOT_PUBLISHED"]
        for rule, want in (("RULE-006", dict(TP=1, TN=21, ABSTAIN=6)), ("RULE-007", dict(TP=1, TN=27))):
            self.assertEqual(Counter(r["verdict"] for r in rows if r["rule"] == rule), want)
        for r in rows:
            m = json.loads(r["measured"])
            if r["truth"] == "NEGATIVE":  # cận trên: mọi gói IP cùng cặp host trên toàn capture, không chỉ flow đã ghép
                self.assertLess(m["all_packets_src_to_dst"], FLOW["min_flood_originator_packets"])
                self.assertLess(m["all_ip_bytes_src_to_dst"], FLOW["min_high_volume_payload_bytes"])
            elif r["human_review"]:
                self.assertTrue(r["human_review"].startswith(r["truth"]))

    def test_candidates_match_contract_but_are_not_certified(self):
        with gzip.open(GT / "truth_candidates.csv.gz", "rt", encoding="utf-8") as fh:
            rows = list(csv.DictReader(fh))
        locks = {r["rule_id"]: r["lock_id"] for r in json.loads((ROOT / ev.ADJ / "config.json").read_text(encoding="utf-8"))["rules"]}
        self.assertEqual(len({(r["event_id"], r["rule_id"]) for r in rows}), len(rows))
        self.assertTrue(all(r["rule_lock_id"] == locks[r["rule_id"]] for r in rows))
        self.assertEqual({r["independent_verification"] for r in rows}, {ev.VERIFICATION})

    def test_every_dev_ledger_case_has_a_truth_row(self):
        with gzip.open(GT / "truth_candidates.csv.gz", "rt", encoding="utf-8") as fh:
            have = {(r["event_id"], r["rule_id"]) for r in csv.DictReader(fh)}
        ledger = ev.read_csv(ROOT / ev.ADJ / "adjudication_ledger.csv")
        self.assertEqual(len(ledger), 499)
        self.assertFalse({(r["event_id"], r["rule_id"]) for r in ledger} - have)

    def test_flow_catalog(self):
        for sid, n in (("S01", 15617), ("S04", 172), ("S13", 78653)):
            with gzip.open(GT / f"flows_{sid}.csv.gz", "rt", encoding="utf-8") as fh:
                rows = list(csv.DictReader(fh))
            self.assertEqual((len(rows), len({r["flow_id"] for r in rows})), (n, n))
            self.assertTrue(all(r["gt_label"] for r in rows))


if __name__ == "__main__":
    unittest.main()
