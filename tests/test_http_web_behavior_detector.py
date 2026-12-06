"""R2 boundary checks with synthetic Zeek metadata; no CTU-13 truth labels.

Run in an upstream checkout, or set NT140_SOURCE_ROOT to the pinned source tree.
All inputs and generated detector outputs live in a temporary directory.
"""
import contextlib
import importlib.util
import io
import json
import os
import statistics
import tempfile
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
SOURCE_ROOT = Path(os.environ.get("NT140_SOURCE_ROOT", ROOT))
SPEC = importlib.util.spec_from_file_location(
    "lam_r2_under_test", SOURCE_ROOT / "src/detection/http_web_behavior_detector.py"
)
DETECTOR = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(DETECTOR)

HEX_SIGNAL = "repeated_long_hex_query"
POST_SIGNAL = "repeated_post_with_low_to_moderate_cv"


def hex_events(count=4, length=64, unique=3):
    return [
        {"uri": "/collect?token=" + format(i % unique + 1, f"0{length}x")}
        for i in range(count)
    ]


def post_events(count=10):
    return [{"method": "POST", "ts": i} for i in range(count)]


class HttpWebBehaviorBoundaryTests(unittest.TestCase):
    def detect(self, events):
        with tempfile.TemporaryDirectory() as temp:
            repo = Path(temp)
            logs = repo / "data/processed/scenario-01-neris/zeek"
            logs.mkdir(parents=True)
            conns, http = {}, []
            for i, event in enumerate(events):
                uid = event.get("uid", f"SYNTHETIC-{i}")
                conns[uid] = {
                    "uid": uid, "id.orig_h": "147.32.84.165",
                    "id.resp_h": event.get("dst", "203.0.113.10"),
                    "id.resp_p": 80, "proto": "tcp",
                    "conn_state": "SF", "resp_pkts": 1,
                }
                http.append({
                    "uid": uid, "ts": event.get("ts", i),
                    "host": "telemetry.example", "uri": event.get("uri", "/collect"),
                    "method": event.get("method", "GET"), "status_code": 200,
                })
            for name, rows in (("conn.log", conns.values()), ("http.log", http)):
                (logs / name).write_text(
                    "".join(json.dumps(row) + "\n" for row in rows), encoding="utf-8"
                )
            with contextlib.redirect_stdout(io.StringIO()):
                return DETECTOR.detect(
                    repo, "147.32.84.165", min_requests=4, min_hex_len=64,
                    min_hex_fraction=0.75, min_post_requests=10,
                    min_post_fraction=0.8, max_post_cv=0.8, burst_gap_s=60,
                )

    def assert_signal(self, events, signal):
        rows = self.detect(events)
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["triggered_signals"], signal)
        self.assertEqual(rows[0]["classification"], "candidate_needs_review")
        self.assertEqual(rows[0]["validation_status"], "unvalidated")
        return rows[0]

    def test_hex_three_requests_do_not_trigger(self):
        self.assertEqual(self.detect(hex_events(count=3)), [])

    def test_hex_four_requests_trigger(self):
        row = self.assert_signal(hex_events(count=4), HEX_SIGNAL)
        self.assertEqual(row["request_count"], 4)

    def test_hex_63_characters_do_not_trigger(self):
        self.assertEqual(self.detect(hex_events(length=63)), [])

    def test_hex_64_characters_trigger(self):
        row = self.assert_signal(hex_events(length=64), HEX_SIGNAL)
        self.assertEqual(row["long_hex_value_max_length"], 64)

    def test_hex_two_unique_values_do_not_trigger(self):
        self.assertEqual(self.detect(hex_events(unique=2)), [])

    def test_hex_three_unique_values_trigger(self):
        row = self.assert_signal(hex_events(unique=3), HEX_SIGNAL)
        self.assertEqual(row["long_hex_value_unique_count"], 3)

    def test_hex_fraction_below_three_quarters_does_not_trigger(self):
        self.assertEqual(self.detect(hex_events(count=3) + [{"uri": "/collect"}] * 2), [])

    def test_hex_fraction_at_three_quarters_triggers_whole_group(self):
        row = self.assert_signal(hex_events(count=3) + [{"uri": "/collect"}], HEX_SIGNAL)
        self.assertEqual(row["request_count"], 4)
        self.assertEqual(row["long_hex_request_count"], 3)
        self.assertEqual(row["long_hex_request_fraction"], 0.75)

    def test_post_nine_requests_do_not_trigger(self):
        self.assertEqual(self.detect(post_events(count=9)), [])

    def test_post_ten_requests_trigger(self):
        row = self.assert_signal(post_events(count=10), POST_SIGNAL)
        self.assertEqual(row["post_request_count"], 10)

    def test_post_fraction_below_four_fifths_does_not_trigger(self):
        self.assertEqual(self.detect(post_events(count=11) + [{"ts": i} for i in range(11, 15)]), [])

    def test_post_fraction_at_four_fifths_triggers(self):
        events = post_events(count=12) + [{"ts": i} for i in range(12, 15)]
        row = self.assert_signal(events, POST_SIGNAL)
        self.assertEqual(row["post_request_fraction"], 0.8)
        self.assertEqual(row["request_count"], 15)

    def cv_events(self, high):
        # Eight intervals of 1 and eight of `high`: CV = (high - 1)/(high + 1).
        # At high=9, integer timestamps give population CV exactly 0.8.
        timestamps = [0]
        for interval in [1, high] * 8:
            timestamps.append(timestamps[-1] + interval)
        return [{"method": "POST", "ts": ts} for ts in timestamps]

    def test_post_cv_below_point_eight_triggers(self):
        row = self.assert_signal(self.cv_events(8.99), POST_SIGNAL)
        self.assertLess(row["cv_population"], 0.8)

    def test_post_cv_at_point_eight_triggers(self):
        row = self.assert_signal(self.cv_events(9), POST_SIGNAL)
        self.assertEqual(row["cv_population"], 0.8)
        self.assertEqual(row["positive_interval_count"], 16)

    def test_post_cv_above_point_eight_does_not_trigger(self):
        self.assertEqual(self.detect(self.cv_events(9.01)), [])

    def test_key_only_hex_query_does_not_trigger(self):
        events = [{"uri": "/collect?" + format(i + 1, "064x")} for i in range(4)]
        self.assertEqual(self.detect(events), [])

    def test_requests_to_different_peers_are_not_pooled(self):
        events = hex_events()
        for i, event in enumerate(events):
            event["dst"] = f"203.0.113.{10 + i // 2}"
        self.assertEqual(self.detect(events), [])

    def test_persistent_connection_counts_transactions(self):
        events = [dict(event, uid="SHARED") for event in hex_events()]
        row = self.assert_signal(events, HEX_SIGNAL)
        self.assertEqual(row["request_count"], 4)
        self.assertEqual(row["unique_uid_count"], 1)

    def test_post_cv_requires_two_positive_intervals(self):
        events = [{"method": "POST", "ts": 0} for _ in range(9)]
        self.assertEqual(self.detect(events + [{"method": "POST", "ts": 1}]), [])

    def test_post_cv_ignores_duplicate_timestamps(self):
        events = [{"method": "POST", "ts": 0} for _ in range(8)]
        row = self.assert_signal(events + post_events(count=3)[1:], POST_SIGNAL)
        self.assertEqual(row["positive_interval_count"], 2)
        self.assertEqual(row["duplicate_or_nonpositive_interval_count"], 7)
        self.assertEqual(row["cv_population"], 0.0)

    def test_post_cv_uses_all_methods_in_group(self):
        # POST alone is regular; the three later GETs keep the POST fraction at
        # 0.8 but make the group's timing irregular enough to suppress R2.
        events = post_events(count=12) + [{"ts": i} for i in (1000, 1001, 1002)]
        intervals = [b["ts"] - a["ts"] for a, b in zip(events, events[1:])]
        self.assertGreater(statistics.pstdev(intervals) / statistics.mean(intervals), 0.8)
        self.assertEqual(self.detect(events), [])


if __name__ == "__main__":
    unittest.main()
