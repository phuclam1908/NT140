"""Offline Section 4 regressions with synthetic Zeek metadata only."""
import csv
from datetime import datetime, timedelta
from hashlib import sha256
import json

import pytest

from scripts.section4_controls import (
    CDN, DOWNLOAD, FAST_DNS, FAST_HTTP, FLOOD, ORIGIN, PERIODIC, UPDATE, UPLOAD, connection, controls, transaction,
)
from src import behavioral_cli as cli


def write_log(path, records):
    path.write_text("".join(json.dumps(row) + "\n" for row in records), encoding="utf-8")
    return path


def run(log, tmp_path, module="beaconing", name="run", *extra):
    out = tmp_path / name
    flag = "--dns-log" if module == "dns_anomaly" else "--conn-log"
    code = cli.main(["--scenario", "TEST", "--module", module, flag, str(log), "--out", str(out), *extra])
    results = json.loads((out / "execution_matrix.json").read_text())
    units_path = out / "TEST" / module / "units.jsonl"
    units = [json.loads(line) for line in units_path.read_text().splitlines()]
    return code, results[0], units


def test_beacon_duplicate_rows_equal_timestamps_sort_and_reverse(tmp_path):
    records = [connection(f"connection-{i}", i * 30) for i in range(12)]
    records.extend([records[0], connection("distinct-same-start", 0)])
    records.extend(connection(f"reverse-{i}", i * 30, ORIGIN, **{"id.orig_h": PERIODIC}) for i in range(4))
    _, result, rows = run(write_log(tmp_path / "conn.log", reversed(records)), tmp_path)
    fwd = next(row for row in rows if row["source"] == ORIGIN)
    rev = next(row for row in rows if row["source"] == PERIODIC)
    features = fwd["features"]
    assert features["connection_count"] == 13
    assert features["observation_seconds"] == 330
    assert features["iat_mean"] == features["iat_median"] == 30
    assert features["iat_std_population"] == features["iat_cv"] == 0
    assert features["duplicate_timestamps"] == features["exact_duplicate_rows"] == 1
    assert features["positive_intervals"] == 11
    assert fwd["alert_status"] == "ALERT"
    assert rev["destination"] == ORIGIN
    assert rev["features"]["timing_observation"] == "INSUFFICIENT_OBSERVATIONS"
    assert result["alerts"] == 1


def test_beacon_uncertain_bursts_and_unknown_response(tmp_path):
    burst, duplicates, missing = "198.51.100.100", "198.51.100.101", "198.51.100.102"
    records = [connection(f"b{i}", i / 2, burst) for i in range(12)]
    records += [connection(f"d{i}", i // 2, duplicates) for i in range(12)]
    records += [connection(f"m{i}", i * 30, missing, resp_pkts=None) for i in range(12)]
    _, matrix, rows = run(write_log(tmp_path / "conn.log", records), tmp_path)
    by_dst = {row["destination"]: row for row in rows}
    assert by_dst[burst]["features"]["timing_observation"] == "BURST"
    assert by_dst[duplicates]["features"]["timing_observation"] == "UNCERTAIN_RETRANSMISSION"
    assert by_dst[missing]["features"]["response_fraction"] is None
    assert by_dst[missing]["features"]["missing_response_packet_rows"] == 12
    assert matrix["status"] == "SUCCESS_NO_ALERTS"
    assert matrix["unknown"] == 2


def test_dns_accounting_retries_answers_and_orphans(tmp_path):
    included = transaction("dns", 0, FAST_DNS, "Status.Internal.test.", rcode=0,
                           answers=["192.0.2.80", "192.0.2.81"], TTLs=[60, 120])
    records = [included, included, {**included, "ts": included["ts"] + 1, "rcode": None,
                                    "answers": None, "TTLs": None}, {**included, "ts": included["ts"] + 2,
                                    "trans_id": 77, "rcode": 3, "answers": None, "TTLs": None},
               {**included, "query": None, "rcode": 3}, {**included, "rcode": 3, "opcode": 5}]
    _, _, rows = run(write_log(tmp_path / "dns.log", records), tmp_path, "dns_anomaly")
    features = rows[0]["features"]
    expected = {"dns_log_records": 5, "query_count": 3, "distinct_query_names": 1, "known_rcode_queries": 2,
                "unknown_rcode_queries": 1, "queryless_with_rcode": 1, "queries_with_reply_metadata": 2,
                "repeated_transaction_key_observations": 1, "exact_duplicate_rows": 1,
                "nonstandard_opcode_records": 1, "nxdomain_count": 1, "nxdomain_rate": 0.5,
                "answer_values": 2, "distinct_answer_ips": 2, "median_ttl_seconds": 90,
                "missing_answers_field_queries": 2, "missing_ttls_field_queries": 2,
                "missing_query_field_records": 1, "queries_per_minute": 0.05}
    assert {k: features[k] for k in expected} == expected
    assert rows[0]["alert_status"] == "NO_ALERT"


def test_dns_missing_responses_do_not_inflate_failure_rate(tmp_path):
    _, dns = controls()
    records = [{key: val for key, val in row.items() if key != "rcode"} for row in dns if row["uid"].startswith("lexical")]
    code, result, rows = run(write_log(tmp_path / "dns.log", records), tmp_path, "dns_anomaly")
    assert code == 1
    assert result["status"] == "EXTRACTION_INCOMPLETE"
    assert result["alerts"] is None
    assert rows[0]["alert_status"] == "UNKNOWN"
    assert rows[0]["features"]["nxdomain_rate"] is None


def dns_pair(uid="transaction", offset=0, query="status.internal.test", txid=42):
    request = transaction(uid, offset, FAST_DNS, query, trans_id=txid, qtype=1, qclass=1)
    return {**request, "rcode": 3, "rcode_name": "NXDOMAIN"}, {**request, "ts": request["ts"] + 0.000009}


def test_dns_isolated_duplicate_like_pairs_restore_coverage_without_filling_rows(tmp_path):
    _, controls_dns = controls()
    records = [row for i, item in enumerate(controls_dns) if item["uid"].startswith("lexical")
               for row in dns_pair(item["uid"], i, item["query"], i)]
    log = write_log(tmp_path / "dns.log", reversed(records))
    _, _, before = run(log, tmp_path, "dns_anomaly", "old", "--config",
                       str(cli.ROOT / "configs/behavioral_v1.json"))
    _, _, after = run(log, tmp_path, "dns_anomaly", "revised")
    old, new = before[0], after[0]
    assert old["alert_status"] == "UNKNOWN"
    assert old["features"]["rcode_coverage"] == 0.5
    assert new["alert_status"] == "ALERT"
    assert new["verification_status"] == "UNVERIFIED"
    assert new["event_id"] == old["event_id"]
    assert new["features"]["query_source_records"] == 48
    assert new["features"]["query_count"] == new["features"]["duplicate_like_pairs_collapsed"] == 24
    assert new["features"]["known_rcode_queries"] == new["features"]["nxdomain_count"] == 24
    assert new["features"]["rcode_coverage"] == new["features"]["nxdomain_rate"] == 1
    assert new["features"]["queryless_records"] == 0
    evidence = new["evidence_reference"]
    assert evidence["record_lines"] == list(range(1, 49))
    assert evidence["duplicate_like_pairs"][0] == [2, 1]  # Ordered by role, independent of log order.
    assert "rcode" not in json.loads(log.read_text().splitlines()[0])


@pytest.mark.parametrize(("variation", "reason"), [
    ("both_answered", "RESPONSE_PATTERN_UNCERTAIN"),
    ("both_missing", "RESPONSE_PATTERN_UNCERTAIN"),
    ("conflicting_code_fields", "RESPONSE_PATTERN_UNCERTAIN"),
    ("later_answered", "RESPONSE_PATTERN_UNCERTAIN"),
    ("same_timestamp", "EQUAL_TIMESTAMPS"),
    ("different_type", "REQUEST_FIELDS_DIFFER"),
    ("different_port", "REQUEST_FIELDS_DIFFER"),
    ("missing_class", "INCOMPLETE_REQUEST_IDENTITY"),
    ("third_record", "MULTIPLE_NEARBY_RECORDS"),
])
def test_dns_ambiguous_pairs_are_reported_and_retained(tmp_path, variation, reason):
    rich, sparse = dns_pair()
    records = [rich, sparse]
    if variation == "both_answered":
        sparse["rcode"] = 0
    elif variation == "both_missing":
        rich.pop("rcode")
        rich.pop("rcode_name")
    elif variation == "conflicting_code_fields":
        rich.update(rcode=0, rcode_name="SERVFAIL")
    elif variation == "later_answered":
        for key in ("rcode", "rcode_name"):
            sparse[key] = rich.pop(key)
    elif variation == "same_timestamp":
        sparse["ts"] = rich["ts"]
    elif variation == "different_type":
        sparse.update(qtype=28, qtype_name="AAAA")
    elif variation == "different_port":
        sparse["id.orig_p"] += 1
    elif variation == "missing_class":
        sparse.pop("qclass")
    elif variation == "third_record":
        records.append({**sparse, "ts": rich["ts"] + 0.000018})
    _, _, rows = run(write_log(tmp_path / "dns.log", records), tmp_path, "dns_anomaly")
    features = rows[0]["features"]
    assert features["query_count"] == features["ambiguous_duplicate_like_query_rows"] == len(records)
    assert features["duplicate_like_pairs_collapsed"] == 0
    assert rows[0]["evidence_reference"]["ambiguous_duplicate_like_clusters"] == [
        {"record_lines": list(range(1, len(records) + 1)), "reason": reason},
    ]
    if variation in {"both_missing", "conflicting_code_fields"}:
        assert features["known_rcode_queries"] == 0
        assert features["nxdomain_rate"] is None


def test_dns_distinct_requests_retries_reuse_and_missing_identity_remain(tmp_path):
    rich, sparse = dns_pair()
    records = [
        rich,
        {**sparse, "ts": rich["ts"] + 0.03},  # Later retry or ID reuse.
        {**rich, "ts": rich["ts"] + 0.06},
        {**sparse, "trans_id": 43},
        {**sparse, "uid": "other-session"},
        {**sparse, "query": "different.internal.test"},
        {**sparse, "trans_id": None},
    ]
    _, _, rows = run(write_log(tmp_path / "dns.log", records), tmp_path, "dns_anomaly")
    features = rows[0]["features"]
    assert features["query_count"] == len(records)
    assert features["known_rcode_queries"] == 2
    assert features["repeated_transaction_key_observations"] == 2
    assert features["ambiguous_duplicate_like_clusters"] == features["duplicate_like_pairs_collapsed"] == 0
    assert features["incomplete_duplicate_identity_query_rows"] == 1
    assert rows[0]["evidence_reference"]["incomplete_duplicate_identity_lines"] == [7]


def test_flow_numeric_window_direction_and_unknown_fields(tmp_path):
    records = [
        connection("left", 59.5, duration=12, orig_bytes=0, resp_bytes=200, orig_pkts=7, resp_pkts=8),
        connection("right", 60, orig_bytes=None, resp_bytes=10, orig_ip_bytes=4096, orig_pkts=1000, resp_pkts="bad"),
        connection("reverse", 60, ORIGIN, **{"id.orig_h": PERIODIC}, orig_bytes=999),
    ]
    _, matrix, rows = run(write_log(tmp_path / "conn.log", records), tmp_path, "outbound_flow")
    rows = [row for row in rows if row["source"] == ORIGIN and row["rule_id"] == "RULE-006"]
    first, second = rows
    assert first["window_end"] == second["window_start"]
    assert first["features"]["orig_bytes_sum"] == 0
    assert first["features"]["max_duration_seconds"] == 12
    assert second["features"]["orig_bytes_sum"] is None
    assert second["features"]["orig_bytes_missing_rows"] == 1
    assert second["features"]["orig_ip_bytes_sum"] == 4096
    assert second["features"]["orig_pkts_sum"] == 1000
    assert second["features"]["resp_pkts_invalid_rows"] == 1
    assert second["alert_status"] == "UNKNOWN"
    assert matrix["units"] == 3


def test_high_payload_volume_classified_separately_from_packet_and_repeat_rules(tmp_path):
    record = connection("volume-only", 0, duration=55, orig_bytes=10 * 2**20,
                        orig_ip_bytes=11 * 2**20, orig_pkts=10_000, resp_pkts=8000)
    _, matrix, rows = run(write_log(tmp_path / "conn.log", [record]), tmp_path, "outbound_flow")
    assert matrix["alerts"] == 1
    assert {row["rule_id"]: row["alert_status"] for row in rows} == {
        "RULE-006": "ALERT", "RULE-007": "NO_ALERT", "RULE-008": "NO_ALERT",
    }


@pytest.mark.parametrize(("content", "expected"), [
    (None, "INPUT_MISSING"), ("", "EXTRACTION_INCOMPLETE"), ("{bad", "EXTRACTION_INCOMPLETE"),
    ("[]\n", "EXTRACTION_INCOMPLETE"), ('{"proto":"tcp"}\n', "EXTRACTION_INCOMPLETE"),
    ('{"proto":"icmp"}\n', "NOT_APPLICABLE"), ("directory", "EXECUTION_FAILED"),
])
def test_missing_malformed_unsupported_or_unreadable_input(tmp_path, content, expected):
    log = tmp_path / "conn.log"
    if content == "directory":
        log.mkdir()
    elif content is not None:
        log.write_text(content)
    code, result, rows = run(log, tmp_path)
    assert code == (0 if expected == "NOT_APPLICABLE" else 1)
    assert result["status"] == expected
    assert result["alerts"] is None
    assert rows == []


def test_synthetic_control_results_schema_and_replay(tmp_path):
    records, dns = controls()
    expected = {"beaconing": {(PERIODIC, "RULE-004")}, "dns_anomaly": {("192.0.2.54", "RULE-005")},
                "outbound_flow": {(FLOOD, "RULE-007"), (UPLOAD, "RULE-008")}}
    conn_log, dns_log = write_log(tmp_path / "conn.log", records), write_log(tmp_path / "dns.log", dns)
    for module in expected:
        log = dns_log if module == "dns_anomaly" else conn_log
        for attempt in ("one", "two"):
            code, result, rows = run(log, tmp_path, module, f"{module}-{attempt}", "--input-kind", "synthetic")
            assert code == 0
            assert result["alerts"] == len(expected[module])
            assert {(r["destination"], r["rule_id"]) for r in rows if r["alert_id"]} == expected[module]
            base = tmp_path / f"{module}-{attempt}" / "TEST" / module
            locks = {rule["rule_id"]: rule for rule in json.loads((base / "rule_contracts.json").read_text())["rules"]}
            with (base / "units.csv").open() as handle:
                adapter = list(csv.DictReader(handle))
            assert len(adapter) == len(rows) == len({r["event_id"] for r in rows})
            for raw, normalized in zip(rows, adapter):
                assert raw.keys() >= {"scenario", "rule_id", "alert_id", "unit_id", "event_id", "detection_unit",
                                      "source", "destination", "protocol", "window_start", "window_end", "features",
                                      "thresholds", "reason", "evidence_reference", "verification_status"}
                assert raw["verification_status"] == "UNVERIFIED"
                assert raw["detection_unit"] == "time_window"
                assert raw["window_start"].endswith("Z")
                lock = locks[raw["rule_id"]]
                assert timedelta(seconds=lock["window_seconds"]) == (
                    datetime.fromisoformat(raw["window_end"]) - datetime.fromisoformat(raw["window_start"]))
                assert (lock["lock_id"] == normalized["rule_lock_id"]
                        == cli.digest({k: v for k, v in lock.items() if k != "lock_id"}))
                assert raw["features"] == json.loads(normalized["feature_values"])
                assert raw["event_id"] == normalized["event_id"]
                assert raw["evidence_reference"]["input_sha256"] == sha256(log.read_bytes()).hexdigest()
        first = tmp_path / f"{module}-one" / "TEST" / module
        second = tmp_path / f"{module}-two" / "TEST" / module
        for name in ("units.csv", "units.jsonl", "rule_contracts.json"):
            assert (first / name).read_bytes() == (second / name).read_bytes()
        controls_by_module = {"beaconing": {FAST_HTTP, FAST_DNS}, "dns_anomaly": {CDN, FAST_DNS},
                              "outbound_flow": {FAST_DNS, DOWNLOAD, UPDATE}}
        negative = [row for row in rows if row["destination"] in controls_by_module[module]]
        assert {row["destination"] for row in negative} == controls_by_module[module]
        assert all(row["alert_status"] == "NO_ALERT" for row in negative)


def test_scoped_originator_and_alternative_configuration(tmp_path):
    config = json.loads((cli.ROOT / "configs/behavioral_v1.json").read_text())
    config["version"] = "test-window"
    config["beaconing"]["window_seconds"] = 300
    custom = tmp_path / "config.json"
    custom.write_text(json.dumps(config))
    records = [connection(str(i), i * 30) for i in range(12)]
    records.append(connection("reverse", 0, ORIGIN, **{"id.orig_h": PERIODIC}))
    _, result, rows = run(write_log(tmp_path / "conn.log", records), tmp_path, "beaconing", "run",
                          "--config", str(custom), "--source-network", "192.0.2.0/24")
    assert result["units"] == 2
    assert {row["source"] for row in rows} == {ORIGIN}
    assert {row["thresholds"]["window_seconds"] for row in rows} == {300}
