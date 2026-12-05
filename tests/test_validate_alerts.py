"""Regression tests for packet corroboration, independent of rule predicates."""
import importlib.util
from pathlib import Path

spec = importlib.util.spec_from_file_location(
    "validate_alerts", Path(__file__).resolve().parents[1] / "scripts" / "validate_alerts.py")
va = importlib.util.module_from_spec(spec)
spec.loader.exec_module(va)


def test_s13_frame_117017_has_only_one_supplementary_feature():
    features = ["nonstandard_port", "dst_also_serves_PE"]
    assert va.supplementary_features("T1571", "GET", features) == ["dst_also_serves_PE"]
    assert va.packet_verdict(True, False, False, "T1571", "GET", features, "")[0] == "cannot-verify"


def test_two_extra_signals_support_packet_but_do_not_establish_ground_truth():
    features = ["nonstandard_port", "long_hex_query", "cb2_endpoint_in_response", "wireshark_mislabel_IRC"]
    assert va.packet_verdict(True, False, False, "T1571", "POST", features, "")[0] == "packet-supported"


def test_mz_is_not_its_own_corroboration():
    assert va.supplementary_features("T1105", "GET", ["pe_body_MZ", "pe_masquerade_ext"]) == ["pe_masquerade_ext"]
    assert va.packet_verdict(True, False, False, "T1105", "GET", ["pe_body_MZ", "pe_masquerade_ext"], "")[0] == "cannot-verify"


def test_web_rule_predicates_are_excluded_and_features_deduplicated():
    assert va.supplementary_features("T1071.001", "POST", ["repeated_post_same_uri", "nonbrowser_or_empty_ua"] ) == ["nonbrowser_or_empty_ua"]
    assert va.supplementary_features("T1071.001", "GET", ["long_hex_query", "nonstandard_port", "nonstandard_port"]) == ["nonstandard_port"]


def test_absent_response_does_not_become_false_positive():
    assert va.packet_verdict(False, True, False, "T1105", "GET", [], "")[0] == "cannot-verify"


def _cand(uri, epoch, frame):
    return {"uri_path": uri, "_epoch": epoch, "frame": frame}


def test_match_transaction_requires_uri_not_just_tuple_and_time():
    # Two requests of the same 5-tuple+method in one stream, close in time.
    cands = [_cand("/a.php", 100.0, "10"), _cand("/b.php", 100.4, "20")]
    row, confident, _ = va.match_transaction("/b.php", 100.5, cands)
    assert row["frame"] == "20" and confident is True          # picks the URI-matching request
    row2, confident2, _ = va.match_transaction("/zzz.php", 100.5, cands)
    assert row2 is not None and confident2 is False            # tuple+time only -> caller -> cannot-verify


def test_match_transaction_outside_window_is_unmapped():
    cands = [_cand("/a.php", 10.0, "10")]
    row, confident, _ = va.match_transaction("/a.php", 20.0, cands)   # 10 s apart
    assert row is None and confident is False


def test_match_transaction_truncation_prefix_counts_as_match():
    cands = [_cand("/very/long/path/truncated", 5.0, "7")]
    row, confident, _ = va.match_transaction("/very/long/path", 5.1, cands)
    assert row["frame"] == "7" and confident is True


def test_response_region_bounds_to_next_request_in_stream():
    # Keep-alive stream with three requests: response of req 50 must not read req 90's bytes.
    reqs = [10, 50, 90]
    assert va.response_region(reqs, "50") == (50, 90)
    assert va.response_region(reqs, "90") == (90, None)
    assert va.response_region([10], "10") == (10, None)


def test_t1071_post_with_both_conditions_excludes_both_from_corroboration():
    ok, active = va.t1071_conditions(True, 15, 128)
    assert ok is True and active == {"repeated_post_same_uri", "long_hex_query"}
    feats = ["repeated_post_same_uri", "long_hex_query", "nonbrowser_or_empty_ua"]
    assert va.supplementary_features("T1071.001", "POST", feats) == ["nonbrowser_or_empty_ua"]
    # One real extra signal is not enough on its own.
    assert va.packet_verdict(True, False, False, "T1071.001", "POST", feats, "")[0] == "cannot-verify"


def test_t1071_single_condition_variants():
    assert va.t1071_conditions(True, 15, 0) == (True, {"repeated_post_same_uri"})
    assert va.t1071_conditions(False, 0, 100) == (True, {"long_hex_query"})
    assert va.t1071_conditions(False, 3, 10) == (False, set())
