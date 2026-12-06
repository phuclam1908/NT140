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


def test_match_transaction_requires_exact_uri():
    cands = [_cand("/a.php", 100.0, "10"), _cand("/b.php", 100.4, "20")]
    row, basis = va.match_transaction("/b.php", 100.5, cands)
    assert row["frame"] == "20" and basis == "uri+time"        # picks the URI-matching request
    row2, basis2 = va.match_transaction("/zzz.php", 100.5, cands)
    assert row2 is not None and basis2 == "uri-mismatch"       # caller -> cannot-verify


def test_match_transaction_prefix_is_not_a_match():
    # '/api' must NOT match '/api2' (regression: prefix loosening removed).
    cands = [_cand("/api2", 5.0, "9")]
    row, basis = va.match_transaction("/api", 5.0, cands)
    assert basis == "uri-mismatch"


def test_match_transaction_ambiguous_same_uri_and_time():
    # Two requests with the same URI indistinguishable in time -> cannot confirm which frame.
    cands = [_cand("/x", 50.00, "11"), _cand("/x", 50.01, "12")]
    row, basis = va.match_transaction("/x", 50.0, cands)
    assert basis == "ambiguous"


def test_match_transaction_missing_timestamp_is_not_confident():
    cands = [_cand("/x", 100.0, "10")]
    row, basis = va.match_transaction("/x", None, cands)        # Zeek timestamp absent
    assert basis == "missing-timestamp"


def test_match_transaction_outside_window_is_unmapped():
    cands = [_cand("/a.php", 10.0, "10")]
    row, basis = va.match_transaction("/a.php", 20.0, cands)    # 10 s apart
    assert row is None and basis == "out-of-window"


def test_match_transaction_truncation_at_200_still_matches():
    long_path = "/" + "z" * 300
    cands = [_cand(long_path, 5.0, "7")]                        # both sides truncated to 200 upstream
    row, basis = va.match_transaction(long_path[:200], 5.1, cands)
    assert row["frame"] == "7" and basis == "uri+time"


def test_mask_uri_redacts_short_and_keyless_values():
    assert va.mask_uri("/p?c=ab") == "/p?c=[redacted:2]"        # short value still masked
    assert va.mask_uri("/?deadbeef") == "/?[redacted:8]"        # keyless /?<hex>
    assert va.mask_uri("/p/out/kp.exe") == "/p/out/kp.exe"      # no query -> unchanged


def test_triggered_signal_features_maps_detector_signals():
    assert va.triggered_signal_features("repeated_long_hex_query") == {"long_hex_query"}
    assert va.triggered_signal_features("repeated_post_with_low_to_moderate_cv") == {"repeated_post_same_uri"}
    assert va.triggered_signal_features("repeated_long_hex_query;repeated_post") == {"long_hex_query", "repeated_post_same_uri"}
    assert va.triggered_signal_features("") == set()


def test_web_behavior_group_key_separates_destinations():
    k1 = va.web_behavior_group_key("s", "1.1.1.1", "80", "tcp", "h", "/p")
    k2 = va.web_behavior_group_key("s", "2.2.2.2", "80", "tcp", "h", "/p")   # same host/path, other dst
    assert k1 != k2
    # Same normalisation as the detector: int port, host case-insensitive.
    assert va.web_behavior_group_key("s", "1.1.1.1", "80", "tcp", "H.example", "/p") ==         va.web_behavior_group_key("s", "1.1.1.1", 80, "tcp", "h.example", "/p")
    assert va.web_behavior_group_key("s", "1.1.1.1", "80", "tcp", "h", "/p") !=         va.web_behavior_group_key("s", "1.1.1.1", "8080", "tcp", "h", "/p")


def test_t1071_group_triggered_by_long_hex_excludes_every_rule_condition():
    # Long-hex-triggered group, POST that the validator also sees as repeated-POST:
    # both are T1071.001 conditions -> neither may count as extra corroboration.
    excl = va.t1071_excluded_features("repeated_long_hex_query")
    feats = ["long_hex_query", "repeated_post_same_uri", "nonbrowser_or_empty_ua", "nonstandard_port"]
    assert va.supplementary_features("T1071.001", "POST", feats, excl) == ["nonbrowser_or_empty_ua", "nonstandard_port"]


def test_t1071_post_without_long_hex_in_long_hex_group():
    excl = va.t1071_excluded_features("repeated_long_hex_query")
    feats = ["repeated_post_same_uri", "nonbrowser_or_empty_ua"]
    assert va.supplementary_features("T1071.001", "POST", feats, excl) == ["nonbrowser_or_empty_ua"]
    assert va.packet_verdict(True, False, False, "T1071.001", "POST", feats, "", excl)[0] == "cannot-verify"


def test_t1071_group_with_both_triggers():
    excl = va.t1071_excluded_features("repeated_long_hex_query;repeated_post_with_low_to_moderate_cv")
    assert excl == {"long_hex_query", "repeated_post_same_uri"}


def _resp(mz=True, status=b"HTTP/1.1 200 OK"):
    body = b"MZ\x90\x00" if mz else b"NO\x00\x00"
    return status + b"\r\nContent-Type: x\r\n\r\n" + body


def test_pick_response_single_request():
    got, why = va.pick_response([10], "10", [(12, _resp(True))])
    assert why is None and got[0] == 12 and got[2] is True


def test_pick_response_keepalive_sequential():
    segs = [(12, _resp(False)), (22, _resp(True))]
    assert va.pick_response([10, 20], "10", segs)[0][2] is False
    assert va.pick_response([10, 20], "20", segs)[0][:3] == (22, True, True)


def test_pick_response_pipelining_uses_fifo_not_first_after_request():
    # Pipelined: requests 10 and 11 sent before any response. The first segment after
    # request 11 is request 10's MZ response; request 11's own response (31) is NO.
    segs = [(30, _resp(True)), (31, _resp(False))]
    got, why = va.pick_response([10, 11], "11", segs)
    assert why is None and got[0] == 31 and got[2] is False
    got, _ = va.pick_response([10, 11], "10", segs)
    assert got[0] == 30 and got[2] is True


def test_pick_response_continuation_segments_are_not_responses():
    full = _resp(True)
    segs = [(12, full[:20]), (13, full[20:]), (22, _resp(False))]
    got, why = va.pick_response([10, 20], "10", segs)
    assert why is None and got[0] == 12 and got[2] is True


def test_pick_response_missing_response_is_cannot_verify():
    got, why = va.pick_response([10, 20], "20", [(12, _resp(True))])
    assert got is None and "status line" in why


def test_pick_response_no_server_data_or_no_status_line():
    assert va.pick_response([10], "10", [])[0] is None
    assert va.pick_response([10], "10", [(12, b"MZ\x90\x00raw")])[0] is None


def test_pick_response_status_before_request_is_inconsistent():
    assert va.pick_response([10, 20], "20", [(5, _resp(True)), (22, _resp(False))])[0] is None


def test_pick_response_incomplete_header():
    assert va.pick_response([10], "10", [(12, b"HTTP/1.1 200 OK\r\nX: y")])[0] is None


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
