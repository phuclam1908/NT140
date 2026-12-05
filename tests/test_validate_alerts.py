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
