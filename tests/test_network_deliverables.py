"""Unit tests cho scripts/network_deliverables.py (chạy: pytest -q tests/test_network_deliverables.py)."""
import importlib.util
import sys
from collections import Counter
from decimal import Decimal
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
_spec = importlib.util.spec_from_file_location("network_deliverables", ROOT / "scripts" / "network_deliverables.py")
nd = importlib.util.module_from_spec(_spec)
sys.modules["network_deliverables"] = nd
_spec.loader.exec_module(nd)


# ------------------------------------------------------------------ DNS answer section + TTL
def test_answer_records_skips_authority_and_aligns_ttl():
    # frame 213 S01: 1 answer A + 2 NS authority, TTL 600 cho cả 3
    recs = nd.answer_records("1", "1|2|2", "nocomcom.com|nocomcom.com|nocomcom.com", "600|600|600",
                             {"dns.a": "195.88.191.59", "dns.ns": "ns1.x|ns2.x"})
    assert recs == [dict(name="nocomcom.com", type="A", value="195.88.191.59", ttl="600")]


def test_answer_records_cname_then_a_and_additional_a_ignored():
    recs = nd.answer_records("3", "5|5|1|2|1", "a.com|b.net|c.org|org|ns.org", "300|20|10|9999|8888",
                             {"dns.cname": "b.net|c.org", "dns.a": "1.2.3.4|9.9.9.9", "dns.ns": "ns.org"})
    assert [(r["type"], r["value"], r["ttl"]) for r in recs] == [
        ("CNAME", "b.net", "300"), ("CNAME", "c.org", "20"), ("A", "1.2.3.4", "10")]
    assert nd.cname_chain(recs) == "a.com>b.net>c.org"


def test_answer_records_mx_and_empty():
    recs = nd.answer_records("2", "15|15", "x.ru|x.ru", "3600|3600", {"dns.mx.mail_exchange": "MX1.x.ru|mx2.x.ru"})
    assert [r["value"] for r in recs] == ["mx1.x.ru", "mx2.x.ru"]
    assert nd.answer_records("0", "", "", "", {}) == []
    assert nd.answer_records("", "6", "x", "60", {"dns.soa.mname": "ns"}) == []   # NXDOMAIN: SOA ở authority
    assert nd.cname_chain([]) == ""


def test_answer_records_missing_ttl_does_not_crash():
    recs = nd.answer_records("1", "1", "a.com", "", {"dns.a": "1.1.1.1"})
    assert recs[0]["ttl"] == ""


def test_requery_vs_ttl():
    res = [dict(t=Decimal(0), ttl=600, rframe="1"), dict(t=Decimal(9), ttl=590, rframe="2"),
           dict(t=Decimal(700), ttl=600, rframe="3"), dict(t=Decimal(700), ttl=600, rframe="3")]
    assert nd.requery_vs_ttl(res) == (1, 1)          # 9 s < 600 -> trước hạn; 691 s > 590 -> sau hạn
    assert nd.requery_vs_ttl([]) == (0, 0)


def test_is_bulk_mx():
    assert nd.is_bulk_mx(dict(qtype="MX", resolver_type="external_direct"))
    assert not nd.is_bulk_mx(dict(qtype="MX", resolver_type="internal"))
    assert not nd.is_bulk_mx(dict(qtype="A", resolver_type="external_direct"))


# ------------------------------------------------------------------ helper nhỏ
def test_epoch_of_is_exact():
    assert nd.epoch_of("2011-08-10T09:09:23.040703Z") == Decimal("1312967363.040703")


@pytest.mark.parametrize("h,exp", [("shabi.coolnuff.com:2012", "shabi.coolnuff.com"), ("NOCOMCOM.com", "nocomcom.com"),
                                   ("61.147.99.179:81", "61.147.99.179"), ("", "")])
def test_host_only(h, exp):
    assert nd.host_only(h) == exp


def test_first_after():
    idx = {"1.1.1.1": [(Decimal(1), "10"), (Decimal(5), "50")]}
    assert nd.first_after(idx, "1.1.1.1", Decimal(2))[1] == "50"
    assert nd.first_after(idx, "1.1.1.1", Decimal(6)) is None
    assert nd.first_after(idx, "2.2.2.2", Decimal(0)) is None


def test_endpoint_domains_prefers_http_host():
    assert nd.endpoint_domains({"88.perfectexe.com", "60.190.223.75"}, {"w.nucleardiscover.com"}) == {"88.perfectexe.com"}
    assert nd.endpoint_domains({"60.190.223.75"}, {"a.com"}) == {"a.com"}


def test_safe_mask_does_not_remask():
    masked = "/list.php?c=B4AC...[len=116]&v=2"
    assert nd.safe_mask(masked) == masked
    assert "[len=" in nd.safe_mask("/sn.php?c=" + "ab" * 20)


@pytest.mark.parametrize("uri,ok", [("/?da84...[len=162]", True), ("/?" + "a1" * 10, True), ("/?ab", False),
                                    ("/?abcd...[len=5]", False), ("/snapbn/gate.php", False)])
def test_hex_post_regex(uri, ok):
    assert bool(nd.HEX_POST_RE.match(uri)) is ok


def test_fmt_counter_and_join_limited():
    assert nd.fmt_counter(Counter(a=1, b=3), limit=1) == "b:3;+1"
    assert nd.join_limited(["b", "a", "", "a"], 1) == "a;+1"


# ------------------------------------------------------------------ SOCKS5
def test_parse_socks5_connect():
    assert nd.parse_socks5_connect("050100030c736d74702e616f6c2e636f6d024b") == ("smtp.aol.com", "587")
    assert nd.parse_socks5_connect("05010001" + "41371cfb" + "01bb") == ("65.55.28.251", "443")
    assert nd.parse_socks5_connect("0500") is None               # chọn method
    assert nd.parse_socks5_connect("05010004" + "00" * 18) is None   # IPv6 không hỗ trợ
    assert nd.parse_socks5_connect("zz") is None


def test_mark_socks_targets_by_ip_and_name():
    agg = {1: dict(remote="64.12.175.136", port="587", protocol="TCP"),
           2: dict(remote="65.55.28.251", port="443", protocol="TCP"),
           3: dict(remote="65.55.28.251", port="80", protocol="TCP")}
    nd.mark_socks_targets(agg, [("smtp.aol.com", "587"), ("65.55.28.251", "443")],
                          {"smtp.aol.com": {"64.12.175.136"}})
    assert agg[1]["socks_target"] == 1 and agg[2]["socks_target"] == 1 and "socks_target" not in agg[3]


# ------------------------------------------------------------------ phân nhóm
def _ep(**kw):
    base = dict(port="80", protocol="TCP", payload_labels=Counter(), tcp_states=Counter())
    base.update(kw)
    return base


def test_classify_payload_delivery_has_priority_over_c2():
    cat, sub, basis = nd.classify_endpoint(_ep(pe_responses=2, snphp=3, pe_masq=True))
    assert cat == "Payload Delivery" and sub == "HTTP-PE-masqueraded"
    assert "http-response-MZ:2" in basis and "sn.php" in basis


@pytest.mark.parametrize("kw,sub", [
    (dict(socks5_streams=5, port="65500"), "SOCKS5-proxy-channel"),
    (dict(cb2_posts=3, port="6667"), "HTTP-CB2-port6667"),
    (dict(snphp=1, port="888"), "HTTP-checkin-sn.php"),
    (dict(gatephp=53), "HTTP-gate.php"),
])
def test_classify_c2(kw, sub):
    cat, s, basis = nd.classify_endpoint(_ep(**kw))
    assert (cat, s) == ("C2", sub)


def test_classify_dns_requires_dns_payload():
    assert nd.classify_endpoint(_ep(port="53", protocol="UDP", dns_packets=4))[0] == "DNS"
    assert nd.classify_endpoint(_ep(port="53", protocol="UDP", dns_packets=0))[0] == "Unknown"


@pytest.mark.parametrize("kw,sub", [
    (dict(socks_target=3, port="443", payload_labels=Counter(TLS=3)), "Proxied-via-SOCKS5"),
    (dict(port="587", payload_labels=Counter(SMTP=1)), "SMTP-session"),
    (dict(port="25", tcp_states=Counter(S0=4, REJ=1)), "SMTP-attempt-failed"),
    (dict(port="4506", tcp_states=Counter(S0=9)), "Scan/Failed"),
    (dict(benign_http=1, payload_labels=Counter(HTTP=1), tcp_states=Counter(EST_FIN=1)), "Benign-update"),
    (dict(port="443", payload_labels=Counter(TLS=2), tcp_states=Counter(EST_FIN=2)), "TLS"),
    (dict(port="5296", payload_labels=Counter(binary=1), tcp_states=Counter(EST_FIN=1)), "Binary-nonstandard-port"),
    (dict(port="", protocol="ICMP"), "ICMP"),
])
def test_classify_unknown_subcategories(kw, sub):
    cat, s, basis = nd.classify_endpoint(_ep(**kw))
    assert cat == "Unknown" and s == sub and "no-C2/PE/DNS-feature" in basis


def test_socks_target_alone_is_not_c2():
    cat, _, basis = nd.classify_endpoint(_ep(socks_target=10, port="587"))
    assert cat == "Unknown" and "socks5-connect-target:10" in basis


def test_category_confidence():
    assert nd.category_confidence("Payload Delivery", "http-response-MZ:1") == "High"
    assert nd.category_confidence("C2", "socks5-payload:296") == "High"
    assert nd.category_confidence("C2", "sn.php?c=<hex>:10") == "Medium"
    assert nd.category_confidence("DNS", "port53") == "Low"
    assert nd.category_confidence("Unknown", "x") == "Low"


def test_match_rules_union_and_exact_keys():
    rules = [{"basis_contains": "socks5-payload", "related_finding": "FND-001", "evidence_id": "EVD-007"},
             {"basis_contains": "socks5-connect-target", "related_finding": "FND-001", "evidence_id": "EVD-044"},
             {"ip": "1.1.1.1", "port": "80", "related_finding": "FND-003", "evidence_id": "EVD-009;EVD-010"}]
    assert nd.match_rules(rules, dict(basis="socks5-connect-target:3")) == ("FND-001", "EVD-044")
    assert nd.match_rules(rules, dict(ip="1.1.1.1", port="80", basis="socks5-payload:1")) == \
        ("FND-001;FND-003", "EVD-007;EVD-009;EVD-010")
    assert nd.match_rules(rules, dict(ip="1.1.1.1", port="81")) == ("none", "none")


@pytest.mark.parametrize("domain,hit", [("nocomcom.com", True), ("www.nocomcom.com", True), ("wpad", True),
                                        ("wpad.example", True), ("nocomcom.com.example", False),
                                        ("xnocomcom.com", False), ("nomcom.com", False), ("x.wpad", False)])
def test_match_rules_domain_suffix(domain, hit):
    rules = [{"domain_suffix": "nocomcom.com", "related_finding": "F", "evidence_id": "E"},
             {"domain_prefix": "wpad", "related_finding": "F", "evidence_id": "E"}]
    assert (nd.match_rules(rules, dict(domain=domain))[0] == "F") is hit


def test_read_csv_falls_back_to_gz(tmp_path):
    import gzip as _gz
    p = tmp_path / "network_connections.csv"
    with _gz.open(str(p) + ".gz", "wt", encoding="utf-8", newline="") as f:
        f.write("stream,dst_ip\n1,8.8.8.8\n")
    assert nd.read_csv(str(p)) == [{"stream": "1", "dst_ip": "8.8.8.8"}]


@pytest.mark.parametrize("dns_times,syn_time,status,chosen", [
    ([1, 3], 2, "pre-resolved", "10"),  # Ignore refresh between SYN and HTTP.
    ([3], 2, "dns-after-syn", "n/a"),
    ([2], 2, "dns-after-syn", "n/a"),  # Equal timestamps do not prove strict order.
    ([1], None, "syn-not-observed", "n/a"),
    ([6], 2, "no-dns-before-http", "n/a"),
    ([1], 7, "invalid-syn-http-order", "n/a"),
])
def test_preresolution_requires_dns_before_syn(dns_times, syn_time, status, chosen):
    http = [dict(frame="100", src_ip="10.0.0.1", host="example.test", tcp_stream="1",
                 ts_utc="1970-01-01T00:00:05.000000Z", rel_time="5", dst_ip="1.2.3.4",
                 dst_port="80", method="GET", uri="/file.exe")]
    dns = [dict(rtime=Decimal(t), response_ip="1.2.3.4", query_name="example.test",
                response_frame=str(10 + i), query_frame="9", timestamp="dns-time", ttl="600",
                resolver_ip="10.0.0.53") for i, t in enumerate(dns_times)]
    sf = {} if syn_time is None else {"1": dict(t=Decimal(syn_time), frame="50", ts="syn-time")}
    result = nd.preresolution_rows(http, dns, {}, sf, {}, lambda *_: ("none", "none"), {"10.0.0.1"})[0]
    assert result["status"] == status
    assert result["dns_response_frame"] == chosen
    assert result["delay_dns_to_syn_s"] == ("1.000000" if chosen == "10" else "n/a")
