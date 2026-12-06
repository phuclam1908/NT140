"""Unit tests cho scripts/forensics_extract.py (chạy: pytest -q tests/test_forensics_extract.py)."""
import csv
import gzip
import importlib.util
import json
import os
import sys
from decimal import Decimal
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
_spec = importlib.util.spec_from_file_location("forensics_extract", ROOT / "scripts" / "forensics_extract.py")
fx = importlib.util.module_from_spec(_spec)
sys.modules["forensics_extract"] = fx
_spec.loader.exec_module(fx)


# ------------------------------------------------------------------ hàm thuần
@pytest.mark.parametrize("value,expected", [
    ("1", True), ("0", False), ("True", True), ("False", False), ("true", True),
    ("", False), (None, False), ("0|1", True), ("False|False", False), (True, True),
])
def test_flag_on(value, expected):
    assert fx.flag_on(value) is expected


def test_iso_utc_microsecond_and_rounding():
    assert fx.iso_utc("1312967363.040703000") == "2011-08-10T09:09:23.040703Z"
    assert fx.iso_utc("1312966900.475792") == "2011-08-10T09:01:40.475792Z"
    # làm tròn half-even tới microsecond, không lỗi float
    assert fx.iso_utc("1312966900.4757925") == "2011-08-10T09:01:40.475792Z"
    assert fx.iso_utc("1312966900.9999996") == "2011-08-10T09:01:41.000000Z"
    assert fx.iso_utc("") == ""
    assert fx.iso_utc("abc") == ""


def test_rel6():
    assert fx.rel6("462.564911000") == "462.564911"
    assert fx.rel6("0") == "0.000000"
    assert fx.rel6("") == ""


def test_mask_email_and_token():
    assert fx.mask_email("FROM:<john.doe@example.com>") == "FROM:<j***@example.com>"
    assert fx.mask_email("no email here") == "no email here"
    assert fx.mask_token("HOSTNAME_0123456789ABCDE", 4) == "HOST...[len=24]"
    assert fx.mask_token("abc", 4) == "abc"


def test_mask_uri():
    assert fx.mask_uri("/sn.php?c=ABCDEF0123456789ABCDEF0123456789") == "/sn.php?c=ABCD...[len=32]"
    assert fx.mask_uri("/temp/3425.exe?t=0.3419458") == "/temp/3425.exe?t=0.3419458"
    assert fx.mask_uri("/?0123456789abcdef0123456789abcdef") == "/?0123...[len=32]"
    assert fx.mask_uri("/index.html") == "/index.html"


def test_redact_smtp_never_keeps_auth_payload():
    assert fx.redact_smtp("AUTH", "LOGIN") == "LOGIN"
    assert fx.redact_smtp("AUTH", "PLAIN dXNlcgB1c2VyAHBhc3M=") == "PLAIN [initial-response-redacted]"
    assert "dXNlcg" not in fx.redact_smtp("auth", "plain dXNlcgB1c2VyAHBhc3M=")
    assert fx.redact_smtp("MAIL", "FROM:<alice@example.org>") == "FROM:<a***@example.org>"
    assert fx.redact_smtp("RCPT", "TO:<bob@example.net>") == "TO:<b***@example.net>"
    assert fx.redact_smtp("EHLO", "someuser_name42") == "som...[len=15]"
    assert fx.redact_smtp_response("334", "VXNlcm5hbWU6") == "[auth-challenge-redacted]"
    assert fx.redact_smtp_response("250", "OK <carol@example.com>") == "OK <c***@example.com>"


def test_dup_detector_window():
    d = fx.DupDetector()
    k = ("T", "0x0001", "a", "b", "1", "2", "100", "0", "0x002")
    assert d.is_dup(k, Decimal("1.000000")) is False
    assert d.is_dup(k, Decimal("1.000010")) is True          # 10 µs -> trùng
    assert d.is_dup(k, Decimal("1.500000")) is False         # 0.5 s -> không coi là trùng
    assert d.is_dup(("T", "other"), Decimal("1.500001")) is False


# ----------------------------------------------------------------- TCP state
def P(src, dst, flags):
    return dict(src=src, dst=dst, syn="S" in flags, ack="A" in flags, fin="F" in flags, rst="R" in flags)


A, B = "10.0.0.1", "8.8.8.8"


def test_tcp_s0_with_retransmitted_syns():
    r = fx.classify_tcp([P(A, B, "S"), P(A, B, "S"), P(A, B, "S")])
    assert r["state"] == "S0" and r["syn_count"] == 3 and r["synack_count"] == 0
    assert r["initiator"] == A and r["initiator_assumed"] is False


def test_tcp_rej():
    r = fx.classify_tcp([P(A, B, "S"), P(B, A, "RA")])
    assert r["state"] == "REJ" and r["rst_by"] == "resp"


def test_tcp_est_fin():
    r = fx.classify_tcp([P(A, B, "S"), P(B, A, "SA"), P(A, B, "A"), P(A, B, "PA"),
                         P(B, A, "FA"), P(A, B, "FA"), P(B, A, "A")])
    assert r["state"] == "EST_FIN" and r["fin_by"] == "resp/orig" and r["synack_count"] == 1


def test_tcp_est_rst_records_sender():
    r = fx.classify_tcp([P(A, B, "S"), P(B, A, "SA"), P(A, B, "A"), P(A, B, "PA"), P(A, B, "RA")])
    assert r["state"] == "EST_RST" and r["rst_by"] == "orig"
    r = fx.classify_tcp([P(A, B, "S"), P(B, A, "SA"), P(A, B, "A"), P(B, A, "FA"), P(B, A, "R")])
    assert r["state"] == "EST_RST" and r["rst_by"] == "resp" and r["fin_by"] == "resp"


def test_tcp_est_open():
    r = fx.classify_tcp([P(A, B, "S"), P(B, A, "SA"), P(A, B, "A"), P(A, B, "PA")])
    assert r["state"] == "EST_OPEN"


def test_tcp_partial_without_syn_assumes_first_packet():
    r = fx.classify_tcp([P(B, A, "PA"), P(A, B, "A")])
    assert r["state"] == "PARTIAL" and r["initiator"] == B and r["initiator_assumed"] is True


def test_tcp_initiator_is_first_pure_syn_not_first_packet():
    # gói đầu là ACK lạc từ B, sau đó A mới gửi SYN
    r = fx.classify_tcp([P(B, A, "A"), P(A, B, "S"), P(B, A, "SA"), P(A, B, "A"), P(A, B, "FA")])
    assert r["initiator"] == A and r["state"] == "EST_FIN"


def test_tcp_synack_without_final_ack():
    r = fx.classify_tcp([P(A, B, "S"), P(B, A, "SA")])
    assert r["state"] == "SYN_ACK_NO_ACK"


def test_tcp_empty():
    assert fx.classify_tcp([])["state"] == "PARTIAL"


# ----------------------------------------------------------------------- DNS
def test_split_dns_answers_excludes_additional_glue():
    # Frame 39 S01: 17 answers (1 CNAME + 16 A), 4 NS authority, 4 A additional (glue)
    types = "5|" + "|".join(["1"] * 16) + "|2|2|2|2|1|1|1|1"
    names = "|".join(["cr-tools.clients.google.com"] + ["clients.l.google.com"] * 16 + ["google.com"] * 4
                     + ["ns1.google.com", "ns2.google.com", "ns3.google.com", "ns4.google.com"])
    a_vals = "|".join([f"74.125.232.{i}" for i in range(16)] + ["216.239.32.10", "216.239.34.10",
                                                                   "216.239.36.10", "216.239.38.10"])
    ans_a, ans_c, other = fx.split_dns_answers("17", types, names, a_vals, "clients.l.google.com")
    assert len(ans_a) == 16 and "216.239.32.10" not in ans_a
    assert ans_c == ["clients.l.google.com"]
    assert other == ["216.239.32.10", "216.239.34.10", "216.239.36.10", "216.239.38.10"]


def test_split_dns_answers_nxdomain():
    assert fx.split_dns_answers("0", "6", "<Root>", "", "") == ([], [], [])


def _dns_pkt(frame, t, src, dst, sport, dport, did, resp, qname, rcode="", nans="0", types="", names="", a="",
             response_to=""):
    return {"frame.number": str(frame), "frame.time_epoch": t, "frame.time_relative": t, "ip.src": src,
            "ip.dst": dst, "ip.id": "", "udp.srcport": sport, "udp.dstport": dport, "udp.stream": "0",
            "tcp.srcport": "", "tcp.dstport": "", "dns.id": did, "dns.flags.response": "1" if resp else "0",
            "dns.qry.name": qname, "dns.qry.type": "1", "dns.flags.rcode": rcode, "dns.count.answers": nans,
            "dns.resp.type": types, "dns.resp.name": names, "dns.a": a, "dns.cname": "",
            "dns.response_to": response_to}


def test_build_dns_dedup_retransmission_orphan():
    pk = [
        _dns_pkt(22, "100.000000", A, "147.32.80.9", "1025", "53", "0x1", False, "wpad"),
        _dns_pkt(23, "100.000006", A, "147.32.80.9", "1025", "53", "0x1", False, "wpad"),       # trùng capture
        _dns_pkt(24, "100.000600", "147.32.80.9", A, "53", "1025", "0x1", True, "wpad", rcode="3",
                 types="6", names="<Root>", response_to="22"),
        _dns_pkt(30, "101.000000", A, "147.32.80.9", "1025", "53", "0x2", False, "x.ru"),
        _dns_pkt(31, "102.000000", A, "147.32.80.9", "1025", "53", "0x2", False, "x.ru"),       # retransmission thật
        _dns_pkt(40, "103.000000", "1.2.3.4", A, "53", "1030", "0x9", True, "orphan.com", rcode="0",
                 nans="1", types="1", names="orphan.com", a="5.6.7.8", response_to=""),
    ]
    queries, matched, orphans, st = fx.build_dns(pk, "147.32.80.9", True)
    assert st["queries_raw"] == 4 and st["queries_capture_dup"] == 1 and st["queries_unique"] == 3
    assert st["queries_retransmission"] == 1
    assert queries[0]["dup_frames"] == ["23"] and "22" in matched
    assert st["nxdomain_queries"] == 1 and st["queries_no_response"] == 2
    assert [o["frame"] for o in orphans] == ["40"]
    rows = fx.dns_rows(queries, matched, "147.32.80.9", "t.pcap")
    assert rows[0]["rcode"] == "NXDOMAIN" and rows[0]["dup_frames"] == "23"
    assert rows[0]["resolver_type"] == "internal"
    assert "retransmission-of=30" in rows[2]["notes"] and "no-response" in rows[2]["notes"]
    agg = {r["query"]: r for r in fx.dns_aggregate(rows)}
    assert agg["wpad"]["query_count"] == 1          # query trùng không bị đếm 2 lần
    assert agg["x.ru"]["query_count"] == 2 and agg["x.ru"]["retransmissions"] == 1


def test_match_dns_response_to_points_to_dup_frame():
    q = [dict(frame="22", dup_frames=["23"], dns_id="1", qname="a", src_ip=A, src_port="1", dst_ip=B,
              dst_port="53", t=Decimal(1))]
    r = [dict(frame="24", response_to="23", dns_id="1", qname="a", src_ip=B, src_port="53", dst_ip=A,
              dst_port="1", t=Decimal(2))]
    matched, orphans = fx.match_dns(q, r, True)
    assert matched["22"]["frame"] == "24" and orphans == []


def test_match_dns_fallback_without_response_to():
    q = [dict(frame="1", dup_frames=[], dns_id="7", qname="a.com", src_ip=A, src_port="1100", dst_ip=B,
              dst_port="53", t=Decimal(1)),
         dict(frame="2", dup_frames=[], dns_id="7", qname="a.com", src_ip=A, src_port="1200", dst_ip=B,
              dst_port="53", t=Decimal(1))]
    r = [dict(frame="3", dns_id="7", qname="a.com", src_ip=B, src_port="53", dst_ip=A, dst_port="1200",
              t=Decimal(2)),
         dict(frame="4", dns_id="7", qname="a.com", src_ip=B, src_port="53", dst_ip=A, dst_port="9999",
              t=Decimal(2))]
    matched, orphans = fx.match_dns(q, r, False)
    assert matched == {"2": r[0]} and orphans == [r[1]]


# --------------------------------------------------------------- connections
def _tcp_pkt(frame, t, src, dst, sport, dport, flags, ipid, seq="1000", retrans=""):
    return {"frame.number": str(frame), "frame.time_epoch": t, "frame.time_relative": t, "frame.len": "62",
            "ip.src": src, "ip.dst": dst, "ip.id": ipid, "tcp.stream": "0", "tcp.srcport": sport,
            "tcp.dstport": dport, "tcp.flags.syn": "1" if "S" in flags else "0",
            "tcp.flags.ack": "True" if "A" in flags else "False", "tcp.flags.reset": "1" if "R" in flags else "0",
            "tcp.flags.fin": "1" if "F" in flags else "0", "tcp.seq_raw": seq, "tcp.len": "0",
            "tcp.flags": flags, "tcp.analysis.retransmission": retrans, "udp.stream": "", "udp.srcport": "",
            "udp.dstport": "", "udp.length": ""}


def test_build_connections_counts_capture_duplicates():
    pk = [_tcp_pkt(1, "10.000000", A, B, "1566", "25", "S", "0x0ad4"),
          _tcp_pkt(2, "10.000008", A, B, "1566", "25", "S", "0x0ad4", retrans="1"),
          _tcp_pkt(3, "13.000000", A, B, "1566", "25", "S", "0x0adf", retrans="1"),
          _tcp_pkt(4, "13.000010", A, B, "1566", "25", "S", "0x0adf", retrans="1")]
    rows, dups = fx.build_connections(pk, "S01", "t.pcap", {A})
    r = rows[0]
    assert r["tcp_state"] == "S0" and r["packets"] == 4 and r["packets_dedup"] == 2
    assert r["dup_suspect_count"] == 2 and r["retrans_count"] == 3 and r["syn_count"] == 4
    assert r["first_frame"] == "1" and r["last_frame"] == "4" and r["ts_start_utc"].endswith("Z")
    assert r["rel_start"] == "10.000000" and r["from_infected"] == "yes" and dups["TCP"] == 2
    top = fx.top_destinations(rows, {A})
    assert top[0]["streams"] == 1 and top[0]["failed_tcp_s0_rej"] == 1 and top[0]["dst_ports"] == "25(1)"


# ---------------------------------------------------------------------- Zeek
def test_parse_zeek_conn_json_and_tsv(tmp_path):
    j = tmp_path / "conn.log"
    j.write_text(json.dumps({"ts": 10.0, "uid": "C1", "id.orig_h": A, "id.orig_p": 1566, "id.resp_h": B,
                             "id.resp_p": 25, "proto": "tcp", "conn_state": "S0", "history": "S"}) + "\n")
    assert fx.parse_zeek_conn(str(j))[0]["orig_p"] == "1566"
    t = tmp_path / "conn_tsv.log"
    t.write_text("#separator \\x09\n#fields\tts\tuid\tid.orig_h\tid.orig_p\tid.resp_h\tid.resp_p\tproto\tconn_state\thistory\n"
                 f"10.0\tC1\t{A}\t1566\t{B}\t25\ttcp\tS0\tS\n")
    z = fx.parse_zeek_conn(str(t))
    assert z[0]["proto"] == "TCP" and z[0]["conn_state"] == "S0"


def test_crosscheck_one_stream_two_zeek_conns():
    conn = dict(conn_id="S01-TCP0", protocol="TCP", stream="0", ts_start_utc="x", src_ip=A, src_port="1566",
                dst_ip=B, dst_port="25", tcp_state="S0", _t0="10.0", _t1="19.0")
    z = [dict(uid="C1", ts=10.0, proto="TCP", orig_h=A, orig_p="1566", resp_h=B, resp_p="25", conn_state="S0", history="S"),
         dict(uid="C2", ts=19.0, proto="TCP", orig_h=A, orig_p="1566", resp_h=B, resp_p="25", conn_state="S0", history="S")]
    out = fx.crosscheck_zeek([conn], z)[0]
    assert out["zeek_start_match_uid"] == "C1" and out["zeek_conns_in_stream_span"] == 2 and out["match_type"] == "1:2"
    assert out["zeek_orientation"] == "same"


def test_crosscheck_zeek_flipped_direction():
    # gói lẻ từ server:80 tới cổng cao: TShark lấy chiều gói đầu, Zeek đảo orig/resp (history '^hR')
    conn = dict(conn_id="S13-TCP396", protocol="TCP", stream="396", ts_start_utc="x", src_ip=B, src_port="80",
                dst_ip=A, dst_port="43744", tcp_state="PARTIAL", _t0="10.0", _t1="10.0")
    z = [dict(uid="C9", ts=10.0, proto="TCP", orig_h=A, orig_p="43744", resp_h=B, resp_p="80", conn_state="OTH",
              history="^hR")]
    out = fx.crosscheck_zeek([conn], z)[0]
    assert out["match_type"] == "1:1" and out["zeek_orientation"] == "flipped"


# ------------------------------------------------------- xử lý lỗi công cụ
def _fake_tshark():
    t = object.__new__(fx.Tshark)
    t.bin, t.capinfos, t.timeout, t.version, t._fields, t.warnings = "x", None, 30, "TShark 0.0", None, []
    return t


def test_exec_raises_on_nonzero_return():
    t = _fake_tshark()
    with pytest.raises(fx.ToolError, match="returncode=1"):
        t._exec([sys.executable, "-c", "import sys; sys.stderr.write('boom\\n'); sys.exit(1)"])


def test_exec_cut_short_is_warning_and_root_line_ignored():
    t = _fake_tshark()
    code = ("import sys; print('data'); sys.stderr.write('Running as user \"root\" and group \"root\".\\n'"
            "'tshark: The file \"x.pcap\" appears to have been cut short in the middle of a packet.\\n'); sys.exit(2)")
    assert t._exec([sys.executable, "-c", code]).strip() == "data"
    assert len(t.warnings) == 1 and "cut short" in t.warnings[0]


def test_exec_timeout_and_missing_binary():
    t = _fake_tshark()
    t.timeout = 1
    with pytest.raises(fx.ToolError, match="quá thời gian"):
        t._exec([sys.executable, "-c", "import time; time.sleep(5)"])
    with pytest.raises(fx.ToolError, match="Không chạy được"):
        t._exec([str(Path("/nonexistent/tshark_xyz"))])


def test_require_reports_missing_field_and_version():
    t = _fake_tshark()
    t._fields = {"frame.number"}
    with pytest.raises(fx.FieldMissingError, match=r"udp\.stream.*TShark 0\.0"):
        t.require(["frame.number", "udp.stream"])


def test_check_pcap_rejects_empty_and_missing(tmp_path):
    empty = tmp_path / "e.pcap"
    empty.write_bytes(b"")
    with pytest.raises(ValueError):
        fx.check_pcap(str(empty))
    with pytest.raises(FileNotFoundError):
        fx.check_pcap(str(tmp_path / "missing.pcap"))


def test_main_exit_codes(tmp_path, monkeypatch):
    monkeypatch.setattr(fx, "find_tool", lambda *a, **k: None)
    assert fx.main([str(tmp_path / "x.pcap"), "--out", str(tmp_path)]) == 3
    monkeypatch.setattr(fx, "find_tool", lambda *a, **k: sys.executable)
    assert fx.main([str(tmp_path / "x.pcap"), "--out", str(tmp_path)]) == 4


# ------------------------------------------- tích hợp: PCAP tổng hợp bằng scapy
def test_integration_synthetic_pcap(tmp_path):
    scapy_all = pytest.importorskip("scapy.all")
    tshark = fx.find_tool("tshark", "TSHARK")
    if not tshark:
        pytest.skip("không có tshark")
    Ether, IP, TCP, UDP = scapy_all.Ether, scapy_all.IP, scapy_all.TCP, scapy_all.UDP
    DNS, DNSQR, DNSRR = scapy_all.DNS, scapy_all.DNSQR, scapy_all.DNSRR
    inf, srv, res = "147.32.84.165", "93.184.216.34", "147.32.80.9"
    pk = []

    def add(p, t):
        p.time = t
        pk.append(p)

    e = Ether(src="08:00:27:b5:b7:19", dst="00:1e:49:db:19:c3")
    # stream 0: S0 với SYN bị nhân đôi do capture (+8 µs) và thử lại sau 3 s
    for t, ipid in ((1000.0, 10), (1003.0, 11)):
        s = e / IP(src=inf, dst=srv, id=ipid) / TCP(sport=1566, dport=25, flags="S", seq=500)
        add(s, t)
        add(s.copy(), t + 0.000008)
    # stream 1: bắt tay đủ + FIN
    add(e / IP(src=inf, dst=srv, id=20) / TCP(sport=1600, dport=80, flags="S", seq=100), 1010.0)
    add(e / IP(src=srv, dst=inf, id=21) / TCP(sport=80, dport=1600, flags="SA", seq=900, ack=101), 1010.1)
    add(e / IP(src=inf, dst=srv, id=22) / TCP(sport=1600, dport=80, flags="A", seq=101, ack=901), 1010.2)
    add(e / IP(src=inf, dst=srv, id=23) / TCP(sport=1600, dport=80, flags="FA", seq=101, ack=901), 1010.3)
    add(e / IP(src=srv, dst=inf, id=24) / TCP(sport=80, dport=1600, flags="FA", seq=901, ack=102), 1010.4)
    # stream 2: REJ
    add(e / IP(src=inf, dst=srv, id=30) / TCP(sport=1700, dport=139, flags="S", seq=1), 1020.0)
    add(e / IP(src=srv, dst=inf, id=31) / TCP(sport=139, dport=1700, flags="RA", seq=0, ack=2), 1020.1)
    # DNS: query nhân đôi + response có answer CNAME/A và additional glue
    q = e / IP(src=inf, dst=res, id=40) / UDP(sport=1025, dport=53) / DNS(id=0x1234, rd=1, qd=DNSQR(qname="ex.com"))
    add(q, 1030.0)
    add(q.copy(), 1030.000006)
    r = e / IP(src=res, dst=inf, id=41) / UDP(sport=53, dport=1025) / DNS(
        id=0x1234, qr=1, rd=1, ra=1, qd=DNSQR(qname="ex.com"),
        an=[DNSRR(rrname="ex.com", type="CNAME", rdata="cdn.ex.com"), DNSRR(rrname="cdn.ex.com", type="A", rdata=srv)],
        ar=[DNSRR(rrname="ns1.ex.com", type="A", rdata="9.9.9.9")])
    add(r, 1030.01)
    pcap = tmp_path / "synthetic.pcap"
    scapy_all.wrpcap(str(pcap), pk)
    out = tmp_path / "out"
    rc = fx.main([str(pcap), "--scenario", "T", "--infected", inf, "--out", str(out), "--http-decode-ports", ""])
    assert rc == 0
    conns = list(csv.DictReader(open(out / "network_connections.csv", encoding="utf-8")))
    states = {c["dst_port"]: c for c in conns if c["protocol"] == "TCP"}
    assert states["25"]["tcp_state"] == "S0" and states["25"]["dup_suspect_count"] == "2"
    assert states["25"]["packets_dedup"] == "2"
    assert states["80"]["tcp_state"] == "EST_FIN" and states["139"]["tcp_state"] == "REJ"
    assert states["25"]["ts_start_utc"] == "1970-01-01T00:16:40.000000Z"
    with gzip.open(out / "dns_queries_full.csv.gz", "rt", encoding="utf-8") as f:
        dq = list(csv.DictReader(f))
    assert len(dq) == 1 and dq[0]["answers_A"] == srv and dq[0]["answers_CNAME"] == "cdn.ex.com"
    assert dq[0]["additional_A_count"] == "1" and dq[0]["dup_frames"] != ""
    agg = list(csv.DictReader(open(out / "dns_findings.csv", encoding="utf-8")))
    assert agg[0]["query_count"] == "1" and "9.9.9.9" not in agg[0]["answers_A"]
    summ = json.loads((out / "extract_summary.json").read_text(encoding="utf-8"))
    assert summ["tcp_streams"] == 3 and summ["dns"]["queries_capture_dup"] == 1
    meta = (out / "metadata.txt").read_text(encoding="utf-8")
    assert "First packet (UTC): 1970-01-01T00:16:40.000000Z" in meta and str(tmp_path) not in meta


# ---------------------------------------------------------------- HTTP detection
def test_http_detection_dissector_vs_payload_heuristic():
    labels = {"10": "HTTP", "20": "IRC", "30": "KRB5"}
    assert fx.http_detection("10", {"10"}, labels) == ("dissector", "HTTP")
    assert fx.http_detection("20", {"10"}, labels) == ("payload_heuristic", "IRC")
    assert fx.http_detection("30", {"10"}, labels) == ("payload_heuristic", "KRB5")
    assert fx.http_detection("40", {"10"}, labels) == ("payload_heuristic", "")


def test_http_rows_detection_columns():
    base = {"frame.time_epoch": "1000.0", "frame.time_relative": "0.0", "tcp.stream": "0",
            "ip.src": "10.0.0.1", "ip.dst": "192.0.2.1", "tcp.srcport": "1025", "http.request.method": "POST",
            "http.host": "192.0.2.1", "http.user_agent": "Mozilla", "http.content_length_header": ""}
    reqs = [dict(base, **{"frame.number": "5", "tcp.dstport": "80", "http.request.uri": "/a"}),
            dict(base, **{"frame.number": "9", "tcp.dstport": "6667", "http.request.uri": "/?00ff"})]
    rows = fx.http_rows(reqs, [], "x.pcap", {"10.0.0.1"}, {"5"}, {"5": "HTTP", "9": "IRC"})
    assert [(r["detection"], r["wireshark_label"]) for r in rows] == [("dissector", "HTTP"),
                                                                     ("payload_heuristic", "IRC")]
    assert set(fx.HTTP_HEADER) >= {"detection", "wireshark_label"}
    # không truyền tập mặc định (vd. --http-decode-ports "") -> coi như dissector
    assert fx.http_rows(reqs[:1], [], "x.pcap", {"10.0.0.1"})[0]["detection"] == "dissector"


# ======================================================== tuần 2: đa scenario
# ------------------------------------------------------- giao thức theo payload
@pytest.mark.parametrize("data,label", [
    (b"GET /a HTTP/1.1\r\nHost: x\r\n\r\n", "HTTP-request"),
    (b"POST /?ab12 HTTP/1.1\r\n", "HTTP-request"),
    (b"HTTP/1.0 200 OK\r\n", "HTTP-response"),
    (b"NICK bot123\r\nUSER a b c :d\r\n", "IRC"),
    (b":irc.example.net 001 bot :Welcome\r\n", "IRC"),
    (b"PING :irc.example.net\r\n", "IRC"),
    (b"USER anonymous\r\n", "text-other"),          # FTP USER (1 tham số) không phải IRC
    (b"EHLO host\r\n", "SMTP-client"),
    (b"220 mx.example.com ESMTP Postfix\r\n", "SMTP-banner"),
    (b"220 ProFTPD Server ready\r\n", "text-other"),
    (bytes.fromhex("1603010050010000"), "TLS-handshake"),
    (bytes.fromhex("050100"), "SOCKS5"),
    (bytes.fromhex("05020002"), "SOCKS5"),
    (bytes.fromhex("0401005001020304") + b"\x00", "SOCKS4"),
    (bytes.fromhex("00000054ff534d42"), "SMB"),
    (bytes.fromhex("7e0091"), "binary"),
    (b"~", "text-other"),
    (b"", ""),
])
def test_classify_payload(data, label):
    assert fx.classify_payload(data) == label


def test_stream_payload_label_and_side_label_uses_later_segment():
    assert fx.stream_payload_label("HTTP-request", "") == "HTTP"
    assert fx.stream_payload_label("binary", "IRC") == "IRC"
    assert fx.stream_payload_label("", "SMTP-banner") == "SMTP"
    assert fx.stream_payload_label("", "") == "no-payload"
    # S01: server 65500 gửi byte 7e trước rồi mới tới SOCKS5 greeting 05 02 00 02
    side = dict(frame="10", data=b"\x7e", segs=[("10", b"\x7e"), ("12", bytes.fromhex("05020002"))])
    assert fx.side_label(side) == ("SOCKS5", "12")
    assert fx.side_label(dict(frame="3", data=b"\x01\x02", segs=[("3", b"\x01\x02")])) == ("binary", "3")
    assert fx.side_label(None) == ("", "")


def test_payload_bytes_strips_separators_and_limits():
    assert fx.payload_bytes("47:45:54:20", limit=2) == b"GE"
    assert fx.payload_bytes("474554|ffff", limit=None) == bytes.fromhex("474554ffff")
    assert fx.payload_bytes("", limit=4) == b""


def _srow(port, wl, pl, stream="0", dst="192.0.2.1"):
    return dict(stream=stream, dst_port=port, dst_ip=dst, wireshark_label=wl, payload_label=pl,
                wireshark_label_frame="1")


def test_auto_decode_ports_skips_ports_dissector_already_handles():
    rows = [_srow("80", "HTTP", "HTTP"), _srow("80", "TCP", "HTTP"),     # segment đầu của PDU nhiều segment
            _srow("6667", "IRC", "HTTP"), _srow("88", "KRB5", "HTTP"), _srow("7000", "TCP", "IRC")]
    assert fx.auto_decode_ports(rows, "HTTP") == [88, 6667]
    assert fx.auto_decode_ports(rows, "IRC") == [7000]


def test_protocol_by_payload_flags_mismatch_per_port():
    rows = [_srow("6667", "IRC", "HTTP", "1"), _srow("6667", "IRC", "HTTP", "2", "192.0.2.2"),
            _srow("80", "HTTP", "HTTP", "3"), _srow("5296", "TCP", "binary", "4")]
    out = {(r["dst_port"], r["payload_label"]): r for r in fx.protocol_by_payload(rows)}
    assert out[("6667", "HTTP")]["streams"] == 2 and out[("6667", "HTTP")]["distinct_dst_ips"] == 2
    assert out[("6667", "HTTP")]["label_mismatch"] == "yes"
    assert out[("80", "HTTP")]["label_mismatch"] == "no" and out[("5296", "binary")]["label_mismatch"] == "no"


# ------------------------------------------------------------- flood / scan
def _ip_pkt(t, src, dst, proto, **kw):
    p = {k: "" for k in fx.IP_FIELDS}
    p.update({"frame.time_epoch": f"{t:.6f}", "ip.src": src, "ip.dst": dst, "ip.proto": proto, "frame.len": "100"})
    p.update(kw)
    return p


def test_flood_counter_per_second_peak_and_ports():
    fc = fx.FloodCounter()
    for i in range(150):                       # 150 gói UDP trong cùng giây 1000
        fc.add(_ip_pkt(1000 + i / 1000, "10.0.0.5", "198.51.100.7", "17",
                       **{"udp.srcport": str(1024 + i % 30), "udp.dstport": "53"}))
    for i in range(5):                         # vài gói ở giây sau
        fc.add(_ip_pkt(1001.5, "10.0.0.5", "198.51.100.7", "17", **{"udp.srcport": "2000", "udp.dstport": "53"}))
    fc.add(_ip_pkt(1002, "10.0.0.5", "198.51.100.8", "6", **{"tcp.flags.syn": "1", "tcp.flags.ack": "1"}))  # SYN-ACK
    rows = fx.flood_rows(fc, {"10.0.0.5"}, fx.Decimal("999"), min_pps=100, min_packets=10)
    assert len(rows) == 1
    r = rows[0]
    assert (r["kind"], r["packets"], r["peak_pps"], r["active_seconds"]) == ("UDP", 155, 150, 2)
    assert r["flood_candidate"] == "yes" and r["seconds_ge_min_pps"] == 1 and r["distinct_src_ports"] == 31
    assert r["from_infected_packets"] == 155 and r["rel_time"] == "1.000000"
    assert r["wireshark_filter"] == "ip.dst==198.51.100.7 && ip.proto==17 && !icmp"


def test_packet_kind_icmp_quoted_inner_values_ignored():
    p = _ip_pkt(1, "10.0.0.1|10.0.0.9", "10.0.0.2|8.8.8.8", "1|17", **{"icmp.type": "3", "udp.srcport": "53"})
    assert fx.packet_kind(p) == "ICMP-3"
    assert fx.packet_kind(_ip_pkt(1, "a", "b", "2")) == "IGMP"
    assert fx.packet_kind(_ip_pkt(1, "a", "b", "6", **{"tcp.flags.syn": "1", "tcp.flags.ack": "0"})) == "TCP-SYN"


def _conn(i, src, dst, dport, state="S0", proto="TCP", back=0):
    return dict(src_ip=src, dst_ip=dst, dst_port=str(dport), protocol=proto, tcp_state=state if proto == "TCP" else "-",
                bytes_dst_to_src=str(back), rel_start=f"{i:.6f}", ts_start_utc=f"T{i}")


def test_scan_rows_horizontal_vertical_and_icmp_sweep():
    nets = fx.parse_networks("147.32.0.0/16")
    conns = [_conn(i, "147.32.84.165", f"147.32.{i // 200}.{i % 200}", 445, "S0" if i % 4 else "REJ")
             for i in range(30)]
    conns += [_conn(100 + p, "147.32.84.165", "203.0.113.9", 1000 + p, "REJ") for p in range(25)]
    conns += [_conn(200 + i, "147.32.84.165", f"198.51.100.{i}", 53, proto="UDP", back=(i % 2) * 60) for i in range(5)]
    fc = fx.FloodCounter()
    for i in range(22):
        fc.add(_ip_pkt(10 + i, "147.32.84.165", f"147.32.9.{i}", "1", **{"icmp.type": "8"}))
    rows = fx.scan_rows(conns, nets, 20, fc, fx.Decimal("0"))
    h = next(r for r in rows if r["scan_type"] == "horizontal")
    assert (h["key_value"], h["distinct_targets"], h["internal_targets"], h["external_targets"]) == ("445", 30, 30, 0)
    assert h["no_response"] == 22 and h["rej"] == 8 and h["failed_ratio"] == "1.000"
    v = next(r for r in rows if r["scan_type"] == "vertical")
    assert (v["key_value"], v["distinct_targets"], v["rej"]) == ("203.0.113.9", 25, 25)
    s = next(r for r in rows if r["scan_type"] == "icmp_sweep")
    assert s["distinct_targets"] == 22 and s["internal_targets"] == 22
    assert not any(r["key_value"] == "53" for r in rows)          # 5 đích < ngưỡng


# ----------------------------------------------------- cấu hình / resolver / IRC
def test_load_config_precedence_and_pcap_candidates(tmp_path):
    cfgp = tmp_path / "s.json"
    cfgp.write_text(json.dumps({"defaults": {"resolver": "147.32.80.9", "internal_networks": ["147.32.0.0/16"],
                                             "http_decode_ports": "auto", "flood_min_pps": 100,
                                             "flood_min_packets": 500, "scan_min_targets": 20},
                                "scenarios": {"SX": {"slug": "scenario-99-x", "pcap_file": "x.pcap",
                                                     "infected": ["10.0.0.1", "10.0.0.2"], "out": "o/SX"}}}),
                    encoding="utf-8")
    cfg = fx.load_scenario_config(str(cfgp), "SX")
    assert cfg["resolver"] == "147.32.80.9" and cfg["slug"] == "scenario-99-x"
    assert fx.load_scenario_config(str(cfgp), "NOPE") == {} and fx.load_scenario_config(None, "SX") == {}
    c = fx.pcap_candidates(cfg, "R")
    assert c == [os.path.join("R", "data", "raw", "scenario-99-x", "pcap", "x.pcap"),
                 os.path.join("R", "datasets", "scenario-99-x", "pcap", "x.pcap")]
    a = fx.parse_args(["--scenario", "SX", "--infected", "10.9.9.9", "--scan-min-targets", "5"])
    st = fx.effective_settings(a, cfg)
    assert st["infected"] == {"10.9.9.9"} and st["scan_min_targets"] == 5 and st["flood_min_pps"] == 100
    assert st["http_decode_ports"] == "auto" and st["out"] == os.path.join(fx.REPO_ROOT, "o/SX")
    st2 = fx.effective_settings(fx.parse_args(["--scenario", "SX"]), cfg)
    assert st2["infected"] == {"10.0.0.1", "10.0.0.2"}
    st3 = fx.effective_settings(fx.parse_args(["--scenario", "T", "--out", "x"]), {})
    assert st3["resolver"] == "" and st3["http_decode_ports"] == "auto" and st3["out"] == "x"


def test_resolver_type_declared_or_internal_networks():
    nets = fx.parse_networks(["147.32.0.0/16"])
    assert fx.resolver_type("147.32.80.9", "147.32.80.9", nets) == "internal"
    assert fx.resolver_type("147.32.80.10", "147.32.80.9", nets) == "external_direct"   # giữ ngữ nghĩa tuần 1
    assert fx.resolver_type("147.32.80.10", "", nets) == "internal"
    assert fx.resolver_type("8.8.8.8", "", nets) == "external_direct"
    assert fx.resolver_type("8.8.8.8", "147.32.80.9,8.8.8.8", nets) == "internal"


def test_redact_irc_masks_nick_user_and_welcome_target():
    assert fx.redact_irc("NICK [USA|XP|123456]") == "NICK [USA...[len=15]"
    assert fx.redact_irc("USER abcdefgh 0 0 :x").startswith("USER abcd...[len=8]")
    assert fx.redact_irc(":srv 001 botnick123 :Welcome") == ":srv 001 botn...[len=10] :Welcome"
    assert fx.redact_irc("JOIN #abc") == "JOIN #abc"          # tên kênh <= 4 ký tự giữ nguyên
    assert fx.redact_irc("JOIN #channel9") == "JOIN #cha...[len=9]"


def test_redact_irc_masks_userhost_prefix_channel_login():
    assert fx.redact_irc("USERHOST Bot0123456") == "USERHOST Bot0...[len=10]"
    assert fx.redact_irc("MODE Bot0123456 -x") == "MODE Bot0...[len=10] -x"
    assert fx.redact_irc(":srv.net 302 Bot0123456 :Bot0123456=+~identx@10.0.0.1 ") == \
        ":srv.net 302 Bot0...[len=10] :Bot0...[len=10]=+~ide...[len=7]@10.0.0.1 "
    assert fx.redact_irc(":Bot0123456!~gxyzab@host.example.cz QUIT :Ping timeout") == \
        ":Bot0...[len=10]!~gxy...[len=7]@host.example.cz QUIT :Ping timeout"
    assert fx.redact_irc("PRIVMSG #channel9 :[x]: User: operator1") == "PRIVMSG #cha...[len=9] :[x]: User: oper...[len=9]"
    assert fx.redact_irc(":op!~u@h PRIVMSG #channel9 :.login s3cr3t") == ":op!~u@h PRIVMSG #cha...[len=9] :.login [redacted]"
    assert fx.redact_irc("PING :pratchett.freenode.net") == "PING :pratchett.freenode.net"
    assert fx.redact_irc(".net 372 Bot0123456 :- motd") == ".net 372 Bot0...[len=10] :- motd"   # segment cắt mất ":"
    assert fx.redact_irc(":B!~u@h QUIT :Ping timeout: 276 seconds").endswith("Ping timeout: 276 seconds")
    assert fx.redact_irc("PRIVMSG #channel9 :[UDP]: Sending 100000 packets to: 147.32.96.69.") == \
        "PRIVMSG #cha...[len=9] :[UDP]: Sending 100000 packets to: 147.32.96.69."


def test_choose_and_parse_ports():
    assert fx.choose_ports("auto", [88, 6667]) == [88, 6667]
    assert fx.choose_ports("6667, 88", [1]) == [6667, 88]
    assert fx.choose_ports("", [1]) == []
    assert fx.decode_args([88], "http") == ["-d", "tcp.port==88,http"]


# -------------------------------------------------------------- Zeek compare
def test_zeek_http_compare_matches_by_tuple_and_order():
    base = dict(src_ip="10.0.0.1", src_port="1100", dst_ip="192.0.2.1", dst_port="80", method="GET",
                detection="dissector", wireshark_label="HTTP", tcp_stream="0", ts_utc="t")
    http = [dict(base, frame="1", uri_path="/a%3Ab"), dict(base, frame="2", uri_path="/c"),
            dict(base, frame="3", uri_path="*", src_port="", dst_port="", method="M-SEARCH", wireshark_label="SSDP")]
    z = {"id.orig_h": "10.0.0.1", "id.orig_p": 1100, "id.resp_h": "192.0.2.1", "id.resp_p": 80, "method": "GET"}
    zhttp = [dict(z, ts=2.0, uid="C1", uri="/c"), dict(z, ts=1.0, uid="C1", uri="/a:b"),
             dict(z, ts=3.0, uid="C2", uri="/z", **{"id.orig_p": 1200})]
    rows, st = fx.zeek_http_compare(http, zhttp)
    assert (st["matched"], st["matched_path_differs"], st["tshark_only"], st["zeek_only"]) == (2, 0, 1, 1)
    assert st["tshark_only_by_label"] == {"SSDP": 1}
    assert {r["side"] for r in rows} == {"tshark_only", "zeek_only"}


def test_zeek_dns_compare_hex_vs_decimal_trans_id():
    dns_full = [dict(src_ip="10.0.0.1", src_port="1025", dns_server="147.32.80.9", dns_id="0x6f4c", query="wpad",
                     rcode="NXDOMAIN")]
    zrow = {"id.orig_h": "10.0.0.1", "id.orig_p": 1025, "id.resp_h": "147.32.80.9", "trans_id": 28492,
            "query": "wpad", "rcode_name": "NXDOMAIN"}
    st = fx.zeek_dns_compare(dns_full, [zrow, dict(zrow)])
    assert st["matched_by_5tuple_transid_query"] == 1 and st["zeek_only"] == 1 and st["zeek_nxdomain"] == 2


def test_zeek_service_compare_verdicts():
    cc = [dict(protocol="TCP", stream="1", dst_port="6667", zeek_start_match_uid="C1"),
          dict(protocol="TCP", stream="2", dst_port="65500", zeek_start_match_uid="C2"),
          dict(protocol="TCP", stream="3", dst_port="25", zeek_start_match_uid="")]
    srows = [dict(stream="1", wireshark_label="IRC", payload_label="HTTP"),
             dict(stream="2", wireshark_label="TCP", payload_label="SOCKS5")]
    zeek = [dict(uid="C1", service="http"), dict(uid="C2", service="gssapi,dce_rpc")]
    out = {r["dst_port"]: r for r in fx.zeek_service_compare(cc, srows, zeek)}
    assert out["6667"]["verdict"] == "zeek-matches-payload"
    assert out["65500"]["verdict"] == "zeek-differs" and out["65500"]["zeek_service"] == "gssapi/dce_rpc"
    assert out["25"]["verdict"] == "both-unknown" and out["25"]["zeek_service"] == "(no-zeek-match)"


# ------------------------------------------------------------ đọc output theo luồng
def test_stream_yields_lines_and_checks_errors():
    t = _fake_tshark()
    assert list(t._stream([sys.executable, "-c", "print('a\\tb'); print('c')"])) == ["a\tb", "c"]
    with pytest.raises(fx.ToolError, match="returncode=3"):
        list(t._stream([sys.executable, "-c", "import sys; print('x'); sys.stderr.write('bad\\n'); sys.exit(3)"]))
    t.timeout = 1
    with pytest.raises(fx.ToolError, match="quá thời gian"):
        list(t._stream([sys.executable, "-c", "import time; time.sleep(5)"]))
    with pytest.raises(fx.ToolError, match="Không chạy được"):
        list(t._stream([str(Path("/nonexistent/tshark_xyz"))]))


def test_stream_early_close_kills_process():
    t = _fake_tshark()
    gen = t._stream([sys.executable, "-c", "import time\nfor i in range(100000): print(i)\ntime.sleep(30)"])
    assert next(gen) == "0"
    gen.close()                                  # không được treo 30 s


# ------------------------------------- tích hợp: HTTP trên 6667, IRC trên 7000, UDP flood
def test_integration_payload_detection_auto_ports(tmp_path):
    scapy_all = pytest.importorskip("scapy.all")
    if not fx.find_tool("tshark", "TSHARK"):
        pytest.skip("không có tshark")
    Ether, IP, TCP, UDP, Raw = scapy_all.Ether, scapy_all.IP, scapy_all.TCP, scapy_all.UDP, scapy_all.Raw
    inf, srv, irc, victim = "147.32.84.165", "93.184.216.34", "198.51.100.20", "203.0.113.50"
    e = Ether(src="08:00:27:b5:b7:19", dst="00:1e:49:db:19:c3")
    pk = []

    def add(p, t):
        p.time = t
        pk.append(p)

    def tcp_session(t, sport, dst, dport, c_data, s_data, ipid):
        add(e / IP(src=inf, dst=dst, id=ipid) / TCP(sport=sport, dport=dport, flags="S", seq=100), t)
        add(e / IP(src=dst, dst=inf, id=ipid + 1) / TCP(sport=dport, dport=sport, flags="SA", seq=900, ack=101), t + .01)
        add(e / IP(src=inf, dst=dst, id=ipid + 2) / TCP(sport=sport, dport=dport, flags="A", seq=101, ack=901), t + .02)
        add(e / IP(src=inf, dst=dst, id=ipid + 3) / TCP(sport=sport, dport=dport, flags="PA", seq=101, ack=901)
            / Raw(c_data), t + .03)
        add(e / IP(src=dst, dst=inf, id=ipid + 4) / TCP(sport=dport, dport=sport, flags="PA", seq=901,
                                                          ack=101 + len(c_data)) / Raw(s_data), t + .04)
    tcp_session(1000, 1500, srv, 6667,
                b"POST /?0123456789abcdef0123 HTTP/1.1\r\nHost: x\r\nContent-Length: 0\r\n\r\n",
                b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\nCB2", 10)
    tcp_session(1010, 1600, irc, 7000, b"NICK [USA|XP|SP2|123456]\r\nUSER bot 0 0 :bot\r\n",
                b":irc.test 001 [USA|XP|SP2|123456] :Welcome\r\n", 20)
    for i in range(120):
        add(e / IP(src=inf, dst=victim, id=1000 + i) / UDP(sport=3000 + i, dport=80) / Raw(b"x" * 32), 1020 + i / 1000)
    pcap = tmp_path / "w2.pcap"
    scapy_all.wrpcap(str(pcap), pk)
    out = tmp_path / "out"
    rc = fx.main([str(pcap), "--config", str(tmp_path / "none.json"), "--scenario", "T", "--infected", inf,
                  "--out", str(out), "--internal-networks", "147.32.0.0/16", "--flood-min-packets", "50"])
    assert rc == 0
    ext = json.loads((out / "extended_summary.json").read_text(encoding="utf-8"))
    assert ext["settings"]["http_decode_ports_used"] == [6667] and ext["settings"]["irc_decode_ports_used"] == [7000]
    assert ext["tcp_streams_by_payload_label"] == {"HTTP": 1, "IRC": 1} and ext["irc_keyword_packets"] == 1
    pbp = {r["dst_port"]: r for r in csv.DictReader(open(out / "protocol_by_payload.csv", encoding="utf-8"))}
    assert pbp["6667"]["wireshark_label"] == "IRC" and pbp["6667"]["label_mismatch"] == "yes"
    http = list(csv.DictReader(open(out / "http_requests.csv", encoding="utf-8")))
    assert len(http) == 1 and http[0]["detection"] == "payload_heuristic" and http[0]["uri"] == "/?0123...[len=20]"
    misc = list(csv.DictReader(open(out / "irc_smtp_activity.csv", encoding="utf-8")))
    real_irc = [m for m in misc if m["proto"] == "IRC" and not m["note"]]
    assert real_irc and all("123456" not in m["detail"] for m in misc)
    fl = list(csv.DictReader(open(out / "flood_candidates.csv", encoding="utf-8")))
    assert fl[0]["dst_ip"] == victim and fl[0]["peak_pps"] == "120" and fl[0]["flood_candidate"] == "yes"


def test_compress_large_outputs_gzips_only_big_text_and_is_deterministic(tmp_path):
    import gzip as _gz
    big = tmp_path / "network_connections.csv"
    big.write_text("a,b\n" + "1,2\n" * 5000, encoding="utf-8")            # 20 004 byte
    small = tmp_path / "metadata.txt"
    small.write_text("x\n", encoding="utf-8")
    (tmp_path / "graph.png").write_bytes(b"\x89PNG" + b"0" * 50000)        # ảnh: không nén
    (tmp_path / "metadata.txt.gz").write_bytes(b"stale")                  # .gz cũ của file nay đã nhỏ -> xoá
    done = fx.compress_large_outputs(str(tmp_path), 10_000)
    assert done == ["network_connections.csv"]
    assert not big.exists() and (tmp_path / "network_connections.csv.gz").exists()
    assert small.exists() and not (tmp_path / "metadata.txt.gz").exists()
    assert (tmp_path / "graph.png").exists() and not (tmp_path / "graph.png.gz").exists()
    first = (tmp_path / "network_connections.csv.gz").read_bytes()
    assert _gz.decompress(first).decode("utf-8").count("\n") == 5001
    big.write_text("a,b\n" + "1,2\n" * 5000, encoding="utf-8")
    fx.compress_large_outputs(str(tmp_path), 10_000)
    assert (tmp_path / "network_connections.csv.gz").read_bytes() == first   # mtime=0 -> cùng byte
    assert fx.compress_large_outputs(str(tmp_path), 0) == []                 # 0 = tắt


def test_resolve_maybe_gz_and_open_text(tmp_path):
    import gzip as _gz
    p = tmp_path / "x.csv"
    assert fx.resolve_maybe_gz(str(p)) == str(p)                             # không có gì: trả nguyên
    with _gz.open(str(p) + ".gz", "wt", encoding="utf-8", newline="") as f:
        f.write("h\nv\n")
    assert fx.resolve_maybe_gz(str(p)) == str(p) + ".gz"
    with fx.open_text(str(p)) as f:
        assert f.read() == "h\nv\n"
    p.write_bytes(b"plain\n")                                                # có bản thường -> ưu tiên
    assert fx.resolve_maybe_gz(str(p)) == str(p)
    with fx.open_text(str(p)) as f:
        assert f.read() == "plain\n"
