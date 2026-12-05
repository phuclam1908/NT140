#!/usr/bin/env python3
"""Deliverable W2/W3 của Network Forensics: DNS theo answer + TTL, pre-resolution, external connections
gộp theo (IP, port, protocol), phân nhóm C2 / Payload Delivery / DNS / Unknown, connection map, IOC đề xuất.

    python scripts/network_deliverables.py --scenario S01 --out reports/week2/thuong

Đầu vào:
  * PCAP (theo configs/scenarios.json) — 2 lượt TShark: DNS (có dns.resp.ttl) và mọi packet IP của máy nhiễm.
  * Output của forensics_extract.py trong <analysis dir>: network_connections.csv (per-stream),
    stream_payload_labels.csv.gz, http_requests.csv, http_pe_responses.csv.
  * configs/evidence_map.json: ánh xạ endpoint/domain -> related_finding / evidence_id (minh bạch, sửa tay).

Đầu ra trong --out:
  dns_findings.csv          mỗi dòng = 1 cặp (DNS response, answer record); query không phản hồi = 1 dòng
  dns_preresolution.csv     mỗi HTTP Host (tên miền) của máy nhiễm: DNS -> SYN -> HTTP đầu tiên, TTL, phân giải lại
  network_connections.csv   mỗi dòng = (remote IP ngoài mạng nội bộ, service port, L4 protocol)
  connection_endpoints.csv  gộp theo remote IP
  ioc_proposed_<sid>.csv    IOC đề xuất (chưa cấp IOC-NNN)
  connection_map.{png,svg}  + connection_map_edges.csv (số liệu trên từng cạnh của hình)
  deliverables_summary.json số đếm để đối chiếu (consistency)

Đơn vị: packet = frame trong PCAP; bytes = frame.len (khung Ethernet, gồm header); stream = TCP/UDP stream
của TShark (KHÔNG phải Zeek connection, không phải Argus flow); *_dedup = bỏ gói trùng do capture (cùng
dup_key trong < 1 ms, xem forensics_extract.DupDetector).

Quy tắc an toàn: chỉ đọc PCAP, không export object, không truy cập IP/domain. URI có chuỗi hex dài được che
sau 4 ký tự (forensics_extract.mask_uri).
"""
from __future__ import annotations

import argparse
import csv
import gzip
import importlib.util
import json
import logging
import math
import os
import re
import sys
from collections import Counter, OrderedDict, defaultdict
from datetime import datetime, timezone
from decimal import Decimal

REPO_ROOT = os.path.normpath(os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
_spec = importlib.util.spec_from_file_location("forensics_extract",
                                               os.path.join(REPO_ROOT, "scripts", "forensics_extract.py"))
fx = sys.modules.get("forensics_extract")
if fx is None:
    fx = importlib.util.module_from_spec(_spec)
    sys.modules["forensics_extract"] = fx
    _spec.loader.exec_module(fx)

LOG = logging.getLogger("network_deliverables")
CATEGORIES = ("C2", "Payload Delivery", "DNS", "Unknown")
CAT_COLORS = {"C2": "#c0392b", "Payload Delivery": "#d68910", "DNS": "#2471a3", "Unknown": "#7f8c8d"}
FAILED_TCP = {"S0", "REJ", "SYN_ACK_NO_ACK"}
# URI "/?<hex>" thô hoặc đã che bởi forensics_extract.mask_uri ("/?da84...[len=162]"), hex >= 16 ký tự
HEX_POST_RE = re.compile(r"^/\?(?:[0-9a-fA-F]{16,}|[0-9a-fA-F]{4}\.\.\.\[len=(?:1[6-9]|[2-9]\d|\d{3,})\])")
SN_PHP_RE = re.compile(r"/sn\.php$", re.I)
GATE_RE = re.compile(r"gate\.php$", re.I)
BENIGN_HOST_RE = re.compile(r"(^|\.)(google\.com|googleapis\.com|gstatic\.com|microsoft\.com|windowsupdate\.com)$",
                            re.I)

# giá trị trong answer section theo loại RR -> field TShark (tiêu thụ tuần tự theo dns.resp.type)
RR_VALUE_FIELDS = OrderedDict([("1", "dns.a"), ("5", "dns.cname"), ("15", "dns.mx.mail_exchange"),
                               ("2", "dns.ns"), ("12", "dns.ptr.domain_name"), ("28", "dns.aaaa"),
                               ("16", "dns.txt"), ("6", "dns.soa.mname")])
DNS_TTL_FIELDS = fx.DNS_FIELDS + ["dns.resp.ttl"] + [f for f in RR_VALUE_FIELDS.values()
                                                       if f not in ("dns.a", "dns.cname")]
PKT_FIELDS = ["frame.number", "frame.time_epoch", "frame.time_relative", "frame.len", "ip.src", "ip.dst",
              "ip.proto", "ip.id", "ip.flags.mf", "ip.frag_offset", "tcp.stream", "udp.stream", "tcp.srcport",
              "tcp.dstport", "tcp.seq_raw", "tcp.len", "tcp.flags", "udp.srcport", "udp.dstport", "udp.length",
              "icmp.type"]
L4 = {"1": "ICMP", "6": "TCP", "17": "UDP"}


# ------------------------------------------------------------------ helpers thuần (có unit test)
def lst(v) -> list[str]:
    if isinstance(v, (list, tuple)):
        return [str(x) for x in v]
    return [x for x in str(v or "").split("|") if x != ""]


def answer_records(count_answers, resp_types, resp_names, resp_ttls, values_by_field: dict) -> list[dict]:
    """Các RR trong ANSWER section: [{name, type, value, ttl}].

    TShark liệt kê RR theo thứ tự answer -> authority -> additional trong dns.resp.type/name/ttl; field giá trị
    (dns.a, dns.cname, ...) chỉ chứa RR của loại tương ứng nên được tiêu thụ tuần tự theo resp.type.
    Answer luôn đứng đầu nên n_ans phần tử đầu là answer. OPT (EDNS) chỉ nằm ở additional.
    """
    try:
        n_ans = int(lst(count_answers)[0]) if lst(count_answers) else 0
    except ValueError:
        n_ans = 0
    types, names, ttls = lst(resp_types), lst(resp_names), lst(resp_ttls)
    iters = {t: iter(lst(values_by_field.get(f, ""))) for t, f in RR_VALUE_FIELDS.items()}
    out = []
    for i, t in enumerate(types):
        val = next(iters[t], "") if t in iters else ""
        if i >= n_ans:
            continue
        out.append(dict(name=names[i].lower() if i < len(names) else "",
                        type=fx.DNS_QTYPES.get(t, t), value=val.lower() if t != "16" else val,
                        ttl=ttls[i] if i < len(ttls) else ""))
    return out


def cname_chain(records: list[dict]) -> str:
    """Chuỗi CNAME theo thứ tự xuất hiện: 'a.com>b.net>c.org' (rỗng nếu không có CNAME)."""
    chain = []
    for r in records:
        if r["type"] == "CNAME":
            if not chain:
                chain.append(r["name"])
            chain.append(r["value"])
    return ">".join(chain)


def safe_mask(uri: str) -> str:
    """Che query hex dài (forensics_extract.mask_uri) nhưng KHÔNG che lại URI đã che sẵn ('...[len=N]')."""
    return uri if "...[len=" in (uri or "") else fx.mask_uri(uri)


def is_bulk_mx(row: dict) -> bool:
    """Dòng thuộc nhóm tra MX gửi thẳng resolver ngoài (chỉ nằm trong bản .csv.gz đầy đủ)."""
    return row.get("qtype") == "MX" and row.get("resolver_type") == "external_direct"


def endpoint_domains(http_hosts: set, dns_names: set) -> set:
    """Domain của 1 endpoint (IP, port): ưu tiên HTTP Host thật sự dùng trên endpoint đó; nếu không có HTTP
    Host tên miền thì dùng các tên DNS phân giải ra IP (DNS không biết port)."""
    names = {h for h in http_hosts if h and not is_ip(h)}
    return names or set(dns_names)


def parse_socks5_connect(payload_hex: str):
    """Payload SOCKS5 CONNECT (05 01 00 ATYP ...) -> (host, port) hoặc None. ATYP 1=IPv4, 3=domain."""
    try:
        b = bytes.fromhex((payload_hex or "").replace(":", ""))
    except ValueError:
        return None
    if len(b) < 10 or b[0] != 5 or b[1] != 1 or b[2] != 0:
        return None
    if b[3] == 1:
        return ".".join(map(str, b[4:8])), str(int.from_bytes(b[8:10], "big"))
    if b[3] == 3:
        n = b[4]
        if len(b) < 7 + n:
            return None
        return b[5:5 + n].decode("latin-1").lower(), str(int.from_bytes(b[5 + n:7 + n], "big"))
    return None


def epoch_of(iso: str) -> Decimal:
    """'2011-08-10T09:09:23.040703Z' -> Decimal epoch (microsecond, không mất chính xác)."""
    dt = datetime.strptime(iso, "%Y-%m-%dT%H:%M:%S.%fZ").replace(tzinfo=timezone.utc)
    return Decimal(int(dt.timestamp())) + Decimal(dt.microsecond) / Decimal(1_000_000)


def host_only(host: str) -> str:
    h = (host or "").strip().lower()
    if h.startswith("["):
        return h
    return h.rsplit(":", 1)[0] if h.count(":") == 1 else h


def is_ip(s: str) -> bool:
    return bool(re.fullmatch(r"\d{1,3}(\.\d{1,3}){3}", s or ""))


def first_after(index: dict, ip: str, t: Decimal):
    """Phần tử đầu tiên trong index[ip] (đã sắp theo thời gian) có t_conn >= t."""
    for item in index.get(ip, ()):
        if item[0] >= t:
            return item
    return None


def fmt_counter(c: Counter, limit: int = 6) -> str:
    items = sorted(c.items(), key=lambda kv: (-kv[1], str(kv[0])))
    s = ";".join(f"{k}:{v}" for k, v in items[:limit])
    return s + (f";+{len(items) - limit}" if len(items) > limit else "")


def join_limited(values, limit: int = 5) -> str:
    vals = sorted(set(v for v in values if v))
    s = ";".join(vals[:limit])
    return s + (f";+{len(vals) - limit}" if len(vals) > limit else "")


def classify_endpoint(e: dict) -> tuple[str, str, str]:
    """Phân nhóm 1 endpoint (remote, port, L4) -> (category, subcategory, category_basis).

    Thứ tự ưu tiên: Payload Delivery (HTTP response có body bắt đầu 4D 5A) > C2 (nội dung điều khiển)
    > DNS (port 53 + payload DNS) > Unknown. basis liệt kê MỌI đặc trưng khớp, kể cả của nhóm không được chọn.
    """
    basis = []
    if e.get("pe_responses"):
        basis.append(f"http-response-MZ:{e['pe_responses']}")
    c2 = []
    if e.get("cb2_posts"):
        c2.append(f"cb2-post(/?<hex>):{e['cb2_posts']}")
    if e.get("socks5_streams"):
        c2.append(f"socks5-payload:{e['socks5_streams']}")
    if e.get("snphp"):
        c2.append(f"sn.php?c=<hex>:{e['snphp']}")
    if e.get("gatephp"):
        c2.append(f"gate.php-POST:{e['gatephp']}")
    basis += c2
    if e.get("socks_target"):
        basis.append(f"socks5-connect-target:{e['socks_target']}")
    dns = e["port"] == "53" and e.get("dns_packets", 0) > 0
    if dns:
        basis.append(f"port53+dns-payload:{e['dns_packets']}pkt")
    labels = e.get("payload_labels", Counter())
    states = e.get("tcp_states", Counter())
    if e.get("pe_responses"):
        cat = "Payload Delivery"
        sub = "HTTP-PE" + ("-masqueraded" if e.get("pe_masq") else "")
    elif c2:
        cat = "C2"
        if e.get("socks5_streams"):
            sub = "SOCKS5-proxy-channel"
        elif e.get("cb2_posts"):
            sub = f"HTTP-CB2-port{e['port']}"
        elif e.get("snphp"):
            sub = "HTTP-checkin-sn.php"
        else:
            sub = "HTTP-gate.php"
    elif dns:
        cat, sub = "DNS", "External-resolver" if not e.get("internal") else "Internal-resolver"
    else:
        cat = "Unknown"
        n_tcp = sum(states.values())
        failed = sum(v for k, v in states.items() if k in FAILED_TCP)
        if e.get("socks_target"):
            sub = "Proxied-via-SOCKS5"
        elif labels.get("SMTP"):
            sub = "SMTP-session"
        elif e["protocol"] == "TCP" and e["port"] in ("25", "587", "465") and n_tcp and failed == n_tcp:
            sub = "SMTP-attempt-failed"
        elif e.get("benign_http"):
            sub = "Benign-update"
        elif e["protocol"] == "TCP" and n_tcp and failed == n_tcp:
            sub = "Scan/Failed"
        elif labels.get("TLS"):
            sub = "TLS"
        elif labels.get("HTTP"):
            sub = "HTTP-other"
        elif labels.get("binary") and e["port"] not in ("80", "443"):
            sub = "Binary-nonstandard-port"
        elif e["protocol"] == "ICMP":
            sub = "ICMP"
        elif e["protocol"] == "UDP":
            sub = "UDP-other"
        else:
            sub = "TCP-other"
        basis.append(f"no-C2/PE/DNS-feature;sub={sub}")
    return cat, sub, ";".join(basis)


def category_confidence(cat: str, basis: str) -> str:
    """Confidence theo docs/evidence_standards.md §5 cho VIỆC GÁN NHÓM (không phải mức độc hại)."""
    if cat == "Payload Delivery":
        return "High"                      # body PE quan sát trực tiếp
    if cat == "C2":
        n = basis.count(":")               # số đặc trưng C2 độc lập khớp
        return "High" if ("cb2-post" in basis or "socks5-payload" in basis) else ("Medium" if n >= 1 else "Low")
    return "Low"


def match_rules(rules: list[dict], ctx: dict) -> tuple[str, str]:
    """Hợp related_finding / evidence_id của mọi rule khớp (khoá có mặt phải khớp hết)."""
    # domain_suffix matches apex/subdomains; domain_prefix matches a leftmost label (e.g. wpad.*).
    fnd, evd = [], []
    for r in rules:
        ok = True
        for k in ("ip", "port", "protocol_l4", "category", "subcategory"):
            if k in r and str(r[k]) != str(ctx.get(k, "")):
                ok = False
        if "basis_contains" in r and r["basis_contains"] not in ctx.get("basis", ""):
            ok = False
        if "domain_suffix" in r:
            d = ctx.get("domain", "")
            if not (d == r["domain_suffix"] or d.endswith("." + r["domain_suffix"])):
                ok = False
        if "domain_prefix" in r:
            d = ctx.get("domain", "")
            if not (d == r["domain_prefix"] or d.startswith(r["domain_prefix"] + ".")):
                ok = False
        if ok:
            for v in r["related_finding"].split(";"):
                if v not in fnd:
                    fnd.append(v)
            for v in r["evidence_id"].split(";"):
                if v not in evd:
                    evd.append(v)
    return ";".join(fnd) or "none", ";".join(evd) or "none"


# ------------------------------------------------------------------ đọc output forensics_extract
def read_csv(path: str) -> list[dict]:
    path = fx.resolve_maybe_gz(path)                    # output > 5 MB được forensics_extract nén thành .gz
    opener = gzip.open if path.endswith(".gz") else open
    with opener(path, "rt", encoding="utf-8", newline="") as f:
        return list(csv.DictReader(f))


def load_analysis(adir: str) -> dict:
    need = ["network_connections.csv", "stream_payload_labels.csv.gz", "http_requests.csv", "http_pe_responses.csv"]
    miss = [n for n in need if not os.path.isfile(fx.resolve_maybe_gz(os.path.join(adir, n)))]
    if miss:
        raise FileNotFoundError(f"Thiếu output forensics_extract trong {adir}: {', '.join(miss)} "
                                f"(chạy scripts/forensics_extract.py trước)")
    return {n.split(".")[0]: read_csv(os.path.join(adir, n)) for n in need}


# ------------------------------------------------------------------ DNS
def build_dns_answers(packets, infected: set, resolver: str, nets, have_rt: bool):
    """Trả về (rows dns_findings, stats, ip->set(domain), domain->list resolutions)."""
    pk = []
    records = {}
    for p in packets:
        src, dst = lst(p["ip.src"])[:1], lst(p["ip.dst"])[:1]
        if not (set(src) | set(dst)) & infected:
            continue
        p = dict(p)
        p["ip.src"], p["ip.dst"] = (src or [""])[0], (dst or [""])[0]
        if fx.flag_on(p["dns.flags.response"]):
            vals = {f: p.get(f, "") for f in RR_VALUE_FIELDS.values()}
            records[p["frame.number"]] = answer_records(p["dns.count.answers"], p["dns.resp.type"],
                                                        p["dns.resp.name"], p["dns.resp.ttl"], vals)
        pk.append(p)
    queries, matched, orphans, stats = fx.build_dns(pk, resolver, have_rt)
    resp_dups = Counter()
    seen_resp = {}
    for p in pk:   # bản sao capture của response: cùng ip.id/src/dst/dns.id trong < 1 ms
        if fx.flag_on(p["dns.flags.response"]):
            k = (p["ip.id"], p["ip.src"], p["ip.dst"], p["dns.id"])
            t = fx._dec(p["frame.time_epoch"]) or Decimal(0)
            if k in seen_resp and Decimal(0) <= t - seen_resp[k][1] < fx.DUP_WINDOW_S:
                resp_dups[seen_resp[k][0]] += 1
                stats["responses_capture_dup"] += 1
            else:
                seen_resp[k] = (p["frame.number"], t)
    rows, ip_domains, resolutions = [], defaultdict(set), defaultdict(list)
    for q in queries:
        r = matched.get(q["frame"])
        base = dict(
            qtime=q["t"], query_frame=q["frame"], qtype=fx.DNS_QTYPES.get(q["qtype"], q["qtype"]),
            query_name=q["qname"], resolver_ip=q["dst_ip"],
            resolver_type=fx.resolver_type(q["dst_ip"], resolver, nets),
            dup_frames=";".join(q["dup_frames"]) or "none")
        if r is None:
            rows.append(dict(base, timestamp=fx.iso_utc(q["epoch"]), rel_time=fx.rel6(q["rel"]),
                             response_frame="", rcode="no-response", response_ip="", ttl="", cname_chain="",
                             answer_type="", answer_value="", rtime=None,
                             notes="no-response" + (f";retransmission-of={q['retrans_of']}" if q["retrans_of"] else "")))
            continue
        recs = records.get(r["frame"], [])
        rcode = fx.DNS_RCODES.get(r["rcode"], r["rcode"])
        chain = cname_chain(recs)
        common = dict(base, timestamp=fx.iso_utc(r["epoch"]), rel_time=fx.rel6(r["rel"]),
                      response_frame=r["frame"], rcode=rcode, cname_chain=chain, rtime=r["t"])
        notes0 = []
        if resp_dups.get(r["frame"]):
            notes0.append(f"response-capture-dups={resp_dups[r['frame']]}")
        if q["retrans_of"]:
            notes0.append(f"retransmission-of={q['retrans_of']}")
        final = [x for x in recs if x["type"] != "CNAME"]
        if not final:
            # NXDOMAIN / NOERROR không answer / chỉ có CNAME
            ttl = next((x["ttl"] for x in reversed(recs)), "")
            rows.append(dict(common, response_ip="", ttl=ttl, answer_type="CNAME" if recs else "",
                             answer_value=recs[-1]["value"] if recs else "",
                             notes=";".join(notes0 + ([] if recs else ["no-answer-record"]))))
            continue
        for x in final:
            ip = x["value"] if x["type"] == "A" else ""
            rows.append(dict(common, response_ip=ip, ttl=x["ttl"], answer_type=x["type"], answer_value=x["value"],
                             notes=";".join(notes0)))
            if ip:
                ip_domains[ip].add(q["qname"])
                resolutions[q["qname"]].append(dict(t=r["t"], ip=ip, ttl=int(x["ttl"] or 0), qframe=q["frame"],
                                                    rframe=r["frame"], ts=fx.iso_utc(r["epoch"]),
                                                    rel=fx.rel6(r["rel"])))
    for r in orphans:
        recs = records.get(r["frame"], [])
        rows.append(dict(qtime=r["t"], query_frame="", qtype=fx.DNS_QTYPES.get(r["qtype"], r["qtype"]),
                         query_name=r["qname"], resolver_ip=r["src_ip"],
                         resolver_type=fx.resolver_type(r["src_ip"], resolver, nets), dup_frames="none",
                         timestamp=fx.iso_utc(r["epoch"]), rel_time=fx.rel6(r["rel"]), response_frame=r["frame"],
                         rcode=fx.DNS_RCODES.get(r["rcode"], r["rcode"]), cname_chain=cname_chain(recs),
                         response_ip=";".join(x["value"] for x in recs if x["type"] == "A"),
                         ttl=";".join(x["ttl"] for x in recs if x["type"] == "A"), answer_type="A" if recs else "",
                         answer_value="", rtime=r["t"], notes="orphan-response(no matching query)"))
    stats["answer_rows"] = len(rows)
    stats["answer_records_A"] = sum(1 for x in rows if x["answer_type"] == "A")
    return rows, stats, ip_domains, resolutions


DNS_HEADER = ["timestamp", "query_name", "response_ip", "ttl", "related_finding", "rel_time", "query_frame",
              "response_frame", "qtype", "rcode", "resolver_ip", "resolver_type", "cname_chain", "dup_frames",
              "first_conn_frame", "first_conn_delay_s", "evidence_id", "answer_type", "answer_value", "notes"]


def annotate_dns(rows, conn_index, domain_fnd):
    for x in rows:
        x["related_finding"], x["evidence_id"] = domain_fnd(x["query_name"], x)
        if x["response_ip"] and ";" not in x["response_ip"] and x["rtime"] is not None:
            hit = first_after(conn_index, x["response_ip"], x["rtime"])
            if hit:
                x["first_conn_frame"] = hit[1]
                x["first_conn_delay_s"] = f"{hit[0] - x['rtime']:.6f}"
        x.setdefault("first_conn_frame", "")
        x.setdefault("first_conn_delay_s", "")
        for k in ("answer_type", "answer_value", "cname_chain", "notes"):
            if not x.get(k):
                x[k] = "none"
    rows.sort(key=lambda x: (x["qtime"], int(x["query_frame"] or x["response_frame"] or 0)))


# ------------------------------------------------------------------ pre-resolution
PRE_HEADER = ["host", "first_http_ts", "first_http_rel", "first_http_frame", "tcp_stream", "dst_ip", "dst_port",
              "method", "uri", "syn_frame", "syn_ts", "dns_query_frame", "dns_response_frame", "dns_response_ts",
              "dns_answer_ips", "dns_ttl", "resolver_ip", "dst_ip_in_answer", "delay_dns_to_syn_s",
              "delay_syn_to_http_s", "delay_dns_to_http_s", "status", "resolutions_total", "distinct_ips",
              "requery_before_ttl_expiry", "requery_after_ttl_expiry", "http_requests_total", "pe_frames",
              "related_finding", "evidence_id"]


def preresolution_rows(http, dns_rows, resolutions, stream_first, pe_by_host, domain_fnd, infected):
    first_req = OrderedDict()
    count = Counter()
    for h in sorted(http, key=lambda r: int(r["frame"])):
        if h["src_ip"] not in infected:
            continue
        host = host_only(h["host"])
        if not host:
            continue
        count[host] += 1
        first_req.setdefault(host, h)
    by_name = defaultdict(list)
    for d in dns_rows:
        if d["rtime"] is not None and d["response_ip"]:
            by_name[d["query_name"]].append(d)
    out = []
    for host, h in first_req.items():
        t_http = epoch_of(h["ts_utc"])
        sf = stream_first.get(h["tcp_stream"], {})
        row = dict(host=host, first_http_ts=h["ts_utc"], first_http_rel=h["rel_time"], first_http_frame=h["frame"],
                   tcp_stream=h["tcp_stream"], dst_ip=h["dst_ip"], dst_port=h["dst_port"], method=h["method"],
                   uri=safe_mask(h["uri"]), syn_frame=sf.get("frame", ""), syn_ts=sf.get("ts", ""),
                   http_requests_total=count[host], pe_frames=";".join(pe_by_host.get(host, [])) or "none")
        row["related_finding"], row["evidence_id"] = domain_fnd(host, {})
        if is_ip(host):
            row.update(status="ip-literal-no-dns", dns_query_frame="", dns_response_frame="", dns_response_ts="",
                       dns_answer_ips="", dns_ttl="", resolver_ip="", dst_ip_in_answer="",
                       delay_dns_to_syn_s="", delay_syn_to_http_s=_delay(sf.get("t"), t_http),
                       delay_dns_to_http_s="", resolutions_total=0, distinct_ips=0,
                       requery_before_ttl_expiry=0, requery_after_ttl_expiry=0)
            out.append(_fill(row))
            continue
        # A response between SYN and HTTP cannot establish DNS -> SYN -> HTTP.
        # Missing SYN/time evidence must not be called pre-resolved either.
        t_syn = sf.get("t")
        before_http = [d for d in by_name.get(host, []) if d["rtime"] < t_http]
        before = sorted((d for d in before_http
                         if t_syn is not None and d["rtime"] < t_syn <= t_http),
                        key=lambda d: (d["rtime"], int(d["response_frame"])))
        res = resolutions.get(host, [])
        rb, ra = requery_vs_ttl(res)
        row.update(resolutions_total=len({r["rframe"] for r in res}), distinct_ips=len({r["ip"] for r in res}),
                   requery_before_ttl_expiry=rb, requery_after_ttl_expiry=ra)
        if not before:
            status = ("syn-not-observed" if t_syn is None else
                      "invalid-syn-http-order" if t_syn > t_http else
                      "dns-after-syn" if before_http else "no-dns-before-http")
            row.update(status=status, dns_query_frame="", dns_response_frame="", dns_response_ts="",
                       dns_answer_ips="", dns_ttl="", resolver_ip="", dst_ip_in_answer="", delay_dns_to_syn_s="",
                       delay_syn_to_http_s=_delay(sf.get("t"), t_http), delay_dns_to_http_s="")
            out.append(_fill(row))
            continue
        last_rf = before[-1]["response_frame"]
        grp = [d for d in before if d["response_frame"] == last_rf]
        ips = [d["response_ip"] for d in grp]
        d0 = grp[0]
        inans = h["dst_ip"] in ips
        row.update(dns_query_frame=d0["query_frame"], dns_response_frame=last_rf, dns_response_ts=d0["timestamp"],
                   dns_answer_ips=";".join(ips), dns_ttl=";".join(sorted({d["ttl"] for d in grp})),
                   resolver_ip=d0["resolver_ip"], dst_ip_in_answer="yes" if inans else "no",
                   delay_dns_to_syn_s=_delay(d0["rtime"], sf.get("t")),
                   delay_syn_to_http_s=_delay(sf.get("t"), t_http),
                   delay_dns_to_http_s=_delay(d0["rtime"], t_http),
                   status="pre-resolved" if inans else "resolved-different-ip")
        out.append(_fill(row))
    return out


def _delay(a, b) -> str:
    if a is None or b is None:
        return ""
    return f"{b - a:.6f}"


def _fill(row: dict) -> dict:
    for k in PRE_HEADER:
        if row.get(k, "") == "":
            row[k] = "n/a"
    return row


def requery_vs_ttl(res: list[dict]) -> tuple[int, int]:
    """Đếm lần phân giải lại trước / sau khi TTL của lần trước hết hạn (theo response time)."""
    times = OrderedDict()
    for r in sorted(res, key=lambda x: x["t"]):
        times.setdefault(r["rframe"], (r["t"], r["ttl"]))
    seq = list(times.values())
    before = after = 0
    for (t0, ttl0), (t1, _) in zip(seq, seq[1:]):
        if t1 - t0 < ttl0:
            before += 1
        else:
            after += 1
    return before, after


# ------------------------------------------------------------------ connections
def build_endpoints(packets, conns, labels, http, pe, infected, nets):
    """Gộp packet theo (remote, service port, L4). Trả về (dict key->agg, totals)."""
    smap = {}
    for c in conns:
        if c["src_ip"] in infected:
            smap[(c["protocol"], c["stream"])] = (c["dst_ip"], c["dst_port"], "out")
        elif c["dst_ip"] in infected:
            smap[(c["protocol"], c["stream"])] = (c["src_ip"], c["dst_port"], "in")
    frag_owner = {}
    dd = fx.DupDetector()
    agg = OrderedDict()
    totals = Counter()
    for p in packets:
        src, dst = (lst(p["ip.src"]) or [""])[0], (lst(p["ip.dst"]) or [""])[0]
        if src not in infected and dst not in infected:
            continue
        proto = L4.get((lst(p["ip.proto"]) or [""])[0], "IP-" + (lst(p["ip.proto"]) or ["?"])[0])
        out = src in infected
        remote = dst if out else src
        t = fx._dec(p["frame.time_epoch"]) or Decimal(0)
        q = {k: (lst(v) or [""])[0] for k, v in p.items()}
        q["ip.src"], q["ip.dst"] = src, dst
        dup = dd.is_dup(fx.dup_key(q), t)
        stream = ""
        if proto == "TCP" and q["tcp.stream"]:
            stream = q["tcp.stream"]
        elif proto == "UDP" and q["udp.stream"]:
            stream = q["udp.stream"]
        fk = (src, dst, q["ip.id"])
        if stream and q["ip.flags.mf"] in ("1", "True", "true"):
            frag_owner[fk] = stream
        if not stream and proto in ("TCP", "UDP") and fk in frag_owner:
            stream = frag_owner[fk]
        info = smap.get((proto, stream)) if stream else None
        if info:
            remote, port, direction = info
        elif proto == "ICMP":
            port, direction = "", "out" if out else "in"
        else:
            port = q["tcp.dstport"] or q["udp.dstport"] if out else (q["tcp.srcport"] or q["udp.srcport"])
            direction = "out" if out else "in"
        key = (remote, port or "", proto)
        a = agg.get(key)
        if a is None:
            a = agg[key] = dict(remote=remote, port=port or "", protocol=proto, streams=set(), directions=Counter(),
                                packets_out=0, packets_in=0, bytes_out=0, bytes_in=0, bytes_out_dedup=0,
                                bytes_in_dedup=0, first=t, first_frame=q["frame.number"], first_rel=q["frame.time_relative"],
                                last=t, icmp_types=Counter(), dns_packets=0,
                                internal=fx.ip_internal(remote, nets))
        n = int(q["frame.len"] or 0)
        if out:
            a["packets_out"] += 1
            a["bytes_out"] += n
            a["bytes_out_dedup"] += 0 if dup else n
        else:
            a["packets_in"] += 1
            a["bytes_in"] += n
            a["bytes_in_dedup"] += 0 if dup else n
        a["last"] = t
        if stream:
            a["streams"].add(stream)
        a["directions"][direction] += 1
        if proto == "ICMP":
            a["icmp_types"][q["icmp.type"]] += 1
        if p.get("_is_dns"):
            a["dns_packets"] += 1
        totals["packets"] += 1
        totals["bytes"] += n
        totals["dup_packets"] += dup
    # gắn thông tin stream-level
    st_state = {(c["protocol"], c["stream"]): c["tcp_state"] for c in conns}
    lab = {x["stream"]: x for x in labels}
    for a in agg.values():
        a["tcp_states"] = Counter(st_state.get((a["protocol"], s), "?") for s in a["streams"]) \
            if a["protocol"] == "TCP" else Counter()
        a["payload_labels"] = Counter()
        a["ws_labels"] = Counter()
        if a["protocol"] == "TCP":
            for s in a["streams"]:
                x = lab.get(s)
                a["payload_labels"][x["payload_label"] if x else "no-payload"] += 1
                if x and x.get("wireshark_label"):
                    a["ws_labels"][x["wireshark_label"]] += 1
        a["socks5_streams"] = a["payload_labels"].get("SOCKS5", 0)
    by_key = {(a["remote"], a["port"], a["protocol"]): a for a in agg.values()}
    s2k = {}
    for (proto, s), (remote, port, _d) in smap.items():
        s2k[(proto, s)] = (remote, port, proto)
    for h in http:
        if h["src_ip"] not in infected:
            continue
        a = by_key.get(s2k.get(("TCP", h["tcp_stream"]), ()))
        if not a:
            continue
        a.setdefault("hosts", set()).add(host_only(h["host"]))
        uri, path = h["uri"], h["uri_path"]
        if h["method"] == "POST" and HEX_POST_RE.match(uri or ""):
            a["cb2_posts"] = a.get("cb2_posts", 0) + 1
        if SN_PHP_RE.search(path or "") and "c=" in (uri or ""):
            a["snphp"] = a.get("snphp", 0) + 1
        if GATE_RE.search(path or "") and h["method"] == "POST":
            a["gatephp"] = a.get("gatephp", 0) + 1
        if BENIGN_HOST_RE.search(host_only(h["host"])):
            a["benign_http"] = a.get("benign_http", 0) + 1
    for r in pe:
        if str(r.get("is_mz")).lower() not in ("true", "1", "yes"):
            continue
        a = by_key.get(s2k.get(("TCP", r["tcp_stream"]), ()))
        if not a:
            continue
        a["pe_responses"] = a.get("pe_responses", 0) + 1
        ct = (r.get("content_type") or "").lower()
        if not any(x in ct for x in ("octet-stream", "msdos", "x-msdownload", "executable")):
            a["pe_masq"] = True
    return agg, totals


def mark_socks_targets(agg, connects: list[tuple], name_ips: dict) -> None:
    """Đánh dấu endpoint (IP, port) là đích của lệnh SOCKS5 CONNECT (IP trực tiếp hoặc tên đã được phân giải)."""
    want = Counter()
    for host, port in connects:
        for ip in ([host] if is_ip(host) else sorted(name_ips.get(host, ()))):
            want[(ip, port)] += 1
    for a in agg.values():
        n = want.get((a["remote"], a["port"]), 0)
        if n and a["protocol"] == "TCP":
            a["socks_target"] = n


CONN_HEADER = ["dst_ip", "dst_port", "protocol_l4", "protocol_payload", "wireshark_label", "domains", "streams",
               "packets_out", "packets_in", "bytes_out", "bytes_in", "bytes_out_dedup", "bytes_in_dedup",
               "first_seen_utc", "last_seen_utc", "tcp_states", "category", "subcategory", "category_basis",
               "related_finding", "evidence_id", "confidence", "example_frame", "wireshark_filter", "direction"]


def connection_rows(agg, ip_domains, rules, infected_ip: str):
    rows = []
    for a in agg.values():
        if a["internal"]:
            continue
        if a["protocol"] == "TCP":
            lab = Counter({k: v for k, v in a["payload_labels"].items() if k != "no-payload"})
            npl = a["payload_labels"].get("no-payload", 0)
            payload = ";".join(x for x in (fmt_counter(lab), f"no-payload:{npl}" if npl else "") if x)
        elif a["protocol"] == "UDP":
            payload = f"DNS:{a['dns_packets']}pkt" if a["dns_packets"] else "udp-other"
        else:
            payload = "ICMP-type:" + fmt_counter(a["icmp_types"])
        cat, sub, basis = classify_endpoint(a)
        ctx = dict(ip=a["remote"], port=a["port"], protocol_l4=a["protocol"], category=cat, subcategory=sub,
                   basis=basis)
        fnd, evd = match_rules(rules, ctx)
        doms = endpoint_domains(a.get("hosts", set()), ip_domains.get(a["remote"], set()))
        port_f = f" && {a['protocol'].lower()}.port=={a['port']}" if a["port"] else (
            " && icmp" if a["protocol"] == "ICMP" else "")
        dirs = Counter({k: v for k, v in a["directions"].items() if v})
        rows.append(dict(
            dst_ip=a["remote"], dst_port=a["port"] or "n/a", protocol_l4=a["protocol"], protocol_payload=payload,
            wireshark_label=fmt_counter(a["ws_labels"]) or "n/a", domains=join_limited(doms) or "none",
            streams=len(a["streams"]), packets_out=a["packets_out"], packets_in=a["packets_in"],
            bytes_out=a["bytes_out"], bytes_in=a["bytes_in"], bytes_out_dedup=a["bytes_out_dedup"],
            bytes_in_dedup=a["bytes_in_dedup"], first_seen_utc=fx.iso_utc(a["first"]),
            last_seen_utc=fx.iso_utc(a["last"]), tcp_states=fmt_counter(a["tcp_states"]) or "n/a",
            category=cat, subcategory=sub, category_basis=basis, related_finding=fnd, evidence_id=evd,
            confidence=category_confidence(cat, basis), example_frame=a["first_frame"],
            wireshark_filter=f"ip.addr=={infected_ip} && ip.addr=={a['remote']}{port_f}",
            direction=fmt_counter(dirs) or ("out" if a["packets_out"] else "in")))
    rows.sort(key=lambda r: (CATEGORIES.index(r["category"]), -(int(r["bytes_out"]) + int(r["bytes_in"])),
                             r["dst_ip"], r["dst_port"]))
    return rows


EP_HEADER = ["dst_ip", "ports", "protocols", "category", "categories_all", "domains", "streams", "packets_out",
             "packets_in", "bytes_out", "bytes_in", "bytes_out_dedup", "bytes_in_dedup", "first_seen_utc",
             "last_seen_utc", "related_finding", "evidence_id", "confidence", "example_frame", "wireshark_filter"]


def endpoint_rows(conn_rows, infected_ip):
    g = OrderedDict()
    for r in conn_rows:
        e = g.setdefault(r["dst_ip"], dict(rows=[]))
        e["rows"].append(r)
    out = []
    for ip, e in g.items():
        rs = e["rows"]
        cats = Counter(r["category"] for r in rs)
        main = min(cats, key=CATEGORIES.index)        # nhóm ưu tiên cao nhất xuất hiện ở IP này
        conf = max((r["confidence"] for r in rs if r["category"] == main),
                   key=["Low", "Medium", "High"].index)
        out.append(dict(
            dst_ip=ip, ports=join_limited([f"{r['protocol_l4']}/{r['dst_port']}" for r in rs], 8),
            protocols=join_limited([r["protocol_l4"] for r in rs]), category=main,
            categories_all=fmt_counter(cats), domains=join_limited(
                [d for r in rs for d in r["domains"].split(";") if d != "none" and not d.startswith("+")]) or "none",
            streams=sum(int(r["streams"]) for r in rs),
            **{k: sum(int(r[k]) for r in rs) for k in ("packets_out", "packets_in", "bytes_out", "bytes_in",
                                                       "bytes_out_dedup", "bytes_in_dedup")},
            first_seen_utc=min(r["first_seen_utc"] for r in rs), last_seen_utc=max(r["last_seen_utc"] for r in rs),
            related_finding=_union(r["related_finding"] for r in rs),
            evidence_id=_union(r["evidence_id"] for r in rs), confidence=conf,
            example_frame=min(int(r["example_frame"]) for r in rs),
            wireshark_filter=f"ip.addr=={infected_ip} && ip.addr=={ip}"))
    out.sort(key=lambda r: (CATEGORIES.index(r["category"]), -(r["bytes_out"] + r["bytes_in"]), r["dst_ip"]))
    return out


def _union(values) -> str:
    seen = []
    for v in values:
        for x in v.split(";"):
            if x and x != "none" and x not in seen:
                seen.append(x)
    return ";".join(seen) or "none"


# ------------------------------------------------------------------ IOC đề xuất
IOC_HEADER = ["ioc_value", "ioc_type", "first_seen_utc", "last_seen_utc", "category", "related_finding",
              "evidence_id", "confidence", "notes"]


def ioc_rows(conn_rows, ep_rows, dns_rows, pre_rows, pe, http, infected, domain_fnd):
    out = []
    keep = {"C2", "Payload Delivery"}
    for r in conn_rows:
        if r["category"] in keep:
            out.append(dict(ioc_value=f"{r['dst_ip']}:{r['dst_port']}", ioc_type=f"IPv4:Port/{r['protocol_l4']}",
                            first_seen_utc=r["first_seen_utc"], last_seen_utc=r["last_seen_utc"],
                            category=r["category"], related_finding=r["related_finding"],
                            evidence_id=r["evidence_id"], confidence=r["confidence"],
                            notes=f"{r['subcategory']}; streams={r['streams']}; basis={r['category_basis']}"))
    for e in ep_rows:
        if e["category"] in keep:
            out.append(dict(ioc_value=e["dst_ip"], ioc_type="IPv4", first_seen_utc=e["first_seen_utc"],
                            last_seen_utc=e["last_seen_utc"], category=e["category"],
                            related_finding=e["related_finding"], evidence_id=e["evidence_id"],
                            confidence=e["confidence"], notes=f"ports={e['ports']}; domains={e['domains']}"))
    # domain kế thừa finding/evidence từ ĐÚNG endpoint (IP, port) mà nó là HTTP Host / tên phân giải,
    # không từ cả IP (một IP có thể phục vụ nhiều vai trò trên nhiều port, vd 60.190.223.75: 88/888/2012)
    hosts_keep = {}
    for e in conn_rows:
        if e["category"] in keep:
            for d in e["domains"].split(";"):
                if d and d != "none" and not d.startswith("+"):
                    hosts_keep.setdefault(d, e)
    # first/last seen của domain = min/max trên MỌI mốc quan sát: DNS (query/response) và HTTP Host
    seen = defaultdict(list)
    has_dns = set()
    for d in dns_rows:
        if d["query_name"] in hosts_keep:
            seen[d["query_name"]].append(d["timestamp"])
            if d.get("qtime") is not None:                     # giờ gửi query (timestamp = giờ response nếu có)
                seen[d["query_name"]].append(fx.iso_utc(str(d["qtime"])))
            has_dns.add(d["query_name"])
    for h in http:
        hh = host_only(h["host"])
        if h["src_ip"] in infected and hh in hosts_keep:
            seen[hh].append(h["ts_utc"])
    pre = {p["host"]: p for p in pre_rows}
    for dom, e in sorted(hosts_keep.items()):
        p = pre.get(dom)
        fnd, evd = domain_fnd(dom, {})
        fnd = _union([fnd, e["related_finding"]])
        evd = _union([evd, e["evidence_id"]])
        ts_all = sorted(seen.get(dom, [])) or [e["first_seen_utc"], e["last_seen_utc"]]
        out.append(dict(ioc_value=dom, ioc_type="Domain", first_seen_utc=ts_all[0], last_seen_utc=ts_all[-1],
                        category=e["category"], related_finding=fnd, evidence_id=evd,
                        confidence="Medium" if e["category"] == "C2" else "High",
                        notes=(f"resolves-to={e['dst_ip']}; " if dom in has_dns else "no DNS query in PCAP (Host header only); ")
                        + f"endpoint={e['dst_ip']}:{e['dst_port']}; "
                        + (f"pre-resolution={p['status']}" if p else "not an HTTP Host")
                        + "; seen = DNS + HTTP Host"))
    # URI path + hash PE
    pe_streams = defaultdict(list)
    for r in pe:
        if str(r.get("is_mz")).lower() in ("true", "1", "yes"):
            pe_streams[r["body_sha256"]].append(r)
    for sha, rs in sorted(pe_streams.items(), key=lambda kv: kv[1][0]["ts_utc"]):
        r0 = rs[0]
        full = all(str(x.get("body_bytes_observed")) == str(x.get("content_length")) for x in rs)
        out.append(dict(ioc_value=sha, ioc_type="SHA256(HTTP body, in-memory)", first_seen_utc=r0["ts_utc"],
                        last_seen_utc=rs[-1]["ts_utc"], category="Payload Delivery", related_finding="FND-003",
                        evidence_id="EVD-010", confidence="High" if full else "Medium",
                        notes=f"responses={len(rs)}; frames={';'.join(x['response_frame'] for x in rs[:4])}; "
                              f"host={host_only(r0['host'])}; uri={safe_mask(r0['uri'].split('?')[0])}; "
                              f"content-type={r0['content_type']}; "
                              + ("body complete (observed == Content-Length)" if full
                                 else "body incomplete -> hash of observed bytes only")))
    paths = OrderedDict()
    for h in sorted(http, key=lambda r: int(r["frame"])):
        if h["src_ip"] not in infected:
            continue
        p = h["uri_path"]
        if SN_PHP_RE.search(p or "") or GATE_RE.search(p or ""):
            paths.setdefault(p, []).append(h)
        elif h["method"] == "POST" and HEX_POST_RE.match(h["uri"] or ""):
            paths.setdefault("/?<hex> (POST, header CB2)", []).append(h)
    for p, hs in paths.items():
        fnd = "FND-002" if "sn.php" in p else ("FND-001(Quý)" if "gate.php" in p else "FND-001")
        evd = "EVD-008" if "sn.php" in p else ("EVD-011" if "gate.php" in p else "EVD-006;EVD-024")
        out.append(dict(ioc_value=p, ioc_type="URI_Path", first_seen_utc=hs[0]["ts_utc"],
                        last_seen_utc=hs[-1]["ts_utc"], category="C2", related_finding=fnd, evidence_id=evd,
                        confidence="Medium", notes=f"requests={len(hs)}; dst={join_limited({h['dst_ip'] + ':' + h['dst_port'] for h in hs}, 4)}"))
    return out


# ------------------------------------------------------------------ connection map
def draw_map(conn_rows, ep_rows, path_base: str, title: str, infected_ip: str, top_n: int = 6) -> list[dict]:
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt
    matplotlib.rcParams["svg.hashsalt"] = "nt140"      # ID trong SVG cố định -> output tái lập từng byte
    from matplotlib.lines import Line2D

    fig = plt.figure(figsize=(11.69, 8.27))          # A4 ngang
    ax = fig.add_axes([0.0, 0.07, 1.0, 0.84])
    ax.set_xlim(-1.0, 1.0)
    ax.set_ylim(-1.0, 1.0)
    ax.axis("off")
    # mỗi nhóm = 1 cột nút ở mép ngoài; nhãn nằm phía ngoài cột -> không chồng lên cạnh/nhãn khác
    cols = {"C2": (-0.50, 0.08, 0.95), "Payload Delivery": (0.50, 0.08, 0.95),
            "DNS": (-0.50, -0.95, -0.15), "Unknown": (0.50, -0.95, -0.15)}
    edges = []
    maxb = max([e["bytes_out"] + e["bytes_in"] for e in ep_rows] or [1])
    for cat in CATEGORIES:
        eps = [e for e in ep_rows if e["category"] == cat]
        x, y0, y1 = cols[cat]
        left = x < 0
        tot_b = sum(e["bytes_out"] + e["bytes_in"] for e in eps)
        tot_s = sum(e["streams"] for e in eps)
        shown, rest = eps[:top_n], eps[top_n:]
        items = shown + ([None] if rest else [])
        k = max(len(items), 1)
        ys = [y1 - (y1 - y0) * (i + 0.5) / k for i in range(k)]
        ax.text(x, y1 + 0.03, f"{cat} — {len(eps)} IP · {tot_s} stream · {tot_b/1e6:.2f} MB",
                ha="center", va="bottom", fontsize=9.5, fontweight="bold", color=CAT_COLORS[cat], zorder=7,
                bbox=dict(facecolor="white", edgecolor="none", pad=1.5))
        for e, y in zip(items, ys):
            if e is None:
                rb = sum(r["bytes_out"] + r["bytes_in"] for r in rest)
                rs = sum(r["streams"] for r in rest)
                ax.plot([0, x], [0, y], color=CAT_COLORS[cat], lw=0.8, ls=":", alpha=0.7, zorder=1)
                ax.scatter([x], [y], s=40, color="white", edgecolor=CAT_COLORS[cat], zorder=3)
                ax.text(x + (-0.025 if left else 0.025), y, f"+{len(rest)} endpoint khác · {rs} stream · "
                        f"{rb/1e3:,.0f} kB", ha="right" if left else "left", va="center", fontsize=7,
                        color=CAT_COLORS[cat], style="italic")
                edges.append(dict(category=cat, endpoint=f"+{len(rest)} endpoint", label="", bytes=rb,
                                  streams=rs, style="dotted", confidence="mixed"))
                continue
            b = e["bytes_out"] + e["bytes_in"]
            lw = 0.6 + 4.5 * math.log10(1 + b) / math.log10(1 + maxb)
            inferred = cat == "C2" and e["confidence"] != "High"
            ax.plot([0, x], [0, y], color=CAT_COLORS[cat], lw=lw, ls="--" if inferred else "-", alpha=0.5, zorder=1)
            ax.scatter([x], [y], s=50, color=CAT_COLORS[cat], zorder=3, edgecolor="white")
            crs = [r for r in conn_rows if r["dst_ip"] == e["dst_ip"]]
            ports = sorted({r["dst_port"] for r in crs}, key=lambda p: (len(p), p))
            proto = sorted({r["protocol_payload"].split(":")[0] for r in crs if r["protocol_payload"]})
            dom = e["domains"].split(";")[0] if e["domains"] != "none" else ""
            lab = (f"{e['dst_ip']}" + (f"  ({dom})" if dom else "") +
                   f"\nport {','.join(ports[:3])}{'…' if len(ports) > 3 else ''} · {'/'.join(proto[:2])} · "
                   f"{e['streams']} stream · {b/1e3:,.0f} kB")
            ax.text(x + (-0.025 if left else 0.025), y, lab, fontsize=6.8, ha="right" if left else "left",
                    va="center", zorder=4)
            edges.append(dict(category=cat, endpoint=e["dst_ip"], label=lab.replace("\n", " | "), bytes=b,
                              streams=e["streams"], style="dashed" if inferred else "solid",
                              confidence=e["confidence"]))
    ax.add_patch(plt.Circle((0, 0), 0.13, color="#1c2833", zorder=5))
    ax.text(0, 0, f"Máy nhiễm\n{infected_ip}", color="white", ha="center", va="center", fontsize=8,
            fontweight="bold", zorder=6)
    ax.set_aspect("auto")
    handles = [Line2D([0], [0], color=CAT_COLORS[c], lw=3, label=c) for c in CATEGORIES]
    handles += [Line2D([0], [0], color="black", lw=1.5, ls="-", label="vai trò OBSERVED (High)"),
                Line2D([0], [0], color="black", lw=1.5, ls="--", label="vai trò INFERRED (C2, Medium)"),
                Line2D([0], [0], color="black", lw=1, ls=":", label="gộp endpoint còn lại")]
    fig.legend(handles=handles, loc="upper center", ncol=7, fontsize=7.5, frameon=False, bbox_to_anchor=(0.5, 0.945))
    fig.suptitle(title, fontsize=11, y=0.985)
    fig.text(0.5, 0.03, "Mỗi IP xếp vào nhóm ưu tiên cao nhất trong các (port, L4) của nó (C2 > Payload Delivery > DNS > "
             "Unknown); top-%d IP mỗi nhóm theo bytes.\nĐộ dày cạnh ~ log(bytes hai chiều, frame.len, gồm gói trùng). "
             "Số liệu đầy đủ: network_connections.csv / connection_endpoints.csv / connection_map_edges.csv." % top_n,
             ha="center", va="center", fontsize=7)
    for ext in ("png", "svg"):
        fig.savefig(f"{path_base}.{ext}", dpi=200 if ext == "png" else None,
                    metadata={"Date": None} if ext == "svg" else {"Software": None})
    plt.close(fig)
    return edges


# ------------------------------------------------------------------ main
def parse_args(argv=None):
    p = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    p.add_argument("--scenario", required=True)
    p.add_argument("--out", required=True, help="thư mục deliverable (vd reports/week2/thuong)")
    p.add_argument("--analysis-dir", help="output forensics_extract (mặc định 'out' trong configs/scenarios.json)")
    p.add_argument("--pcap")
    p.add_argument("--config", default=os.path.join(REPO_ROOT, "configs", "scenarios.json"))
    p.add_argument("--evidence-map", default=os.path.join(REPO_ROOT, "configs", "evidence_map.json"))
    p.add_argument("--prefix", default="", help="tiền tố tên file output (vd 'S04_')")
    p.add_argument("--top-n", type=int, default=6)
    p.add_argument("--tshark")
    p.add_argument("--timeout", type=int, default=1800)
    p.add_argument("-v", "--verbose", action="store_true")
    return p.parse_args(argv)


def main(argv=None) -> int:
    for s in (sys.stdout, sys.stderr):
        try:
            s.reconfigure(encoding="utf-8", errors="replace")
        except (AttributeError, ValueError):
            pass
    a = parse_args(argv)
    logging.basicConfig(level=logging.DEBUG if a.verbose else logging.INFO,
                        format="%(asctime)s %(levelname)s %(message)s", stream=sys.stderr)
    cfg = fx.load_scenario_config(a.config, a.scenario)
    if not cfg:
        LOG.error("Không có scenario %s trong %s", a.scenario, a.config)
        return 2
    tshark = fx.find_tool("tshark", "TSHARK", a.tshark)
    if not tshark:
        LOG.error("Không tìm thấy tshark")
        return 3
    pcap = fx.resolve_pcap(a.pcap, fx.pcap_candidates(cfg, ".") + fx.pcap_candidates(cfg, REPO_ROOT))
    fx.check_pcap(pcap)
    adir = a.analysis_dir or os.path.join(REPO_ROOT, cfg["out"])
    emap = {}
    if os.path.isfile(a.evidence_map):
        with open(a.evidence_map, encoding="utf-8") as f:
            emap = json.load(f).get(a.scenario, {})
    rules, drules = emap.get("endpoint_rules", []), emap.get("domain_rules", [])
    infected = set(cfg["infected"])
    inf_ip = cfg["infected"][0]
    nets = fx.parse_networks(cfg.get("internal_networks", []))
    resolver = cfg.get("resolver", "")
    os.makedirs(a.out, exist_ok=True)
    ts = fx.Tshark(tshark, None, a.timeout)
    LOG.info("TShark %s | PCAP %s | analysis %s", ts.version, pcap, adir)
    an = load_analysis(adir)
    conns, labels, http, pe = (an["network_connections"], an["stream_payload_labels"], an["http_requests"],
                               an["http_pe_responses"])

    LOG.info("[1/4] DNS (answer section + TTL)")
    have_rt = ts.has("dns.response_to")
    flt = " || ".join(f"ip.addr=={i}" for i in sorted(infected))
    dflds = DNS_TTL_FIELDS + (["dns.response_to"] if have_rt else [])
    drows, dstats, ip_domains, resolutions = build_dns_answers(
        ts.fields(pcap, f"dns && !icmp && ({flt})", dflds), infected, resolver, nets, have_rt)

    LOG.info("[2/4] Packet IP của máy nhiễm -> endpoint (remote, port, L4)")
    # mọi frame TShark giải mã được là DNS (kể cả bản sao capture / gửi lại) -> căn cứ "payload DNS" cho port 53
    dns_raw = {p["frame.number"] for p in ts.fields(pcap, f"dns && !icmp && ({flt})", ["frame.number"])}

    stream_first = {}

    def pk_iter2():
        for p in ts.fields(pcap, f"({flt})", PKT_FIELDS):
            p["_is_dns"] = p["frame.number"] in dns_raw
            # Only an observed client SYN (not a midstream first frame) proves setup.
            if (p["ip.proto"] == "6" and p["ip.src"] in infected and p["tcp.stream"]
                    and int((lst(p["tcp.flags"]) or ["0"])[0], 16) & 0x12 == 0x02):
                stream_first.setdefault(p["tcp.stream"], dict(
                    frame=p["frame.number"], ts=fx.iso_utc(Decimal(p["frame.time_epoch"])),
                    t=Decimal(p["frame.time_epoch"])))
            yield p
    agg, totals = build_endpoints(pk_iter2(), conns, labels, http, pe, infected, nets)
    # lệnh SOCKS5 CONNECT (theo byte, không theo dissector: kênh 65500 bắt tay "ngược" nên Wireshark báo Unknown)
    # Chỉ gói đi VÀO máy nhiễm là lệnh (máy nhiễm đóng vai proxy). Gói "05 01 00" do máy nhiễm gửi đi là
    # REPLY với REP=0x01 (general SOCKS server failure) -> đếm riêng, không coi là CONNECT.
    connects, fail_replies = [], 0
    for p in ts.fields(pcap, f"({flt}) && tcp.len>0 && tcp.payload[0:3]==05:01:00 && !tcp.analysis.retransmission",
                       ["frame.number", "ip.src", "tcp.payload"]):
        if (lst(p["ip.src"]) or [""])[0] in infected:
            fail_replies += 1
            continue
        c = parse_socks5_connect(p["tcp.payload"])
        if c:
            connects.append(c)
    dstats["socks5_failure_replies_from_infected"] = fail_replies
    name_ips = defaultdict(set)
    for ip, names in ip_domains.items():
        for n in names:
            name_ips[n].add(ip)
    mark_socks_targets(agg, connects, name_ips)
    dstats["socks5_connect_commands"] = len(connects)

    # index kết nối của máy nhiễm theo IP đích -> (epoch, first_frame) để tính first_conn sau DNS
    conn_index = defaultdict(list)
    for c in conns:
        if c["src_ip"] in infected and not (c["protocol"] == "UDP" and c["dst_port"] == "53"):
            conn_index[c["dst_ip"]].append((epoch_of(c["ts_utc"]), c["first_frame"], c["protocol"], c["stream"]))
    for v in conn_index.values():
        v.sort()

    conn_rows = connection_rows(agg, ip_domains, rules, inf_ip)
    host_fnd = defaultdict(set)
    host_evd = defaultdict(set)
    for r in conn_rows:
        for d in r["domains"].split(";"):
            if r["related_finding"] != "none" and r["category"] in ("C2", "Payload Delivery"):
                host_fnd[d].update(r["related_finding"].split(";"))
                host_evd[d].update(r["evidence_id"].split(";"))

    def domain_fnd(name, row):
        fnd, evd = match_rules(drules, dict(domain=name))
        f = [x for x in fnd.split(";") if x != "none"] + sorted(host_fnd.get(name, ()))
        e = [x for x in evd.split(";") if x != "none"] + sorted(host_evd.get(name, ()))
        if row and row.get("qtype") == "MX" and row.get("resolver_type") == "external_direct":
            f.append("NF-03")
            e.append("EVD-018")
        return _union([";".join(f)]), _union([";".join(e)])

    annotate_dns(drows, conn_index, domain_fnd)
    pe_by_host = defaultdict(list)
    for r in pe:
        if str(r.get("is_mz")).lower() in ("true", "1", "yes"):
            pe_by_host[host_only(r["host"])].append(f"{r['request_frame']}/{r['response_frame']}")
    pre = preresolution_rows(http, drows, resolutions, stream_first, pe_by_host, domain_fnd, infected)
    ep = endpoint_rows(conn_rows, inf_ip)
    iocs = ioc_rows(conn_rows, ep, drows, pre, pe, http, infected, domain_fnd)

    LOG.info("[3/4] Ghi CSV")
    px = os.path.join(a.out, a.prefix)
    for x in drows:
        for k in DNS_HEADER:
            if x.get(k, "") == "" and k not in ("response_ip", "ttl", "first_conn_frame", "first_conn_delay_s",
                                                "response_frame"):
                x[k] = "none"
    # Bản đầy đủ (mọi query/response) -> .csv.gz; bản .csv bỏ nhóm MX gửi thẳng resolver ngoài (tra MX hàng loạt,
    # NF-03/EVD-018) để file < 5 MB. Cùng cột, cùng thứ tự; số dòng mỗi bản ghi trong deliverables_summary.json.
    fx.write_csv_gz(px + "dns_findings_full.csv.gz", drows, DNS_HEADER)
    main_dns = [x for x in drows if not is_bulk_mx(x)]
    fx.write_csv(px + "dns_findings.csv", main_dns, DNS_HEADER)
    dstats["rows_full"] = len(drows)
    dstats["rows_main_csv"] = len(main_dns)
    dstats["rows_bulk_mx_external_only_in_gz"] = len(drows) - len(main_dns)
    fx.write_csv(px + "dns_preresolution.csv", pre, PRE_HEADER)
    fx.write_csv(px + "network_connections.csv", conn_rows, CONN_HEADER)
    fx.write_csv(px + "connection_endpoints.csv", ep, EP_HEADER)
    fx.write_csv(px + f"ioc_proposed_{a.scenario.lower()}.csv", iocs, IOC_HEADER)

    LOG.info("[4/4] Connection map")
    edges = draw_map(conn_rows, ep, px + "connection_map",
                     f"{a.scenario} — external endpoints của máy nhiễm theo nhóm (đơn vị: TCP/UDP stream, bytes = frame.len)",
                     inf_ip, a.top_n)
    fx.write_csv(px + "connection_map_edges.csv", edges,
                 ["category", "endpoint", "label", "bytes", "streams", "style", "confidence"])

    internal = [x for x in agg.values() if x["internal"]]
    summ = OrderedDict(
        scenario=a.scenario, pcap=os.path.basename(pcap), tshark=ts.version, infected=sorted(infected),
        dns=dict(sorted(dstats.items())),
        dns_unique_query_names=len({x["query_name"] for x in drows}),
        dns_nxdomain_queries=sum(1 for x in {(r["query_frame"], r["rcode"]) for r in drows
                                             if r["query_frame"] not in ("", "none")} if x[1] == "NXDOMAIN"),
        dns_external_direct_queries=len({r["query_frame"] for r in drows if r["resolver_type"] == "external_direct"
                                         and r["query_frame"] not in ("", "none")}),
        dns_external_resolvers=len({r["resolver_ip"] for r in drows if r["resolver_type"] == "external_direct"
                                    and r["query_frame"] not in ("", "none")}),
        dns_mx_queries=len({r["query_frame"] for r in drows if r["qtype"] == "MX" and r["query_frame"] not in ("", "none")}),
        dns_queries_by_rcode=dict(Counter(r["rcode"] for r in {x["query_frame"]: x for x in drows
                                                                if x["query_frame"] not in ("", "none")}.values())),
        packets_infected_total=totals["packets"], bytes_infected_total=totals["bytes"],
        dup_packets=totals["dup_packets"],
        external_rows=len(conn_rows), external_ips=len(ep),
        internal_rows=len(internal),
        internal_packets=sum(x["packets_out"] + x["packets_in"] for x in internal),
        internal_bytes=sum(x["bytes_out"] + x["bytes_in"] for x in internal),
        by_category=OrderedDict((c, dict(
            rows=sum(1 for r in conn_rows if r["category"] == c),
            ips=sum(1 for e in ep if e["category"] == c),
            streams=sum(int(r["streams"]) for r in conn_rows if r["category"] == c),
            packets=sum(int(r["packets_out"]) + int(r["packets_in"]) for r in conn_rows if r["category"] == c),
            bytes=sum(int(r["bytes_out"]) + int(r["bytes_in"]) for r in conn_rows if r["category"] == c),
            bytes_dedup=sum(int(r["bytes_out_dedup"]) + int(r["bytes_in_dedup"]) for r in conn_rows
                            if r["category"] == c))) for c in CATEGORIES),
        preresolution_status=dict(Counter(p["status"] for p in pre)),
        ioc_rows=len(iocs))
    with open(px + "deliverables_summary.json", "w", encoding="utf-8", newline="\n") as f:
        json.dump(summ, f, ensure_ascii=False, indent=2)
        f.write("\n")
    LOG.info("Xong: %s", json.dumps(summ["by_category"], ensure_ascii=False))
    return 0


if __name__ == "__main__":
    sys.exit(main())
