#!/usr/bin/env python3
"""
validate_alerts.py — Kiểm chứng cảnh báo detector (Quý) bằng packet (Người 1 – Network Forensics).

Input (chỉ đọc):
  --alerts-dir  thư mục output của detector + normalize_http_alerts.py (http_alerts_long.csv,
                http_transaction_alert_matrix.csv) — sinh từ Zeek logs của CÙNG PCAP
  --forensics-dir thư mục output forensics_extract.py của scenario (http_requests.csv, stream_payload_labels.csv.gz,
                protocol_by_payload.csv, zeek_http_compare.csv)
  --pcap        PCAP gốc (TShark truy vấn lại từng frame; body HTTP chỉ đọc vài byte đầu + SHA-256 trong bộ nhớ)

Với mỗi cảnh báo: tìm frame request/response + tcp.stream tương ứng, kiểm trường mà rule dựa vào có thật trong
packet, đếm đặc trưng độc lập, kết luận:
  packet-supported trường của rule có thật VÀ >= 2 tín hiệu bổ sung ngoài điều kiện rule
  FP             trường có thật nhưng có giải thích lành tính, hoặc trường KHÔNG có trong packet
  cannot-verify  không tìm thấy frame, hoặc trường có thật nhưng < 2 đặc trưng (không đủ căn cứ)
Đây là hỗ trợ từ packet, không phải TP theo ground truth CTU hay family attribution.
Không tính precision/recall/F1 (việc của Lâm). Không ghi payload ra đĩa.

Output (--out): alert_packet_validation.csv, detector_fn_candidates.csv, detector_validation_summary.json
"""
from __future__ import annotations

import argparse
import csv
import gzip
import hashlib
import json
import os
import random
import re
import shutil
import subprocess
import sys
from collections import Counter, OrderedDict, defaultdict
from datetime import datetime, timezone
from urllib.parse import unquote

WIN = r"C:\Program Files\Wireshark"
STD_WEB_PORTS = {"80", "443", "8080"}          # cùng tập mặc định của http_nonstandard_port.py
HEX_RE = re.compile(r"^[0-9A-Fa-f]+$")
SEED = 20261123
SAMPLE_MIN = 20
# Giải thích lành tính đã biết (host/URI quan sát được ở tuần 1 là baseline, NF-06)
BENIGN_HOSTS = re.compile(r"(^|\.)(google\.com|gstatic\.com|microsoft\.com|windowsupdate\.com|msftncsi\.com|"
                          r"verisign\.com|digicert\.com)$", re.I)


def tool(name, env):
    for c in (os.environ.get(env), shutil.which(name), os.path.join(WIN, name + ".exe")):
        if c and os.path.isfile(c):
            return c
    sys.exit(f"Không tìm thấy {name}")


def tshark_fields(ts, pcap, flt, fields, extra=()):
    cmd = [ts, "-r", pcap, "-n", *extra, "-Y", flt, "-T", "fields", "-E", "separator=\t", "-E", "occurrence=a",
           "-E", "aggregator=|"]
    for f in fields:
        cmd += ["-e", f]
    p = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=3600)
    if p.returncode != 0:
        sys.exit(f"tshark lỗi: {p.stderr}")
    for line in p.stdout.splitlines():
        parts = line.rstrip("\r").split("\t")
        parts += [""] * (len(fields) - len(parts))
        yield dict(zip(fields, parts))


def rows(path):
    op = gzip.open if path.endswith(".gz") else open
    with op(path, "rt", encoding="utf-8") as f:
        return list(csv.DictReader(f))


def iso(epoch):
    try:
        return datetime.fromtimestamp(float(epoch), tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
    except (TypeError, ValueError):
        return ""


def to_epoch(iso_s):
    s = iso_s.replace("Z", "+00:00")
    return datetime.fromisoformat(s).timestamp()


def mask_uri(uri, min_len=16, keep=4):
    if not uri or "?" not in uri:
        return uri
    path, q = uri.split("?", 1)
    out = []
    for item in q.split("&"):
        k, sep, v = item.partition("=")
        val = v if sep else k
        if len(val) >= min_len:
            val = f"{val[:keep]}...[len={len(val)}]"
        out.append(f"{k}={val}" if sep else val)
    return f"{path}?{'&'.join(out)}"


def body(hex_value):
    h = re.sub(r"[^0-9a-fA-F]", "", (hex_value or "").split("|")[0])
    if len(h) % 2:
        h = h[:-1]
    return bytes.fromhex(h)


def longest_hex_query(uri):
    """Độ dài giá trị hex dài nhất trong query (cả dạng key=value và dạng /?<hex> không có key)."""
    if "?" not in (uri or ""):
        return 0
    best = 0
    for item in uri.split("?", 1)[1].split("&"):
        v = item.split("=", 1)[1] if "=" in item else item
        if v and HEX_RE.match(v):
            best = max(best, len(v))
    return best


def supplementary_features(rule, method, features):
    """Exclude rule predicates and port-driven dissector labels from corroboration."""
    predicates = {"T1571": {"nonstandard_port"}, "T1105": {"pe_body_MZ"},
                  "T1071.001": {"repeated_post_same_uri"} if method == "POST" else {"long_hex_query"}}
    excluded = predicates.get(rule, set())
    return sorted({f for f in features if f not in excluded and not f.startswith("wireshark_mislabel")})


def packet_verdict(ok, no_response, benign, rule, method, features, value):
    extra = supplementary_features(rule, method, features)
    if not ok and no_response:
        return "cannot-verify", f"capture không chứa response để kiểm ({value})"
    if not ok:
        return "FP", f"trường của rule KHÔNG có trong packet ({value}); không phải FP theo CTU ground truth"
    if benign:
        return "FP", "trường có thật nhưng đích lành tính đã biết; không phải FP theo CTU ground truth"
    detail = f"{len(extra)} tín hiệu bổ sung ngoài điều kiện rule: {', '.join(extra) or '-'}"
    if len(extra) >= 2:
        return "packet-supported", f"trường có thật; {detail}; chưa đối chiếu ground truth"
    return "cannot-verify", f"trường có thật nhưng chỉ {detail}"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--scenario", default="S01")
    ap.add_argument("--pcap", required=True)
    ap.add_argument("--alerts-dir", required=True)
    ap.add_argument("--forensics-dir", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--seed", type=int, default=SEED)
    a = ap.parse_args()
    try:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    except (AttributeError, ValueError):
        pass
    ts = tool("tshark", "TSHARK")
    os.makedirs(a.out, exist_ok=True)
    pcap_name = os.path.basename(a.pcap)

    long_rows = rows(os.path.join(a.alerts_dir, "http_alerts_long.csv"))
    matrix = {m["transaction_id"]: m for m in rows(os.path.join(a.alerts_dir, "http_transaction_alert_matrix.csv"))}
    http = rows(os.path.join(a.forensics_dir, "http_requests.csv"))
    ext = json.load(open(os.path.join(a.forensics_dir, "extended_summary.json"), encoding="utf-8"))
    dec_ports = ext["settings"]["http_decode_ports_used"]
    dec = [x for p in dec_ports for x in ("-d", f"tcp.port=={p},http")]

    # ------------------------------------------------ 1. ánh xạ transaction Zeek -> frame TShark
    by_key = defaultdict(list)
    for h in http:
        by_key[(h["src_ip"], h["src_port"], h["dst_ip"], h["dst_port"], h["method"])].append(h)
    tx_frame, path_mode = {}, {}
    for tid, m in matrix.items():
        cands = by_key.get((m["src_ip"], m["src_port"], m["dst_ip"], m["dst_port"], m["http_method"]), [])
        zt = to_epoch(m["http_ts_utc"]) if m["http_ts_utc"] else None
        zpath = unquote(m["uri_path"])[:200]
        best = None
        for h in cands:
            path_ok = unquote(h["uri_path"])[:200] == zpath or zpath.startswith(unquote(h["uri_path"])[:200])
            d = abs(to_epoch(h["ts_utc"]) - zt) if zt is not None else 0
            key = (not path_ok, d)            # ưu tiên khớp path, sau đó gần thời gian nhất
            if best is None or key < best[0]:
                best = (key, h)
        if best and best[0][1] <= 2.0:          # Zeek ts của http.log = thời điểm request (±2 s)
            tx_frame[tid] = (best[1], best[0][1])
            path_mode[tid] = "path" if not best[0][0] else "time-only"

    # ------------------------------------------------ 2. truy vấn lại packet (độc lập với CSV)
    alert_tids = sorted({r["transaction_id"] for r in long_rows})
    pk = {}
    for p in tshark_fields(ts, a.pcap, "http.request",
                           ["frame.number", "frame.time_epoch", "frame.time_relative", "tcp.stream", "ip.src",
                            "tcp.srcport", "ip.dst", "tcp.dstport", "http.request.method", "http.request.uri",
                            "http.host", "http.response_in"], dec):
        pk[p["frame.number"]] = p
    rk = {}
    for p in tshark_fields(ts, a.pcap, "http.response",
                           ["frame.number", "http.request_in", "http.response.code", "http.content_type",
                            "http.file_data"], dec):
        b = body(p["http.file_data"])
        rk[p["frame.number"]] = dict(code=p["http.response.code"].split("|")[0],
                                     ctype=p["http.content_type"].split("|")[0], mz=b[:2] == b"MZ",
                                     cb2=b[:4] == b"CB2=", prefix8=b[:8].hex(), blen=len(b),
                                     sha=hashlib.sha256(b).hexdigest() if b else "",
                                     req=p["http.request_in"].split("|")[0])
    # TShark 1 lượt không điền http.response_in trên request -> ghép ngược từ http.request_in của response
    resp_by_req = {}
    for rf_, v in sorted(rk.items(), key=lambda kv: int(kv[0])):
        if v["req"]:
            resp_by_req.setdefault(v["req"], rf_)

    def resp_of(frame):
        rf = resp_by_req.get(frame, "")
        return rf, rk.get(rf)

    # đặc trưng theo đích, tính trên TOÀN BỘ HTTP của PCAP (không chỉ transaction bị cảnh báo)
    post_count = Counter((h["host"], h["uri_path"]) for h in http if h["method"] == "POST")
    pe_dsts = {r["dst_ip"] if False else r["src_ip"] for r in rows(os.path.join(a.forensics_dir, "http_pe_responses.csv"))
               if r["is_mz"] == "True"}

    # host trả >= 2 body MZ có SHA-256 khác nhau (tính từ packet, trong bộ nhớ)
    pe_sha_by_host = defaultdict(set)
    for h0 in http:
        _, r0 = resp_of(h0["frame"])
        if r0 and r0["mz"]:
            pe_sha_by_host[(h0["host"] or "").lower()].add(r0["sha"])
    ua_by_frame = {h0["frame"]: h0["user_agent"] for h0 in http}

    def features(h, p, r):
        f = []
        ua = ua_by_frame.get(h["frame"], "")
        if not ua or ua == "Mozilla" or not re.match(r"^(Mozilla/|Opera)", ua):
            f.append("nonbrowser_or_empty_ua")
        if len(pe_sha_by_host.get((h["host"] or "").lower(), ())) >= 2:
            f.append("host_serves_multiple_distinct_PE")
        server_port = h["src_port"] if h.get("direction") == "to_infected" else h["dst_port"]
        if server_port and server_port not in STD_WEB_PORTS:
            f.append("nonstandard_port")
        if r and r["mz"]:
            f.append("pe_body_MZ")
            if not re.search(r"\.(exe|dll|scr|sys)$", h["uri_path"], re.I):
                f.append("pe_masquerade_ext")
        if r and r["cb2"]:
            f.append("cb2_endpoint_in_response")
        if longest_hex_query(p.get("http.request.uri", "").split("|")[0] if p else "") >= 64:
            f.append("long_hex_query")
        if re.fullmatch(r"[\d.]+(:\d+)?", (h["host"] or "")):
            f.append("ip_literal_host")
        if h["method"] == "POST" and post_count[(h["host"], h["uri_path"])] >= 10:
            f.append("repeated_post_same_uri")
        if h["dst_ip"] in pe_dsts and not (r and r["mz"]):
            f.append("dst_also_serves_PE")
        if h["wireshark_label"] not in ("HTTP", "SSDP", "OCSP"):
            f.append(f"wireshark_mislabel_{h['wireshark_label'] or 'none'}")
        return f

    def raw_server_payload(ts_, pcap_, stream, server_ip):
        """Segment dữ liệu đầu tiên server->client của stream: (frame, có status line HTTP, body bắt đầu MZ, prefix)."""
        segs = tshark_fields(ts_, pcap_, f"tcp.stream=={stream} && ip.src=={server_ip} && tcp.len>0 && !icmp",
                             ["frame.number", "tcp.payload"], [])
        segs = [x for x in segs if x["tcp.payload"]]
        if not segs:
            return None
        data = b"".join(bytes.fromhex(x["tcp.payload"].split("|")[0]) for x in segs[:3])
        hdr_ok = data.startswith(b"HTTP/1.")
        cut = data.find(b"\r\n\r\n")
        bodyb = data[cut + 4:] if cut >= 0 else b""
        return segs[0]["frame.number"], hdr_ok, bodyb[:2] == b"MZ", bodyb[:8].hex()

    # ------------------------------------------------ 3. kết luận từng cảnh báo
    out = []
    for r in long_rows:
        tid, rule = r["transaction_id"], r["rule"]
        m = matrix[tid]
        base = dict(alert_id=f"{a.scenario}-{rule}-{tid}", scenario=a.scenario, rule=rule, transaction_id=tid,
                    zeek_uid=m["zeek_uid"], pcap=pcap_name)
        if tid not in tx_frame or tx_frame[tid][0]["frame"] not in pk:
            out.append(dict(base, verdict="cannot-verify", reason="không tìm thấy frame TShark tương ứng",
                            src_ip=m["src_ip"], src_port=m["src_port"], dst_ip=m["dst_ip"], dst_port=m["dst_port"]))
            continue
        h, dt = tx_frame[tid]
        p = pk[h["frame"]]
        rf, rs = resp_of(h["frame"])
        feats = features(h, p, rs)
        no_response = False
        uri_pkt = p["http.request.uri"].split("|")[0]
        if rule == "T1571":
            checked = "http.request.method có trong packet + tcp.dstport ∉ {80,443,8080}"
            ok = bool(p["http.request.method"]) and p["tcp.dstport"] not in STD_WEB_PORTS
            value = f"{p['http.request.method'].split('|')[0]} tcp/{p['tcp.dstport']} (nhãn mặc định {h['wireshark_label']})"
        elif rule == "T1071.001":
            hexlen = longest_hex_query(uri_pkt)
            if m["http_method"] == "POST":
                checked = "POST lặp lại tới cùng Host+URI (đếm trên toàn PCAP)"
                ok = p["http.request.method"].startswith("POST") and post_count[(h["host"], h["uri_path"])] >= 10
                value = f"POST {h['uri_path']} x{post_count[(h['host'], h['uri_path'])]} tới {h['host']}"
            else:
                checked = "tham số query hex dài >= 64 ký tự trong request line"
                ok = hexlen >= 64
                value = f"hex_len={hexlen}"
        else:   # T1105
            checked = "body HTTP response bắt đầu 4D 5A (MZ), đọc trực tiếp từ packet"
            ok = bool(rs and rs["mz"])
            value = (f"resp_frame={rf} status={rs['code']} ctype={rs['ctype']} prefix={rs['prefix8']} "
                     f"len={rs['blen']} sha256={rs['sha'][:16]}…") if rs else "không có response"
            if not rs:
                # TShark không dựng được HTTP response (stream không trọn) -> đọc segment thô server->client
                raw = raw_server_payload(ts, a.pcap, p["tcp.stream"], p["ip.dst"])
                if raw is None:
                    no_response = True
                    value = "không có segment dữ liệu nào từ server trong capture"
                else:
                    rframe, hdr_ok, mz_ok, prefix = raw
                    rf, ok = rframe, hdr_ok and mz_ok
                    value = (f"resp_frame={rframe} (segment TCP thô, TShark không dựng HTTP response) "
                             f"http_status_line={'yes' if hdr_ok else 'no'} body_prefix={prefix}")
                    if ok:
                        feats = [x for x in feats if x != "dst_also_serves_PE"] + ["pe_body_MZ"]
                        if not re.search(r"\.(exe|dll|scr|sys)$", h["uri_path"], re.I):
                            feats.append("pe_masquerade_ext")
        benign = BENIGN_HOSTS.search((h["host"] or "").split(":")[0])
        extra = supplementary_features(rule, h["method"], feats)
        verdict, reason = packet_verdict(ok, no_response, benign, rule, h["method"], feats, value)
        out.append(dict(
            base, frame=h["frame"], response_frame=rf, tcp_stream=p["tcp.stream"], ts_utc=iso(p["frame.time_epoch"]),
            rel_time=f"{float(p['frame.time_relative']):.6f}", zeek_minus_tshark_s=f"{dt:.6f}",
            src_ip=p["ip.src"], src_port=p["tcp.srcport"], dst_ip=p["ip.dst"], dst_port=p["tcp.dstport"],
            method=p["http.request.method"].split("|")[0], host=h["host"], uri=mask_uri(uri_pkt)[:160],
            wireshark_label=h["wireshark_label"], rule_field_checked=checked, packet_value=value,
            rule_field_present="yes" if ok else "no", features=";".join(feats),
            supplementary_features=";".join(extra), supplementary_count=len(extra), verdict=verdict, reason=reason,
            wireshark_filter=(f"tcp.stream eq {p['tcp.stream']} && http" +
                              (f"  [Decode As tcp.port {p['tcp.dstport']} → HTTP]" if int(p["tcp.dstport"]) in dec_ports else "")),
            tshark_cmd=" ".join(["tshark -r", pcap_name, "-n"] + dec + ["-Y", f"'frame.number=={h['frame']}'"])))

    # ------------------------------------------------ 4. mẫu phân tầng để kiểm tay bằng Wireshark
    rnd = random.Random(a.seed)
    for rule in sorted({o["rule"] for o in out}):
        items = [o for o in out if o["rule"] == rule]
        if len(items) <= SAMPLE_MIN:
            chosen = {o["alert_id"] for o in items}
        else:
            strata = defaultdict(list)
            for o in items:
                strata[(o.get("dst_ip"), o.get("dst_port"), (o.get("uri") or "").split("?")[0])].append(o)
            chosen = {rnd.choice(v)["alert_id"] for _, v in sorted(strata.items(), key=lambda kv: str(kv[0]))}
            rest = sorted((o["alert_id"] for o in items if o["alert_id"] not in chosen))
            rnd.shuffle(rest)
            chosen |= set(rest[:max(0, SAMPLE_MIN - len(chosen))])
        for o in items:
            o["manual_review_sample"] = "yes" if o["alert_id"] in chosen else ""
    hdr = ["alert_id", "scenario", "rule", "transaction_id", "zeek_uid", "pcap", "frame", "response_frame", "tcp_stream",
           "ts_utc", "rel_time", "zeek_minus_tshark_s", "src_ip", "src_port", "dst_ip", "dst_port", "method", "host",
           "uri", "wireshark_label", "rule_field_checked", "packet_value", "rule_field_present", "features",
           "supplementary_features", "supplementary_count", "verdict",
           "reason", "manual_review_sample", "wireshark_filter", "tshark_cmd"]
    out.sort(key=lambda o: ({"T1105": 0, "T1571": 1, "T1071.001": 2}.get(o["rule"], 9), o["transaction_id"]))
    with open(os.path.join(a.out, "alert_packet_validation.csv"), "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=hdr, extrasaction="ignore", lineterminator="\n")
        w.writeheader()
        w.writerows(out)

    # ------------------------------------------------ 5. ứng viên false negative có chủ đích
    alerted_frames = {tx_frame[t][0]["frame"] for t in alert_tids if t in tx_frame}
    mapped_frames = {v[0]["frame"] for v in tx_frame.values()}
    fn = []
    by_rule_tx = defaultdict(set)
    for r in long_rows:
        by_rule_tx[r["transaction_id"]].add(r["rule"])
    frame_tx = {v[0]["frame"]: t for t, v in tx_frame.items()}
    # cổng phía server của các stream có payload SOCKS5 (S01/S13: 65500) — để nhận ra HTTP đi ngược trong tunnel
    socks_ports = {r["dst_port"] for r in rows(os.path.join(a.forensics_dir, "protocol_by_payload.csv"))
                   if r["payload_label"] == "SOCKS5"}
    for h in http:
        if h["wireshark_label"] == "ICMP":   # HTTP nằm trong bản trích header của gói ICMP lỗi, không phải giao dịch
            continue
        p = pk.get(h["frame"], {})
        _, rs = resp_of(h["frame"])
        feats = features(h, p, rs)
        if h["frame"] in alerted_frames:
            missing_rules = []
            rules = by_rule_tx.get(frame_tx.get(h["frame"]), set())
            if "long_hex_query" in feats and "T1071.001" not in rules:
                missing_rules.append("T1071.001")
            if missing_rules:
                fn.append(dict(scenario=a.scenario, kind="alerted_by_other_rule_only", frame=h["frame"],
                               tcp_stream=h["tcp_stream"], ts_utc=h["ts_utc"], dst_ip=h["dst_ip"], dst_port=h["dst_port"],
                               method=h["method"], host=h["host"], uri=h["uri"], wireshark_label=h["wireshark_label"],
                               missing_rule=";".join(missing_rules), alerted_rules=";".join(sorted(rules)),
                               features=";".join(feats),
                               reason="query hex dài (≥64) nhưng T1071.001 không cảnh báo; nếu query dạng /?<hex> "
                                      "không có key=value thì parse_qsl của heuristic long-hex trả rỗng"))
            continue
        if h["frame"] not in mapped_frames and h["dst_port"]:
            inbound = h.get("direction") == "to_infected"
            tunneled = inbound and h["src_port"] in socks_ports
            kind = ("http_inside_reverse_tunnel" if tunneled else
                    "inbound_http_not_in_matrix" if inbound else "not_in_zeek_http_log")
            reason = {
                "http_inside_reverse_tunnel":
                    f"HTTP request đi từ {h['src_ip']}:{h['src_port']} (cổng có payload SOCKS5) VÀO máy nhiễm — bot "
                    f"làm proxy, kênh ngược; Zeek không ghi http.log cho phần dữ liệu trong SOCKS5 → 3 detector không thấy",
                "inbound_http_not_in_matrix":
                    f"HTTP request từ {h['src_ip']}:{h['src_port']} VÀO máy nhiễm:{h['dst_port']} (máy ngoài dùng máy nhiễm "
                    f"làm proxy?) — không có trong http_transaction_alert_matrix vì matrix chỉ lấy orig = máy nhiễm",
                "not_in_zeek_http_log":
                    "request có trong packet nhưng không có dòng http.log tương ứng → detector không thấy",
            }[kind]
            fn.append(dict(scenario=a.scenario, kind=kind, frame=h["frame"], tcp_stream=h["tcp_stream"],
                           ts_utc=h["ts_utc"], dst_ip=h["dst_ip"], dst_port=h["dst_port"], method=h["method"],
                           host=h["host"], uri=h["uri"], wireshark_label=h["wireshark_label"], missing_rule="all",
                           alerted_rules="", features=";".join(feats), reason=reason))
            continue
        n_mal = len([x for x in feats if not x.startswith("wireshark_mislabel")])
        if h["wireshark_label"] == "SSDP":   # UPnP multicast M-SEARCH: baseline lành tính (NF-06), Zeek không log
            continue
        if n_mal >= 2:
            fn.append(dict(scenario=a.scenario, kind="suspicious_not_alerted", frame=h["frame"], tcp_stream=h["tcp_stream"],
                           ts_utc=h["ts_utc"], dst_ip=h["dst_ip"], dst_port=h["dst_port"], method=h["method"],
                           host=h["host"], uri=h["uri"], wireshark_label=h["wireshark_label"], missing_rule="any",
                           alerted_rules="", features=";".join(feats), reason=f"{n_mal} đặc trưng nhưng 0 cảnh báo"))
    # kênh không phải HTTP (ngoài phạm vi 3 detector HTTP) — đơn vị TCP stream
    for r in rows(os.path.join(a.forensics_dir, "protocol_by_payload.csv")):
        if r["payload_label"] in ("HTTP", "TLS") or int(r["streams"]) < 1:
            continue
        if r["payload_label"] in ("SOCKS5", "SOCKS4", "SMTP", "IRC", "binary") and r["dst_port"] not in ("139",):
            fn.append(dict(scenario=a.scenario, kind="non_http_channel_out_of_scope", frame=r["example_frames"].split(";")[0],
                           tcp_stream="", ts_utc="", dst_ip=f"{r['distinct_dst_ips']} IP", dst_port=r["dst_port"],
                           method="", host="", uri="", wireshark_label=r["wireshark_label"], missing_rule="all (HTTP-only)",
                           alerted_rules="", features=f"payload={r['payload_label']};streams={r['streams']}",
                           reason="3 detector chỉ đọc http.log/files.log → không có rule cho kênh này"))
    fhdr = ["scenario", "kind", "frame", "tcp_stream", "ts_utc", "dst_ip", "dst_port", "method", "host", "uri",
            "wireshark_label", "missing_rule", "alerted_rules", "features", "reason"]
    with open(os.path.join(a.out, "detector_fn_candidates.csv"), "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=fhdr, extrasaction="ignore", lineterminator="\n")
        w.writeheader()
        w.writerows(fn)

    summ = OrderedDict(
        scenario=a.scenario, seed=a.seed, alerts=len(out), alert_transactions=len(alert_tids),
        transactions_in_matrix=len(matrix), transactions_mapped_to_frame=len(tx_frame),
        by_rule=OrderedDict((rule, OrderedDict(
            checked=sum(o["rule"] == rule for o in out),
            field_present=sum(o["rule"] == rule and o.get("rule_field_present") == "yes" for o in out),
            **{v: sum(o["rule"] == rule and o["verdict"] == v for o in out) for v in ("packet-supported", "FP", "cannot-verify")},
            manual_review_sample=sum(o["rule"] == rule and o.get("manual_review_sample") == "yes" for o in out)))
            for rule in ("T1105", "T1571", "T1071.001")),
        fn_candidates=dict(sorted(Counter(x["kind"] for x in fn).items())))
    with open(os.path.join(a.out, "detector_validation_summary.json"), "w", encoding="utf-8", newline="\n") as f:
        json.dump(summ, f, ensure_ascii=False, indent=2)
        f.write("\n")
    print(json.dumps(summ, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
