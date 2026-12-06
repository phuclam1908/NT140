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


def mask_uri(uri):
    """Redact every query value (path kept). Masks short values and keyless `/?<hex>` too —
    a short query can still carry a credential or bot id, so nothing after `?` is left raw."""
    if not uri or "?" not in uri:
        return uri
    path, q = uri.split("?", 1)
    out = []
    for item in q.split("&"):
        k, sep, v = item.partition("=")
        if sep:
            out.append(f"{k}=[redacted:{len(v)}]")
        else:
            out.append(f"[redacted:{len(k)}]")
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


def rule_active_predicates(rule, features):
    """Detector conditions that actually hold for this alert — excluded from corroboration.

    T1071.001 can fire on long_hex_query, repeated_post_same_uri or both; exclude every
    condition that is present, not just the one implied by the HTTP method.
    """
    fset = set(features)
    predicates = {"T1571": {"nonstandard_port"}, "T1105": {"pe_body_MZ"},
                  "T1071.001": {"repeated_post_same_uri", "long_hex_query"}}
    return predicates.get(rule, set()) & fset


def supplementary_features(rule, method, features, excluded=None):
    """Independent corroboration: drop the rule's firing conditions and port-driven dissector
    labels. `excluded` overrides the default predicate set (used for T1071.001, where the
    conditions come from the detector's own `triggered_signals`). `method` is unused (kept
    for call-site stability).
    """
    excl = rule_active_predicates(rule, features) if excluded is None else set(excluded)
    return sorted({f for f in features if f not in excl and not f.startswith("wireshark_mislabel")})


def web_behavior_group_key(src_ip, dst_ip, dst_port, proto, http_host, uri_path):
    """Same key as the detector (`normalize_http_alerts.group_key` / `http_web_behavior_detector`):
    (src, dst, int(dst_port), proto, host.lower(), path). Same host/path to a different dst,
    port or proto is a different group; host case does not split a group."""
    return (str(src_ip), str(dst_ip), int(dst_port), str(proto or "tcp").lower(),
            str(http_host or "").lower(), str(uri_path))


T1071_RULE_CONDITIONS = {"long_hex_query", "repeated_post_same_uri"}


def t1071_excluded_features(triggered_signals):
    """Every T1071.001 firing condition is a rule predicate, whether or not it triggered this
    group: validator's own long-hex / repeated-POST approximations (different thresholds from
    the detector) must never count as independent corroboration."""
    return T1071_RULE_CONDITIONS | triggered_signal_features(triggered_signals)


def triggered_signal_features(triggered_signals):
    """Map a detector web_behavior `triggered_signals` string to the validator feature names
    that are the rule's firing conditions (excluded from corroboration)."""
    t = triggered_signals or ""
    excl = set()
    if "long_hex" in t:
        excl.add("long_hex_query")
    if "post" in t:
        excl.add("repeated_post_same_uri")
    return excl


def t1071_conditions(is_post, post_count_value, hexlen, min_posts=10, min_hex=64):
    """Reference threshold logic for T1071.001. NOTE: main() does not recompute the verdict
    per request from this — it reads the detector's own group decision (web_behavior_alerts
    `triggered_signals`). Kept to document thresholds and for unit coverage."""
    repeated = bool(is_post) and post_count_value >= min_posts
    longhex = hexlen >= min_hex
    active = {name for name, on in (("repeated_post_same_uri", repeated),
                                    ("long_hex_query", longhex)) if on}
    return (repeated or longhex), active


def match_transaction(zpath, z_epoch, candidates, window=2.0, tie=0.05):
    """Map a Zeek transaction to one HTTP request row.

    Returns (row_or_None, basis). `basis`:
      'uri+time'          confident: exact URI path + a single nearest request within window
      'uri-mismatch'      no candidate has the same URI path       -> caller: cannot-verify
      'ambiguous'         >1 equally-near request with that URI     -> caller: cannot-verify
      'missing-timestamp' Zeek or packet timestamp absent           -> caller: cannot-verify
      'out-of-window'     nearest request further than `window` s   -> caller: cannot-verify
      'no-candidate'      no request of this 5-tuple+method
    URI paths compare EXACTLY (both already truncated to 200 upstream) so '/api' never
    matches '/api2'. A confident mapping requires a timestamp, so tuple+URI alone cannot
    silently confirm a frame.
    """
    if not candidates:
        return None, "no-candidate"
    exact = [h for h in candidates if zpath and unquote(h.get("uri_path", ""))[:200] == zpath]
    if not exact:
        timed = [(abs(h["_epoch"] - z_epoch), h) for h in candidates
                 if h.get("_epoch") is not None and z_epoch is not None]
        return (min(timed, key=lambda t: t[0])[1] if timed else candidates[0]), "uri-mismatch"
    timed = [(abs(h["_epoch"] - z_epoch), h) for h in exact
             if h.get("_epoch") is not None and z_epoch is not None]
    if not timed:
        return (exact[0] if len(exact) == 1 else None), "missing-timestamp"
    timed.sort(key=lambda t: t[0])
    best_d, best_h = timed[0]
    if best_d > window:
        return None, "out-of-window"
    if len(timed) > 1 and (timed[1][0] - best_d) <= tie:
        return best_h, "ambiguous"
    return best_h, "uri+time"


def pick_response(req_frames, frame, server_segs):
    """Pick THIS request's response from raw server->client segments of one TCP stream.

    HTTP/1.x answers requests in order (FIFO), also under pipelining, so the k-th request
    maps to the k-th segment starting with an HTTP status line. `server_segs` is a sorted list
    of (frame:int, payload:bytes). Returns ((resp_frame, hdr_ok, body_is_mz, prefix_hex), None)
    when the mapping is certain, else (None, reason) -> caller returns cannot-verify.
    """
    reqs = sorted({int(x) for x in req_frames})
    f = int(frame)
    if f not in reqs:
        return None, "request không nằm trong danh sách request của stream"
    starts = [i for i, (_, pl) in enumerate(server_segs) if pl.startswith(b"HTTP/1.")]
    if not starts:
        return None, "không có HTTP status line nào từ server trong stream"
    if len(starts) != len(reqs):
        return None, (f"stream có {len(reqs)} request nhưng {len(starts)} status line → "
                      f"không ghép FIFO chắc chắn")
    for j, i in enumerate(starts):
        if server_segs[i][0] <= reqs[j]:
            return None, "status line xuất hiện trước request tương ứng → thứ tự không nhất quán"
    k = reqs.index(f)
    i = starts[k]
    end = starts[k + 1] if k + 1 < len(starts) else len(server_segs)
    data = b"".join(pl for _, pl in server_segs[i:min(end, i + 3)])
    cut = data.find(b"\r\n\r\n")
    if cut < 0:
        return None, "chưa thấy hết header HTTP của response trong 3 segment đầu"
    bodyb = data[cut + 4:]
    return (server_segs[i][0], True, bodyb[:2] == b"MZ", bodyb[:8].hex()), None


def packet_verdict(ok, no_response, benign, rule, method, features, value, excluded=None):
    extra = supplementary_features(rule, method, features, excluded)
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
    # Detector's own web-behavior groups (T1071.001 fires per group, not per request).
    wb_path = os.path.join(a.alerts_dir, "web_behavior_alerts.csv")
    wb_groups = {web_behavior_group_key(g["src_ip"], g["dst_ip"], g["dst_port"], g.get("proto"),
                                        g["http_host"], g["uri_path"]): g
                 for g in (rows(wb_path) if os.path.exists(wb_path) else [])}
    http = rows(os.path.join(a.forensics_dir, "http_requests.csv"))
    ext = json.load(open(os.path.join(a.forensics_dir, "extended_summary.json"), encoding="utf-8"))
    dec_ports = ext["settings"]["http_decode_ports_used"]
    dec = [x for p in dec_ports for x in ("-d", f"tcp.port=={p},http")]

    # ------------------------------------------------ 1. ánh xạ transaction Zeek -> frame TShark
    for h in http:
        h["_epoch"] = to_epoch(h["ts_utc"]) if h["ts_utc"] else None
    by_key = defaultdict(list)
    for h in http:
        by_key[(h["src_ip"], h["src_port"], h["dst_ip"], h["dst_port"], h["method"])].append(h)
    tx_frame, tx_basis = {}, {}
    for tid, m in matrix.items():
        cands = by_key.get((m["src_ip"], m["src_port"], m["dst_ip"], m["dst_port"], m["http_method"]), [])
        zt = to_epoch(m["http_ts_utc"]) if m["http_ts_utc"] else None
        zpath = unquote(m["uri_path"])[:200]
        row, basis = match_transaction(zpath, zt, cands)
        if row is not None:          # ghép chắc chắn chỉ khi basis == "uri+time"
            d = abs(row["_epoch"] - zt) if (row.get("_epoch") is not None and zt is not None) else 0.0
            tx_frame[tid] = (row, d)
            tx_basis[tid] = basis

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
    # Khóa gồm cả đích (dst_ip, dst_port) để KHÔNG gộp các request cùng Host/path nhưng khác đích.
    post_count = Counter((h["host"], h["uri_path"], h["dst_ip"], h["dst_port"]) for h in http if h["method"] == "POST")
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
        if h["method"] == "POST" and post_count[(h["host"], h["uri_path"], h["dst_ip"], h["dst_port"])] >= 10:
            f.append("repeated_post_same_uri")
        if h["dst_ip"] in pe_dsts and not (r and r["mz"]):
            f.append("dst_also_serves_PE")
        if h["wireshark_label"] not in ("HTTP", "SSDP", "OCSP"):
            f.append(f"wireshark_mislabel_{h['wireshark_label'] or 'none'}")
        return f

    def raw_server_payload(ts_, pcap_, stream, server_ip, frame):
        """Response thô của ĐÚNG request này: đọc mọi segment server->client của stream (bỏ retransmission)
        rồi ghép FIFO theo thứ tự request (đúng cả khi pipelining). Trả (kết quả, lý do)."""
        flt = (f"tcp.stream=={stream} && ip.src=={server_ip} && tcp.len>0 && !icmp "
               f"&& !tcp.analysis.retransmission")
        segs = [(int(x["frame.number"]), bytes.fromhex(x["tcp.payload"].split("|")[0]))
                for x in tshark_fields(ts_, pcap_, flt, ["frame.number", "tcp.payload"], []) if x["tcp.payload"]]
        if not segs:
            return None, "không có dữ liệu server trong stream"
        return pick_response(reqs_by_stream.get(stream, []), frame, sorted(segs))

    # request frames theo stream (để giới hạn vùng response của ĐÚNG request trong stream keep-alive)
    reqs_by_stream = defaultdict(list)
    for fr, pp in pk.items():
        reqs_by_stream[pp["tcp.stream"]].append(int(fr))
    for s in reqs_by_stream:
        reqs_by_stream[s].sort()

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
        force_cv = None      # lý do buộc trả cannot-verify (không gọi FP) khi bằng chứng mơ hồ
        excluded = None      # tập điều kiện rule bị loại khỏi phép đếm (mặc định theo rule)
        uri_pkt = p["http.request.uri"].split("|")[0]
        if rule == "T1571":
            checked = "http.request.method có trong packet + tcp.dstport ∉ {80,443,8080}"
            ok = bool(p["http.request.method"]) and p["tcp.dstport"] not in STD_WEB_PORTS
            value = f"{p['http.request.method'].split('|')[0]} tcp/{p['tcp.dstport']} (nhãn mặc định {h['wireshark_label']})"
        elif rule == "T1071.001":
            # Dựa vào quyết định NHÓM của detector (web_behavior_alerts), không tự tính lại per-request.
            gkey = web_behavior_group_key(m["src_ip"], m["dst_ip"], m["dst_port"], m.get("proto"),
                                          m["http_host"], m["uri_path"])
            g = wb_groups.get(gkey)
            trig = (g or {}).get("triggered_signals", "")
            ok = bool(g) and bool(trig)
            excluded = t1071_excluded_features(trig)   # mọi điều kiện của rule, không chỉ tín hiệu đã kích hoạt
            if ok:
                checked = (f"transaction thuộc nhóm web_behavior {m['dst_ip']}:{m['dst_port']} "
                           f"{m['http_host']}{m['uri_path']}; triggered_signals={trig}")
                value = (f"triggered_signals={trig}; request_count={g.get('request_count')}, "
                         f"long_hex_request_count={g.get('long_hex_request_count')}, "
                         f"post_request_count={g.get('post_request_count')}")
            else:
                checked = "đối chiếu nhóm web_behavior của detector theo khóa (src,dst,dstport,host,path)"
                value = (f"không tìm thấy nhóm web_behavior khớp khóa "
                         f"{m['dst_ip']}:{m['dst_port']} {m['http_host']}{m['uri_path']}")
                # Thiếu bằng chứng nhóm -> không đủ căn cứ, KHÔNG gọi FP.
                force_cv = f"không đối chiếu được nhóm kích hoạt của detector ({value})"
        else:   # T1105
            checked = "body HTTP response bắt đầu 4D 5A (MZ), đọc trực tiếp từ packet"
            ok = bool(rs and rs["mz"])
            value = (f"resp_frame={rf} status={rs['code']} ctype={rs['ctype']} prefix={rs['prefix8']} "
                     f"len={rs['blen']} sha256={rs['sha'][:16]}…") if rs else "không có response"
            if not rs:
                # TShark không dựng được HTTP response -> đọc segment thô server->client CỦA CHÍNH request này
                # (giới hạn frame trong vùng (request, request kế tiếp) để không lấy MZ của response khác trong stream)
                raw, why = raw_server_payload(ts, a.pcap, p["tcp.stream"], p["ip.dst"], h["frame"])
                n_req = len(reqs_by_stream.get(p["tcp.stream"], []))
                if raw is None:
                    force_cv = f"không xác định chắc response của chính request này: {why}"
                    value = force_cv
                else:
                    rframe, hdr_ok, mz_ok, prefix = raw
                    rf = rframe
                    value = (f"resp_frame={rframe} (segment TCP thô, ghép FIFO trong stream {n_req} request, "
                             f"http_status_line={'yes' if hdr_ok else 'no'} body_prefix={prefix})")
                    if hdr_ok and mz_ok:
                        ok = True
                        feats = [x for x in feats if x != "dst_also_serves_PE"] + ["pe_body_MZ"]
                        if not re.search(r"\.(exe|dll|scr|sys)$", h["uri_path"], re.I):
                            feats.append("pe_masquerade_ext")
                    else:
                        # Response của request này không bắt đầu MZ -> cannot-verify, KHÔNG gọi FP.
                        force_cv = "response của request này không bắt đầu MZ trong các segment đầu"
        benign = BENIGN_HOSTS.search((h["host"] or "").split(":")[0])
        extra = supplementary_features(rule, h["method"], feats, excluded)
        basis = tx_basis.get(tid, "")
        mapping_basis = basis
        if basis != "uri+time":
            # URI không khớp / mơ hồ / thiếu timestamp -> không xác nhận chỉ bằng 5-tuple+method+thời gian.
            verdict = "cannot-verify"
            reason = f"ghép không chắc chắn ({basis}): không xác nhận chỉ bằng 5-tuple+method+thời gian"
        elif force_cv:
            verdict, reason = "cannot-verify", force_cv
        else:
            verdict, reason = packet_verdict(ok, no_response, benign, rule, h["method"], feats, value, excluded)
        out.append(dict(
            base, frame=h["frame"], response_frame=rf, tcp_stream=p["tcp.stream"], ts_utc=iso(p["frame.time_epoch"]),
            rel_time=f"{float(p['frame.time_relative']):.6f}", zeek_minus_tshark_s=f"{dt:.6f}", mapping_basis=mapping_basis,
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
           "ts_utc", "rel_time", "zeek_minus_tshark_s", "mapping_basis", "src_ip", "src_port", "dst_ip", "dst_port", "method", "host",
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
                               method=h["method"], host=h["host"], uri=mask_uri(h["uri"]), wireshark_label=h["wireshark_label"],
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
                           host=h["host"], uri=mask_uri(h["uri"]), wireshark_label=h["wireshark_label"], missing_rule="all",
                           alerted_rules="", features=";".join(feats), reason=reason))
            continue
        n_mal = len([x for x in feats if not x.startswith("wireshark_mislabel")])
        if h["wireshark_label"] == "SSDP":   # UPnP multicast M-SEARCH: baseline lành tính (NF-06), Zeek không log
            continue
        if n_mal >= 2:
            fn.append(dict(scenario=a.scenario, kind="suspicious_not_alerted", frame=h["frame"], tcp_stream=h["tcp_stream"],
                           ts_utc=h["ts_utc"], dst_ip=h["dst_ip"], dst_port=h["dst_port"], method=h["method"],
                           host=h["host"], uri=mask_uri(h["uri"]), wireshark_label=h["wireshark_label"], missing_rule="any",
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
