#!/usr/bin/env python3
"""
forensics_extract.py — Network Forensics (Thương) — NT140

Trích xuất bằng chứng mạng từ 1 PCAP bằng TShark/capinfos (chỉ đọc, không export
object ra đĩa) và sinh các file bàn giao trong thư mục --out:

  metadata.txt                 capinfos (TZ=UTC) + SHA-256 + mốc UTC + cảnh báo
  protocol_hierarchy.txt       tshark -qz io,phs
  conversations_{ip,tcp,udp}.txt, endpoints_ip.txt
  network_connections.csv      1 dòng / TCP stream hoặc UDP stream (đơn vị: stream)
  top_destinations.csv         gộp stream do máy nhiễm khởi tạo theo IP đích
  dns_findings.csv             gộp theo query name (đã khử query trùng do capture)
  dns_queries_full.csv.gz      chi tiết từng query (gzip tất định, mtime=0)
  dns_orphan_responses.csv     response không ghép được với query nào
  http_requests.csv            mỗi HTTP request 1 dòng (query string dài đã che); cột detection =
                               dissector (TShark mặc định nhận) / payload_heuristic (chỉ nhận khi ép
                               decode-as HTTP trên port phi chuẩn), wireshark_label = nhãn mặc định
  http_pe_responses.csv        response có body bắt đầu 'MZ' / octet-stream: prefix hex + SHA-256 tính trong bộ nhớ
  sn_php_requests.csv          tập con http_requests có path kết thúc /sn.php
  dns_to_connection.csv        HTTP Host -> DNS query/answer -> kết nối
  irc_smtp_activity.csv        lệnh/response SMTP + IRC (đã che email, không ghi AUTH payload)
  protocol_by_payload.csv      (tuần 2) nhận dạng giao thức theo payload đầu tiên của mỗi TCP stream,
                               so với nhãn Wireshark theo port (đơn vị: TCP stream)
  stream_payload_labels.csv.gz (tuần 2) nhãn payload từng TCP stream (client/server)
  flood_candidates.csv         (tuần 2) ứng viên flood UDP/ICMP/IGMP/TCP-SYN theo (đích, loại), theo giây
  scan_candidates.csv          (tuần 2) ứng viên quét ngang (1 port -> nhiều IP) / dọc (1 IP -> nhiều port)
  extended_summary.json        (tuần 2) số đếm của các bước mới + cấu hình đã dùng (port decode-as...)
  wireshark_zeek_crosscheck.csv, zeek_service_vs_payload.csv, zeek_http_compare.csv,
  zeek_compare_summary.json    (chỉ khi có --zeek-dir)

Các file của tuần 1 giữ nguyên định dạng (output S01 không đổi byte); mọi bước mới ghi ra file mới.

Cấu hình scenario: configs/scenarios.json (--config). Giá trị CLI ghi đè cấu hình:
  scenario id, PCAP (slug + pcap_file -> thử data/raw/<slug>/pcap/ rồi datasets/<slug>/pcap/),
  infected, resolver nội bộ, internal_networks, http_decode_ports ("auto" = sinh từ protocol_by_payload),
  ngưỡng flood/scan.

Yêu cầu: Wireshark/TShark >= 3.6 (đã kiểm thử 4.6.9), Python >= 3.8.
Ví dụ:
  python scripts/forensics_extract.py --scenario S01 --out analysis/network-forensics/S01
  python scripts/forensics_extract.py <pcap> --scenario S04 --infected 147.32.84.165 --out analysis/network-forensics/S04
"""
from __future__ import annotations

import argparse
import csv
import gzip
import hashlib
import io
import ipaddress
import json
import logging
import math
import os
import re
import shutil
import subprocess
import sys
import threading
import time
from collections import Counter, OrderedDict, defaultdict
from datetime import datetime, timedelta, timezone
from decimal import ROUND_HALF_EVEN, Decimal, InvalidOperation

LOG = logging.getLogger("forensics_extract")

REPO_ROOT = os.path.normpath(os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
DEFAULT_CONFIG = os.path.join(REPO_ROOT, "configs", "scenarios.json")
DEFAULT_PCAP_ROOTS = (os.path.join("data", "raw"), "datasets")   # chuẩn README nhóm, rồi vị trí trên máy Thương
# Giá trị dùng khi scenario không có trong cấu hình và CLI không truyền
FALLBACK = dict(resolver="", internal_networks=["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"],
                http_decode_ports="auto", irc_decode_ports="auto", flood_min_pps=100, flood_min_packets=500,
                scan_min_targets=20)
PROGRESS_EVERY = 500_000                 # in tiến độ mỗi N dòng output TShark
WINDOWS_WIRESHARK_DIR = r"C:\Program Files\Wireshark"
DUP_WINDOW_S = Decimal("0.001")          # gói giống hệt cách nhau < 1 ms => nghi trùng do capture
EPOCH = datetime(1970, 1, 1, tzinfo=timezone.utc)
US = Decimal("0.000001")

# Dòng stderr vô hại cần bỏ qua
STDERR_IGNORE = (
    re.compile(r'Running as user "root"', re.I),
    re.compile(r"^\s*$"),
)
CUT_SHORT_RE = re.compile(r"appears to have been cut short", re.I)

DNS_QTYPES = {"1": "A", "2": "NS", "5": "CNAME", "6": "SOA", "12": "PTR", "15": "MX",
              "16": "TXT", "28": "AAAA", "33": "SRV", "255": "ANY"}
DNS_RCODES = {"0": "NOERROR", "1": "FORMERR", "2": "SERVFAIL", "3": "NXDOMAIN",
              "4": "NOTIMP", "5": "REFUSED"}


# --------------------------------------------------------------------------- lỗi
class ToolError(RuntimeError):
    """Lỗi khi gọi TShark/capinfos (không tìm thấy, returncode != 0, timeout...)."""


class FieldMissingError(ToolError):
    """Field TShark không tồn tại trong phiên bản đang dùng."""


# ------------------------------------------------------------------- hàm thuần
TRUE_VALUES = {"1", "true", "yes"}


def flag_on(value) -> bool:
    """Đọc cờ TShark ổn định: '1'/'0', 'True'/'False', có thể có nhiều giá trị nối bằng '|'."""
    if value is None:
        return False
    if isinstance(value, bool):
        return value
    return any(part.strip().lower() in TRUE_VALUES for part in str(value).split("|"))


def _dec(value) -> Decimal | None:
    try:
        return Decimal(str(value).strip())
    except (InvalidOperation, ValueError):
        return None


def iso_utc(epoch) -> str:
    """Epoch (chuỗi TShark, tối đa 9 chữ số lẻ) -> 'YYYY-MM-DDTHH:MM:SS.ffffffZ' (UTC, microsecond).

    Dùng Decimal để không mất chính xác do float; làm tròn half-even tới microsecond.
    """
    d = _dec(epoch)
    if d is None or epoch == "":
        return ""
    micros = int((d.quantize(US, rounding=ROUND_HALF_EVEN) * 1_000_000).to_integral_value())
    return (EPOCH + timedelta(microseconds=micros)).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def rel6(value) -> str:
    """frame.time_relative -> chuỗi 6 chữ số thập phân."""
    d = _dec(value)
    if d is None or value == "":
        return ""
    return f"{d.quantize(US, rounding=ROUND_HALF_EVEN):.6f}"


def entropy(s: str) -> float:
    if not s:
        return 0.0
    c = Counter(s)
    n = len(s)
    return -sum(v / n * math.log2(v / n) for v in c.values())


def sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for b in iter(lambda: f.read(1 << 20), b""):
            h.update(b)
    return h.hexdigest()


EMAIL_RE = re.compile(r"([A-Za-z0-9._%+\-]+)@([A-Za-z0-9.\-]+\.[A-Za-z]{2,})")


def mask_email(text: str) -> str:
    """Che local-part của mọi địa chỉ email: 'john.doe@example.com' -> 'j***@example.com'."""
    if not text:
        return text
    return EMAIL_RE.sub(lambda m: f"{m.group(1)[0]}***@{m.group(2)}", text)


def mask_token(value: str, keep: int = 4) -> str:
    """Che giá trị định danh (bot ID...) sau `keep` ký tự, giữ độ dài để đối chiếu."""
    if not value or len(value) <= keep:
        return value
    return f"{value[:keep]}...[len={len(value)}]"


def mask_uri(uri: str, min_len: int = 16, keep: int = 4) -> str:
    """Che các giá trị query string dài (>= min_len), ví dụ /sn.php?c=<hex> hoặc /?<hex>."""
    if not uri or "?" not in uri:
        return uri
    path, query = uri.split("?", 1)
    parts = []
    for item in query.split("&"):
        if "=" in item:
            k, v = item.split("=", 1)
            parts.append(f"{k}={mask_token(v, keep) if len(v) >= min_len else v}")
        else:
            parts.append(mask_token(item, keep) if len(item) >= min_len else item)
    return f"{path}?{'&'.join(parts)}"


def redact_smtp(command: str, parameter: str) -> str:
    """Tham số SMTP an toàn để ghi.

    AUTH: chỉ giữ cơ chế (không ghi initial-response). EHLO/HELO: tên host bot tự đặt có thể
    suy ra từ tên tài khoản -> che sau 3 ký tự. Còn lại (MAIL/RCPT...): che local-part email.
    """
    cmd = (command or "").upper()
    param = parameter or ""
    if cmd == "AUTH":
        return param.split()[0].upper() + (" [initial-response-redacted]" if len(param.split()) > 1 else "") if param else ""
    if cmd in ("EHLO", "HELO"):
        return mask_token(param, 3)
    return mask_email(param)


def redact_smtp_response(code: str, text: str) -> str:
    """Response SMTP: 334 (challenge base64 của AUTH) không ghi; còn lại che email."""
    if "334" in (code or "").split("|"):
        return "[auth-challenge-redacted]"
    return mask_email(text or "")


def dup_key(pkt: dict) -> tuple:
    """Khoá nhận diện gói trùng do capture: cùng ip.id, ip.src, ip.dst, tcp.seq, tcp.len (UDP: port + udp.length)."""
    if pkt.get("tcp.stream", "") != "":
        return ("T", pkt.get("ip.id", ""), pkt.get("ip.src", ""), pkt.get("ip.dst", ""),
                pkt.get("tcp.srcport", ""), pkt.get("tcp.dstport", ""),
                pkt.get("tcp.seq_raw", ""), pkt.get("tcp.len", ""), pkt.get("tcp.flags", ""))
    return ("U", pkt.get("ip.id", ""), pkt.get("ip.src", ""), pkt.get("ip.dst", ""),
            pkt.get("udp.srcport", ""), pkt.get("udp.dstport", ""), pkt.get("udp.length", ""))


class DupDetector:
    """Đánh dấu gói giống hệt gói trước đó (cùng dup_key) xuất hiện trong < 1 ms."""

    def __init__(self, window: Decimal = DUP_WINDOW_S):
        self.window = window
        self.last: dict[tuple, Decimal] = {}

    def is_dup(self, key: tuple, t: Decimal) -> bool:
        prev = self.last.get(key)
        self.last[key] = t
        return prev is not None and Decimal(0) <= t - prev < self.window


def classify_tcp(pkts: list[dict]) -> dict:
    """Phân loại trạng thái TCP stream.

    pkts: danh sách gói theo thứ tự frame, mỗi gói có src, dst, syn, ack, fin, rst (bool).
    - initiator = nguồn của gói SYN (không ACK) ĐẦU TIÊN; không có SYN -> PARTIAL, initiator = gói đầu (giả định).
    - S0: có SYN, bên đáp không gửi gói nào.
    - REJ: có SYN, bên đáp gửi RST, chưa hoàn tất bắt tay.
    - EST_FIN / EST_RST / EST_OPEN: bắt tay đủ (SYN, SYN-ACK từ bên đáp, rồi ACK từ bên khởi tạo);
      kết thúc theo sự kiện kết thúc CUỐI CÙNG (FIN hay RST); không thấy kết thúc -> EST_OPEN.
    - SYN_ACK_NO_ACK: có SYN-ACK nhưng không thấy ACK hoàn tất (half-open).
    - PARTIAL: không thấy SYN khởi tạo, hoặc trường hợp khác.
    """
    res = dict(initiator="", responder="", initiator_assumed=False, state="PARTIAL",
               syn_count=0, synack_count=0, rst_by="", fin_by="")
    if not pkts:
        return res
    first_syn = next((p for p in pkts if p["syn"] and not p["ack"]), None)
    if first_syn is None:
        orig, resp = pkts[0]["src"], pkts[0]["dst"]
        res["initiator_assumed"] = True
    else:
        orig, resp = first_syn["src"], first_syn["dst"]
    res["initiator"], res["responder"] = orig, resp

    rst_sides, fin_sides = [], []
    handshake = False
    synack_seen = False
    resp_pkts = 0
    last_term = ""
    for p in pkts:
        side = "orig" if p["src"] == orig else "resp"
        if side == "resp":
            resp_pkts += 1
        if p["syn"] and not p["ack"] and side == "orig":
            res["syn_count"] += 1
        if p["syn"] and p["ack"] and side == "resp":
            res["synack_count"] += 1
            synack_seen = True
        if synack_seen and side == "orig" and p["ack"] and not p["syn"] and not p["rst"]:
            handshake = True
        if p["rst"]:
            if side not in rst_sides:
                rst_sides.append(side)
            last_term = "RST"
        if p["fin"]:
            if side not in fin_sides:
                fin_sides.append(side)
            if last_term != "RST":
                last_term = "FIN"
    res["rst_by"] = "/".join(rst_sides)
    res["fin_by"] = "/".join(fin_sides)

    if first_syn is None:
        res["state"] = "PARTIAL"
    elif handshake:
        res["state"] = {"RST": "EST_RST", "FIN": "EST_FIN"}.get(last_term, "EST_OPEN")
    elif "resp" in rst_sides:
        res["state"] = "REJ"
    elif resp_pkts == 0:
        res["state"] = "S0"
    elif synack_seen:
        res["state"] = "SYN_ACK_NO_ACK"
    else:
        res["state"] = "PARTIAL"
    return res


def split_dns_answers(count_answers, resp_types, resp_names, a_values, cname_values):
    """Tách bản ghi answer section khỏi authority/additional.

    TShark trả các RR theo thứ tự xuất hiện (answer -> authority -> additional) trong
    dns.resp.type / dns.resp.name; dns.a và dns.cname chỉ chứa giá trị của RR loại tương ứng
    nên phải tiêu thụ tuần tự theo resp.type. Trả về (answer_A, answer_CNAME, other_A).
    """
    def lst(v):
        if isinstance(v, (list, tuple)):
            return list(v)
        return [x for x in str(v or "").split("|") if x != ""]

    try:
        n_ans = int(str(count_answers or "0").split("|")[0])
    except ValueError:
        n_ans = 0
    types = lst(resp_types)  # resp_names giữ trong chữ ký để đối chiếu thủ công, không cần cho việc tách
    a_iter, c_iter = iter(lst(a_values)), iter(lst(cname_values))
    ans_a, ans_c, other_a = [], [], []
    for i, t in enumerate(types):
        if t == "1":
            ip = next(a_iter, "")
            (ans_a if i < n_ans else other_a).append(ip)
        elif t == "5":
            cn = next(c_iter, "")
            if i < n_ans:
                ans_c.append(cn)
    return ans_a, ans_c, other_a


def match_dns(queries: list[dict], responses: list[dict], have_response_to: bool):
    """Ghép DNS response -> query.

    Khoá chính: dns.response_to của response (frame query). Fallback (khi TShark không có
    field): (dns.id, qname, 5-tuple đảo chiều) với query gần nhất trước response.
    Trả về (map query_frame -> response, danh sách orphan responses).
    """
    by_frame = {q["frame"]: q for q in queries}
    alias = {}
    for q in queries:
        for d in q.get("dup_frames", []):
            alias[d] = q["frame"]
    matched: dict[str, dict] = {}
    orphans = []
    index = defaultdict(list)
    if not have_response_to:
        for q in queries:
            index[(q["dns_id"], q["qname"], q["src_ip"], q["src_port"], q["dst_ip"], q["dst_port"])].append(q)
    for r in responses:
        qf = ""
        if have_response_to and r.get("response_to"):
            qf = alias.get(r["response_to"], r["response_to"])
            if qf not in by_frame:
                qf = ""
        elif not have_response_to:
            cands = index.get((r["dns_id"], r["qname"], r["dst_ip"], r["dst_port"], r["src_ip"], r["src_port"]), [])
            cands = [q for q in cands if q["t"] <= r["t"] and q["frame"] not in matched]
            if cands:
                qf = cands[-1]["frame"]
        if qf and qf not in matched:
            matched[qf] = r
        else:
            orphans.append(r)
    return matched, orphans


def parse_zeek_conn(path: str) -> list[dict]:
    """Đọc Zeek conn.log (JSON-lines hoặc ASCII TSV có dòng #fields)."""
    rows = []
    with open(path, encoding="utf-8", errors="replace") as f:
        first = f.readline()
        f.seek(0)
        if first.lstrip().startswith("{"):
            for line in f:
                if line.strip():
                    rows.append(json.loads(line))
        else:
            fields_ = []
            for line in f:
                line = line.rstrip("\n")
                if line.startswith("#fields"):
                    fields_ = line.split("\t")[1:]
                elif line and not line.startswith("#"):
                    rows.append(dict(zip(fields_, line.split("\t"))))
    out = []
    for r in rows:
        try:
            out.append(dict(uid=r.get("uid", ""), ts=float(r.get("ts")), proto=str(r.get("proto", "")).upper(),
                            orig_h=r.get("id.orig_h", ""), orig_p=str(r.get("id.orig_p", "")),
                            resp_h=r.get("id.resp_h", ""), resp_p=str(r.get("id.resp_p", "")),
                            conn_state=r.get("conn_state", ""), history=r.get("history", ""),
                            service=r.get("service") or "-"))
        except (TypeError, ValueError):
            continue
    return out


# Zeek ghi ts = timestamp gói đầu của conn (cùng nguồn đồng hồ với TShark) → chỉ cần dung sai làm tròn.
# Dung sai 1 s (bản đầu) làm stream retry cách nhau ~0.6–1 s trên cùng 5-tuple bị đếm chồng (S13 port 443).
ZEEK_TS_TOL = 0.001


def crosscheck_zeek(conn_rows: list[dict], zeek: list[dict], tol: float = ZEEK_TS_TOL) -> list[dict]:
    """Ghép stream TShark với Zeek conn theo 5-tuple + |ts_start| <= tol; đếm Zeek conn nằm trong khoảng stream.

    Không phụ thuộc chiều: Zeek có thể đảo orig/resp (history có '^', vd. gói lẻ từ port 80 hay NBNS 137↔137)
    trong khi TShark lấy chiều của gói đầu — nên tra cả hai hướng và ghi lại hướng nào khớp.
    """
    idx = defaultdict(list)
    for z in zeek:
        idx[(z["proto"], z["orig_h"], z["orig_p"], z["resp_h"], z["resp_p"])].append((z, "same"))
        idx[(z["proto"], z["resp_h"], z["resp_p"], z["orig_h"], z["orig_p"])].append((z, "flipped"))
    out = []
    for c in conn_rows:
        key = (c["protocol"], c["src_ip"], c["src_port"], c["dst_ip"], c["dst_port"])
        t0, t1 = float(c["_t0"]), float(c["_t1"])
        pairs = idx.get(key, [])
        start = [z for z, _ in pairs if abs(z["ts"] - t0) <= tol]
        within_p = [(z, o) for z, o in pairs if t0 - tol <= z["ts"] <= t1 + tol]
        within = [z for z, _ in within_p]
        orient = sorted({o for _, o in within_p})
        out.append(dict(conn_id=c["conn_id"], protocol=c["protocol"], stream=c["stream"],
                        ts_start_utc=c["ts_start_utc"], src_ip=c["src_ip"], src_port=c["src_port"],
                        dst_ip=c["dst_ip"], dst_port=c["dst_port"], tcp_state=c["tcp_state"],
                        zeek_start_match_uid=";".join(z["uid"] for z in start),
                        zeek_conns_in_stream_span=len(within),
                        zeek_conn_states=";".join(z["conn_state"] for z in within),
                        zeek_histories=";".join(z["history"] for z in within),
                        zeek_services=";".join(z.get("service", "-") for z in within),
                        zeek_orientation="/".join(orient) if orient else "",
                        match_type=("none" if not within else "1:1" if len(within) == 1 else f"1:{len(within)}")))
    return out


# ------------------------------------------------------------------ gọi TShark
class Tshark:
    def __init__(self, tshark: str, capinfos: str | None, timeout: int = 1800):
        self.bin = tshark
        self.capinfos = capinfos
        self.timeout = timeout
        self.version = self._version()
        self._fields: set[str] | None = None
        self.warnings: list[str] = []

    def _exec(self, cmd: list[str], env=None, what="tshark") -> str:
        LOG.debug("RUN %s", " ".join(cmd))
        try:
            p = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", errors="replace",
                               timeout=self.timeout, env=env)
        except FileNotFoundError as e:
            raise ToolError(f"Không chạy được {what}: {e}") from e
        except subprocess.TimeoutExpired as e:
            raise ToolError(f"{what} quá thời gian {self.timeout}s: {' '.join(cmd)}") from e
        return self._check(p.returncode, p.stderr, p.stdout, cmd, what)

    def _check(self, returncode: int, stderr: str, stdout, cmd: list[str], what: str):
        """Xử lý stderr/returncode chung cho _exec và _stream (cut-short = cảnh báo, còn lại = lỗi)."""
        p = subprocess.CompletedProcess(cmd, returncode, stdout, stderr)
        err_lines = [l for l in (p.stderr or "").splitlines()
                     if not any(rx.search(l) for rx in STDERR_IGNORE)]
        for l in err_lines:
            if CUT_SHORT_RE.search(l):
                msg = f"{what}: {l.strip()}"
                if msg not in self.warnings:
                    self.warnings.append(msg)
                    LOG.warning("PCAP có thể bị cắt cụt: %s", l.strip())
        fatal = [l for l in err_lines if not CUT_SHORT_RE.search(l)]
        if p.returncode != 0:
            # TShark trả 2 khi file bị cắt cụt nhưng vẫn in được dữ liệu -> chỉ cảnh báo
            if p.returncode == 2 and not fatal and self.warnings:
                return p.stdout
            raise ToolError(f"{what} lỗi (returncode={p.returncode}): {' | '.join(fatal) or '(không có stderr)'}\n"
                            f"Lệnh: {' '.join(cmd)}")
        for l in fatal:
            LOG.warning("%s stderr: %s", what, l)
        return p.stdout

    def _stream(self, cmd: list[str], what: str = "tshark"):
        """Chạy lệnh và trả từng dòng stdout ngay khi có (không giữ toàn bộ output trong RAM).

        stderr đọc bằng thread riêng (tránh nghẽn pipe); timeout tính cho cả lệnh; lỗi xử lý như _exec
        (kiểm tra sau khi đọc hết stdout). In tiến độ mỗi PROGRESS_EVERY dòng.
        """
        LOG.debug("RUN %s", " ".join(cmd))
        try:
            p = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
                                 encoding="utf-8", errors="replace", bufsize=1 << 20)
        except FileNotFoundError as e:
            raise ToolError(f"Không chạy được {what}: {e}") from e
        err: list[str] = []
        reader = threading.Thread(target=lambda: err.append(p.stderr.read()), daemon=True)
        reader.start()
        expired = threading.Event()

        def _kill():
            expired.set()
            p.kill()
        timer = threading.Timer(self.timeout, _kill)
        timer.start()
        n, t0 = 0, time.monotonic()
        completed = False
        try:
            for line in p.stdout:
                n += 1
                if n % PROGRESS_EVERY == 0:
                    LOG.info("    ... %d dòng (%.0f s)", n, time.monotonic() - t0)
                yield line[:-1] if line.endswith("\n") else line
            completed = True
        finally:
            if not completed and p.poll() is None:   # người gọi dừng sớm -> không để TShark treo
                p.kill()
            rc = p.wait()
            timer.cancel()
            reader.join()
        if expired.is_set():
            raise ToolError(f"{what} quá thời gian {self.timeout}s: {' '.join(cmd)}")
        self._check(rc, "".join(err), None, cmd, what)

    def _version(self) -> str:
        out = self._exec([self.bin, "--version"])
        return out.splitlines()[0].strip() if out else "unknown"

    def capinfos_version(self) -> str:
        if not self.capinfos:
            return "(không có capinfos)"
        try:
            return self._exec([self.capinfos, "--version"], what="capinfos").splitlines()[0].strip()
        except ToolError as e:
            return f"(lỗi: {e})"

    def available_fields(self) -> set[str]:
        if self._fields is None:
            out = self._exec([self.bin, "-G", "fields"])
            self._fields = {l.split("\t")[2] for l in out.splitlines() if l.startswith("F\t") and l.count("\t") >= 2}
        return self._fields

    def require(self, flds: list[str]) -> None:
        missing = [f for f in flds if f not in self.available_fields()]
        if missing:
            raise FieldMissingError(f"Field TShark không tồn tại: {', '.join(missing)} (phiên bản: {self.version})")

    def has(self, f: str) -> bool:
        return f in self.available_fields()

    def run(self, args: list[str]) -> str:
        return self._exec([self.bin] + args)

    def fields(self, pcap: str, display_filter: str, flds: list[str], extra: list[str] | None = None):
        self.require(flds)
        args = ["-r", pcap, "-n", "-T", "fields", "-E", "separator=\t", "-E", "occurrence=a",
                "-E", "aggregator=|", "-E", "quote=n"] + (extra or [])
        if display_filter:
            args += ["-Y", display_filter]
        for f in flds:
            args += ["-e", f]
        for line in self._stream([self.bin] + args):
            if line.endswith("\r"):
                line = line[:-1]
            parts = line.split("\t")
            parts += [""] * (len(flds) - len(parts))
            yield dict(zip(flds, parts))

    def capinfos_report(self, pcap: str) -> str:
        if not self.capinfos:
            msg = "capinfos không tìm thấy — bỏ qua metadata chi tiết"
            LOG.warning(msg)
            self.warnings.append(msg)
            return "(không tìm thấy capinfos)\n"
        env = dict(os.environ, TZ="UTC")   # capinfos in giờ theo TZ; ép UTC
        try:
            return self._exec([self.capinfos, "-M", pcap], env=env, what="capinfos")
        except ToolError as e:
            LOG.warning("capinfos thất bại, vẫn tiếp tục: %s", e)
            self.warnings.append(f"capinfos thất bại: {e}")
            return f"(capinfos lỗi: {e})\n"


def find_tool(name: str, env_var: str, explicit: str | None = None) -> str | None:
    cands = []
    if explicit:
        cands.append(explicit)
    if os.environ.get(env_var):
        cands.append(os.environ[env_var])
    w = shutil.which(name)
    if w:
        cands.append(w)
    cands += [os.path.join(WINDOWS_WIRESHARK_DIR, name + ".exe"), os.path.join("/usr/bin", name)]
    for c in cands:
        if c and os.path.isfile(c):
            return c
    return None


def load_scenario_config(path: str | None, sid: str) -> dict:
    """Đọc cấu hình: 'defaults' rồi ghi đè bằng 'scenarios'[sid]. Không có file/scenario -> {}."""
    if not path or not os.path.isfile(path):
        return {}
    with open(path, encoding="utf-8") as f:
        data = json.load(f)
    if sid not in data.get("scenarios", {}):
        return {}
    cfg = dict(data.get("defaults", {}))
    cfg.update(data["scenarios"][sid])
    return cfg


def pcap_candidates(cfg: dict, root: str = ".") -> list[str]:
    """Các vị trí PCAP theo cấu hình: <root>/<pcap_root>/<slug>/pcap/<pcap_file>."""
    if not cfg.get("pcap_file") or not cfg.get("slug"):
        return []
    roots = cfg.get("pcap_roots") or list(DEFAULT_PCAP_ROOTS)
    return [os.path.join(root, r, cfg["slug"], "pcap", cfg["pcap_file"]) for r in roots]


def resolve_pcap(arg: str | None, candidates: list[str] | None = None) -> str:
    cands = [arg] if arg else list(candidates or [])
    for c in cands:
        if c and os.path.isfile(c):
            return c
    raise FileNotFoundError("Không tìm thấy PCAP. Đã thử: " + (", ".join(cands) or
                            "(không có — truyền đường dẫn PCAP hoặc khai báo scenario trong --config)"))


def parse_networks(nets) -> list:
    if isinstance(nets, str):
        nets = [x for x in nets.split(",") if x.strip()]
    return [ipaddress.ip_network(n.strip(), strict=False) for n in nets or []]


def ip_internal(ip: str, nets: list) -> bool:
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return any(a in n for n in nets)


def check_pcap(path: str) -> None:
    if not os.path.isfile(path):
        raise FileNotFoundError(f"PCAP không tồn tại: {path}")
    if os.path.getsize(path) == 0:
        raise ValueError(f"PCAP rỗng (0 byte): {path}")
    with open(path, "rb") as f:
        if len(f.read(24)) < 24:
            raise ValueError(f"PCAP quá ngắn, không đủ global header: {path}")


# ------------------------------------------------------------------- ghi file
def write_csv(path: str, rows: list[dict], header: list[str]) -> None:
    with open(path, "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=header, extrasaction="ignore", lineterminator="\n")
        w.writeheader()
        w.writerows(rows)
    LOG.info("  -> %s (%d dòng)", path, len(rows))


def write_csv_gz(path: str, rows: list[dict], header: list[str]) -> None:
    buf = io.StringIO()
    w = csv.DictWriter(buf, fieldnames=header, extrasaction="ignore", lineterminator="\n")
    w.writeheader()
    w.writerows(rows)
    with open(path, "wb") as raw:
        with gzip.GzipFile(filename="", mode="wb", fileobj=raw, mtime=0, compresslevel=9) as gz:
            gz.write(buf.getvalue().encode("utf-8"))
    LOG.info("  -> %s (%d dòng, gzip)", path, len(rows))


COMPRESSIBLE_EXT = (".csv", ".txt", ".json")


def compress_large_outputs(out: str, limit_bytes: int) -> list[str]:
    """Nén gzip tất định (mtime=0) mọi output .csv/.txt/.json lớn hơn `limit_bytes` rồi xoá bản thường.

    Giữ repo dưới giới hạn 5 MB/file. Output nhỏ hơn ngưỡng mà còn bản .gz cũ của lần chạy trước -> xoá .gz cũ
    để không có hai phiên bản. limit_bytes <= 0: không nén. Trả về danh sách tên file đã nén.
    """
    done = []
    for name in sorted(os.listdir(out)):
        p = os.path.join(out, name)
        if not os.path.isfile(p) or not name.endswith(COMPRESSIBLE_EXT):
            continue
        gz = p + ".gz"
        if limit_bytes > 0 and os.path.getsize(p) > limit_bytes:
            with open(p, "rb") as src, open(gz, "wb") as raw:
                with gzip.GzipFile(filename="", mode="wb", fileobj=raw, mtime=0, compresslevel=9) as z:
                    shutil.copyfileobj(src, z)
            os.remove(p)
            done.append(name)
            LOG.info("  -> %s (> %d byte, đã nén gzip)", gz, limit_bytes)
        elif os.path.isfile(gz):
            os.remove(gz)
    return done


def resolve_maybe_gz(path: str) -> str:
    """Trả `path` nếu tồn tại; nếu không mà có `path`.gz (output lớn đã nén) thì trả bản .gz."""
    if not os.path.isfile(path) and os.path.isfile(path + ".gz"):
        return path + ".gz"
    return path


def open_text(path: str):
    """Mở output dạng text, tự nhận bản .gz (xem compress_large_outputs)."""
    p = resolve_maybe_gz(path)
    if p.endswith(".gz"):
        return gzip.open(p, "rt", encoding="utf-8", newline="")
    return open(p, encoding="utf-8", newline="")


# --------------------------------------------------------------------- các bước
def step_metadata(ts: Tshark, pcap: str, out: str, pcap_name: str) -> dict:
    LOG.info("[1/10] Metadata + SHA-256")
    digest = sha256_file(pcap)
    cap = ts.capinfos_report(pcap)
    cap = cap.replace(pcap, pcap_name).replace(pcap.replace("\\", "/"), pcap_name)
    first = last = None
    n = 0
    for p in ts.fields(pcap, "", ["frame.time_epoch"]):
        n += 1
        t = _dec(p["frame.time_epoch"])
        if t is None:
            continue
        first = t if first is None or t < first else first
        last = t if last is None or t > last else last
    info = dict(sha256=digest, packets=n, first=first, last=last)
    with open(os.path.join(out, "metadata.txt"), "w", encoding="utf-8", newline="\n") as f:
        f.write(f"PCAP: {pcap_name}\nSHA-256: {digest}\nSize (bytes): {os.path.getsize(pcap)}\n")
        f.write(f"Packets (tshark frames): {n}\n")
        if first is not None:
            f.write(f"First packet (UTC): {iso_utc(first)}\nLast packet (UTC):  {iso_utc(last)}\n"
                    f"Duration (s): {rel6(last - first)}\n")
        f.write(f"TShark: {ts.version}\nCapinfos: {ts.capinfos_version()}\n")
        f.write("Warnings: " + ("; ".join(ts.warnings) if ts.warnings else "none") + "\n")
        f.write("\n# capinfos -M (chạy với TZ=UTC, các mốc thời gian bên dưới là UTC)\n")
        f.write(cap)
    return info


def step_stats(ts: Tshark, pcap: str, out: str) -> None:
    LOG.info("[2/10] Protocol hierarchy + conversations")
    for name, z in [("protocol_hierarchy.txt", "io,phs"), ("conversations_ip.txt", "conv,ip"),
                    ("conversations_tcp.txt", "conv,tcp"), ("conversations_udp.txt", "conv,udp"),
                    ("endpoints_ip.txt", "endpoints,ip")]:
        txt = ts.run(["-r", pcap, "-n", "-q", "-z", z])
        with open(os.path.join(out, name), "w", encoding="utf-8", newline="\n") as f:
            f.write(txt.replace(pcap, os.path.basename(pcap)))


CONN_FIELDS = ["frame.number", "frame.time_epoch", "frame.time_relative", "frame.len", "ip.src", "ip.dst",
               "ip.id", "tcp.stream", "tcp.srcport", "tcp.dstport", "tcp.flags.syn", "tcp.flags.ack",
               "tcp.flags.reset", "tcp.flags.fin", "tcp.seq_raw", "tcp.len", "tcp.flags",
               "tcp.analysis.retransmission", "udp.stream", "udp.srcport", "udp.dstport", "udp.length"]


def build_connections(packets, sid: str, pcap_name: str, infected: set[str]):
    """packets: iterable dict theo CONN_FIELDS. Trả về (rows, dup_stats)."""
    streams: "OrderedDict[tuple, dict]" = OrderedDict()
    dd = DupDetector()
    dup_total = Counter()
    for p in packets:
        if p.get("tcp.stream", "") != "":
            key = ("TCP", p["tcp.stream"])
        elif p.get("udp.stream", "") != "":
            key = ("UDP", p["udp.stream"])
        else:
            continue
        t = _dec(p["frame.time_epoch"]) or Decimal(0)
        is_dup = dd.is_dup(dup_key(p), t)
        s = streams.get(key)
        if s is None:
            s = streams[key] = dict(proto=key[0], stream=key[1], pkts=[], first_frame=p["frame.number"],
                                    t0=p["frame.time_epoch"], r0=p["frame.time_relative"], retrans=0, dups=0)
        s["last_frame"], s["t1"], s["r1"] = p["frame.number"], p["frame.time_epoch"], p["frame.time_relative"]
        s["pkts"].append(dict(src=p["ip.src"], dst=p["ip.dst"], len=int(p.get("frame.len") or 0),
                              sport=p.get("tcp.srcport") or p.get("udp.srcport", ""),
                              dport=p.get("tcp.dstport") or p.get("udp.dstport", ""),
                              syn=flag_on(p.get("tcp.flags.syn")), ack=flag_on(p.get("tcp.flags.ack")),
                              fin=flag_on(p.get("tcp.flags.fin")), rst=flag_on(p.get("tcp.flags.reset")),
                              dup=is_dup))
        if p.get("tcp.analysis.retransmission", "") != "":
            s["retrans"] += 1
        if is_dup:
            s["dups"] += 1
            dup_total[key[0]] += 1
    rows = []
    for s in sorted(streams.values(), key=lambda x: int(x["first_frame"])):
        pk = s["pkts"]
        if s["proto"] == "TCP":
            cl = classify_tcp(pk)
            orig = cl["initiator"]
            ref = next((x for x in pk if x["src"] == orig), pk[0])
            filt = f"tcp.stream eq {s['stream']}"
        else:
            cl = dict(state="-", initiator_assumed=True, syn_count="", synack_count="", rst_by="", fin_by="")
            orig = pk[0]["src"]
            ref = pk[0]
            filt = f"udp.stream eq {s['stream']}"
        out_b = sum(x["len"] for x in pk if x["src"] == orig)
        in_b = sum(x["len"] for x in pk if x["src"] != orig)
        dur = (_dec(s["t1"]) or 0) - (_dec(s["t0"]) or 0)
        rows.append(dict(
            conn_id=f"{sid}-{s['proto']}{s['stream']}", pcap=pcap_name, protocol=s["proto"], stream=s["stream"],
            first_frame=s["first_frame"], last_frame=s["last_frame"],
            ts_utc=iso_utc(s["t0"]), rel_time=rel6(s["r0"]),
            ts_start_utc=iso_utc(s["t0"]), rel_start=rel6(s["r0"]),
            ts_end_utc=iso_utc(s["t1"]), rel_end=rel6(s["r1"]), duration_s=rel6(dur),
            src_ip=orig, src_port=ref["sport"] if ref["src"] == orig else ref["dport"],
            dst_ip=ref["dst"] if ref["src"] == orig else ref["src"],
            dst_port=ref["dport"] if ref["src"] == orig else ref["sport"],
            packets=len(pk), packets_dedup=len(pk) - s["dups"],
            bytes_src_to_dst=out_b, bytes_dst_to_src=in_b,
            tcp_state=cl["state"], initiator_assumed="yes" if cl["initiator_assumed"] else "",
            syn_count=cl["syn_count"], synack_count=cl["synack_count"], rst_by=cl["rst_by"], fin_by=cl["fin_by"],
            retrans_count=s["retrans"] if s["proto"] == "TCP" else "", dup_suspect_count=s["dups"],
            from_infected="yes" if orig in infected else "", wireshark_filter=filt,
            _t0=s["t0"], _t1=s["t1"]))
    return rows, dup_total


CONN_HEADER = ["conn_id", "pcap", "protocol", "stream", "first_frame", "last_frame", "ts_utc", "rel_time",
               "ts_start_utc", "rel_start", "ts_end_utc", "rel_end", "duration_s", "src_ip", "src_port",
               "dst_ip", "dst_port", "packets", "packets_dedup", "bytes_src_to_dst", "bytes_dst_to_src",
               "tcp_state", "initiator_assumed", "syn_count", "synack_count", "rst_by", "fin_by",
               "retrans_count", "dup_suspect_count", "from_infected", "wireshark_filter"]


def top_destinations(rows: list[dict], infected: set[str]) -> list[dict]:
    agg = {}
    for r in rows:
        if infected and r["src_ip"] not in infected:
            continue
        k = (r["dst_ip"], r["protocol"])
        g = agg.setdefault(k, dict(streams=0, failed=0, pkts=0, pkts_d=0, b_out=0, b_in=0, ports=Counter(),
                                   first=None, last=None, states=Counter()))
        g["streams"] += 1
        g["pkts"] += r["packets"]
        g["pkts_d"] += r["packets_dedup"]
        g["b_out"] += r["bytes_src_to_dst"]
        g["b_in"] += r["bytes_dst_to_src"]
        g["ports"][r["dst_port"]] += 1
        g["failed"] += r["tcp_state"] in ("S0", "REJ")
        g["states"][r["tcp_state"]] += 1
        g["first"] = g["first"] or r
        g["last"] = r
    top = []
    for (ip, proto), g in agg.items():
        top.append(dict(
            dst_ip=ip, protocol=proto, streams=g["streams"], failed_tcp_s0_rej=g["failed"],
            tcp_states=";".join(f"{k}:{v}" for k, v in sorted(g["states"].items())) if proto == "TCP" else "",
            packets=g["pkts"], packets_dedup=g["pkts_d"], bytes_out=g["b_out"], bytes_in=g["b_in"],
            dst_ports=" ".join(f"{p}({c})" for p, c in sorted(g["ports"].items(), key=lambda x: (-x[1], int(x[0] or 0)))[:15]),
            ts_utc=g["first"]["ts_start_utc"], rel_time=g["first"]["rel_start"],
            last_seen_utc=g["last"]["ts_start_utc"], last_rel_time=g["last"]["rel_start"]))
    top.sort(key=lambda x: (-x["streams"], x["dst_ip"], x["protocol"]))
    return top


DNS_FIELDS = ["frame.number", "frame.time_epoch", "frame.time_relative", "ip.src", "ip.dst", "ip.id",
              "udp.srcport", "udp.dstport", "udp.stream", "tcp.srcport", "tcp.dstport", "dns.id",
              "dns.flags.response", "dns.qry.name", "dns.qry.type", "dns.flags.rcode", "dns.count.answers",
              "dns.resp.type", "dns.resp.name", "dns.a", "dns.cname"]


def build_dns(packets, resolver: str, have_response_to: bool):
    """Trả về (queries đã khử trùng, matched map, orphans, stats)."""
    queries, responses = [], []
    last_q: dict[tuple, dict] = {}
    stats = Counter()
    for p in packets:
        is_resp = flag_on(p["dns.flags.response"])
        base = dict(frame=p["frame.number"], t=_dec(p["frame.time_epoch"]) or Decimal(0),
                    epoch=p["frame.time_epoch"], rel=p["frame.time_relative"],
                    src_ip=p["ip.src"], dst_ip=p["ip.dst"],
                    src_port=p["udp.srcport"] or p["tcp.srcport"], dst_port=p["udp.dstport"] or p["tcp.dstport"],
                    udp_stream=p["udp.stream"], dns_id=p["dns.id"],
                    qname=p["dns.qry.name"].split("|")[0].lower(), qtype=p["dns.qry.type"].split("|")[0])
        if is_resp:
            stats["responses_raw"] += 1
            ans_a, ans_c, other_a = split_dns_answers(p["dns.count.answers"], p["dns.resp.type"],
                                                      p["dns.resp.name"], p["dns.a"], p["dns.cname"])
            base.update(rcode=p["dns.flags.rcode"].split("|")[0], answers_A=ans_a, answers_CNAME=ans_c,
                        other_A=other_a, response_to=p.get("dns.response_to", ""))
            if base["rcode"] == "3":
                stats["nxdomain_responses_raw"] += 1
            responses.append(base)
            continue
        stats["queries_raw"] += 1
        k = (base["dns_id"], base["qname"], base["qtype"], base["src_ip"], base["dst_ip"],
             base["src_port"], base["dst_port"])
        prev = last_q.get(k)
        if prev is not None and Decimal(0) <= base["t"] - prev["_t_last"] < DUP_WINDOW_S:
            prev["dup_frames"].append(base["frame"])
            prev["_t_last"] = base["t"]
            stats["queries_capture_dup"] += 1
            continue
        base.update(dup_frames=[], retrans_of=prev["frame"] if prev is not None else "", _t_last=base["t"])
        if prev is not None:
            stats["queries_retransmission"] += 1
        last_q[k] = base
        queries.append(base)
    matched, orphans = match_dns(queries, responses, have_response_to)
    stats["queries_unique"] = len(queries)
    stats["queries_answered"] = len(matched)
    stats["queries_no_response"] = len(queries) - len(matched)
    stats["orphan_responses"] = len(orphans)
    stats["nxdomain_queries"] = sum(1 for r in matched.values() if r["rcode"] == "3")
    return queries, matched, orphans, stats


def resolver_type(dst_ip: str, resolver: str, nets=None) -> str:
    """internal nếu đích là resolver đã khai báo (có thể nhiều, phân cách dấu phẩy); nếu không khai báo
    resolver thì internal = đích nằm trong internal_networks. Còn lại external_direct."""
    resolvers = {x.strip() for x in (resolver or "").split(",") if x.strip()}
    if resolvers:
        return "internal" if dst_ip in resolvers else "external_direct"
    return "internal" if nets and ip_internal(dst_ip, nets) else "external_direct"


def dns_rows(queries, matched, resolver: str, pcap_name: str, nets=None):
    rows = []
    for q in queries:
        r = matched.get(q["frame"])
        label = q["qname"].split(".")[0] if q["qname"] else ""
        notes = []
        rcode = r["rcode"] if r else ""
        if rcode == "3":
            notes.append("NXDOMAIN")
        elif rcode and rcode != "0":
            notes.append(f"rcode={DNS_RCODES.get(rcode, rcode)}")
        if not r:
            notes.append("no-response")
        if q["retrans_of"]:
            notes.append(f"retransmission-of={q['retrans_of']}")
        if len(q["qname"]) > 50:
            notes.append("long-name")
        ent = entropy(label)
        if ent > 3.5 and len(label) >= 10:
            notes.append("high-entropy-label")
        rows.append(dict(
            ts_utc=iso_utc(q["epoch"]), rel_time=rel6(q["rel"]), pcap=pcap_name, query_frame=q["frame"],
            dup_frames=";".join(q["dup_frames"]), response_frame=r["frame"] if r else "",
            response_rel_time=rel6(r["rel"]) if r else "", udp_stream=q["udp_stream"],
            src_ip=q["src_ip"], src_port=q["src_port"], dns_server=q["dst_ip"],
            resolver_type=resolver_type(q["dst_ip"], resolver, nets),
            dns_id=q["dns_id"], query=q["qname"], qtype=DNS_QTYPES.get(q["qtype"], q["qtype"]),
            rcode=DNS_RCODES.get(rcode, rcode), answers_A=";".join(r["answers_A"]) if r else "",
            answers_CNAME=";".join(r["answers_CNAME"]) if r else "",
            additional_A_count=len(r["other_A"]) if r else "",
            label_entropy=f"{ent:.2f}", notes=";".join(notes)))
    return rows


DNS_FULL_HEADER = ["ts_utc", "rel_time", "pcap", "query_frame", "dup_frames", "response_frame",
                   "response_rel_time", "udp_stream", "src_ip", "src_port", "dns_server", "resolver_type",
                   "dns_id", "query", "qtype", "rcode", "answers_A", "answers_CNAME", "additional_A_count",
                   "label_entropy", "notes"]


def dns_aggregate(rows: list[dict]) -> list[dict]:
    agg = OrderedDict()
    for r in rows:
        g = agg.get(r["query"])
        if g is None:
            g = agg[r["query"]] = dict(first=r, last=r, n=0, qtypes=Counter(), rcodes=Counter(), ips=OrderedDict(),
                                       servers=Counter(), rtypes=Counter(), noresp=0, retrans=0, notes=set())
        g["last"] = r
        g["n"] += 1
        g["qtypes"][r["qtype"]] += 1
        g["rcodes"][r["rcode"] or "no-response"] += 1
        g["servers"][r["dns_server"]] += 1
        g["rtypes"][r["resolver_type"]] += 1
        g["noresp"] += r["rcode"] == ""
        g["retrans"] += "retransmission-of" in r["notes"]
        for ip in filter(None, r["answers_A"].split(";")):
            g["ips"][ip] = None
        for n in ("long-name", "high-entropy-label"):
            if n in r["notes"]:
                g["notes"].add(n)
    out = []
    for q, g in agg.items():
        rt = sorted(g["rtypes"])
        ips = list(g["ips"])
        out.append(dict(
            query=q, query_count=g["n"], retransmissions=g["retrans"],
            qtypes=";".join(f"{k}:{v}" for k, v in sorted(g["qtypes"].items())),
            rcodes=";".join(f"{k}:{v}" for k, v in sorted(g["rcodes"].items())),
            no_response=g["noresp"], answers_A=";".join(ips[:20]) + (f";...(+{len(ips) - 20})" if len(ips) > 20 else ""),
            answers_A_distinct=len(ips), dns_servers=len(g["servers"]),
            resolver_type=rt[0] if len(rt) == 1 else "mixed",
            ts_utc=g["first"]["ts_utc"], rel_time=g["first"]["rel_time"], first_query_frame=g["first"]["query_frame"],
            last_seen_utc=g["last"]["ts_utc"], last_rel_time=g["last"]["rel_time"],
            notes=";".join(sorted(g["notes"]))))
    return out


DNS_AGG_HEADER = ["query", "query_count", "retransmissions", "qtypes", "rcodes", "no_response", "answers_A",
                  "answers_A_distinct", "dns_servers", "resolver_type", "ts_utc", "rel_time", "first_query_frame",
                  "last_seen_utc", "last_rel_time", "notes"]

HTTP_REQ_FIELDS = ["frame.number", "frame.time_epoch", "frame.time_relative", "tcp.stream", "ip.src", "ip.dst",
                   "tcp.srcport", "tcp.dstport", "http.request.method", "http.host", "http.request.uri",
                   "http.user_agent", "http.content_length_header"]
HTTP_RESP_FIELDS = ["frame.number", "frame.time_relative", "tcp.stream", "http.request_in", "http.response.code",
                    "http.content_type", "http.content_length_header", "http.server"]


def http_detection(frame: str, default_frames: set, labels: dict) -> tuple[str, str]:
    """(detection, wireshark_label) cho 1 request.

    dissector         : TShark mặc định (không -d) đã nhận frame là http.request.
    payload_heuristic : chỉ nhận được khi ép `-d tcp.port==N,http` — dòng đầu payload là request line HTTP
                        nhưng TShark mặc định gán giao thức khác theo port (vd. IRC trên 6667, KRB5 trên 88).
    wireshark_label   : cột Protocol TShark mặc định hiển thị cho frame đó (không decode-as).
    """
    det = "dissector" if frame in default_frames else "payload_heuristic"
    return det, labels.get(frame, "")


def http_rows(reqs, resps, pcap_name, infected, default_frames=None, labels=None):
    labels = labels or {}
    by_req = {}
    for r in resps:
        for rf in r["http.request_in"].split("|"):
            if rf:
                by_req.setdefault(rf, r)
    rows = []
    for p in reqs:
        r = by_req.get(p["frame.number"], {})
        uri = p["http.request.uri"].split("|")[0]
        path = uri.split("?", 1)[0]
        det, wlabel = http_detection(p["frame.number"], default_frames if default_frames is not None
                                     else {p["frame.number"]}, labels)
        rows.append(dict(
            ts_utc=iso_utc(p["frame.time_epoch"]), rel_time=rel6(p["frame.time_relative"]), pcap=pcap_name,
            frame=p["frame.number"], tcp_stream=p["tcp.stream"], src_ip=p["ip.src"], src_port=p["tcp.srcport"],
            dst_ip=p["ip.dst"], dst_port=p["tcp.dstport"],
            direction="from_infected" if p["ip.src"] in infected else ("to_infected" if p["ip.dst"] in infected else "other"),
            method=p["http.request.method"].split("|")[0], host=p["http.host"].split("|")[0],
            uri_path=path[:200], uri=mask_uri(uri)[:300], query_len=len(uri.split("?", 1)[1]) if "?" in uri else 0,
            user_agent=p["http.user_agent"].split("|")[0], req_content_length=p["http.content_length_header"],
            response_frame=r.get("frame.number", ""), response_rel_time=rel6(r.get("frame.time_relative", "")),
            status=r.get("http.response.code", ""), content_type=r.get("http.content_type", ""),
            resp_content_length=r.get("http.content_length_header", ""), server=r.get("http.server", ""),
            detection=det, wireshark_label=wlabel))
    return rows


HTTP_HEADER = ["ts_utc", "rel_time", "pcap", "frame", "tcp_stream", "src_ip", "src_port", "dst_ip", "dst_port",
               "direction", "method", "host", "uri_path", "uri", "query_len", "user_agent", "req_content_length",
               "response_frame", "response_rel_time", "status", "content_type", "resp_content_length", "server",
               "detection", "wireshark_label"]


def body_info(hex_body: str) -> dict:
    """Từ http.file_data (hex) -> prefix 16 byte, độ dài quan sát, SHA-256 (tính trong bộ nhớ, không ghi file)."""
    h = re.sub(r"[^0-9a-fA-F]", "", hex_body or "")
    if len(h) % 2:
        h = h[:-1]
    data = bytes.fromhex(h)
    return dict(body_prefix_hex=data[:16].hex(), is_mz=data[:2] == b"MZ", body_bytes_observed=len(data),
                body_sha256=hashlib.sha256(data).hexdigest() if data else "")


def dns_to_connection(http: list[dict], dns_full: list[dict], conns: list[dict]) -> list[dict]:
    """Cho mỗi (HTTP Host, dst_ip) đầu tiên: truy vấn DNS gần nhất trước request và IP trả về."""
    by_name = defaultdict(list)
    for d in dns_full:
        by_name[d["query"]].append(d)
    conn_by_stream = {c["stream"]: c for c in conns if c["protocol"] == "TCP"}
    seen = OrderedDict()
    for h in http:
        if h["direction"] != "from_infected":
            continue
        host = (h["host"] or "").split(":")[0].lower()
        k = (host, h["dst_ip"], h["dst_port"])
        g = seen.get(k)
        if g is None:
            g = seen[k] = dict(first=h, n=0)
        g["n"] += 1
    out = []
    for (host, ip, port), g in seen.items():
        h = g["first"]
        is_ip = bool(re.fullmatch(r"\d+\.\d+\.\d+\.\d+", host))
        prior = [d for d in by_name.get(host, []) if Decimal(d["rel_time"]) <= Decimal(h["rel_time"])]
        last = prior[-1] if prior else None
        with_ip = [d for d in prior if ip in d["answers_A"].split(";")]
        dq = with_ip[-1] if with_ip else last
        c = conn_by_stream.get(h["tcp_stream"], {})
        if is_ip:
            status = "host-is-ip-literal"
        elif not by_name.get(host):
            status = "no-dns-query-in-pcap"
        elif dq is None:
            status = "dns-only-after-request"
        elif ip in dq["answers_A"].split(";"):
            status = "resolved-ip-matches"
        else:
            status = "resolved-ip-differs"
        out.append(dict(
            host=host, dst_ip=ip, dst_port=port, http_requests=g["n"],
            dns_query_frame=dq["query_frame"] if dq else "", dns_response_frame=dq["response_frame"] if dq else "",
            dns_ts_utc=dq["ts_utc"] if dq else "", dns_rel_time=dq["rel_time"] if dq else "",
            dns_server=dq["dns_server"] if dq else "", resolver_type=dq["resolver_type"] if dq else "",
            dns_rcode=dq["rcode"] if dq else "", dns_answers_A=dq["answers_A"] if dq else "",
            dns_queries_total=len(by_name.get(host, [])),
            first_http_frame=h["frame"], ts_utc=h["ts_utc"], rel_time=h["rel_time"], tcp_stream=h["tcp_stream"],
            conn_first_frame=c.get("first_frame", ""), conn_tcp_state=c.get("tcp_state", ""),
            dns_to_conn_delay_s=rel6(Decimal(c.get("rel_start") or h["rel_time"]) - Decimal(dq["response_rel_time"]))
            if dq and dq["response_rel_time"] else "",
            status=status))
    return out


DNS2CONN_HEADER = ["host", "dst_ip", "dst_port", "http_requests", "dns_query_frame", "dns_response_frame",
                   "dns_ts_utc", "dns_rel_time", "dns_server", "resolver_type", "dns_rcode", "dns_answers_A",
                   "dns_queries_total", "first_http_frame", "ts_utc", "rel_time", "tcp_stream", "conn_first_frame",
                   "conn_tcp_state", "dns_to_conn_delay_s", "status"]


# ------------------------------------------------- (tuần 2) giao thức theo payload
HTTP_METHODS = (b"GET ", b"POST ", b"HEAD ", b"PUT ", b"OPTIONS ", b"DELETE ", b"CONNECT ", b"TRACE ", b"PATCH ")
# IRC: chỉ dùng lệnh/định dạng không nhập nhằng với FTP/POP (USER phải đủ 4 tham số kiểu RFC 1459)
IRC_LINE = re.compile(rb"^(NICK \S+|USER \S+ \S+ \S+ :?.*|JOIN [#&+!]\S*.*|PRIVMSG \S+ :.*|NOTICE \S+ :.*|"
                      rb"PING :?\S+|PONG :?\S+|:\S+ (\d{3}|PRIVMSG|NOTICE|JOIN|PART|MODE|PING|TOPIC|KICK|NICK|QUIT) .*)$")
SMTP_CLIENT = re.compile(rb"^(EHLO|HELO) \S+|^MAIL FROM:|^RCPT TO:", re.I)
SMTP_BANNER = re.compile(rb"^220[ -].*(SMTP|MAIL|POSTFIX|EXIM|SENDMAIL|MICROSOFT)", re.I)
IRC_KEYWORDS = (b"NICK ", b"USER ", b"JOIN #", b"PRIVMSG")   # cùng tập với consistency_check (tcp.payload contains)
PAYLOAD_PREFIX = 256                      # số byte đầu của mỗi segment payload được giữ để phân loại
PAYLOAD_SEGMENTS = 3                      # số segment payload đầu tiên mỗi chiều được xét
GENERIC_LABELS = {"", "binary", "text-other"}


def payload_bytes(hex_value: str, limit: int | None = PAYLOAD_PREFIX) -> bytes:
    """tcp.payload/udp.payload (hex, có thể có ':' và nhiều giá trị '|') -> bytes của giá trị đầu."""
    h = re.sub(r"[^0-9a-fA-F]", "", (hex_value or "").split("|")[0] if limit else (hex_value or ""))
    if limit:
        h = h[:limit * 2]
    if len(h) % 2:
        h = h[:-1]
    return bytes.fromhex(h)


def classify_payload(data: bytes) -> str:
    """Nhãn giao thức theo nội dung byte đầu (không theo port).

    HTTP-request / HTTP-response / IRC / SMTP-client / SMTP-banner / TLS-handshake / SOCKS5 / SOCKS4 /
    SMB / text-other / binary. Rỗng nếu không có payload.
    """
    if not data:
        return ""
    if data.startswith(HTTP_METHODS):
        return "HTTP-request"
    if data.startswith(b"HTTP/1."):
        return "HTTP-response"
    if len(data) >= 3 and data[0] == 0x16 and data[1] == 0x03 and data[2] <= 0x04:
        return "TLS-handshake"
    if len(data) >= 6 and data[0] == 0x80 and data[2] == 0x01 and data[3] == 0x03:
        return "TLS-handshake"            # SSLv2-compatible ClientHello
    lines = [l for l in data.split(b"\n") if l.strip()]
    if any(IRC_LINE.match(l.rstrip(b"\r")) for l in lines[:6]):
        return "IRC"
    if SMTP_CLIENT.match(data):
        return "SMTP-client"
    if SMTP_BANNER.match(data):
        return "SMTP-banner"
    if len(data) >= 3 and data[0] == 0x05 and 1 <= data[1] <= 9 and len(data) == 2 + data[1]:
        return "SOCKS5"                   # greeting: 05 <nmethods> <methods...>
    if len(data) >= 9 and data[0] == 0x04 and data[1] in (1, 2) and data[-1] == 0:
        return "SOCKS4"
    if len(data) >= 8 and data[4:8] in (b"\xffSMB", b"\xfeSMB"):
        return "SMB"
    printable = sum(32 <= b < 127 or b in (9, 10, 13) for b in data[:128])
    return "text-other" if printable >= 0.9 * min(len(data), 128) else "binary"


def stream_payload_label(client: str, server: str) -> str:
    """Gộp nhãn payload đầu tiên của client và server thành nhãn stream."""
    both = {client, server}
    if "HTTP-request" in both or "HTTP-response" in both:
        return "HTTP"
    if "IRC" in both:
        return "IRC"
    if both & {"SMTP-client", "SMTP-banner"}:
        return "SMTP"
    if "TLS-handshake" in both:
        return "TLS"
    for p in ("SOCKS5", "SOCKS4", "SMB"):
        if p in both:
            return p
    if client:
        return client
    return server or "no-payload"


PAYLOAD_FIELDS = ["frame.number", "tcp.stream", "ip.src", "tcp.srcport", "tcp.dstport", "_ws.col.protocol",
                  "tcp.payload"]


def scan_payloads(packets, conns: list[dict]):
    """Duyệt mọi gói TCP có payload (theo luồng): giữ PAYLOAD_PREFIX byte của payload đầu tiên mỗi chiều,
    nhãn Wireshark (cột Protocol mặc định) của gói đó; đếm gói chứa từ khoá IRC (như tcp.payload contains).

    Client = initiator của stream trong network_connections (SYN đầu tiên); không có -> nguồn gói payload đầu.
    Trả về (dict stream -> info, irc_keyword_packets).
    """
    initiator = {c["stream"]: c["src_ip"] for c in conns if c["protocol"] == "TCP"}
    info: dict[str, dict] = {}
    irc_kw = 0
    for p in packets:
        raw = p.get("tcp.payload", "")
        if not raw:
            continue
        full = payload_bytes(raw, limit=None)
        if any(k in full for k in IRC_KEYWORDS):
            irc_kw += 1
        st = p["tcp.stream"].split("|")[0]
        s = info.get(st)
        if s is None:
            cl = initiator.get(st) or p["ip.src"].split("|")[0]
            s = info[st] = dict(client=cl, c=None, s=None, payload_packets=0)
        s["payload_packets"] += 1
        side = "c" if p["ip.src"].split("|")[0] == s["client"] else "s"
        if s[side] is None:
            s[side] = dict(frame=p["frame.number"], data=full[:PAYLOAD_PREFIX], segs=[],
                           label=p.get("_ws.col.protocol", ""), sport=p["tcp.srcport"], dport=p["tcp.dstport"])
        if len(s[side]["segs"]) < PAYLOAD_SEGMENTS:
            s[side]["segs"].append((p["frame.number"], full[:PAYLOAD_PREFIX]))
    return info, irc_kw


def side_label(side: dict | None) -> tuple[str, str]:
    """Nhãn của 1 chiều: nhãn cụ thể đầu tiên trong PAYLOAD_SEGMENTS segment đầu, nếu không có thì nhãn
    của segment đầu (binary/text-other). Trả về (nhãn, frame đã quyết định nhãn)."""
    if not side:
        return "", ""
    segs = side.get("segs") or [(side["frame"], side["data"])]
    for frame, data in segs:
        lab = classify_payload(data)
        if lab not in GENERIC_LABELS:
            return lab, frame
    return classify_payload(segs[0][1]), segs[0][0]


def payload_stream_rows(info: dict, conns: list[dict]) -> list[dict]:
    """1 dòng / TCP stream có payload: nhãn client/server theo payload, nhãn Wireshark của gói payload đầu."""
    by_stream = {c["stream"]: c for c in conns if c["protocol"] == "TCP"}
    rows = []
    for st in sorted(info, key=lambda x: int(x)):
        s, c = info[st], by_stream.get(st, {})
        cl, cl_frame = side_label(s["c"])
        sv, sv_frame = side_label(s["s"])
        first = min((x for x in (s["c"], s["s"]) if x), key=lambda x: int(x["frame"]))
        rows.append(dict(
            stream=st, src_ip=c.get("src_ip", s["client"]), src_port=c.get("src_port", ""),
            dst_ip=c.get("dst_ip", ""), dst_port=c.get("dst_port", ""), tcp_state=c.get("tcp_state", ""),
            payload_packets=s["payload_packets"],
            client_first_frame=s["c"]["frame"] if s["c"] else "", client_payload_label=cl, client_label_frame=cl_frame,
            server_first_frame=s["s"]["frame"] if s["s"] else "", server_payload_label=sv, server_label_frame=sv_frame,
            payload_label=stream_payload_label(cl, sv), wireshark_label=first["label"],
            wireshark_label_frame=first["frame"]))
    return rows


STREAM_PAYLOAD_HEADER = ["stream", "src_ip", "src_port", "dst_ip", "dst_port", "tcp_state", "payload_packets",
                         "client_first_frame", "client_payload_label", "client_label_frame", "server_first_frame",
                         "server_payload_label", "server_label_frame",
                         "payload_label", "wireshark_label", "wireshark_label_frame"]

# Nhãn Wireshark được coi là "đồng ý" với nhãn payload (dissector theo port/heuristic đã nhận đúng)
LABEL_AGREES = {"HTTP": {"HTTP", "OCSP", "SSDP", "HTTP/XML", "HTTP/JSON", "PKIX-CRL"},
                "IRC": {"IRC"}, "SMTP": {"SMTP", "IMF"}, "TLS": {"TLSv1", "TLSv1.1", "TLSv1.2", "TLSv1.3", "SSL",
                                                          "SSLv2", "SSLv3"},
                "SOCKS5": {"Socks"}, "SOCKS4": {"Socks"}, "SMB": {"SMB", "SMB2", "NBSS"}}


def protocol_by_payload(stream_rows: list[dict]) -> list[dict]:
    """Gộp theo (port server, nhãn Wireshark, nhãn payload). Đơn vị: TCP stream."""
    agg = OrderedDict()
    for r in stream_rows:
        k = (r["dst_port"], r["wireshark_label"], r["payload_label"])
        g = agg.setdefault(k, dict(streams=0, dsts=set(), frames=[], from_states=Counter()))
        g["streams"] += 1
        g["dsts"].add(r["dst_ip"])
        if len(g["frames"]) < 3:
            g["frames"].append(r["wireshark_label_frame"])
    out = []
    for (port, wl, pl), g in agg.items():
        agrees = wl in LABEL_AGREES.get(pl, set()) or (pl not in LABEL_AGREES)
        out.append(dict(dst_port=port, wireshark_label=wl, payload_label=pl, streams=g["streams"],
                        distinct_dst_ips=len(g["dsts"]),
                        label_mismatch="no" if agrees else "yes",
                        example_frames=";".join(g["frames"]),
                        wireshark_filter=f"tcp.port=={port} && tcp.len>0" if port else ""))
    out.sort(key=lambda x: (-x["streams"], int(x["dst_port"] or 0), x["wireshark_label"], x["payload_label"]))
    return out


PBP_HEADER = ["dst_port", "wireshark_label", "payload_label", "streams", "distinct_dst_ips", "label_mismatch",
              "example_frames", "wireshark_filter"]


def auto_decode_ports(stream_rows: list[dict], proto: str) -> list[int]:
    """Port server cần ép decode-as: payload là `proto` nhưng Wireshark mặc định gán nhãn khác ở MỌI stream của port."""
    bad, good = set(), set()
    for r in stream_rows:
        if r["payload_label"] != proto or not r["dst_port"]:
            continue
        (good if r["wireshark_label"] in LABEL_AGREES[proto] else bad).add(int(r["dst_port"]))
    # Port mà dissector mặc định đã nhận đúng ở ít nhất 1 stream (vd. 80) không cần decode-as; stream lệch nhãn ở
    # các port đó thường là segment đầu của PDU nhiều segment (nhãn TCP trước khi reassembly).
    return sorted(bad - good)


def parse_port_list(value) -> list[int]:
    if isinstance(value, (list, tuple)):
        return [int(x) for x in value]
    return [int(x) for x in str(value or "").split(",") if x.strip()]


# ------------------------------------------------ (tuần 2) flood / scan candidates
IP_FIELDS = ["frame.time_epoch", "ip.src", "ip.dst", "ip.proto", "frame.len", "tcp.flags.syn", "tcp.flags.ack",
             "tcp.srcport", "tcp.dstport", "udp.srcport", "udp.dstport", "icmp.type"]


def first(v: str) -> str:
    return (v or "").split("|")[0]


def packet_kind(p: dict) -> str:
    """Loại gói cho đếm flood: UDP / ICMP-<type> / IGMP / TCP-SYN (SYN không ACK) / '' (bỏ qua)."""
    proto = first(p.get("ip.proto", ""))
    if proto == "17":
        return "UDP"
    if proto == "1":
        return f"ICMP-{first(p.get('icmp.type', '')) or '?'}"
    if proto == "2":
        return "IGMP"
    if proto == "6" and flag_on(first(p.get("tcp.flags.syn"))) and not flag_on(first(p.get("tcp.flags.ack"))):
        return "TCP-SYN"
    return ""


class FloodCounter:
    """Đếm gói theo (đích, loại) và theo giây; giữ tập port nguồn/đích và IP nguồn."""

    def __init__(self):
        self.g: dict[tuple, dict] = {}
        self.icmp_echo: dict[str, dict] = {}

    def add(self, p: dict) -> None:
        kind = packet_kind(p)
        if not kind:
            return
        t = _dec(p["frame.time_epoch"])
        if t is None:
            return
        src, dst = first(p["ip.src"]), first(p["ip.dst"])
        g = self.g.get((dst, kind))
        if g is None:
            g = self.g[(dst, kind)] = dict(sec=defaultdict(lambda: [0, 0]), srcs=Counter(), sports=set(), dports=set(),
                                           t0=t, t1=t)
        b = g["sec"][int(t)]
        b[0] += 1
        b[1] += int(first(p.get("frame.len")) or 0)
        g["srcs"][src] += 1
        g["t1"] = t
        if kind == "UDP":
            g["sports"].add(first(p.get("udp.srcport")))
            g["dports"].add(first(p.get("udp.dstport")))
        elif kind == "TCP-SYN":
            g["sports"].add(first(p.get("tcp.srcport")))
            g["dports"].add(first(p.get("tcp.dstport")))
        if kind == "ICMP-8":
            e = self.icmp_echo.setdefault(src, dict(dsts=set(), n=0, t0=t, t1=t))
            e["dsts"].add(dst)
            e["n"] += 1
            e["t1"] = t


def flood_rows(fc: FloodCounter, infected: set[str], first_epoch, min_pps: int, min_packets: int) -> list[dict]:
    out = []
    for (dst, kind), g in fc.g.items():
        n = sum(v[0] for v in g["sec"].values())
        if n < min_packets:
            continue
        peak_sec, (peak_p, peak_b) = max(g["sec"].items(), key=lambda kv: (kv[1][0], -kv[0]))
        hot = sorted(s for s, v in g["sec"].items() if v[0] >= min_pps)
        dur = g["t1"] - g["t0"]
        top_src, top_n = g["srcs"].most_common(1)[0]
        out.append(dict(
            dst_ip=dst, kind=kind, packets=n, bytes=sum(v[1] for v in g["sec"].values()),
            distinct_src_ips=len(g["srcs"]), top_src_ip=top_src, top_src_share=f"{top_n / n:.3f}",
            from_infected_packets=sum(c for s, c in g["srcs"].items() if s in infected),
            distinct_src_ports=len(g["sports"]) if g["sports"] else "", distinct_dst_ports=len(g["dports"]) if g["dports"] else "",
            ts_utc=iso_utc(g["t0"]), rel_time=rel6(g["t0"] - first_epoch) if first_epoch is not None else "",
            last_seen_utc=iso_utc(g["t1"]), last_rel_time=rel6(g["t1"] - first_epoch) if first_epoch is not None else "",
            duration_s=rel6(dur), active_seconds=len(g["sec"]),
            mean_pps_active=f"{n / len(g['sec']):.1f}", peak_pps=peak_p, peak_bytes_per_s=peak_b,
            peak_second_utc=iso_utc(peak_sec), seconds_ge_min_pps=len(hot),
            hot_first_utc=iso_utc(hot[0]) if hot else "", hot_last_utc=iso_utc(hot[-1]) if hot else "",
            flood_candidate="yes" if peak_p >= min_pps else "no",
            wireshark_filter=(f"ip.dst=={dst} && " + {"UDP": "ip.proto==17 && !icmp", "IGMP": "igmp",
                                                    "TCP-SYN": "tcp.flags.syn==1 && tcp.flags.ack==0 && !icmp"}.get(
                kind, f"icmp.type=={kind.split('-')[1]}" if kind.startswith("ICMP-") else kind.lower()))))
    out.sort(key=lambda x: (-x["peak_pps"], -x["packets"], x["dst_ip"], x["kind"]))
    return out


FLOOD_HEADER = ["dst_ip", "kind", "packets", "bytes", "distinct_src_ips", "top_src_ip", "top_src_share",
                "from_infected_packets", "distinct_src_ports", "distinct_dst_ports", "ts_utc", "rel_time",
                "last_seen_utc", "last_rel_time", "duration_s", "active_seconds", "mean_pps_active", "peak_pps",
                "peak_bytes_per_s", "peak_second_utc", "seconds_ge_min_pps", "hot_first_utc", "hot_last_utc",
                "flood_candidate", "wireshark_filter"]


def scan_rows(conns: list[dict], nets: list, min_targets: int, fc: FloodCounter | None = None,
              first_epoch=None) -> list[dict]:
    """Ứng viên quét từ network_connections (đơn vị: stream).

    horizontal: (src, proto, dst_port) -> nhiều IP đích; vertical: (src, proto, dst_ip) -> nhiều port đích;
    icmp_sweep: ICMP echo request từ 1 nguồn tới nhiều IP (đơn vị: packet).
    no_response = TCP S0 hoặc UDP không có byte chiều về; rej = TCP REJ.
    """
    groups = {}
    for c in conns:
        for typ, key in (("horizontal", c["dst_port"]), ("vertical", c["dst_ip"])):
            g = groups.setdefault((typ, c["src_ip"], c["protocol"], key),
                                  dict(targets=OrderedDict(), streams=0, noresp=0, rej=0, first=c, last=c))
            g["targets"][c["dst_ip"] if typ == "horizontal" else c["dst_port"]] = None
            g["streams"] += 1
            g["noresp"] += (c["tcp_state"] == "S0") if c["protocol"] == "TCP" else int(c["bytes_dst_to_src"]) == 0
            g["rej"] += c["tcp_state"] == "REJ"
            if Decimal(c["rel_start"]) < Decimal(g["first"]["rel_start"]):
                g["first"] = c
            if Decimal(c["rel_start"]) >= Decimal(g["last"]["rel_start"]):
                g["last"] = c
    out = []
    for (typ, src, proto, key), g in groups.items():
        tg = list(g["targets"])
        if len(tg) < min_targets:
            continue
        internal = sum(ip_internal(t, nets) for t in tg) if typ == "horizontal" else ""
        dur = Decimal(g["last"]["rel_start"]) - Decimal(g["first"]["rel_start"])
        out.append(dict(
            scan_type=typ, src_ip=src, protocol=proto, key_field="dst_port" if typ == "horizontal" else "dst_ip",
            key_value=key, distinct_targets=len(tg), internal_targets=internal,
            external_targets=len(tg) - internal if typ == "horizontal" else "", streams=g["streams"],
            no_response=g["noresp"], rej=g["rej"], no_response_ratio=f"{g['noresp'] / g['streams']:.3f}",
            failed_ratio=f"{(g['noresp'] + g['rej']) / g['streams']:.3f}",
            ts_utc=g["first"]["ts_start_utc"], rel_time=g["first"]["rel_start"],
            last_seen_utc=g["last"]["ts_start_utc"], last_rel_time=g["last"]["rel_start"], duration_s=rel6(dur),
            targets_per_min=f"{len(tg) / (float(dur) / 60):.1f}" if dur > 0 else "",
            sample_targets=";".join(tg[:5]),
            wireshark_filter=(f"ip.src=={src} && {proto.lower()}.dstport=={key}" if typ == "horizontal"
                              else f"ip.src=={src} && ip.dst=={key} && {proto.lower()}")))
    if fc is not None:
        for src, e in fc.icmp_echo.items():
            if len(e["dsts"]) < min_targets:
                continue
            tg = sorted(e["dsts"], key=lambda x: tuple(int(o) for o in x.split(".")) if x.count(".") == 3 else (0,))
            internal = sum(ip_internal(t, nets) for t in tg)
            out.append(dict(
                scan_type="icmp_sweep", src_ip=src, protocol="ICMP", key_field="icmp.type", key_value="8",
                distinct_targets=len(tg), internal_targets=internal, external_targets=len(tg) - internal,
                streams=e["n"], no_response="", rej="", no_response_ratio="", failed_ratio="",
                ts_utc=iso_utc(e["t0"]), rel_time=rel6(e["t0"] - first_epoch) if first_epoch is not None else "",
                last_seen_utc=iso_utc(e["t1"]),
                last_rel_time=rel6(e["t1"] - first_epoch) if first_epoch is not None else "",
                duration_s=rel6(e["t1"] - e["t0"]), targets_per_min="", sample_targets=";".join(tg[:5]),
                wireshark_filter=f"ip.src=={src} && icmp.type==8"))
    out.sort(key=lambda x: (-x["distinct_targets"], x["scan_type"], x["src_ip"], str(x["key_value"])))
    return out


SCAN_HEADER = ["scan_type", "src_ip", "protocol", "key_field", "key_value", "distinct_targets", "internal_targets",
               "external_targets", "streams", "no_response", "rej", "no_response_ratio", "failed_ratio", "ts_utc",
               "rel_time", "last_seen_utc", "last_rel_time", "duration_s", "targets_per_min", "sample_targets",
               "wireshark_filter"]


# ------------------------------------------------------- (tuần 2) đối chiếu Zeek
def read_zeek_log(path: str) -> list[dict]:
    """Đọc 1 log Zeek bất kỳ (JSON-lines hoặc TSV có #fields) -> list dict thô."""
    rows = []
    if not os.path.isfile(path):
        return rows
    with open(path, encoding="utf-8", errors="replace") as f:
        first_line = f.readline()
        f.seek(0)
        if first_line.lstrip().startswith("{"):
            rows = [json.loads(l) for l in f if l.strip()]
        else:
            flds = []
            for line in f:
                line = line.rstrip("\n")
                if line.startswith("#fields"):
                    flds = line.split("\t")[1:]
                elif line and not line.startswith("#"):
                    rows.append(dict(zip(flds, line.split("\t"))))
    return rows


PAYLOAD_TO_ZEEK = {"HTTP": "http", "IRC": "irc", "SMTP": "smtp", "TLS": "ssl", "SOCKS5": "socks",
                   "SOCKS4": "socks", "SMB": "smb"}


def zeek_service_compare(cc_rows: list[dict], stream_rows: list[dict], zeek: list[dict]) -> list[dict]:
    """So service của Zeek (DPD theo nội dung) với nhãn Wireshark theo port và nhãn payload. Đơn vị: TCP stream."""
    by_uid = {z["uid"]: z for z in zeek}
    pl = {r["stream"]: r for r in stream_rows}
    agg = OrderedDict()
    for c in cc_rows:
        if c["protocol"] != "TCP":
            continue
        s = pl.get(c["stream"])
        uids = [u for u in c["zeek_start_match_uid"].split(";") if u] or []
        services = sorted({(by_uid[u].get("service") or "-").replace(",", "/") for u in uids if u in by_uid})             or ["(no-zeek-match)"]
        k = (c["dst_port"], s["wireshark_label"] if s else "(no-payload)", s["payload_label"] if s else "no-payload",
             "+".join(services))
        g = agg.setdefault(k, dict(n=0, ex=[]))
        g["n"] += 1
        if len(g["ex"]) < 3:
            g["ex"].append(c["stream"])
    out = []
    for (port, wl, plab, svc), g in agg.items():
        zset = set(re.split(r"[,+/]", svc.lower()))
        want = PAYLOAD_TO_ZEEK.get(plab)
        if want and want in zset:
            verdict = "zeek-matches-payload"
        elif zset <= {"-", "(no-zeek-match)"}:
            verdict = "both-unknown" if want is None else "zeek-unlabeled"
        else:
            verdict = "zeek-differs" if want else "zeek-labels-unknown-payload"
        out.append(dict(dst_port=port, wireshark_label=wl, payload_label=plab, zeek_service=svc, streams=g["n"],
                        verdict=verdict, example_streams=";".join(g["ex"])))
    out.sort(key=lambda x: (-x["streams"], int(x["dst_port"] or 0)))
    return out


ZSVC_HEADER = ["dst_port", "wireshark_label", "payload_label", "zeek_service", "streams", "verdict", "example_streams"]


def zeek_http_compare(http: list[dict], zhttp: list[dict]) -> tuple[list[dict], dict]:
    """Ghép HTTP request (TShark) với http.log theo (src, sport, dst, dport, method) và thứ tự trong cùng khoá
    (persistent connection có nhiều request). Sau khi ghép, so path (đã unquote, cắt 200 ký tự) như kiểm tra riêng.

    Trả về (dòng không ghép được ở mỗi phía + dòng ghép được nhưng khác path, số đếm).
    """
    from urllib.parse import unquote

    def npath(u):
        return unquote((u or "").split("?", 1)[0])[:200]
    pool = defaultdict(list)
    for i, z in enumerate(sorted(range(len(zhttp)), key=lambda j: float(zhttp[j].get("ts") or 0))):
        zz = zhttp[z]
        pool[(zz.get("id.orig_h", ""), str(zz.get("id.orig_p", "")), zz.get("id.resp_h", ""),
              str(zz.get("id.resp_p", "")), zz.get("method") or "")].append(z)
    used, rows, path_diff = set(), [], 0
    for h in http:
        lst = pool.get((h["src_ip"], h["src_port"], h["dst_ip"], h["dst_port"], h["method"]))
        if lst:
            zi = lst.pop(0)
            used.add(zi)
            z = zhttp[zi]
            if npath(h["uri_path"]) != npath(z.get("uri")) and not npath(z.get("uri")).startswith(npath(h["uri_path"])):
                path_diff += 1
                rows.append(dict(side="matched_path_differs", ts_utc=h["ts_utc"], frame=h["frame"],
                                 tcp_stream=h["tcp_stream"], zeek_uid=z.get("uid", ""), src_ip=h["src_ip"],
                                 src_port=h["src_port"], dst_ip=h["dst_ip"], dst_port=h["dst_port"], method=h["method"],
                                 uri_path=h["uri_path"], detail=f"zeek_path={npath(mask_uri(z.get('uri') or ''))[:120]}"))
            continue
        rows.append(dict(side="tshark_only", ts_utc=h["ts_utc"], frame=h["frame"], tcp_stream=h["tcp_stream"],
                         zeek_uid="", src_ip=h["src_ip"], src_port=h["src_port"], dst_ip=h["dst_ip"],
                         dst_port=h["dst_port"], method=h["method"], uri_path=h["uri_path"],
                         detail=f"detection={h['detection']};label={h['wireshark_label']}"))
    for i, z in enumerate(zhttp):
        if i in used:
            continue
        rows.append(dict(side="zeek_only", ts_utc=iso_utc(z.get("ts", "")), frame="", tcp_stream="",
                         zeek_uid=z.get("uid", ""), src_ip=z.get("id.orig_h", ""), src_port=z.get("id.orig_p", ""),
                         dst_ip=z.get("id.resp_h", ""), dst_port=z.get("id.resp_p", ""), method=z.get("method") or "",
                         uri_path=npath(mask_uri(z.get("uri") or "")),
                         detail=f"status={z.get('status_code', '')};trans_depth={z.get('trans_depth', '')}"))
    ts_only = [r for r in rows if r["side"] == "tshark_only"]
    stats = dict(tshark_requests=len(http), zeek_http_rows=len(zhttp), matched=len(used),
                 matched_path_differs=path_diff, tshark_only=len(ts_only), zeek_only=len(zhttp) - len(used),
                 tshark_only_by_label=dict(sorted(Counter(r["detail"].split("label=")[-1] for r in ts_only).items())),
                 zeek_rows_without_method=sum(1 for z in zhttp if not z.get("method")))
    return rows, stats


ZHTTP_HEADER = ["side", "ts_utc", "frame", "tcp_stream", "zeek_uid", "src_ip", "src_port", "dst_ip", "dst_port",
                "method", "uri_path", "detail"]


def zeek_dns_compare(dns_full: list[dict], zdns: list[dict]) -> dict:
    """So DNS: dns.log (1 dòng ~ 1 giao dịch theo trans_id/uid) với query duy nhất của TShark."""
    def norm(q):
        return (q or "").lower().rstrip(".")
    def tid(v):
        try:
            return str(int(str(v), 0))
        except ValueError:
            return str(v)
    ours = Counter((d["src_ip"], d["src_port"], d["dns_server"], tid(d["dns_id"]), d["query"]) for d in dns_full)
    theirs = Counter((z.get("id.orig_h", ""), str(z.get("id.orig_p", "")), z.get("id.resp_h", ""),
                      tid(z.get("trans_id", "")), norm(z.get("query"))) for z in zdns)
    inter = sum((ours & theirs).values())
    return dict(
        tshark_unique_queries=sum(ours.values()), zeek_dns_rows=len(zdns),
        zeek_rows_with_query=sum(1 for z in zdns if z.get("query")),
        matched_by_5tuple_transid_query=inter,
        tshark_only=sum(ours.values()) - inter, zeek_only=sum(theirs.values()) - inter,
        tshark_distinct_names=len({d["query"] for d in dns_full}),
        zeek_distinct_names=len({norm(z.get("query")) for z in zdns if z.get("query")}),
        tshark_nxdomain=sum(d["rcode"] == "NXDOMAIN" for d in dns_full),
        zeek_nxdomain=sum(z.get("rcode_name") == "NXDOMAIN" for z in zdns),
        zeek_rejected=sum(bool(z.get("rejected")) for z in zdns))


def _irc_stream_note(label: str, port: str) -> str:
    """Dòng mà dissector IRC hiển thị nhưng stream không có cú pháp IRC thật (theo nhãn payload) → ghi chú."""
    if label in ("", "IRC", "HTTP"):
        return ""
    return f"payload-not-IRC (stream payload={label}; decoded as IRC by port {port})"


IRC_CHANNEL_RE = re.compile(r"(?<![\w&#])([#&][^\s,:\x07]{4,})")
IRC_PREFIX_RE = re.compile(r"^:([^\s!@]+)!([^\s@]+)@(\S+)")
IRC_USERHOST_RE = re.compile(r"([^\s:=]+)=([+-])([^\s@]+)@")


def redact_irc(text: str) -> str:
    """IRC: che định danh bot / người điều khiển sau 4 ký tự, giữ độ dài để đối chiếu.

    - tham số đầu của NICK/USER/PASS/USERHOST/MODE (nick bot, ident);
    - target của mọi numeric reply (`:server NNN <nick>`), cặp `nick=+ident@` của 302;
    - prefix `:nick!ident@host` (giữ host: là hạ tầng, không phải định danh);
    - tên kênh `#chan` / `&chan`; `User: <nick>` trong log bot;
    - tham số của `.login` (mật khẩu bot) bị bỏ hẳn; che local-part email.
    """
    t = text or ""
    t = re.sub(r"^(NICK|USER|PASS|USERHOST|MODE) (\S+)", lambda m: f"{m.group(1)} {mask_token(m.group(2), 4)}", t)
    t = IRC_PREFIX_RE.sub(lambda m: f":{mask_token(m.group(1), 4)}!{mask_token(m.group(2), 4)}@{m.group(3)}", t)
    t = re.sub(r"^(:?\S+ \d{3} )(\S+)", lambda m: m.group(1) + mask_token(m.group(2), 4), t)   # cả segment bị cắt mất ":"
    t = IRC_USERHOST_RE.sub(lambda m: f"{mask_token(m.group(1), 4)}={m.group(2)}{mask_token(m.group(3), 4)}@", t)
    t = re.sub(r"(User: )(\S+)", lambda m: m.group(1) + mask_token(m.group(2), 4), t)
    t = re.sub(r"(\.login)\s+\S.*$", r"\1 [redacted]", t)
    t = IRC_CHANNEL_RE.sub(lambda m: mask_token(m.group(1), 4), t)
    return mask_email(t)


# --------------------------------------------------------------------------- main
def parse_args(argv=None):
    ap = argparse.ArgumentParser(description="Trích xuất bằng chứng mạng từ PCAP bằng TShark (chỉ đọc).")
    ap.add_argument("pcap", nargs="?", default=None,
                    help="Đường dẫn PCAP; bỏ trống để lấy theo cấu hình scenario (data/raw/... rồi datasets/...)")
    ap.add_argument("--config", default=DEFAULT_CONFIG,
                    help="File cấu hình scenario (JSON); mặc định configs/scenarios.json")
    ap.add_argument("--scenario", default="S01")
    ap.add_argument("--infected", default=None, help="IP máy nhiễm, phân cách dấu phẩy (ghi đè cấu hình)")
    ap.add_argument("--out", default=None, help="Thư mục output (mặc định: 'out' trong cấu hình, nếu không có thì ./out)")
    ap.add_argument("--resolver", default=None,
                    help="IP DNS resolver nội bộ (resolver_type=internal); rỗng = mọi DNS server trong internal_networks")
    ap.add_argument("--internal-networks", default=None, help="Mạng nội bộ, phân cách dấu phẩy (vd. 147.32.0.0/16)")
    ap.add_argument("--http-decode-ports", default=None,
                    help="Port TCP ép giải mã HTTP: danh sách 6667,88 | auto (từ protocol_by_payload) | rỗng để tắt")
    ap.add_argument("--irc-decode-ports", default=None, help="Port TCP ép giải mã IRC: danh sách | auto | rỗng")
    ap.add_argument("--flood-min-pps", type=int, default=None, help="Ngưỡng packet/giây cho flood_candidate")
    ap.add_argument("--flood-min-packets", type=int, default=None, help="Chỉ ghi nhóm (đích, loại) có >= N packet")
    ap.add_argument("--scan-min-targets", type=int, default=None,
                    help="Ngưỡng số IP/port đích khác nhau cho scan_candidates")
    ap.add_argument("--zeek-dir", default=None, help="Thư mục Zeek logs (conn/http/dns.log) để đối chiếu")
    ap.add_argument("--tshark", default=None, help="Đường dẫn tshark (hoặc biến môi trường TSHARK)")
    ap.add_argument("--capinfos", default=None, help="Đường dẫn capinfos (hoặc biến môi trường CAPINFOS)")
    ap.add_argument("--timeout", type=int, default=1800, help="Timeout mỗi lần gọi TShark (giây)")
    ap.add_argument("--gzip-over-mb", type=float, default=5.0,
                    help="Nén gzip output .csv/.txt/.json lớn hơn N MB (mặc định 5; 0 = không nén)")
    ap.add_argument("-v", "--verbose", action="store_true")
    return ap.parse_args(argv)


def _as_csv(value) -> str:
    if value is None:
        return ""
    if isinstance(value, (list, tuple)):
        return ",".join(str(x) for x in value)
    return str(value)


def effective_settings(a, cfg: dict) -> dict:
    """Gộp CLI > cấu hình scenario > FALLBACK. Trả về dict đã chuẩn hoá."""
    def pick(cli, key):
        if cli is not None:
            return cli
        if key in cfg:
            return cfg[key]
        return FALLBACK.get(key)
    infected = _as_csv(pick(a.infected, "infected"))
    nets = _as_csv(pick(a.internal_networks, "internal_networks"))
    return dict(
        infected={x.strip() for x in infected.split(",") if x.strip()},
        resolver=_as_csv(pick(a.resolver, "resolver")),
        internal_networks=parse_networks(nets), internal_networks_raw=nets,
        http_decode_ports=_as_csv(pick(a.http_decode_ports, "http_decode_ports")),
        irc_decode_ports=_as_csv(pick(a.irc_decode_ports, "irc_decode_ports")),
        flood_min_pps=int(pick(a.flood_min_pps, "flood_min_pps")),
        flood_min_packets=int(pick(a.flood_min_packets, "flood_min_packets")),
        scan_min_targets=int(pick(a.scan_min_targets, "scan_min_targets")),
        out=a.out or (os.path.join(REPO_ROOT, cfg["out"]) if cfg.get("out") else "out"),
        zeek_dir=a.zeek_dir or _config_zeek_dir(cfg))


def _config_zeek_dir(cfg: dict) -> str:
    """zeek_dir trong config chỉ dùng khi thư mục có conn.log (Zeek là bước tuỳ chọn)."""
    d = cfg.get("zeek_dir")
    if not d:
        return ""
    d = d if os.path.isabs(d) else os.path.join(REPO_ROOT, d)
    return d if os.path.isfile(os.path.join(d, "conn.log")) else ""


def main(argv=None) -> int:
    for stream in (sys.stdout, sys.stderr):      # trước parse_args để --help tiếng Việt in được trên console cp1252
        try:
            stream.reconfigure(encoding="utf-8", errors="replace")
        except (AttributeError, ValueError):
            pass
    a = parse_args(argv)
    logging.basicConfig(level=logging.DEBUG if a.verbose else logging.INFO,
                        format="%(asctime)s %(levelname)s %(message)s", stream=sys.stderr)
    tshark = find_tool("tshark", "TSHARK", a.tshark)
    if not tshark:
        LOG.error("Không tìm thấy tshark (đã thử --tshark, $TSHARK, PATH, %s). Cài Wireshark/TShark.",
                  WINDOWS_WIRESHARK_DIR)
        return 3
    capinfos = find_tool("capinfos", "CAPINFOS", a.capinfos) or \
        next((p for p in (os.path.join(os.path.dirname(tshark), n) for n in ("capinfos.exe", "capinfos"))
              if os.path.isfile(p)), None)
    try:
        cfg = load_scenario_config(a.config, a.scenario)
    except (OSError, ValueError) as e:
        LOG.error("Không đọc được cấu hình %s: %s", a.config, e)
        return 2
    try:
        pcap = resolve_pcap(a.pcap, pcap_candidates(cfg, ".") + pcap_candidates(cfg, REPO_ROOT))
        check_pcap(pcap)
    except (FileNotFoundError, ValueError, OSError) as e:
        LOG.error("%s", e)
        return 4
    try:
        return run_all(a, pcap, Tshark(tshark, capinfos, a.timeout), cfg)
    except FieldMissingError as e:
        LOG.error("%s", e)
        return 5
    except ToolError as e:
        LOG.error("%s", e)
        return 6


def decode_args(ports: list[int], proto: str) -> list[str]:
    out = []
    for port in ports:
        out += ["-d", f"tcp.port=={int(port)},{proto}"]
    return out


def choose_ports(setting: str, auto: list[int]) -> list[int]:
    return auto if setting.strip().lower() == "auto" else parse_port_list(setting)


def run_all(a, pcap: str, ts: Tshark, cfg: dict | None = None) -> int:
    t_start = time.monotonic()
    cfg = cfg or {}
    st = effective_settings(a, cfg)
    LOG.info("TShark: %s | PCAP: %s | scenario: %s%s", ts.version, pcap, a.scenario,
             "" if cfg else " (không có trong cấu hình -> dùng CLI/FALLBACK)")
    out = st["out"]
    os.makedirs(out, exist_ok=True)
    pcap_name = os.path.basename(pcap)
    infected, nets = st["infected"], st["internal_networks"]
    sid = a.scenario
    if not infected:
        LOG.warning("Chưa khai báo infected: top_destinations sẽ gộp mọi nguồn")

    meta = step_metadata(ts, pcap, out, pcap_name)
    step_stats(ts, pcap, out)

    LOG.info("[3/10] Connection theo TCP/UDP stream")
    if not ts.has("udp.stream"):
        raise FieldMissingError(f"Field udp.stream không có trong {ts.version}; cần TShark >= 1.12")
    conns, dup_by_proto = build_connections(ts.fields(pcap, "ip and (tcp or udp)", CONN_FIELDS),
                                            sid, pcap_name, infected)
    write_csv(os.path.join(out, "network_connections.csv"), conns, CONN_HEADER)

    LOG.info("[4/10] Top destinations của máy nhiễm (đơn vị: stream)")
    top = top_destinations(conns, infected)
    write_csv(os.path.join(out, "top_destinations.csv"), top, list(top[0].keys()) if top else ["dst_ip"])

    LOG.info("[5/10] Giao thức theo payload (mọi port, đơn vị: TCP stream)")
    pinfo, irc_kw_packets = scan_payloads(ts.fields(pcap, "tcp.len>0", PAYLOAD_FIELDS), conns)
    srows = payload_stream_rows(pinfo, conns)
    write_csv_gz(os.path.join(out, "stream_payload_labels.csv.gz"), srows, STREAM_PAYLOAD_HEADER)
    pbp = protocol_by_payload(srows)
    write_csv(os.path.join(out, "protocol_by_payload.csv"), pbp, PBP_HEADER)
    auto_http, auto_irc = auto_decode_ports(srows, "HTTP"), auto_decode_ports(srows, "IRC")
    http_ports = choose_ports(st["http_decode_ports"], auto_http)
    irc_ports = [p for p in choose_ports(st["irc_decode_ports"], auto_irc) if p != 6667]  # 6667 = IRC mặc định
    LOG.info("  decode-as HTTP: %s (auto đề xuất %s) | IRC: %s (auto %s)", http_ports, auto_http, irc_ports, auto_irc)

    LOG.info("[6/10] DNS")
    have_rt = ts.has("dns.response_to")
    if not have_rt:
        LOG.warning("dns.response_to không có trong %s -> fallback ghép theo (dns.id, qname, 5-tuple đảo)", ts.version)
    dflds = DNS_FIELDS + (["dns.response_to"] if have_rt else [])
    queries, matched, orphans, dstats = build_dns(ts.fields(pcap, "dns && !icmp", dflds), st["resolver"], have_rt)
    dfull = dns_rows(queries, matched, st["resolver"], pcap_name, nets)
    write_csv_gz(os.path.join(out, "dns_queries_full.csv.gz"), dfull, DNS_FULL_HEADER)
    write_csv(os.path.join(out, "dns_findings.csv"), dns_aggregate(dfull), DNS_AGG_HEADER)
    write_csv(os.path.join(out, "dns_orphan_responses.csv"),
              [dict(ts_utc=iso_utc(r["epoch"]), rel_time=rel6(r["rel"]), response_frame=r["frame"],
                    src_ip=r["src_ip"], dst_ip=r["dst_ip"], dns_id=r["dns_id"], query=r["qname"],
                    rcode=DNS_RCODES.get(r["rcode"], r["rcode"]), response_to=r.get("response_to", ""),
                    answers_A=";".join(r["answers_A"])) for r in orphans],
              ["ts_utc", "rel_time", "response_frame", "src_ip", "dst_ip", "dns_id", "query", "rcode",
               "response_to", "answers_A"])

    LOG.info("[7/10] HTTP (decode-as thêm: %s)", ",".join(map(str, http_ports)) or "không")
    extra = decode_args(http_ports, "http")
    reqs = list(ts.fields(pcap, "http.request", HTTP_REQ_FIELDS, extra))
    resps = list(ts.fields(pcap, "http.response", HTTP_RESP_FIELDS, extra))
    # Lượt không decode-as: tập request TShark mặc định nhận + nhãn Protocol mặc định của từng frame
    labels = {p["frame.number"]: p["_ws.col.protocol"]
              for p in ts.fields(pcap, "http.request", ["frame.number", "_ws.col.protocol"])}
    default_frames = set(labels)
    missing = [p["frame.number"] for p in reqs if p["frame.number"] not in default_frames]
    if missing:
        for p in ts.fields(pcap, "frame.number in {%s}" % ",".join(missing), ["frame.number", "_ws.col.protocol"]):
            labels[p["frame.number"]] = p["_ws.col.protocol"]
    LOG.info("  HTTP request: %d (dissector mặc định %d + payload_heuristic %d)",
             len(reqs), len(reqs) - len(missing), len(missing))
    http = http_rows(reqs, resps, pcap_name, infected, default_frames, labels)
    write_csv(os.path.join(out, "http_requests.csv"), http, HTTP_HEADER)
    write_csv(os.path.join(out, "sn_php_requests.csv"),
              [h for h in http if h["uri_path"].lower().endswith("/sn.php")], HTTP_HEADER)
    req_by_frame = {h["frame"]: h for h in http}
    pe_rows = []
    for p in ts.fields(pcap, 'http.response && (http.file_data[0:2] == 4d:5a || http.content_type contains "octet-stream" '
                             '|| http.content_type contains "dosexec")',
                       ["frame.number", "frame.time_epoch", "frame.time_relative", "tcp.stream", "ip.src", "ip.dst",
                        "http.request_in", "http.response.code", "http.content_type", "http.content_length_header",
                        "http.file_data"], extra):
        rq = req_by_frame.get(p["http.request_in"].split("|")[0], {})
        bi = body_info(p["http.file_data"].split("|")[0])
        pe_rows.append(dict(ts_utc=iso_utc(p["frame.time_epoch"]), rel_time=rel6(p["frame.time_relative"]),
                            response_frame=p["frame.number"], request_frame=p["http.request_in"], tcp_stream=p["tcp.stream"],
                            src_ip=p["ip.src"], dst_ip=p["ip.dst"], host=rq.get("host", ""), uri=rq.get("uri", ""),
                            status=p["http.response.code"], content_type=p["http.content_type"],
                            content_length=p["http.content_length_header"], **bi))
    write_csv(os.path.join(out, "http_pe_responses.csv"), pe_rows,
              ["ts_utc", "rel_time", "response_frame", "request_frame", "tcp_stream", "src_ip", "dst_ip", "host",
               "uri", "status", "content_type", "content_length", "body_bytes_observed", "body_prefix_hex",
               "is_mz", "body_sha256"])
    write_csv(os.path.join(out, "dns_to_connection.csv"), dns_to_connection(http, dfull, conns), DNS2CONN_HEADER)

    LOG.info("[8/10] IRC / SMTP (che email, che nick/bot ID, không ghi AUTH payload; decode-as IRC thêm: %s)",
             ",".join(map(str, irc_ports)) or "không")
    misc = []
    plabel_by_stream = {r["stream"]: r["payload_label"] for r in srows}
    for p in ts.fields(pcap, "irc.request or irc.response",
                       ["frame.number", "frame.time_epoch", "frame.time_relative", "tcp.stream", "ip.src", "ip.dst",
                        "tcp.srcport", "tcp.dstport", "irc.request.command", "irc.request", "irc.response"],
                       decode_args(irc_ports, "irc")):
        detail = (p["irc.request"] or p["irc.response"]).split("|")[0]
        looks_http = bool(re.match(r"^(GET|POST|HEAD|PUT|HTTP/1\.[01])\b", detail))
        irc_port = p["tcp.dstport"] if p["irc.request"] else p["tcp.srcport"]
        misc.append(dict(ts_utc=iso_utc(p["frame.time_epoch"]), rel_time=rel6(p["frame.time_relative"]), proto="IRC",
                         kind="request" if p["irc.request"] else "response", frame=p["frame.number"],
                         tcp_stream=p["tcp.stream"], src_ip=p["ip.src"], src_port=p["tcp.srcport"], dst_ip=p["ip.dst"],
                         dst_port=p["tcp.dstport"], command=p["irc.request.command"].split("|")[0],
                         response_code="",
                         detail=(mask_email(mask_uri(detail.split(" HTTP/")[0])) if looks_http
                                 else redact_irc(detail))[:160],
                         note=f"payload-is-HTTP (decoded as IRC by port {irc_port})" if looks_http
                         else _irc_stream_note(plabel_by_stream.get(p["tcp.stream"], ""), irc_port)))
    for p in ts.fields(pcap, "smtp.req.command or smtp.response.code",
                       ["frame.number", "frame.time_epoch", "frame.time_relative", "tcp.stream", "ip.src", "ip.dst",
                        "tcp.srcport", "tcp.dstport", "smtp.req.command", "smtp.req.parameter", "smtp.response.code",
                        "smtp.rsp.parameter"]):
        cmd = p["smtp.req.command"].split("|")[0]
        is_req = bool(cmd)
        misc.append(dict(ts_utc=iso_utc(p["frame.time_epoch"]), rel_time=rel6(p["frame.time_relative"]), proto="SMTP",
                         kind="request" if is_req else "response", frame=p["frame.number"], tcp_stream=p["tcp.stream"],
                         src_ip=p["ip.src"], src_port=p["tcp.srcport"], dst_ip=p["ip.dst"], dst_port=p["tcp.dstport"],
                         command=cmd, response_code=p["smtp.response.code"] if not is_req else "",
                         detail=(redact_smtp(cmd, p["smtp.req.parameter"].split("|")[0]) if is_req
                                 else redact_smtp_response(p["smtp.response.code"], p["smtp.rsp.parameter"].split("|")[0]))[:160],
                         note=""))
    misc.sort(key=lambda m: int(m["frame"]))
    write_csv(os.path.join(out, "irc_smtp_activity.csv"), misc,
              ["ts_utc", "rel_time", "proto", "kind", "frame", "tcp_stream", "src_ip", "src_port", "dst_ip",
               "dst_port", "command", "response_code", "detail", "note"])

    LOG.info("[9/10] Flood / scan candidates (đơn vị: packet cho flood, stream cho scan)")
    fc = FloodCounter()
    for p in ts.fields(pcap, "ip", IP_FIELDS):
        fc.add(p)
    floods = flood_rows(fc, infected, meta["first"], st["flood_min_pps"], st["flood_min_packets"])
    write_csv(os.path.join(out, "flood_candidates.csv"), floods, FLOOD_HEADER)
    scans = scan_rows(conns, nets, st["scan_min_targets"], fc, meta["first"])
    write_csv(os.path.join(out, "scan_candidates.csv"), scans, SCAN_HEADER)

    LOG.info("[10/10] Đối chiếu Zeek (tuỳ chọn)")
    zsum = None
    if st["zeek_dir"]:
        conn_log = os.path.join(st["zeek_dir"], "conn.log")
        if os.path.isfile(conn_log):
            zconn = parse_zeek_conn(conn_log)
            cc = crosscheck_zeek(conns, zconn, tol=ZEEK_TS_TOL)
            write_csv(os.path.join(out, "wireshark_zeek_crosscheck.csv"), cc, list(cc[0].keys()) if cc else ["conn_id"])
            write_csv(os.path.join(out, "zeek_service_vs_payload.csv"), zeek_service_compare(cc, srows, zconn),
                      ZSVC_HEADER)
            zh_rows, zh_stats = zeek_http_compare(http, read_zeek_log(os.path.join(st["zeek_dir"], "http.log")))
            write_csv(os.path.join(out, "zeek_http_compare.csv"), zh_rows, ZHTTP_HEADER)
            zsum = OrderedDict(
                zeek_conn_rows=len(zconn),
                zeek_conn_by_proto=dict(sorted(Counter(z["proto"] for z in zconn).items())),
                streams_by_match_type=dict(sorted(Counter(f'{c["protocol"]}:{c["match_type"]}' for c in cc).items())),
                zeek_conns_within_stream_spans=sum(c["zeek_conns_in_stream_span"] for c in cc),
                http=zh_stats,
                dns=zeek_dns_compare(dfull, read_zeek_log(os.path.join(st["zeek_dir"], "dns.log"))))
            with open(os.path.join(out, "zeek_compare_summary.json"), "w", encoding="utf-8", newline="\n") as f:
                json.dump(zsum, f, ensure_ascii=False, indent=2)
                f.write("\n")
        else:
            LOG.warning("Không thấy %s — bỏ qua crosscheck", conn_log)

    # Tóm tắt số liệu dùng cho data_consistency_check.md (không chứa thời gian chạy -> tất định)
    tcp = [c for c in conns if c["protocol"] == "TCP"]
    summary = OrderedDict(
        pcap=pcap_name, sha256=meta["sha256"], packets=meta["packets"],
        first_utc=iso_utc(meta["first"]) if meta["first"] is not None else "",
        last_utc=iso_utc(meta["last"]) if meta["last"] is not None else "",
        tcp_streams=len(tcp), udp_streams=len(conns) - len(tcp),
        tcp_states=dict(sorted(Counter(c["tcp_state"] for c in tcp).items())),
        dup_suspect_packets=dict(sorted(dup_by_proto.items())),
        dns=dict(sorted(dstats.items())), http_requests=len(http),
        http_requests_from_infected=sum(h["direction"] == "from_infected" for h in http),
        http_requests_by_detection=dict(sorted(Counter(h["detection"] for h in http).items())),
        http_payload_heuristic_by_label_port=dict(sorted(Counter(
            f'{h["wireshark_label"]}/{h["dst_port"]}' for h in http if h["detection"] == "payload_heuristic").items())),
        smtp_request_rows=sum(m["proto"] == "SMTP" and m["kind"] == "request" for m in misc),
        smtp_response_rows=sum(m["proto"] == "SMTP" and m["kind"] == "response" for m in misc),
        irc_rows=sum(m["proto"] == "IRC" for m in misc),
        warnings=ts.warnings)
    with open(os.path.join(out, "extract_summary.json"), "w", encoding="utf-8", newline="\n") as f:
        json.dump(summary, f, ensure_ascii=False, indent=2)
        f.write("\n")

    ext = OrderedDict(
        scenario=sid, pcap=pcap_name,
        settings=OrderedDict(infected=sorted(infected), resolver=st["resolver"],
                             internal_networks=st["internal_networks_raw"],
                             http_decode_ports_setting=st["http_decode_ports"], http_decode_ports_used=http_ports,
                             http_decode_ports_auto=auto_http, irc_decode_ports_setting=st["irc_decode_ports"],
                             irc_decode_ports_used=irc_ports, irc_decode_ports_auto=auto_irc,
                             flood_min_pps=st["flood_min_pps"], flood_min_packets=st["flood_min_packets"],
                             scan_min_targets=st["scan_min_targets"]),
        tcp_streams_with_payload=len(srows),
        tcp_streams_by_payload_label=dict(sorted(Counter(r["payload_label"] for r in srows).items())),
        tcp_streams_label_mismatch=sum(int(r["streams"]) for r in pbp if r["label_mismatch"] == "yes"),
        irc_keyword_packets=irc_kw_packets,
        irc_rows_real=sum(m["proto"] == "IRC" and not m["note"] for m in misc),
        flood_groups=len(floods), flood_candidates=sum(f["flood_candidate"] == "yes" for f in floods),
        scan_candidates_by_type=dict(sorted(Counter(s["scan_type"] for s in scans).items())),
        zeek=zsum is not None)
    with open(os.path.join(out, "extended_summary.json"), "w", encoding="utf-8", newline="\n") as f:
        json.dump(ext, f, ensure_ascii=False, indent=2)
        f.write("\n")
    compress_large_outputs(out, int(a.gzip_over_mb * 1_000_000))
    LOG.info("Xong sau %.1f s. Tóm tắt: %s", time.monotonic() - t_start, os.path.join(out, "extract_summary.json"))
    return 0


if __name__ == "__main__":
    sys.exit(main())
