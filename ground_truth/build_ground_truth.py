#!/usr/bin/env python3
"""Dựng ground truth S01/S04/S13 trực tiếp từ PCAP.

  python ground_truth/build_ground_truth.py extract --pcap-dir DIR --cache DIR
  python ground_truth/build_ground_truth.py build   --cache DIR --dev DIR --out ground_truth

Nhãn chỉ dựa trên payload, trình tự nhân quả và README của CTU; KHÔNG đọc cột alert khi gán nhãn.
Output detector (--dev = cây nguồn nhánh dev) chỉ được nối ở bước đánh giá, sau khi nhãn đã cố định.
Payload chỉ được giải mã trong bộ nhớ, không ghi binary ra đĩa.
"""
from __future__ import annotations

import argparse
import bisect
import csv
import gzip
import hashlib
import io
import json
import re
import socket
import struct
import subprocess
import sys
from collections import Counter, defaultdict
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import unquote, urlsplit

BOT, RESOLVER, PROXY = "147.32.84.165", "147.32.80.9", "212.117.171.138"
PCAPS = {
    "S01": ("botnet-capture-20110810-neris.pcap", "b89cd5931f62d87ceff266568c97c6e36e56dd0330813cacadbc14a6c5576a36"),
    "S04": ("botnet-capture-20110815-rbot-dos.pcap", "6cdc582e723ef70eff0717d890e3ff62d96e21418cf934b14ad0a9b182781ee8"),
    "S13": ("botnet-capture-20110815-fast-flux-2.pcap", "b04dfbdcb5735e64f64ea28ba801912c55395efca1c69ab0ac5c2672ebfd372a"),
}
PKT = ("frame.number frame.time_epoch ip.src ip.dst ip.proto tcp.stream udp.stream tcp.srcport tcp.dstport "
       "udp.srcport udp.dstport tcp.flags tcp.len udp.length tcp.payload").split()
HTTP = ("frame.number frame.time_epoch tcp.stream ip.src tcp.srcport ip.dst tcp.dstport http.request.method http.host "
        "http.request.uri http.user_agent http.response.code http.content_type http.request_in http.referer http.file_data").split()
DNS = "frame.number frame.time_epoch ip.src ip.dst udp.stream dns.flags.response dns.qry.name dns.qry.type dns.flags.rcode dns.a".split()
STD_PORTS = {"80", "443", "8080"}  # allowlist của rule T1571 trên dev

# Hạ tầng được xác lập từ bằng chứng (xem README.md)
LOADER = {"w.nucleardiscover.com", "mewgost.com"}
PAYLOAD_HOSTS = {"ii.ebatmoyhuy.com", "shabi.coolnuff.com", "ru.coolnuff.com", "nocomcom.com", "hn.yigeyuming.com",
                 "61.147.99.179", "88.perfectexe.com", "77.79.4.96", "60.199.114.56", "duo-tonspur.de"}
CLICK_CTL = {"www.lddwj.com", "www.zkaoo.com"}
LANDING = {"riskslot.com", "www.generalamuse.com", "www.netygames.com", "www.funglad.com", "www.newcarus.com"}
OS_UA = ("Google Update/", "jupdate", "JNLP/", "Microsoft-CryptoAPI/")
DGA_LIKE = {"jidsfijw.com", "ksdiiewj.com", "fgiiawee.com", "fgjikcfd.com"}
ZIEF_ALIASES = {"kto.gind.at", "jot.tasb.ru", "rcf.tanz.pl"}
C2_CATS = {"C2_CB2", "C2_LOADER", "C2_GATE", "C2_AJAX", "C2_CLICK_TASKING", "C2_AFFILIATE"}


def utc(t):
    return datetime.fromtimestamp(t, timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def unhex(h):
    try:
        return bytes.fromhex(h)
    except ValueError:
        return b""


def write(path, rows, fields):
    buf = io.StringIO(newline="")
    w = csv.DictWriter(buf, fields, extrasaction="ignore", lineterminator="\n")
    w.writeheader()
    w.writerows(rows)
    data = buf.getvalue().encode("utf-8")
    # mtime=0 để file .gz giống hệt giữa các lần chạy
    path.write_bytes(gzip.compress(data, mtime=0) if path.suffix == ".gz" else data)


# ================= extract =================
def extract(a):
    cache = Path(a.cache)
    cache.mkdir(parents=True, exist_ok=True)

    def check(sid):
        with open(Path(a.pcap_dir) / PCAPS[sid][0], "rb") as fh:
            if hashlib.file_digest(fh, "sha256").hexdigest() != PCAPS[sid][1]:
                raise ValueError(f"SHA-256 không khớp: {sid}")

    def job(sid, kind):
        fields, flt, clip = {"pkt": (PKT, "ip", 600), "http": (HTTP, "http", None), "dns": (DNS, "dns", None)}[kind]
        args = [a.tshark, "-r", str(Path(a.pcap_dir) / PCAPS[sid][0]), "-n"]
        if kind == "pkt":
            args += ["-o", "tcp.desegment_tcp_streams:FALSE"]
        if kind == "http":
            args += ["-d", "tcp.port==6667,http", "-d", "tcp.port==88,http"]
        args += ["-Y", flt, "-T", "fields", "-E", "separator=/t"]
        if kind != "dns":
            args += ["-E", "occurrence=f"]
        for f in fields:
            args += ["-e", f]
        n = 0
        with open(cache / f"{sid}.{kind}.err", "wb") as err, \
                open(cache / f"{sid}.{kind}.tsv", "w", encoding="utf-8", newline="\n") as out:
            p = subprocess.Popen(args, stdout=subprocess.PIPE, stderr=err)
            for raw in p.stdout:
                r = raw.decode("utf-8", "replace").rstrip("\r\n").split("\t")
                if len(r) != len(fields):
                    raise ValueError(f"{sid}.{kind}: dòng {n + 1} có {len(r)} cột")
                if clip:
                    r[-1] = r[-1][:clip]
                out.write("\t".join(r) + "\n")
                n += 1
            if p.wait():
                raise RuntimeError(f"tshark lỗi ở {sid}.{kind}")
        return f"{sid}.{kind}: {n} dòng"

    with ThreadPoolExecutor(3) as ex:
        list(ex.map(check, PCAPS))
    with ThreadPoolExecutor(6) as ex:
        for m in ex.map(lambda x: job(*x), [(s, k) for k in ("pkt", "http", "dns") for s in PCAPS]):
            print(m)


# ================= load =================
def load(cache, sid, kind, n):
    with open(Path(cache) / f"{sid}.{kind}.tsv", encoding="utf-8", newline="\n") as fh:
        for line in fh:
            r = line.rstrip("\n").split("\t")
            if len(r) != n:
                raise ValueError(f"{sid}.{kind}: số cột sai")
            yield r


def load_flows(cache, sid):
    flows, pay = {}, defaultdict(list)
    for r in load(cache, sid, "pkt", len(PKT)):
        fr, t, src, dst, proto, ts, us, sp, dp, usp, udp, fl, tl, ul, pl = r
        if proto == "6" and ts:
            key, n, fl = ("tcp", int(ts)), int(tl or 0), int(fl, 16)
        elif proto == "17" and us:
            key, sp, dp, n, fl = ("udp", int(us)), usp, udp, int(ul or 8) - 8, 0
        else:
            continue
        t, fr = float(t), int(fr)
        f = flows.get(key)
        if f is None:
            o, d = (src, sp), (dst, dp)
            if fl & 0x12 == 0x12:  # packet đầu là SYN/ACK
                o, d = d, o
            f = flows[key] = dict(o=o, d=d, t0=t, t1=t, f0=fr, f1=fr, n=0, ob=0, rb=0, op=0, rp=0, sa=0)
        fwd = (src, sp) == f["o"]
        f["n"] += 1
        f["t0"], f["t1"], f["f1"] = min(f["t0"], t), max(f["t1"], t), fr
        f["ob" if fwd else "rb"] += n
        f["op" if fwd else "rp"] += 1
        f["sa"] += fl & 0x12 == 0x12
        if pl and len(pay[key]) < 40:
            pay[key].append((fr, t, src, unhex(pl[:len(pl) // 2 * 2])))
    return flows, pay


# ================= decoders =================
def cb2_decode(uri):
    """URI CB2 = hex của bản rõ XOR một byte; ký tự thứ hai của bản rõ luôn là '='."""
    b = unhex(uri[2:])
    if len(b) < 4:
        return None
    p = bytes(x ^ b[1] ^ 0x3D for x in b).rstrip(b"\0")
    ok = re.fullmatch(rb"c=\d+&p=\d+&u=\d+&v=\d+&b=\d+&d=\d+&s=\d+&e=[ -~]+&g=[a-z]+", p)
    return p.decode() if ok else None


def is_pe(b):
    if b[:2] != b"MZ" or len(b) < 64:
        return False
    o = struct.unpack("<I", b[60:64])[0]
    return b[o:o + 4] == b"PE\0\0"


def authenticode_ok(b):
    """Digest SHA-1 Authenticode có nằm trong PKCS#7 nhúng không (chỉ toàn vẹn, không kiểm chuỗi CA)."""
    opt = struct.unpack("<I", b[60:64])[0] + 24
    cd = opt + 128
    off, sz = struct.unpack("<II", b[cd:cd + 8])
    digest = hashlib.sha1(b[:opt + 64] + b[opt + 68:cd] + b[cd + 8:off] + b[off + sz:]).digest()
    return bool(sz) and digest in b[off:off + sz]


def payload_kind(b):
    if is_pe(b):
        return "SIGNED_PE" if authenticode_ok(b) else "PE", hashlib.sha256(b).hexdigest()
    x = b.translate(bytes(i ^ 0xA8 for i in range(256))) if b[:2] == b"\xe5\xf2" else b""
    return ("XOR_A8_PE", hashlib.sha256(x).hexdigest()) if is_pe(x) else ("", "")


def partial_pe(segs):
    """Response bị cắt trước khi đủ Content-Length nhưng body đã mở đầu bằng MZ."""
    for _, _, src, b in segs:
        head, sep, body = b.partition(b"\r\n\r\n")
        if src != BOT and sep and head.startswith(b"HTTP/1.") and b" 200 " in head[:13] and body[:2] == b"MZ":
            return True
    return False


def socks_connect(segs):
    for fr, t, src, b in segs:
        m = re.search(rb"\x05\x01\x00[\x01\x03]", b) if src == PROXY else None
        if not m:
            continue
        q = b[m.start():]
        if q[3] == 1 and len(q) >= 10:
            return fr, t, socket.inet_ntoa(q[4:8]), str(struct.unpack(">H", q[8:10])[0])
        if q[3] == 3 and len(q) >= 5 and len(q) >= 7 + q[4]:
            return fr, t, q[5:5 + q[4]].decode("latin1"), str(struct.unpack(">H", q[5 + q[4]:7 + q[4]])[0])
    return None


# ================= HTTP =================
def classify_http(q, st, relay):
    """Trả (category, label, confidence, lý do). st = trạng thái theo thời gian."""
    h, path, ref = q["host"], urlsplit(q["uri"]).path, (urlsplit(q["ref"]).hostname or "")
    if q["src"] == PROXY or q["dst"] == PROXY:
        return "SOCKS_TUNNEL_HTTP", "MALICIOUS", "HIGH", f"request nằm trong đường hầm SOCKS5 do {PROXY} điều khiển"
    if q["src"] != BOT:
        return "INBOUND", "UNKNOWN", "", "host ngoài gửi vào máy nhiễm; không phải bot khởi tạo"
    if q["dport"] == "6667" and q["method"] == "POST":
        q["decoded"] = cb2_decode(q["uri"]) or ""
        if not q["decoded"]:
            return "UNRESOLVED", "UNKNOWN", "", "POST port 6667 không giải mã được"
        v = re.search(r"&v=(\d+)", q["decoded"])[1]
        why = f"URI giải XOR 1 byte ra trạng thái bot; v={v}"
        if v in st["got"]:
            why += f" khớp /temp/{v}.exe tải ở frame {st['got'][v]}"
        why += "; server trả " + q["resp"].decode("latin1").strip() if q["resp"].startswith(b"CB2=") else "; không có response"
        return "C2_CB2", "MALICIOUS", "HIGH", why
    if h in LOADER:
        return ("C2_LOADER", "MALICIOUS", "HIGH", "list.php (nhận danh sách mã hóa) / sn.php (báo cáo, trả 'd'/'ed') "
                "xen giữa các lần tải PE, cùng UA với trình tải")
    if h == "finalcortex.com":
        return ("C2_GATE", "MALICIOUS", "HIGH", "gate.php nhận id=SARUMAN_<hex>&version&os&s5&done, trả '120' = chu kỳ "
                "quan sát được; ip.php trả IP của bot")
    if h == "897234kjdsf4523234.com":
        return ("C2_AJAX", "MALICIOUS", "MEDIUM", "POST không UA, tên tham số hex, body/response base64 là ciphertext "
                "bội 8 byte; chưa giải mã được nội dung")
    if h == "aeravine.com":
        return ("C2_AFFILIATE", "MALICIOUS", "MEDIUM", "13 path .php ngẫu nhiên trong 2 s, cùng adv=adv610&id=<số>, UA giả MSIE "
                "có đuôi 'ver76'; server trả 404 cho tất cả")
    if path == "/p6.asp":
        st["ctl"] = q["t"]
        return ("C2_CLICK_TASKING", "MALICIOUS", "HIGH", "gửi MAC máy nhiễm + mã Publicer, UA ClickAdsByIE; response "
                "dạng <URL>/<giây>/<số>, ở S13 chứa lệnh CLICK")
    if h in CLICK_CTL:
        st["ctl"] = q["t"]
        return ("C2_CLICK_TASKING", "MALICIOUS", "HIGH", "g1.php gửi GUID bot và nhận danh sách mã hóa; trang đích được "
                "mở ngay sau đó, r.php?n= báo cáo sau mỗi trang")
    if q["kind"] == "SIGNED_PE":
        return ("PPI_SIGNED_SOFTWARE", "UNKNOWN", "", "UA 'Download' của trình tải bot nhưng PE có chữ ký với digest khớp; "
                "hành vi tải do bot, bản thân file chưa chứng minh là độc hại")
    if h in PAYLOAD_HOSTS:
        return ("MALWARE_DOWNLOAD", "MALICIOUS", "HIGH", f"body là {q['kind']}, không ký, thuộc chuỗi loader" if q["kind"]
                else "yêu cầu payload thuộc chuỗi loader; không thấy PE hoàn chỉnh trong response")
    if q["stream"] in relay:
        fr, conf = relay[q["stream"]]
        return "PROXY_RELAY", "MALICIOUS", conf, f"kết nối do SOCKS5 CONNECT từ {PROXY} (frame {fr}) tạo ra"
    if q["ua"].startswith(OS_UA):
        return "OS_BACKGROUND", "BENIGN", "MEDIUM", "updater/CryptoAPI, đúng host nhà cung cấp; UA về lý thuyết có thể giả"
    if h in LANDING and q["t"] - st["ctl"] < 1800:
        st["chain"].add(h)
        st["ad"] = q["t"]
        return "CLICK_FRAUD", "MALICIOUS", "HIGH", "trang đích được mở trong chu trình g1.php -> trang -> r.php"
    if ref in st["chain"] or q["t"] - max(st["ad"], st["ctl"]) < 120:
        st["chain"].add(h)
        st["ad"] = q["t"]
        spoof = bool(re.search(r"Linux|ppc|Macintosh", q["ua"]))
        return ("CLICK_FRAUD", "MALICIOUS", "HIGH" if spoof else "MEDIUM", ("referer dẫn về trang click-fraud" if ref in st["chain"] else "chỉ theo thời gian: trong 120 s sau hoạt động click-fraud")
                + ("; UA Linux/PPC trên máy Windows XP" if spoof else ""))
    return "UNRESOLVED", "UNKNOWN", "", "chưa có bằng chứng đủ để quy kết"


def label_http(reqs, relay):
    st = dict(chain=set(), ad=-1e18, ctl=-1e18, got={})
    for q in reqs:
        m = re.match(r"/temp/(\d+)\.exe", q["uri"])
        if m and q["kind"] == "PE":
            st["got"][m[1]] = q["frame"]
        q["cat"], q["label"], q["conf"], q["why"] = classify_http(q, st, relay)


def rule_truth(q):
    unk = q["label"] == "UNKNOWN"
    adv = q["cat"] in C2_CATS | {"MALWARE_DOWNLOAD"}
    cipher = q["cat"] == "C2_AJAX" and len(q["resp"]) > 10000
    return {
        "T1571": "NEGATIVE" if q["dport"] in STD_PORTS else "POSITIVE" if adv else "UNKNOWN" if unk else "NEGATIVE",
        "T1071.001": "POSITIVE" if q["cat"] in C2_CATS else "UNKNOWN" if unk and q["cat"] != "PPI_SIGNED_SOFTWARE" else "NEGATIVE",
        "T1105": "POSITIVE" if q["kind"] in ("PE", "XOR_A8_PE", "PE_PARTIAL") else "UNKNOWN" if q["kind"] == "SIGNED_PE" or cipher else "NEGATIVE",
    }


# ================= flow =================
def label_flow(sid, k, f, x):
    (sip, sp), (dip, dp) = f["o"], f["d"]
    proto, stream = k
    if sid == "S04":
        if dip == "147.32.96.69" and proto == "udp":
            return "DDOS_UDP", "MALICIOUS", "HIGH", "lệnh .udpflood (frame 448) -> packet đầu frame 449 sau 1,7 ms; bot xác nhận frame 464"
        if dp == "6667":
            return "C2_IRC", "MALICIOUS", "HIGH", "IRC thật: NICK/JOIN, .login, .udpflood; README CTU xác nhận"
        if dp == "113":
            return "IRC_IDENT", "UNKNOWN", "", "IRC server hỏi ident; hệ quả của phiên C2, không do bot khởi tạo"
    if sip != BOT:
        if proto == "udp" and sip.startswith("147.32.") and dp in ("137", "138"):
            return "LAN_BACKGROUND", "BENIGN", "HIGH", "NetBIOS từ server nội bộ của lab"
        return "INBOUND", "UNKNOWN", "", "host khác khởi tạo tới máy nhiễm; README CTU: không coi 'To-Botnet' là độc hại"
    if proto == "udp":
        if dp == "53" and dip != RESOLVER:
            return "SPAM_DNS", "MALICIOUS", "HIGH" if sid == "S01" else "MEDIUM", "bot tự truy vấn MX/A thẳng ra ngoài, bỏ qua resolver"
        if dp == "53":
            return "DNS_RESOLVER", "MIXED", "", "một UDP stream chứa nhiều tên miền; dùng nhãn cấp tên miền (dns_names_*.csv)"
        if dp in ("137", "138", "1900") or sp == "137" or sp == "123":
            return "LAN_BACKGROUND", "BENIGN", "HIGH", "NetBIOS/SSDP/NTP của Windows"
        return "UNRESOLVED", "UNKNOWN", "", "không đủ bằng chứng payload/ngữ cảnh"
    if dip == PROXY:
        return ("C2_SOCKS_PROXY", "MALICIOUS", "HIGH", "endpoint do response CB2 chỉ định"
                + ("; server gửi SOCKS5 qua kết nối bot mở ra" if f["rb"] else "; kết nối không có payload"))
    if stream in x["http"]:
        q = x["http"][stream][0]
        return q["cat"], q["label"], q["conf"], q["why"]
    if stream in x["relay"]:
        fr, conf = x["relay"][stream]
        return ("SPAM_RELAY" if dp in ("25", "587") else "PROXY_RELAY", "MALICIOUS", conf, f"tạo ra bởi SOCKS5 CONNECT từ {PROXY}, frame {fr}")
    if dp == "587":
        return "SPAM_RELAY", "MALICIOUS", "MEDIUM", "SMTP submission giống các phiên relay nhưng không ghép được CONNECT"
    if dp == "25":
        known = dip in x["ips"]
        return ("SPAM_DIRECT", "MALICIOUS", "HIGH" if known else "MEDIUM", "SYN tới port 25, không bắt tay được; IP "
                + ("lấy từ response DNS của bot" if known else "không thấy trong response DNS"))
    if dp == "6667":
        if dip in x["cb2"]:
            return "C2_CB2", "MALICIOUS", "HIGH", "IP này đã trả CB2 trong cùng capture"
        return "C2_CB2", "MALICIOUS", "MEDIUM", "cùng đợt dò port 6667 với các peer CB2; không có payload để xác nhận"
    if dp == "65520":
        return "C2_IRC_ZIEF", "MALICIOUS", "MEDIUM", "irc.zief.pl:65520, giao thức mã hóa riêng; chưa giải mã"
    if x["ips"].get(dip, set()) & ZIEF_ALIASES:
        return "C2_IRC_ZIEF", "MALICIOUS", "MEDIUM", "tên miền trỏ về đúng các IP của irc.zief.pl trong S01, dùng port 80; chưa giải mã"
    if x["ips"].get(dip, set()) & DGA_LIKE:
        return "C2_BINARY", "MALICIOUS", "MEDIUM", "tên miền chuỗi ngẫu nhiên, port lạ, giao thức nhị phân riêng"
    if dp in ("5231", "6251"):
        return "C2_BINARY", "MALICIOUS", "MEDIUM", "IP cứng không qua DNS, hai server cùng giao thức nhị phân riêng"
    if (dip, dp) in (("212.117.174.7", "4506"), ("184.173.217.40", "443")):
        return "C2_UNREACHABLE", "MALICIOUS", "MEDIUM", "thử lại hàng trăm/nghìn lần tới IP cứng không qua DNS; không có payload"
    if dp == "3128":
        return "PROXY_SCAN", "MALICIOUS", "MEDIUM", "SYN tới ~30 IP port proxy trong thời gian ngắn ngay sau khi nhiễm"
    if dip in x["payload_ips"]:
        return "MALWARE_DOWNLOAD", "MALICIOUS", "MEDIUM", "IP của server payload/loader; không có request HTTP hoàn chỉnh"
    if dp == "139" and dip == "147.32.84.171":
        return "LAN_BACKGROUND", "BENIGN", "HIGH", "SMB/NetBIOS tới file server của lab, có ở cả 3 capture"
    cats = x["ipcats"].get(dip, set())
    if dp in ("80", "443") and len(cats) == 1:
        c, lab = next(iter(cats))
        return c, lab, "" if lab == "UNKNOWN" else "MEDIUM", "kế thừa từ HTTP cùng IP; kết nối này không có request"
    if dp == "80" and cats and {c for c, _ in cats} <= {"CLICK_FRAUD", "C2_CLICK_TASKING"}:
        return "CLICK_FRAUD", "MALICIOUS", "MEDIUM", "IP chỉ phục vụ controller và trang đích click-fraud; kết nối này không có request"
    return "UNRESOLVED", "UNKNOWN", "", "không đủ bằng chứng payload/ngữ cảnh"


# ================= build =================
def read_dns(cache, sid):
    ips, names = defaultdict(set), defaultdict(lambda: dict(n=0, types=Counter(), direct=0, ans=set()))
    for _, _, src, dst, _, rsp, qn, qt, _, ans in load(cache, sid, "dns", len(DNS)):
        qn = qn.lower()
        if rsp in ("1", "True"):
            for i in filter(None, ans.split(",")):
                ips[i].add(qn)
                names[qn]["ans"].add(i)
        elif src == BOT:
            d = names[qn]
            d["n"] += 1
            d["types"][qt] += 1
            d["direct"] += dst != RESOLVER
    return ips, names


def match_relay(flows, pay, ips):
    """SOCKS5 CONNECT -> kết nối ra cùng port, IP/tên khớp, trong 30 s; mỗi kết nối chỉ ghép một lần.
    Trễ <= 3 s: HIGH; 3-30 s: MEDIUM (tỷ lệ trùng ngẫu nhiên đo bằng dịch thời gian, xem README)."""
    bydp = defaultdict(list)
    for k, f in flows.items():
        if k[0] == "tcp" and f["o"][0] == BOT and f["d"][0] != PROXY:
            bydp[f["d"][1]].append((f["t0"], k[1], f["d"][0]))
    for v in bydp.values():
        v.sort()
    conns = [c for k, s in pay.items() if k[0] == "tcp" and flows[k]["d"][0] == PROXY and (c := socks_connect(s))]
    relay = {}
    for fr, t, host, port in sorted(conns, key=lambda c: c[1]):
        cand, host = bydp[port], host.lower().rstrip(".")
        for t0, st, ip in cand[bisect.bisect_left(cand, (t - .01,)):]:
            if t0 > t + 30:
                break
            if st not in relay and (ip == host or host in ips.get(ip, ())):
                relay[st] = (fr, "HIGH" if t0 <= t + 3 else "MEDIUM")
                break
    return relay, len(conns)


def read_http(cache, sid, pay):
    rows = list(load(cache, sid, "http", len(HTTP)))
    resp = {r[13]: r for r in rows if r[11]}
    reqs = []
    for r in rows:
        if not r[7] or not r[6]:  # bỏ response và SSDP (UDP; đã có ở mức flow)
            continue
        z = resp.get(r[0])
        body = unhex(z[15]) if z else b""
        kind, sha = payload_kind(body)
        if not z and partial_pe(pay.get(("tcp", int(r[2])), ())):
            kind = "PE_PARTIAL"
        reqs.append(dict(frame=int(r[0]), t=float(r[1]), stream=int(r[2]), src=r[3], sport=r[4], dst=r[5], dport=r[6], method=r[7],
                         host=r[8].split(":")[0].lower(), uri=r[9], ua=r[10], ref=r[14], status=z[11] if z else "",
                         resp_frame=z[0] if z else "", resp=body, kind=kind, sha=sha, decoded=""))
    return sorted(reqs, key=lambda q: q["t"])


def label_name(n, d, hostcat, smtp_ips):
    c = hostcat.get(n, set())
    if n == "irc.freenode.net":
        return "C2_IRC", "MALICIOUS"
    if n in DGA_LIKE:
        return "C2_BINARY", "MALICIOUS"
    if n == "irc.zief.pl" or n in ZIEF_ALIASES:
        return "C2_IRC_ZIEF", "MALICIOUS"
    if len(c) == 1:
        return next(iter(c))
    if c and {lab for _, lab in c} == {"MALICIOUS"}:
        return "+".join(sorted(k for k, _ in c)), "MALICIOUS"
    if d["types"]["15"] or d["direct"] or d["ans"] & smtp_ips:
        return "SPAM_DNS", "MALICIOUS"
    if n == "dl.javafx.com":
        return "OS_BACKGROUND", "BENIGN"
    return "UNRESOLVED", "UNKNOWN"


def build(a):
    out, dev = Path(a.out), Path(a.dev)
    summary, http_all, flow_all, checks = [], {}, {}, {}
    for sid in PCAPS:
        flows, pay = load_flows(a.cache, sid)
        ips, names = read_dns(a.cache, sid)
        relay, nconn = match_relay(flows, pay, ips)
        reqs = read_http(a.cache, sid, pay)
        label_http(reqs, relay)
        x = dict(ips=ips, relay=relay, http=defaultdict(list), ipcats=defaultdict(set), payload_ips=set(), cb2=set())
        hostcat = defaultdict(set)
        for q in reqs:
            x["http"][q["stream"]].append(q)
            x["ipcats"][q["dst"]].add((q["cat"], q["label"]))
            hostcat[q["host"]].add((q["cat"], q["label"]))
            if q["cat"] in ("MALWARE_DOWNLOAD", "C2_LOADER"):
                x["payload_ips"].add(q["dst"])
            if q["cat"] == "C2_CB2" and q["resp"].startswith(b"CB2="):
                x["cb2"].add(q["dst"])
        fr = []
        for k, f in flows.items():
            f["cat"], f["label"], f["conf"], why = label_flow(sid, k, f, x)
            fr.append(dict(scenario=sid, flow_id=f"{sid}-{k[0].upper()}{k[1]}", proto=k[0], start_utc=utc(f["t0"]), end_utc=utc(f["t1"]),
                           src_ip=f["o"][0], src_port=f["o"][1], dst_ip=f["d"][0], dst_port=f["d"][1], packets=f["n"],
                           payload_out=f["ob"], payload_in=f["rb"], established=("yes" if f["sa"] else "no") if k[0] == "tcp" else "",
                           gt_label=f["label"], gt_category=f["cat"], confidence=f["conf"], first_frame=f["f0"], last_frame=f["f1"], evidence=why))
        fr.sort(key=lambda r: (r["start_utc"], r["flow_id"]))
        write(out / f"flows_{sid}.csv.gz", fr, list(fr[0]))
        hr = []
        for q in reqs:
            q["truth"] = rule_truth(q)
            hr.append({"scenario": sid, "request_frame": q["frame"], "response_frame": q["resp_frame"], "flow_id": f"{sid}-TCP{q['stream']}",
                       "ts_utc": utc(q["t"]), "src_ip": q["src"], "src_port": q["sport"], "dst_ip": q["dst"], "dst_port": q["dport"],
                       "method": q["method"], "host": q["host"], "path": urlsplit(q["uri"]).path[:120], "status": q["status"],
                       "response_bytes": len(q["resp"]), "payload_kind": q["kind"], "payload_sha256": q["sha"], "cb2_decoded": q["decoded"],
                       "gt_label": q["label"], "gt_category": q["cat"], "confidence": q["conf"],
                       **{f"truth_{r}": v for r, v in q["truth"].items()}, "evidence": q["why"]})
        if hr:
            write(out / f"http_{sid}.csv", hr, list(hr[0]))
        smtp_ips = {f["d"][0] for f in flows.values() if f["o"][0] == BOT and f["d"][1] in ("25", "587")}
        dr = []
        for n, d in sorted(names.items()):
            if d["n"]:
                c, lab = label_name(n, d, hostcat, smtp_ips)
                dr.append(dict(scenario=sid, qname=n, queries_raw=d["n"], qtypes=" ".join(f"{k}:{v}" for k, v in sorted(d["types"].items())),
                               direct_external=d["direct"], answers=len(d["ans"]), gt_label=lab, gt_category=c))
        write(out / f"dns_names_{sid}.csv", dr, list(dr[0]))
        for lvl, rs in (("flow", fr), ("http", hr), ("dns_name", dr)):
            cnt = Counter((r["gt_category"], r["gt_label"], r.get("confidence", "")) for r in rs)
            summary += [dict(scenario=sid, level=lvl, gt_category=c, gt_label=lab, confidence=cf, count=n) for (c, lab, cf), n in sorted(cnt.items())]
        cb = [q for q in reqs if q["dport"] == "6667"]
        s587 = [k[1] for k, f in flows.items() if k[0] == "tcp" and f["d"][1] == "587"]
        checks[sid] = dict(flows=len(fr), http=len(hr), socks_connect=nconn, socks_matched=len(relay), cb2_requests=len(cb),
                           cb2_decoded=sum(bool(q["decoded"]) for q in cb), payloads=dict(Counter(q["kind"] for q in reqs if q["kind"])),
                           smtp587=len(s587), smtp587_relayed=sum(s in relay for s in s587))
        http_all[sid], flow_all[sid] = reqs, flows
    write(out / "summary.csv", summary, list(summary[0]))
    checks["join"] = evaluate(out, dev, http_all, flow_all)
    (out / "checks.json").write_text(json.dumps(checks, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(json.dumps(checks, indent=2, ensure_ascii=False))


# ================= đánh giá (sau khi nhãn đã cố định) =================
VERDICT = {("POSITIVE", 1): "TP", ("NEGATIVE", 1): "FP", ("POSITIVE", 0): "FN", ("NEGATIVE", 0): "TN"}


def metrics(scope, sid, rule, pairs):
    c = Counter(pairs)
    tp, fp, fn, tn = c["POSITIVE", 1], c["NEGATIVE", 1], c["POSITIVE", 0], c["NEGATIVE", 0]

    def d(x, y):
        return f"{x / y:.4f}" if y else "N/A"
    return dict(scope=scope, scenario=sid, rule=rule, units=len(pairs), tp=tp, fp=fp, fn=fn, tn=tn, unknown_alert=c["UNKNOWN", 1],
                unknown_no_alert=c["UNKNOWN", 0], precision=d(tp, tp + fp), recall=d(tp, tp + fn), f1=d(2 * tp, 2 * tp + fp + fn), fpr=d(fp, fp + tn))


def read_csv(p):
    with open(p, encoding="utf-8-sig", newline="") as fh:
        return list(csv.DictReader(fh))


def norm_path(u):
    """Zeek đã bỏ percent-encoding một lần, PCAP thì chưa: giải mã đến khi ổn định rồi so phần trước '?'."""
    u = u.split("?")[0]
    while (v := unquote(u)) != u:
        u = v
    return u.split("?")[0]


def ts(v):
    return datetime.fromisoformat(v.replace("Z", "+00:00")).timestamp()


def evaluate(out, dev, http_all, flow_all):
    res, joined, windows, info = [], [], [], {}
    src = {"S01": "reports/week2/lam/sources/handoff/http_transaction_alert_matrix.csv",
           "S13": "analysis/network-forensics/detector_validation/S13/detector_outputs_S13/http_transaction_alert_matrix.csv"}
    rules = (("T1571", "t1571"), ("T1071.001", "t1071_001"), ("T1105", "t1105"))
    for sid, p in src.items():
        idx, used, per = defaultdict(list), set(), defaultdict(list)
        for q in http_all[sid]:
            idx[q["sport"], q["dst"], q["dport"], q["method"], q["host"]].append(q)
        matrix = read_csv(dev / p)
        for r in matrix:
            t = ts(r["http_ts_utc"])
            c = [q for q in idx[r["src_port"], r["dst_ip"], r["dst_port"], r["http_method"], r["http_host"].split(":")[0].lower()]
                 if abs(q["t"] - t) < .5 and norm_path(q["uri"]) == norm_path(r["uri_path"]) and q["frame"] not in used]
            q = min(c, key=lambda q: abs(q["t"] - t)) if c else None
            if q:
                used.add(q["frame"])
            for rule, col in rules:
                tr, al = q["truth"][rule] if q else "UNKNOWN", int(r[col])
                per[rule].append((tr, al))
                joined.append(dict(scenario=sid, transaction_id=r["transaction_id"], rule=rule, request_frame=q["frame"] if q else "",
                                   host=r["http_host"], path=r["uri_path"][:100], gt_category=q["cat"] if q else "NOT_JOINED",
                                   confidence=q["conf"] if q else "", truth=tr, alert=al, verdict=VERDICT.get((tr, al), "UNKNOWN")))
        info[sid] = dict(matrix_rows=len(matrix), not_joined=len(matrix) - len(used),
                         packet_only=sum(q["src"] == BOT and q["dst"] != PROXY and q["frame"] not in used for q in http_all[sid]))
        res += [metrics("http_transaction", sid, rule, v) for rule, v in per.items()]
    for rule, _ in rules:
        js = [j for j in joined if j["rule"] == rule]
        res.append(metrics("http_transaction", "S01+S13", rule, [(j["truth"], j["alert"]) for j in js]))
        res.append(metrics("http_transaction_HIGH_positives", "S01+S13", rule,
                           [("UNKNOWN" if j["truth"] == "POSITIVE" and j["confidence"] != "HIGH" else j["truth"], j["alert"]) for j in js]))
    write(out / "rule_truth_http.csv", joined, list(joined[0]))

    # Toàn bộ population S04 đã đăng ký trên dev (RULE-006/007)
    s04 = flow_all["S04"]
    other = [f for f in s04.values() if f["cat"] != "DDOS_UDP"]
    mb, mp = max(max(f["ob"], f["rb"]) for f in other), max(f["n"] for f in other)
    info["S04_non_flood_max_per_flow"] = dict(payload_bytes_one_way=mb, packets_both_ways=mp)
    flood = [f for f in s04.values() if f["cat"] == "DDOS_UDP"]
    for rule in ("RULE-006", "RULE-007"):
        pairs = []
        for r in read_csv(dev / f"reports/validation/lam/adjudication/populations/S04_{rule}.csv"):
            st = ts(json.loads(r["feature_values"])["first_observation_utc"])
            hit = any(abs(f["t0"] - st) < .01 for f in flood)
            tr, al = "POSITIVE" if hit else "NEGATIVE", int(r["alert_status"] == "ALERT")
            pairs.append((tr, al))
            windows.append(dict(scenario="S04", rule=rule, event_id=r["event_id"], window_start=r["timestamp_utc"], destination="147.32.96.69:161/udp" if hit else "",
                                alert=al, truth=tr, confidence="HIGH", evidence="DDoS UDP theo lệnh C2" if hit else
                                f"không phải flood: mọi flow khác trong S04 đều <= {mb} byte payload mỗi chiều và <= {mp} packet trên toàn capture"))
        res.append(metrics("time_window_full_population", "S04", rule, pairs))

    # RULE-004/008: dev chỉ công bố alert, nên chỉ tính được precision
    per = defaultdict(list)
    for r in read_csv(dev / "reports/section4/quy/results_v1/capture_alert_index.csv"):
        if r["rule_id"] not in ("RULE-004", "RULE-008"):
            continue
        lo, hi = ts(r["window_start"]), ts(r["window_end"])
        fl = [f for f in flow_all[r["scenario"]].values() if f["o"][0] == r["source"] and f["d"] == (r["destination"], r["destination_port"]) and lo <= f["t0"] < hi]
        cats = Counter(f["cat"] for f in fl)
        tr = "POSITIVE" if r["rule_id"] == "RULE-004" and fl and set(cats) <= C2_CATS else "UNKNOWN"
        conf = "" if tr == "UNKNOWN" else "MEDIUM" if any(f["conf"] != "HIGH" for f in fl) else "HIGH"
        per[r["scenario"], r["rule_id"]].append((tr, 1))
        note = "; lưu lượng ra là dữ liệu SOCKS5 chuyển tiếp, chưa chứng minh là exfiltration" if r["rule_id"] == "RULE-008" else ""
        windows.append(dict(scenario=r["scenario"], rule=r["rule_id"], event_id=r["event_id"], window_start=r["window_start"],
                            destination=f"{r['destination']}:{r['destination_port']}/{r['protocol']}", alert=1, truth=tr, confidence=conf,
                            evidence=f"{len(fl)} flow: {dict(cats)}{note}"))
    for (sid, rule), v in sorted(per.items()):
        res.append(metrics("time_window_alerts_only", sid, rule, v) | dict(recall="N/A", f1="N/A", fpr="N/A"))
    write(out / "window_truth.csv", windows, list(windows[0]))
    write(out / "metrics.csv", res, list(res[0]))
    return info


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    s = p.add_subparsers(dest="cmd", required=True)
    e = s.add_parser("extract")
    e.add_argument("--pcap-dir", required=True)
    e.add_argument("--cache", required=True)
    e.add_argument("--tshark", default=r"C:\Program Files\Wireshark\tshark.exe")
    b = s.add_parser("build")
    b.add_argument("--cache", required=True)
    b.add_argument("--dev", required=True)
    b.add_argument("--out", default=str(Path(__file__).parent))
    a = p.parse_args()
    sys.stdout.reconfigure(encoding="utf-8")
    (extract if a.cmd == "extract" else build)(a)


if __name__ == "__main__":
    main()
