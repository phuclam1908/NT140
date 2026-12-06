#!/usr/bin/env python3
"""
consistency_check.py — đối chiếu độc lập output của forensics_extract.py với TShark/capinfos (và Zeek nếu có).

Không import forensics_extract: mọi giá trị "độc lập" lấy trực tiếp từ capinfos / tshark
(-Y filter, -z thống kê), một bộ đếm gói trùng viết riêng, và đếm dòng log Zeek. Kết quả ghi ra
<out>/consistency_values.csv (tất định) để dán vào data_consistency_check.md.

Giá trị riêng của từng scenario (IP máy nhiễm, port ép decode-as, các đích cần kiểm quy tắc tách Zeek,
file của thành viên khác chứa SHA-256) đọc từ configs/scenarios.json; CLI ghi đè.

  python scripts/consistency_check.py <pcap> --scenario S01 --out analysis/network-forensics/S01 [--repo-root .]
"""
from __future__ import annotations

import argparse
import csv
import gzip
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
from collections import Counter, defaultdict

WIN = r"C:\Program Files\Wireshark"
HERE = os.path.dirname(os.path.abspath(__file__))
DEFAULT_CONFIG = os.path.normpath(os.path.join(HERE, "..", "configs", "scenarios.json"))


def tool(name, env):
    for c in (os.environ.get(env), shutil.which(name), os.path.join(WIN, name + ".exe")):
        if c and os.path.isfile(c):
            return c
    sys.exit(f"Không tìm thấy {name}")


def run(cmd, env=None):
    p = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", errors="replace", env=env, timeout=3600)
    if p.returncode != 0:
        sys.exit(f"Lỗi ({p.returncode}): {' '.join(cmd)}\n{p.stderr}")
    return p.stdout


def count(ts, pcap, flt, extra=()):
    out = run([ts, "-r", pcap, "-n", *extra, "-Y", flt, "-T", "fields", "-e", "frame.number"])
    return sum(1 for l in out.splitlines() if l.strip())


def distinct(ts, pcap, field, flt=None, extra=()):
    args = [ts, "-r", pcap, "-n", *extra]
    if flt:
        args += ["-Y", flt]
    out = run(args + ["-T", "fields", "-e", field])
    return len({l.strip() for l in out.splitlines() if l.strip()})


def sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for b in iter(lambda: f.read(1 << 20), b""):
            h.update(b)
    return h.hexdigest()


def csv_rows(path):
    if not os.path.isfile(path) and os.path.isfile(path + ".gz"):    # output > 5 MB được forensics_extract nén
        path += ".gz"
    op = gzip.open if path.endswith(".gz") else open
    with op(path, "rt", encoding="utf-8") as f:
        return list(csv.DictReader(f))


def load_cfg(path, sid):
    if not path or not os.path.isfile(path):
        return {}
    data = json.load(open(path, encoding="utf-8"))
    if sid not in data.get("scenarios", {}):
        return {}
    cfg = dict(data.get("defaults", {}))
    cfg.update(data["scenarios"][sid])
    return cfg


def as_list(v):
    if v is None:
        return []
    if isinstance(v, (list, tuple)):
        return [str(x) for x in v]
    return [x.strip() for x in str(v).split(",") if x.strip()]


def zeek_lines(path):
    """Số bản ghi trong 1 log Zeek (JSON-lines hoặc TSV, bỏ dòng '#')."""
    if not os.path.isfile(path):
        return None
    with open(path, encoding="utf-8", errors="replace") as f:
        return sum(1 for l in f if l.strip() and not l.startswith("#"))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("pcap")
    ap.add_argument("--out", required=True)
    ap.add_argument("--config", default=DEFAULT_CONFIG)
    ap.add_argument("--scenario", default="S01")
    ap.add_argument("--infected", default=None, help="IP máy nhiễm (mặc định lấy IP đầu tiên trong cấu hình)")
    ap.add_argument("--zeek-dir", default=None, help="Thư mục Zeek logs (mặc định zeek_dir trong cấu hình nếu tồn tại)")
    ap.add_argument("--repo-root", default=".")
    try:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    except (AttributeError, ValueError):
        pass
    a = ap.parse_args()
    cfg = load_cfg(a.config, a.scenario)
    ccfg = cfg.get("consistency", {})
    ts, ci = tool("tshark", "TSHARK"), tool("capinfos", "CAPINFOS")
    O, R, pcap = a.out, a.repo_root, a.pcap
    inf = a.infected or (as_list(cfg.get("infected")) or [""])[0]
    if not inf:
        sys.exit("Thiếu IP máy nhiễm: truyền --infected hoặc khai báo 'infected' trong cấu hình")
    zdir = a.zeek_dir or (os.path.join(R, cfg["zeek_dir"]) if cfg.get("zeek_dir") else None)
    res = []

    def add(metric, script_val, indep_val, source, note=""):
        match = "yes" if str(script_val) == str(indep_val) else "no"
        res.append(dict(metric=metric, script_value=script_val, independent_value=indep_val,
                        match=match, independent_source=source, note=note))

    summ = json.load(open(os.path.join(O, "extract_summary.json"), encoding="utf-8"))
    ext_path = os.path.join(O, "extended_summary.json")
    ext = json.load(open(ext_path, encoding="utf-8")) if os.path.isfile(ext_path) else {}
    meta = open(os.path.join(O, "metadata.txt"), encoding="utf-8").read()

    # 1. capinfos (TZ=UTC)
    cap = run([ci, "-c", "-a", "-e", "-u", "-M", pcap], env=dict(os.environ, TZ="UTC"))
    g = lambda k: re.search(rf"{k}:\s+(.+)", cap).group(1).strip()
    add("packets", summ["packets"], g("Number of packets"), "capinfos -c -M")
    to_iso = lambda s: s.replace(" ", "T") + "Z"
    add("first_packet_utc", summ["first_utc"], to_iso(g("Earliest packet time")), "capinfos -a (TZ=UTC)")
    add("last_packet_utc", summ["last_utc"], to_iso(g("Latest packet time")), "capinfos -e (TZ=UTC)")
    add("duration_s", re.search(r"Duration \(s\): (\S+)", meta).group(1), g("Capture duration").split()[0], "capinfos -u")

    # 2. streams
    conns = csv_rows(os.path.join(O, "network_connections.csv"))
    add("tcp_streams", sum(c["protocol"] == "TCP" for c in conns), distinct(ts, pcap, "tcp.stream"),
        "tshark -T fields -e tcp.stream | sort -u")
    add("udp_streams", sum(c["protocol"] == "UDP" for c in conns), distinct(ts, pcap, "udp.stream"),
        "tshark -T fields -e udp.stream | sort -u")

    # 3. protocol hierarchy: so file của script với lần chạy -z io,phs mới
    phs_new = run([ts, "-r", pcap, "-n", "-q", "-z", "io,phs"])
    phs_old = open(os.path.join(O, "protocol_hierarchy.txt"), encoding="utf-8").read()
    norm = lambda t: [l.strip() for l in t.splitlines() if re.search(r"frames:\d+", l)]
    add("protocol_hierarchy_lines_identical", len(norm(phs_old)), len(norm(phs_new)) if norm(phs_old) == norm(phs_new) else "DIFF",
        "tshark -qz io,phs")

    # 4. conv,ip top 10 theo bytes so với top_destinations (packets mọi giao thức IP)
    conv = run([ts, "-r", pcap, "-n", "-q", "-z", f"conv,ip,ip.addr=={inf}"])
    pairs = []
    for l in conv.splitlines():
        m = re.match(r"\s*(\S+)\s+<->\s+(\S+)\s+(\d+)\s+(\S+ \S+)\s+(\d+)\s+(\S+ \S+)\s+(\d+)\s+(\S+ \S+)", l)
        if m:
            other = m.group(2) if m.group(1) == inf else m.group(1)
            pairs.append((other, int(m.group(7))))
    top = {r["dst_ip"]: r for r in csv_rows(os.path.join(O, "top_destinations.csv"))}
    agg_pk = defaultdict(int)
    for c in conns:
        if inf in (c["src_ip"], c["dst_ip"]):
            agg_pk[c["dst_ip"] if c["src_ip"] == inf else c["src_ip"]] += int(c["packets"])
    for other, frames in sorted(pairs, key=lambda x: -x[1])[:10]:
        add(f"conv_ip_frames[{other}]", agg_pk.get(other, 0), frames, "tshark -qz conv,ip (Frames tổng 2 chiều)",
            f"top_destinations streams={top.get(other, {}).get('streams', '-')}")

    # 5. DNS
    d = summ["dns"]
    q_all = count(ts, pcap, "dns.flags.response==0")
    q_icmp = count(ts, pcap, "dns.flags.response==0 && icmp")
    add("dns_query_packets (non-ICMP)", d.get("queries_raw", 0), q_all - q_icmp,
        "tshark -Y dns.flags.response==0 trừ bản trong ICMP", f"tổng kể cả ICMP-quoted={q_all}, trong ICMP={q_icmp}")
    r_all = count(ts, pcap, "dns.flags.response==1")
    r_icmp = count(ts, pcap, "dns.flags.response==1 && icmp")
    add("dns_response_packets (non-ICMP)", d.get("responses_raw", 0), r_all - r_icmp, "tshark -Y dns.flags.response==1 trừ ICMP",
        f"tổng kể cả ICMP-quoted={r_all}")
    add("dns_nxdomain_responses", d.get("nxdomain_responses_raw", 0), count(ts, pcap, "dns.flags.rcode==3 && !icmp"),
        "tshark -Y dns.flags.rcode==3")
    dq = csv_rows(os.path.join(O, "dns_queries_full.csv.gz"))
    add("dns_unique_queries = queries_raw - capture_dup", len(dq), d.get("queries_raw", 0) - d.get("queries_capture_dup", 0),
        "phép trừ từ bộ đếm thô")
    agg = csv_rows(os.path.join(O, "dns_findings.csv"))
    add("dns_findings sum(query_count)", sum(int(x["query_count"]) for x in agg), len(dq), "dns_queries_full.csv.gz rows")
    retr = count(ts, pcap, "dns.flags.response==0 && dns.retransmission && !icmp")
    add("dns_query_retrans_flag (tshark) = capture_dup + real_retrans", retr,
        d.get("queries_capture_dup", 0) + d.get("queries_retransmission", 0), "tshark -Y dns.retransmission",
        "tshark gắn cờ cả bản sao do capture lẫn gửi lại thật")

    # 6. HTTP / SMTP / IRC
    ports = [str(p) for p in ext.get("settings", {}).get("http_decode_ports_used", [])] if ext else []
    if not ext:   # output tuần 1 (chưa có extended_summary) -> giá trị cấu hình
        ports = as_list(cfg.get("http_decode_ports", ""))
    dec = [x for p in ports for x in ("-d", f"tcp.port=={p},http")]
    http = csv_rows(os.path.join(O, "http_requests.csv"))
    n_def = count(ts, pcap, "http.request")
    n_dec = count(ts, pcap, "http.request", dec)
    add(f"http_requests (decode-as {','.join(ports) or 'none'})", len(http), n_dec,
        " ".join(["tshark"] + dec + ["-Y", "http.request"]), f"mặc định không decode-as: {n_def}")
    add("http_requests detection=dissector", sum(h["detection"] == "dissector" for h in http), n_def,
        "tshark -Y http.request (không decode-as)")
    if ports:
        pset = "{" + ",".join(ports) + "}"
        n_ph = sum(h["detection"] == "payload_heuristic" for h in http)
        add(f"http_requests detection=payload_heuristic (port {'+'.join(ports)})", n_ph,
            count(ts, pcap, f"http.request && tcp.port in {pset}", dec) - count(ts, pcap, f"http.request && tcp.port in {pset}"),
            f"(decode-as) − (mặc định) trên tcp.port {'/'.join(ports)}",
            f"{n_def} dissector + {n_ph} payload_heuristic = {len(http)}")
    misc = csv_rows(os.path.join(O, "irc_smtp_activity.csv"))
    add("smtp_command_packets", sum(m["proto"] == "SMTP" and m["kind"] == "request" for m in misc),
        count(ts, pcap, "smtp.req.command"), "tshark -Y smtp.req.command",
        f"smtp.req (kể cả dòng AUTH base64 không ghi ra)={count(ts, pcap, 'smtp.req')}")
    add("smtp_235", sum("235" in m["response_code"].split("|") for m in misc), count(ts, pcap, "smtp.response.code==235"),
        "tshark -Y smtp.response.code==235")
    add("smtp_535", sum("535" in m["response_code"].split("|") for m in misc), count(ts, pcap, "smtp.response.code==535"),
        "tshark -Y smtp.response.code==535")
    irc_ports = [str(p) for p in ext.get("settings", {}).get("irc_decode_ports_used", [])] if ext else []
    irc_dec = [x for p in irc_ports for x in ("-d", f"tcp.port=={p},irc")]
    add("irc_packets", sum(m["proto"] == "IRC" for m in misc), count(ts, pcap, "irc", irc_dec),
        " ".join(["tshark"] + irc_dec + ["-Y", "irc"]))
    add("irc_commands NICK/USER/JOIN/PRIVMSG", ext.get("irc_keyword_packets", 0),
        count(ts, pcap, 'tcp.payload contains "NICK " || tcp.payload contains "USER " || '
                        'tcp.payload contains "JOIN #" || tcp.payload contains "PRIVMSG"'),
        "tshark -Y tcp.payload contains ...")

    # 7. SHA-256
    real = sha256(pcap)
    add("sha256 pcap (tính lại)", summ["sha256"], real, "sha256 trực tiếp file PCAP")
    man_path = os.path.join(R, "datasets", "dataset_manifest.csv")
    man = [m for m in csv_rows(man_path) if m.get("scenario") == a.scenario] if os.path.isfile(man_path) else []
    add("sha256 datasets/dataset_manifest.csv", man[0]["sha256"] if man else "(không có dòng)", real, "so với hash tính lại")
    for ref in ccfg.get("external_refs", []):
        path = os.path.join(R, ref["path"])
        if not os.path.isfile(path):
            add(f"sha256 {ref['label']}", "(không có file)", real, "so với hash tính lại")
            continue
        if ref["kind"] == "csv":
            rows = [x for x in csv_rows(path) if x.get(ref["match_column"]) == ref["match_value"]]
            row = rows[0] if rows else {}
            add(f"sha256 {ref['label']}", row.get(ref["sha256_column"], ""), real, "so với hash tính lại")
            if ref.get("packets_column"):
                add(f"packet_count {ref['label']}", row.get(ref["packets_column"], ""), summ["packets"], "so với capinfos")
        else:
            m = re.search(r"\b([0-9a-f]{64})\b", open(path, encoding="utf-8").read())
            add(f"sha256 {ref['label']}", m.group(1) if m else "", real, "so với hash tính lại")

    # 8. gói trùng — bộ đếm độc lập theo (ip.id, src, dst, proto, ip.len, ip.checksum)
    out = run([ts, "-r", pcap, "-n", "-Y", "ip", "-T", "fields", "-e", "frame.time_epoch", "-e", "ip.id", "-e", "ip.src",
               "-e", "ip.dst", "-e", "ip.proto", "-e", "ip.len", "-e", "ip.checksum", "-e", "ip.src"])
    last = {}
    dt_bins = Counter()
    for l in out.splitlines():
        p = l.split("\t")
        if len(p) < 7:
            continue
        k, t = tuple(p[1:7]), float(p[0])
        if k in last:
            dt = t - last[k]
            dt_bins["<1ms" if dt < 0.001 else "1ms-2s" if dt < 2 else ">=2s"] += 1
        last[k] = t
    add("dup_packets_<1ms (TCP+UDP)", sum(summ["dup_suspect_packets"].values()), dt_bins["<1ms"],
        "đếm độc lập theo ip.id+src+dst+proto+len+checksum (mọi giao thức IP)",
        f"1ms-2s={dt_bins['1ms-2s']}, >=2s={dt_bins['>=2s']} (>=2s nhiều khả năng là ip.id lặp lại tự nhiên)")

    # 9. đơn vị Zeek vs stream cho các đích cấu hình — quy tắc tách start+5s
    zconn = []
    if zdir and os.path.isfile(os.path.join(zdir, "conn.log")):
        with open(os.path.join(zdir, "conn.log"), encoding="utf-8") as f:
            zconn = [json.loads(l) for l in f if l.strip().startswith("{")]
    late = []
    for chk in ccfg.get("zeek_split_checks", []):
        dst, port, zeek = chk["dst"], str(chk["port"]), chk["zeek_conns"]
        o = run([ts, "-r", pcap, "-n", "-Y", f"ip.dst=={dst} && tcp.dstport=={port}", "-T", "fields",
                 "-e", "tcp.stream", "-e", "frame.time_epoch"])
        st = defaultdict(list)
        for l in o.splitlines():
            s, t = l.split("\t")
            st[s].append(float(t))
        n = 0
        for v in st.values():
            v.sort()
            start = v[0]
            n += 1
            for t in v[1:]:
                if t - start > 5:
                    start, n = t, n + 1
        add(f"streams {dst}:{port}", len(st), next(r["streams"] for r in top.values() if r["dst_ip"] == dst),
            "tshark tcp.stream distinct", "")
        add(f"zeek-like conns {dst}:{port} (tách khi gói > start+5s)", n, zeek, chk.get("source", "Zeek conn.log"),
            "khớp => mỗi stream = 2 Zeek conn")
        if zconn:
            zn = sum(1 for z in zconn if z.get("id.resp_h") == dst and str(z.get("id.resp_p")) == port
                     and z.get("proto") == "tcp")
            late.append((f"zeek-like conns {dst}:{port} vs conn.log (Zeek tự chạy)", n, zn,
                         "đếm conn.log (Docker zeek/zeek:lts) cùng resp_h/resp_p"))

    # 10. (tuần 2) các bước mới của extractor + kiểm tra bổ sung
    if cfg.get("pcap_sha256"):
        add("sha256 configs/scenarios.json", cfg["pcap_sha256"], real, "so với hash tính lại")
    for row in late:
        add(*row)
    if ext:
        add("tcp_streams_with_payload", ext["tcp_streams_with_payload"], distinct(ts, pcap, "tcp.stream", "tcp.len>0 && tcp.flags.reset==0 && !icmp"),
            "tshark -Y 'tcp.len>0 && tcp.flags.reset==0 && !icmp' -e tcp.stream | sort -u",
            f"kể cả gói RST mang dữ liệu (TShark không xuất tcp.payload cho RST) và ICMP-quoted: "
            f"{distinct(ts, pcap, 'tcp.stream', 'tcp.len>0')}")
        pbp = csv_rows(os.path.join(O, "protocol_by_payload.csv"))
        add("protocol_by_payload sum(streams)", sum(int(r["streams"]) for r in pbp), ext["tcp_streams_with_payload"],
            "extended_summary tcp_streams_with_payload")
        if ports:
            pset = "{" + ",".join(ports) + "}"
            sp = csv_rows(os.path.join(O, "stream_payload_labels.csv.gz"))
            add(f"streams payload=HTTP trên port {'+'.join(ports)}",
                sum(r["payload_label"] == "HTTP" and r["dst_port"] in ports for r in sp),
                distinct(ts, pcap, "tcp.stream", f"http.request && tcp.dstport in {pset}", dec),
                f"tshark {' '.join(dec)} -Y 'http.request && tcp.dstport in {pset}' -e tcp.stream | sort -u")
        floods = csv_rows(os.path.join(O, "flood_candidates.csv"))
        for fl in floods[:3]:
            add(f"flood packets [{fl['dst_ip']} {fl['kind']}]", fl["packets"], count(ts, pcap, fl["wireshark_filter"]),
                f"tshark -Y '{fl['wireshark_filter']}' | wc -l", f"peak_pps={fl['peak_pps']}")
        scans = csv_rows(os.path.join(O, "scan_candidates.csv"))
        for sc in [s for s in scans if s["scan_type"] == "horizontal" and s["protocol"] == "TCP"][:3]:
            flt = (f"ip.src=={sc['src_ip']} && tcp.flags.syn==1 && tcp.flags.ack==0 && tcp.dstport=={sc['key_value']}"
                   " && !icmp")
            add(f"scan distinct dst [{sc['src_ip']} tcp/{sc['key_value']}]", sc["distinct_targets"],
                distinct(ts, pcap, "ip.dst", flt), f"tshark -Y '{flt}' -e ip.dst | sort -u",
                "script đếm theo stream (initiator); tshark đếm IP nhận SYN, loại bản trích trong ICMP error")
        for sc in [s for s in scans if s["scan_type"] == "icmp_sweep"][:2]:
            flt = f"ip.src=={sc['src_ip']} && icmp.type==8"
            add(f"icmp sweep distinct dst [{sc['src_ip']}]", sc["distinct_targets"], distinct(ts, pcap, "ip.dst", flt),
                f"tshark -Y '{flt}' -e ip.dst | sort -u")
    zs_path = os.path.join(O, "zeek_compare_summary.json")
    if zdir and os.path.isfile(zs_path):
        zs = json.load(open(zs_path, encoding="utf-8"))
        add("zeek conn.log rows", zs["zeek_conn_rows"], zeek_lines(os.path.join(zdir, "conn.log")), "đếm dòng conn.log")
        add("zeek conn ghép được vào TCP/UDP stream + zeek conn ICMP", zs["zeek_conns_within_stream_spans"]
            + zs["zeek_conn_by_proto"].get("ICMP", 0), zs["zeek_conn_rows"],
            "wireshark_zeek_crosscheck.csv (dung sai ts 1 ms, không phụ thuộc chiều)",
            "mỗi Zeek conn TCP/UDP thuộc đúng 1 stream TShark; ICMP không có stream")
        add("zeek http.log rows", zs["http"]["zeek_http_rows"], zeek_lines(os.path.join(zdir, "http.log")) or 0,
            "đếm dòng http.log (Zeek không tạo file khi không có giao dịch HTTP → 0)")
        add("zeek dns.log rows", zs["dns"]["zeek_dns_rows"], zeek_lines(os.path.join(zdir, "dns.log")), "đếm dòng dns.log")

    path = os.path.join(O, "consistency_values.csv")
    with open(path, "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=list(res[0].keys()), lineterminator="\n")
        w.writeheader()
        w.writerows(res)
    for r in res:
        print(f"| {r['metric']} | {r['script_value']} | {r['independent_value']} | {r['match']} | {r['note']}")
    print(f"-> {path}")


if __name__ == "__main__":
    main()
