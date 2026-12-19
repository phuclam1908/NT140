"""Nối nhãn với output detector của dev và tính metric. Không gán hay sửa nhãn cấp flow/HTTP.

Nguyên tắc:
- Prediction UNKNOWN là abstention, không bao giờ thành TN/FN. FPR chỉ là selective FPR, kèm coverage.
- Truth UNKNOWN không bị bỏ im lặng: precision/recall có thêm cận dưới và cận trên.
- Cửa sổ thời gian được đo lại từ packet theo đúng đơn vị của rule (nguồn, đích, port, transport, phút/giờ UTC).
"""
from __future__ import annotations

import csv
import hashlib
import json
import math
from collections import Counter, defaultdict
from datetime import datetime, timezone
from statistics import mean, median, pstdev
from urllib.parse import unquote

REVIEWER = "Claude (AI)"
VERIFICATION = "AI_CANDIDATE_PENDING_HUMAN_REVIEW"
HTTP_RULES = {"T1571": "t1571", "T1071.001": "t1071_001", "T1105": "t1105"}
MATRIX = {"S01": "reports/week2/lam/sources/handoff/http_transaction_alert_matrix.csv",
          "S13": "analysis/network-forensics/detector_validation/S13/detector_outputs_S13/http_transaction_alert_matrix.csv"}
ADJ = "reports/validation/lam/adjudication"
ALERT_INDEX = "reports/section4/quy/results_v1/capture_alert_index.csv"
UNITS = "reports/section4/quy/results_v1_1/capture_execution_matrix.csv"
# Quyết định của người review, trích từ PR #22 (commit 6909a8f). Chỉ để đối chiếu, không dùng để gán nhãn.
HUMAN = {"E-7d422713c326e47c823105b76f96253801d608f900d525a9d11a2f5eae13de8c": "POSITIVE|thithikawaii|2026-12-19T01:07:02Z|PR#22",
         "E-5b2ff065f156d00bc55499219fbe10c4e593e4d27f8a8f8a218ff2cd3d1237f5": "POSITIVE|thithikawaii|2026-12-19T01:07:02Z|PR#22"}


def read_csv(p):
    with open(p, encoding="utf-8-sig", newline="") as fh:
        return list(csv.DictReader(fh))


def ts(v):
    return datetime.fromisoformat(v.replace("Z", "+00:00")).timestamp()


def utc_s(t):
    return datetime.fromtimestamp(t, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


# ================= ghép HTTP =================
def norm_path(u):
    """Zeek đã bỏ percent-encoding một lần, PCAP thì chưa: giải mã đến khi ổn định rồi so phần trước '?'."""
    u = u.split("?")[0]
    while (v := unquote(u)) != u:
        u = v
    return u.split("?")[0]


def crosswalk(matrix, reqs, tolerance=1.):
    """Ghép một-một {transaction_id: (frame, dt)}; kết quả không phụ thuộc thứ tự bản ghi đầu vào.

    Khóa gồm cả IP nguồn. Cùng khóa thì chia thành cụm theo thời gian: cụm có số dòng hai bên bằng nhau
    được ghép theo thứ tự thời gian; cụm lệch số dòng để trống vì không xác định được danh tính.
    """
    groups = defaultdict(lambda: ([], []))
    for r in matrix:
        key = (r["src_ip"], r["src_port"], r["dst_ip"], r["dst_port"], r["http_method"], r["http_host"].split(":")[0].lower(), norm_path(r["uri_path"]))
        groups[key][0].append((ts(r["http_ts_utc"]), r["transaction_id"]))
    for q in reqs:
        key = (q["src"], q["sport"], q["dst"], q["dport"], q["method"], q["host"], norm_path(q["uri"]))
        groups[key][1].append((q["t"], q["frame"]))
    out = {}
    for left, right in groups.values():
        events = sorted([(t, 0, i) for t, i in left] + [(t, 1, f) for t, f in right])
        cluster = []
        for e in events + [(math.inf, 0, None)]:
            if cluster and e[0] - cluster[-1][0] > tolerance:
                a, b = ([x for x in cluster if x[1] == side] for side in (0, 1))
                if len(a) == len(b) and all(abs(x[0] - y[0]) <= tolerance for x, y in zip(a, b)):
                    out.update({x[2]: (y[2], y[0] - x[0]) for x, y in zip(a, b)})
                cluster = []
            cluster.append(e)
    return out


# ================= metric =================
def verdict(truth, pred):
    """pred: ALERT / NO_ALERT / UNKNOWN. Chỉ cặp đã biết cả hai vế mới vào confusion matrix."""
    if pred == "UNKNOWN":
        return "ABSTAIN"
    return {("POSITIVE", "ALERT"): "TP", ("NEGATIVE", "ALERT"): "FP", ("POSITIVE", "NO_ALERT"): "FN",
            ("NEGATIVE", "NO_ALERT"): "TN"}.get((truth, pred), "TRUTH_UNKNOWN")


def ratio(a, b):
    return f"{a / b:.4f}" if b else "N/A"


def metrics(scope, sid, rule, pairs, alerts_only=False):
    c, v = Counter(pairs), Counter(verdict(*p) for p in pairs)
    tp, fp, fn, tn = v["TP"], v["FP"], v["FN"], v["TN"]
    ua, un = c["UNKNOWN", "ALERT"], c["UNKNOWN", "NO_ALERT"]
    n, abstain = len(pairs), v["ABSTAIN"]
    row = dict(scope=scope, scenario=sid, rule=rule, units=n, tp=tp, fp=fp, fn=fn, tn=tn,
               truth_unknown_alert=ua, truth_unknown_no_alert=un, abstain=abstain,
               abstain_truth_positive=c["POSITIVE", "UNKNOWN"], abstain_truth_negative=c["NEGATIVE", "UNKNOWN"],
               decision_coverage=ratio(n - abstain, n),
               precision_known=ratio(tp, tp + fp), precision_min=ratio(tp, tp + fp + ua), precision_max=ratio(tp + ua, tp + fp + ua),
               recall_known=ratio(tp, tp + fn), recall_min=ratio(tp, tp + fn + un), recall_max=ratio(tp + ua, tp + ua + fn),
               f1_known=ratio(2 * tp, 2 * tp + fp + fn), selective_fpr_known=ratio(fp, fp + tn),
               truth_complete="yes" if not c["UNKNOWN", "ALERT"] + un + c["UNKNOWN", "UNKNOWN"] else "no", status="AI_CANDIDATE_IN_SAMPLE")
    if alerts_only:
        row.update({k: "N/A" for k in ("recall_known", "recall_min", "recall_max", "f1_known", "selective_fpr_known", "decision_coverage")})
    return row


# ================= cửa sổ đo từ packet =================
def entropy(s):
    return -sum(n / len(s) * math.log2(n / len(s)) for n in Counter(s).values())


def three_way(value, threshold, at_least=True, margin=.1):
    """True/False khi cách ngưỡng hơn margin; None khi quá gần để phép đo khác extractor kết luận chắc."""
    if value is None:
        return False
    if abs(value - threshold) <= margin * threshold:
        return None
    return (value > threshold) == at_least


def combine(checks):
    return "NEGATIVE" if False in checks else "UNKNOWN" if None in checks else "POSITIVE"


def outbound_truth(conns, p):
    """Truth RULE-006/007/008 của một cửa sổ, theo target đã đăng ký và ngưỡng đã khóa."""
    out, inn = sum(c["ob"] for c in conns), sum(c["rb"] for c in conns)
    big = sum(c["ob"] >= p["min_exfil_transfer_payload_bytes"] for c in conns)
    flood = []
    for c in conns:
        d = c["t1"] - c["t0"]
        # Cận trên số gói nhỏ hơn ngưỡng thì chắc chắn không phải flood, dù extractor tách kết nối khác đi.
        flood.append("NEGATIVE" if c["op"] < p["min_flood_originator_packets"] else combine([
            three_way(d, p["min_flood_duration_seconds"]), three_way(c["op"] / d if d else None, p["min_flood_packets_per_second"], margin=.01),
            three_way(c["rp"] / c["op"], p["max_flood_response_packet_ratio"], at_least=False)]))
    facts = dict(connections=len(conns), payload_out=out, payload_in=inn, packets_out=sum(c["op"] for c in conns), packets_in=sum(c["rp"] for c in conns), transfers_ge_64k=big)
    return facts, {
        "RULE-006": combine([three_way(out, p["min_high_volume_payload_bytes"])]),
        "RULE-007": "POSITIVE" if "POSITIVE" in flood else "UNKNOWN" if "UNKNOWN" in flood else "NEGATIVE",
        "RULE-008": "NEGATIVE" if big < p["min_exfil_transfers"] else combine([three_way(out, p["min_exfil_payload_bytes"]),
                                                                              out / (out + inn) >= p["min_exfil_outbound_fraction"]])}


def periodic(stamps, p):
    stamps = sorted(stamps)
    gaps = [b - a for a, b in zip(stamps, stamps[1:]) if b > a]
    if len(stamps) < p["min_connections"] or len(gaps) < p["min_positive_intervals"] or stamps[-1] - stamps[0] < p["min_observation_seconds"]:
        return False, None, None
    cv, med = pstdev(gaps) / mean(gaps), median(gaps)
    if sum(g <= p["burst_gap_seconds"] for g in gaps) / len(gaps) >= p["min_burst_gap_fraction"]:
        return False, cv, med
    if not p["min_median_iat_seconds"] <= med <= p["max_median_iat_seconds"]:
        return False, cv, med
    return three_way(cv, p["max_iat_cv"], at_least=False), cv, med


def beacon_truth(conns, p):
    """RULE-004 hỏi nhịp mở kết nối. Đo theo stream và theo SYN có sequence number mới; hai cách khác nhau thì UNKNOWN.

    SYN gửi lại (cùng sequence number) không phải lần mở kết nối mới.
    """
    starts = []
    for c in conns:
        first = {}
        for t, seq in c["syns"]:
            first.setdefault(seq, t)
        starts += list(first.values()) or [c["t0"]]
    a, cv, med = periodic([c["t0"] for c in conns], p)
    b = periodic(starts, p)[0]
    reply = sum(c["rp"] > 0 for c in conns) / len(conns)
    facts = dict(connections=len(conns), iat_cv=None if cv is None else round(cv, 4), iat_median=None if med is None else round(med, 2), response_fraction=round(reply, 3))
    cadence = None if a != b else a
    return facts, combine([cadence, three_way(reply, p["min_response_fraction"])])


def dns_truth(queries, p):
    """queries: {khóa giao dịch: (qname, rcode hoặc '')}; gói trùng lặp đã gộp theo khóa."""
    names = {q.rstrip(".") for q, _ in queries.values()}
    odd = sum(any(len(x) >= p["min_label_length"] and entropy(x) >= p["min_label_entropy_bits"] for x in n.split(".")) for n in names)
    codes = [rc for _, rc in queries.values() if rc != ""]
    nx = codes.count("3") / len(codes) if codes else None
    facts = dict(queries=len(queries), distinct_names=len(names), long_high_entropy_names=odd, rcode_coverage=round(len(codes) / len(queries), 3), nxdomain_rate=None if nx is None else round(nx, 3))
    if len(queries) < p["min_queries"] or len(names) < p["min_distinct_names"] or odd / len(names) < p["min_suspicious_label_fraction"]:
        return facts, "NEGATIVE"
    if len(codes) / len(queries) < p["min_rcode_coverage"]:
        return facts, "UNKNOWN"
    return facts, "POSITIVE" if nx >= p["min_nxdomain_rate"] else "NEGATIVE"


def group_windows(conns, seconds):
    g = defaultdict(list)
    for c in conns:
        if c["o"][0].startswith("147.32."):
            g[int(c["t0"] // seconds * seconds), c["o"][0], *c["d"], c["proto"]].append(c)
    return g


def build_windows(conns, dns, params):
    """{rule: {khóa cửa sổ: (facts, truth, các category)}} cho toàn bộ cửa sổ của một capture."""
    out = {f"RULE-00{i}": {} for i in range(4, 9)}
    for k, cs in group_windows(conns, 60).items():
        facts, labels = outbound_truth(cs, params["outbound_flow"])
        for rule, lab in labels.items():
            out[rule][k] = (facts, lab, sorted({c["cat"] for c in cs}))
    for k, cs in group_windows(conns, 3600).items():
        out["RULE-004"][k] = (*beacon_truth(cs, params["beaconing"]), sorted({c["cat"] for c in cs}))
    for k, qs in dns.items():
        out["RULE-005"][k] = (*dns_truth(qs, params["dns_anomaly"]), [])
    return out


def anchor(conns, first_observation):
    """Kết nối có packet đầu đúng mốc (sai số 2 micro giây); phải là duy nhất."""
    hit = [c for c in conns if abs(c["t0"] - first_observation) <= 2e-6 and c["o"][0].startswith("147.32.")]
    return hit[0] if len(hit) == 1 else None


# ================= đánh giá =================
def locked_sha(path, expected):
    """Git trên Windows có thể đổi LF thành CRLF, nên chấp nhận hash của nội dung LF."""
    b = path.read_bytes()
    for x in (b, b.replace(b"\r\n", b"\n")):
        if hashlib.sha256(x).hexdigest() == expected:
            return expected
    raise ValueError(f"SHA-256 nguồn không khớp config: {path}")


def evaluate(out, dev, http_all, conns_all, dns_all, host_pairs, sha256, write):
    cfg = json.loads((dev / ADJ / "config.json").read_text(encoding="utf-8"))
    locks = {r["rule_id"]: r["lock_id"] for r in cfg["rules"]}
    params = json.loads((dev / "configs/behavioral_v1_1.json").read_text(encoding="utf-8"))
    sources = {p: h for d in cfg["datasets"].values() for p, h in d["sources"].items()}
    res, joined, info, cand = [], [], {}, []

    def candidate(sid, event, rule, label, unit, evidence, src, sha, record):
        cand.append(dict(event_id=event, dataset_sha256=sha256[sid], rule_id=rule, rule_lock_id=locks[rule], ground_truth_label=label, ground_truth_unit=unit,
                         reviewer=REVIEWER, independent_verification=VERIFICATION, human_review=HUMAN.get(event, ""), evidence=evidence,
                         detector_source_path=src, detector_source_sha256=sha, detector_source_record=record))

    for sid, p in MATRIX.items():
        matrix, sha, per = read_csv(dev / p), locked_sha(dev / p, sources[p]), defaultdict(list)
        by_frame = {q["frame"]: q for q in http_all[sid]}
        cw = crosswalk(matrix, http_all[sid])
        uid, rev = defaultdict(set), defaultdict(set)
        for n, r in enumerate(matrix, 2):
            frame, dt = cw.get(r["transaction_id"], (None, None))
            q = by_frame.get(frame)
            event = f"{sid}:HTTP-L{int(r['http_log_line']):06d}"
            if q:
                uid[r["zeek_uid"]].add(q["stream"])
                rev[q["stream"]].add(r["zeek_uid"])
            for rule, col in HTTP_RULES.items():
                tr, al = q["truth"][rule] if q else "UNKNOWN", "ALERT" if r[col] == "1" else "NO_ALERT"
                per[rule].append((tr, al))
                joined.append(dict(event_id=event, scenario=sid, rule=rule, request_frame=frame or "", time_offset_s="" if dt is None else f"{dt:.6f}", host=r["http_host"],
                                   path=r["uri_path"][:100], gt_category=q["cat"] if q else "NOT_JOINED", confidence=q["conf"] if q else "", truth=tr, prediction=al, verdict=verdict(tr, al)))
                ev = f"{sid} frame {frame}, tcp.stream {q['stream']}: {q['why']}" if q else "không ghép được danh tính request"
                candidate(sid, event, rule, tr, "http_transaction", ev, p, sha, f"csv_record:{n}")
        info[sid] = dict(matrix_rows=len(matrix), joined=len(cw), not_joined=[f"{sid}:HTTP-L{int(r['http_log_line']):06d}" for r in matrix if r["transaction_id"] not in cw],
                         uid_with_many_streams=sum(len(v) > 1 for v in uid.values()), stream_with_many_uids=sum(len(v) > 1 for v in rev.values()))
        res += [metrics("http_transaction", sid, rule, v) for rule, v in per.items()]
    for rule in HTTP_RULES:
        js = [j for j in joined if j["rule"] == rule]
        res.append(metrics("http_transaction", "S01+S13", rule, [(j["truth"], j["prediction"]) for j in js]))
        res.append(metrics("http_transaction_HIGH_positives", "S01+S13", rule, [("UNKNOWN" if j["truth"] == "POSITIVE" and j["confidence"] != "HIGH" else j["truth"], j["prediction"]) for j in js]))
    write(out / "rule_truth_http.csv", joined, list(joined[0]))

    # ---- behavioral ----
    units = {(r["scenario"], r["module"]): r for r in read_csv(dev / UNITS)}
    module = {"RULE-004": "beaconing", "RULE-005": "dns_anomaly", "RULE-006": "outbound_flow", "RULE-007": "outbound_flow", "RULE-008": "outbound_flow"}
    alerts = {}
    for r in read_csv(dev / ALERT_INDEX):
        alerts[r["scenario"], r["rule_id"], (int(ts(r["window_start"])), r["source"], r["destination"], r["destination_port"], r["protocol"])] = r["event_id"]
    s04 = {}
    for rule in ("RULE-006", "RULE-007"):
        for r in read_csv(dev / ADJ / f"populations/S04_{rule}.csv"):
            c = anchor(conns_all["S04"], ts(json.loads(r["feature_values"])["first_observation_utc"]))
            k = c and (int(c["t0"] // 60 * 60), c["o"][0], *c["d"], c["proto"])
            if not k or k[0] != int(ts(r["timestamp_utc"])) or (rule, k) in s04:
                raise ValueError(f"Không neo được duy nhất cửa sổ {r['event_id']}")
            s04[rule, k] = r
    # Case trong ledger gốc của dev ngoài hai population trên (S04 RULE-004/005/008): chỉ neo danh tính, không đọc nhãn.
    ledger = {(r["event_id"], r["rule_id"]): r for r in read_csv(dev / ADJ / "adjudication_ledger.csv")}
    single = {}
    for (event, rule), r in ledger.items():
        if r["scenario"] == "S04" and rule in ("RULE-004", "RULE-005", "RULE-008"):
            c, start = anchor(conns_all["S04"], ts(json.loads(r["feature_values"])["first_observation_utc"])), int(ts(r["timestamp_utc"]))
            if not c:
                raise ValueError(f"Không neo được cửa sổ {event}")
            single[rule, (start, c["o"][0], *c["d"], c["proto"])] = r
    rows, pop, matched = [], [], set()
    for sid, conns in conns_all.items():
        W = build_windows(conns, dns_all[sid], params)
        for rule, win in W.items():
            cnt, pairs = Counter(lab for _, lab, _ in win.values()), []
            for k, (facts, lab, cats) in sorted(win.items()):
                event = alerts.get((sid, rule, k))
                if event:
                    matched.add(event)
                rec = s04.get((rule, k)) if sid == "S04" else None
                pred = rec["alert_status"] if rec else "ALERT" if event else "NOT_PUBLISHED"
                if rec:
                    event = rec["event_id"]
                    pk, size = host_pairs[sid][k[1], k[2]]
                    facts = facts | dict(all_packets_src_to_dst=pk, all_ip_bytes_src_to_dst=size)
                    pairs.append((lab, pred))
                    candidate(sid, event, rule, lab, "time_window", json.dumps(facts), rec["source_path"], rec["source_sha256"], rec["source_record"])
                elif event or sid == "S04" and (rule, k) in single:
                    src = ledger[event, rule] if event else single[rule, k]
                    if event:  # case đơn lẻ không phải population nên không vào metric
                        pairs.append((lab, pred))
                    event, pred = src["event_id"], src["alert_status"]
                    candidate(sid, event, rule, lab, "time_window", json.dumps(facts), src["source_path"], src["source_sha256"], src["source_record"])
                if rec or event or lab != "NEGATIVE":
                    rows.append(dict(scenario=sid, rule=rule, event_id=event or "", window_start=utc_s(k[0]),
                                     source=k[1], destination=k[2], destination_port=k[3], protocol=k[4], prediction=pred, truth=lab, verdict=verdict(lab, pred) if pred != "NOT_PUBLISHED" else "NO_PREDICTION",
                                     activity="+".join(cats), human_review=HUMAN.get(event or "", ""), measured=json.dumps(facts)))
            pub = units[sid, module[rule]]
            al = [p for p in pairs if p[1] == "ALERT"]
            pop.append(dict(scenario=sid, rule=rule, raw_windows=len(win), published_units=pub["units"], truth_positive=cnt["POSITIVE"], truth_negative=cnt["NEGATIVE"], truth_unknown=cnt["UNKNOWN"],
                            published_alerts=sum(1 for a in alerts if a[:2] == (sid, rule)), alerts_matched=len(al), positive_with_alert=sum(p[0] == "POSITIVE" for p in al),
                            positive_without_alert=cnt["POSITIVE"] - sum(p[0] == "POSITIVE" for p in al)))
            if pairs:
                full = len(pairs) == int(pub["units"])
                res.append(metrics("time_window_full_population" if full else "time_window_alerts_only", sid, rule, pairs, alerts_only=not full))
    info["behavioral_alerts_not_matched"] = sorted(set(alerts.values()) - matched)
    info["S04_windows_anchored"] = len(s04)
    truth = {(c["event_id"], c["rule_id"]): c["ground_truth_label"] for c in cand}
    info["dev_ledger"] = dict(Counter(truth.get(k, "MISSING") for k in ledger), total=len(ledger))
    for name, data in (("window_truth.csv", rows), ("window_population.csv", pop), ("metrics.csv", res), ("truth_candidates.csv.gz", cand)):
        write(out / name, data, list(data[0]))
    return info
