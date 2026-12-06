# REPRODUCE — Network Forensics S13 (CTU-13 Scenario 13 / Botnet-54)

Hướng dẫn tái lập toàn bộ output trong `analysis/network-forensics/S13/` và phần S13 của `../detector_validation/`. Chỉ đọc PCAP.

## 1. Môi trường (lần chạy 2026-11-24)

| Thành phần | Phiên bản |
|---|---|
| OS | Windows 11 Education 10.0.26300 (Git Bash + PowerShell 5.1) |
| TShark / capinfos | 4.6.9 (v4.6.9-0-g2d548b197c75) |
| Python | 3.12.10 — pytest 9.2.0, scapy 2.8.0, matplotlib 3.11.2, pyflakes 4.1.0 |
| Docker / Zeek | Docker 29.9.3; `zeek/zeek:lts` = Zeek 9.0.1, Id `sha256:524cb0ce29f26a6a954fb9c357a8f92b95812476d8240f0ece26617ace249dd0` |
| Thời gian chạy | Zeek 22.8 s · `forensics_extract.py` ≈ 125 s · `consistency_check.py` ≈ 128 s · `validate_alerts.py` ≈ 2–3 phút |

## 2. Input và toàn vẹn

| Mục | Giá trị |
|---|---|
| File | `botnet-capture-20110815-fast-flux-2.pcap` (114 572 014 byte) + `README` (1 986 byte) |
| SHA-256 PCAP | `b04dfbdcb5735e64f64ea28ba801912c55395efca1c69ab0ac5c2672ebfd372a` |
| SHA-256 README | `93cd63f011c79eaef16970d628256c9486013e2e4566c2430fa81e446a00ec9c` |
| Đường dẫn | `datasets/scenario-13-virut/pcap/` |
| Bị ignore? | `.gitignore:41:*.pcap`; Zeek log `.gitignore:52:data/processed/` |
| Lưu ý | Manifest tuần 1 của Lâm ghi file khác (`…-virut.pcap`, SHA-256 `7a2f55e0…`). File đúng theo README chính thức là file trên |

## 3. Lệnh (Git Bash / Ubuntu)

```bash
P=datasets/scenario-13-virut/pcap/botnet-capture-20110815-fast-flux-2.pcap
sha256sum "$P"                                            # = b04dfbdc…d372a
mkdir -p data/processed/scenario-13-virut/zeek
MSYS_NO_PATHCONV=1 docker run --rm \
  -v "$PWD/datasets/scenario-13-virut/pcap:/pcap:ro" \
  -v "$PWD/data/processed/scenario-13-virut/zeek:/logs" -w /logs \
  zeek/zeek:lts zeek -C -r /pcap/botnet-capture-20110815-fast-flux-2.pcap LogAscii::use_json=T

.venv/Scripts/python scripts/forensics_extract.py --scenario S13         # auto decode-as → 88, 6667
.venv/Scripts/python scripts/consistency_check.py "$P" --scenario S13 --out analysis/network-forensics/S13 --repo-root .
.venv/Scripts/python scripts/comm_graph.py --scenario S13
```

**File nén (2026-11-30).** `forensics_extract.py` tự nén gzip tất định (`mtime=0`) mọi output `.csv`/`.txt`/`.json` lớn hơn 5 MB (`--gzip-over-mb 5`; `0` = tắt), để repo không có file > 5 MB. Ở S13 có 3 file: `network_connections.csv.gz` (23.6 MB khi giải nén), `conversations_tcp.txt.gz` (10.9 MB), `wireshark_zeek_crosscheck.csv.gz` (10.4 MB). `consistency_check.py`, `comm_graph.py` và `network_deliverables.py` tự đọc bản `.gz`. Đọc tay: `gzip -dc network_connections.csv.gz | head`, hoặc `pandas.read_csv("…csv.gz")`.

Chạy lại ngày 2026-11-30 với TShark **4.6.10**: mọi output giống lần chạy 4.6.9, trừ dòng phiên bản trong `metadata.txt`. Bản trong repo giữ 4.6.9.

**Chạy detector của Quý trên S13 mà không sửa file của Quý.** Script của Quý gắn cứng đường dẫn `data/processed/scenario-01-neris/zeek` dưới `--repo`, nên dựng một "repo tạm" trỏ log S13 vào đúng đường dẫn đó:

```bash
R=$(mktemp -d)        # hoặc thư mục scratch bất kỳ, KHÔNG trong repo
mkdir -p "$R/data/processed/scenario-01-neris/zeek" "$R/reports/week2/quy/generated"
cp data/processed/scenario-13-virut/zeek/*.log "$R/data/processed/scenario-01-neris/zeek/"
for s in src/detection/http_nonstandard_port.py src/detection/http_web_behavior_detector.py \
         src/detection/executable_ingress_detector.py src/evaluation/normalize_http_alerts.py; do
  .venv/Scripts/python "$s" --repo "$R"
done
D=analysis/network-forensics/detector_validation
cp "$R"/reports/week2/quy/generated/*.csv $D/S13/detector_outputs_S13/
.venv/Scripts/python scripts/validate_alerts.py --scenario S13 --pcap "$P" \
  --alerts-dir $D/S13/detector_outputs_S13 --forensics-dir analysis/network-forensics/S13 --out $D/S13
.venv/Scripts/python scripts/merge_validation.py $D S01 S13
```

Kết quả mong đợi:
- `http_alerts_long.csv` 152 dòng (T1571 87, T1071.001 45, T1105 20) trên 112 transaction, từ matrix 2 586 dòng.
- `transaction_id` trong output vẫn có tiền tố `S01-HTTP-…` do `normalize_http_alerts.py` gắn cứng. Đây không phải lỗi của bước tái lập; đã ghi trong handoff.

## 4. Output

Bộ file giống S04 (xem `../S04/REPRODUCE.md` §4). Riêng S13:
- `http_requests.csv`: 2 659 HTTP transaction.
- `http_pe_responses.csv`: 18 dòng.
- `irc_smtp_activity.csv`: 3 811 dòng. Gồm 126 dòng "IRC" (đều có ghi chú `payload-is-HTTP` hoặc `payload-not-IRC`) và 3 684 dòng SMTP (email che local-part, AUTH không ghi).
- `scan_candidates.csv`: 5 dòng. `flood_candidates.csv`: 16 dòng, trong đó 1 dòng `flood_candidate=yes` là DNS tới resolver, không phải tấn công (`data_consistency_check.md` §3).

## 5. Lệnh tra cứu nhanh

```bash
# SOCKS5 CONNECT do 212.117.171.138 gửi (đếm theo port đích) — chỉ đọc 3 segment đầu mỗi stream, trong bộ nhớ
tshark -r "$P" -n -Y "tcp.srcport==65500 && tcp.len>0 && !icmp" -T fields -e tcp.stream -e tcp.payload | python -c "
import sys,collections
seen=set();c=collections.Counter()
for l in sys.stdin:
    s,h=l.rstrip().split('\t');b=bytes.fromhex(h.split('|')[0])
    if s in seen or not(len(b)>=7 and b[:3]==b'\x05\x01\x00'):continue
    seen.add(s);L=b[4] if b[3]==3 else 4;c[int.from_bytes(b[5+L:7+L] if b[3]==3 else b[8:10],'big')]+=1
print(c)"                                                  # Counter({443: 369, 587: 140, 80: 61, 25: 56})
# CB2
tshark -r "$P" -n -d tcp.port==6667,http -Y "tcp.srcport==6667 && http.response" -T fields -e http.file_data | sort | uniq -c
# SMTP
tshark -r "$P" -n -Y "smtp.response.code==235" | wc -l    # 139
# 184.173.217.40
tshark -r "$P" -n -q -z conv,ip -Y "ip.addr==184.173.217.40"
```
