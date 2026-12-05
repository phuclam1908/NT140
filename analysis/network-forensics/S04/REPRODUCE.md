# REPRODUCE — Network Forensics S04 (CTU-13 Scenario 4 / Rbot, Botnet-45)

Hướng dẫn tái lập toàn bộ output trong `analysis/network-forensics/S04/` từ PCAP gốc. Mọi bước chỉ **đọc** PCAP: không phát lại traffic, không export object, không ghi payload ra đĩa.

## 1. Môi trường (lần chạy 2026-11-24)

| Thành phần | Phiên bản |
|---|---|
| OS | Windows 11 Education 10.0.26300 (Git Bash + PowerShell 5.1) |
| TShark / capinfos | `TShark (Wireshark) 4.6.9 (v4.6.9-0-g2d548b197c75)` / `Capinfos (Wireshark) 4.6.9` |
| Python | 3.12.10 (`.venv`) — pytest 9.2.0, scapy 2.8.0 (test), matplotlib 3.11.2 (graph), pyflakes 4.1.0 (lint) |
| Docker / Zeek | Docker 29.9.3; image `zeek/zeek:lts` = `zeek version 9.0.1`, Id `sha256:524cb0ce29f26a6a954fb9c357a8f92b95812476d8240f0ece26617ace249dd0` |
| Thời gian chạy | Zeek 5.6 s · `forensics_extract.py` ≈ 37 s · `consistency_check.py` ≈ 46 s · `comm_graph.py` < 5 s |

## 2. Input và kiểm tra toàn vẹn

| Mục | Giá trị |
|---|---|
| File | `botnet-capture-20110815-rbot-dos.pcap` (222 379 082 byte) + `README` (8 076 byte) |
| SHA-256 PCAP | `6cdc582e723ef70eff0717d890e3ff62d96e21418cf934b14ad0a9b182781ee8` |
| SHA-256 README | `1826dd7913cffdab5d1907e784ec1af9040aec1dcc6f7f094ec3d32b5561eaf5` |
| Đường dẫn | `datasets/scenario-04-rbot/pcap/` (hoặc `data/raw/scenario-04-rbot/pcap/`, script tự dò theo `configs/scenarios.json`) |
| Nguồn | CTU `publicDatasets/CTU-Malware-Capture-Botnet-45/`. Bản đang dùng do người dùng tải từ mirror; nội dung README khớp lệnh IRC trong packet |
| Bị ignore? | `git check-ignore -v datasets/scenario-04-rbot/pcap/botnet-capture-20110815-rbot-dos.pcap` → `.gitignore:41:*.pcap`; Zeek log → `.gitignore:52:data/processed/` |

Nếu SHA-256 khác giá trị trên thì **dừng lại**. `consistency_check.py` có dòng so hash với `configs/scenarios.json` và `datasets/dataset_manifest.csv`.

## 3. Lệnh — Git Bash / Ubuntu bash

```bash
cd <repo NT140>
P=datasets/scenario-04-rbot/pcap/botnet-capture-20110815-rbot-dos.pcap
sha256sum "$P"                                        # = 6cdc582e…1ee8
export PATH="$PATH:/c/Program Files/Wireshark"        # Windows Git Bash; Ubuntu bỏ dòng này

# 1) Zeek JSON log (chỉ đọc PCAP; MSYS_NO_PATHCONV cho Git Bash)
mkdir -p data/processed/scenario-04-rbot/zeek
MSYS_NO_PATHCONV=1 docker run --rm \
  -v "$PWD/datasets/scenario-04-rbot/pcap:/pcap:ro" \
  -v "$PWD/data/processed/scenario-04-rbot/zeek:/logs" -w /logs \
  zeek/zeek:lts zeek -C -r /pcap/botnet-capture-20110815-rbot-dos.pcap LogAscii::use_json=T

# 2) Trích xuất (infected, out, zeek_dir lấy từ configs/scenarios.json; decode-as tự động)
.venv/Scripts/python scripts/forensics_extract.py --scenario S04          # Ubuntu: .venv/bin/python

# 3) Kiểm tra chéo độc lập
.venv/Scripts/python scripts/consistency_check.py "$P" --scenario S04 --out analysis/network-forensics/S04 --repo-root .

# 4) Communication graph
.venv/Scripts/python scripts/comm_graph.py --scenario S04

# 5) Test
.venv/Scripts/python -m pytest -q
```

PowerShell: thay `$P` bằng `$PCAP = "datasets\scenario-04-rbot\pcap\botnet-capture-20110815-rbot-dos.pcap"`, hash bằng `(Get-FileHash $PCAP -Algorithm SHA256).Hash.ToLower()`, Python là `.\.venv\Scripts\python`.

Detector HTTP của Quý **không chạy** trên S04: `src/detection/*.py` báo `FileNotFoundError` vì Zeek không tạo `http.log` (S04 không có HTTP). Xem `../detector_validation/detector_validation.md`.

## 4. Output và đơn vị

| File | Đơn vị | Ghi chú |
|---|---|---|
| `metadata.txt` | — | capinfos chạy với TZ=UTC |
| `protocol_hierarchy.txt`, `conversations_*.txt`, `endpoints_ip.txt` | packet | output TShark gốc |
| `network_connections.csv` | 1 dòng = 1 TCP/UDP stream | 172 dòng (159 TCP + 13 UDP) |
| `top_destinations.csv` | gom theo IP đích của máy nhiễm | |
| `dns_findings.csv` / `dns_queries_full.csv.gz` / `dns_to_connection.csv` / `dns_orphan_responses.csv` | tên / query duy nhất | 2 tên, 272 query |
| `http_requests.csv`, `http_pe_responses.csv`, `sn_php_requests.csv` | HTTP transaction | rỗng (chỉ header) — S04 không có HTTP |
| `irc_smtp_activity.csv` | dòng IRC/SMTP | 101 dòng IRC (nick che sau 4 ký tự) |
| `protocol_by_payload.csv`, `stream_payload_labels.csv.gz` | TCP stream có payload | 6 stream |
| `flood_candidates.csv` | nhóm (đích, loại packet) | packet IP (có phân mảnh) |
| `scan_candidates.csv` | nguồn × port/đích | 1 dòng: 85.190.0.3 (vào) |
| `wireshark_zeek_crosscheck.csv`, `zeek_service_vs_payload.csv`, `zeek_http_compare.csv`, `zeek_compare_summary.json` | stream ↔ Zeek conn | xem `../zeek_crosscheck.md` |
| `communication_graph.{mmd,png,svg}`, `communication_graph_edges.csv` | TCP/UDP stream | nét đứt = INFERRED |
| `extract_summary.json`, `extended_summary.json`, `consistency_values.csv` | — | |

## 5. Lệnh tra cứu nhanh (dùng trong `packet_evidence.md`)

```bash
# Toàn bộ dòng IRC phía server (lệnh của người điều khiển) — tách theo \r\n, không ghi ra đĩa
tshark -r "$P" -n -Y "tcp.srcport==6667 && tcp.len>0" -T fields -e frame.number -e frame.time_epoch -e tcp.payload \
 | python -c "import sys;[print(f,t,l) for f,t,h in (x.rstrip().split('\t') for x in sys.stdin) for l in bytes.fromhex(h).decode('latin1').split('\r\n') if ('PRIVMSG #' in l and ' :.' in l)]"
# Lệnh → packet flood đầu
tshark -r "$P" -n -Y "frame.number in {448, 449, 464}" -T fields -e frame.number -e frame.time_epoch -e ip.dst -e ip.flags.mf
# Flood theo phút
tshark -r "$P" -q -z io,stat,60,"ip.dst==147.32.96.69"
# Thành phần phân mảnh
tshark -r "$P" -Y "ip.dst==147.32.96.69 && ip.flags.mf==1" | wc -l     # 139451
tshark -r "$P" -Y "ip.dst==147.32.96.69 && ip.frag_offset>0" | wc -l    # 115826
tshark -r "$P" -Y "ip.dst==147.32.96.69 && tcp" | wc -l                 # 0
```

Khi so sánh output tái lập với bản trong git, so với `git show HEAD:<file>` (repo bật `core.autocrlf=true`).

## Cập nhật 2026-11-30: che định danh IRC

`redact_irc()` trong `forensics_extract.py` giờ che sau 4 ký tự (giữ độ dài):
- tham số USERHOST/MODE;
- target của mọi numeric reply, kể cả segment bị cắt mất `:`;
- cặp `nick=+ident@` của reply 302;
- prefix `:nick!ident@host` (giữ host);
- tên kênh;
- `User: <nick>`;
- tham số `.login` bị bỏ hẳn.

Chỉ `irc_smtp_activity.csv` của S04 thay đổi (44 dòng). Output S01/S13 giữ nguyên. Nhãn kênh trong `configs/comm_graph_roles.json` cũng đã che, nên `communication_graph.*` được sinh lại.

Display filter thay cho tên kênh: `tcp.payload matches "PRIVMSG #[^ ]+ :[.]"`. Trên stream 1 filter này trả đúng 6 frame lệnh 290, 294, 354, 361, 371, 448.
