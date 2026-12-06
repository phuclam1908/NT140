# Báo cáo Network Forensics tuần 3 — Thương · NT140 · S04, S13 (+ đối chiếu S01)

**Ngày:** 2026-11-24 (cập nhật 2026-11-30) · **Nhánh:** `thuong/week3`

**Bộ scenario chính thức:** 1 – 4 – 13. Nhóm chốt ngày 2026-11-24, thay cho 1 – 5 – 13 trong `README.md` và tài liệu tuần 1. Xem [`handoff.md`](handoff.md) §4.

**Nguyên tắc đã giữ:**
- Chỉ đọc PCAP: không phát lại traffic, không export object, không tra cứu trực tiếp IP/domain.
- Không mở file malware. PE chỉ xác nhận bằng 2 byte đầu body + SHA-256 tính trong bộ nhớ.
- Mọi kết luận giao thức dựa trên payload.
- Từ "C2 / DoS / spam / scan" chỉ dùng khi có ≥ 2 đặc trưng độc lập. Các trường hợp còn lại gọi là "ứng viên".

## 1. Dữ liệu và toàn vẹn

| SID | Capture CTU | PCAP | Byte | Packet | SHA-256 | Manifest |
|---|---|---|---:|---:|---|---|
| S01 | Botnet-42 (Neris) | `botnet-capture-20110810-neris.pcap` | 58 266 506 | 323 154 | `b89cd593…6a36` | có (tuần 1) |
| S04 | Botnet-45 (Rbot) | `botnet-capture-20110815-rbot-dos.pcap` | 222 379 082 | 256 712 | `6cdc582e…1ee8` | **thêm mới** |
| S13 | Botnet-54 | `botnet-capture-20110815-fast-flux-2.pcap` | 114 572 014 | 440 625 | `b04dfbdc…372a` | **thêm mới** |

- Hash đầy đủ có trong `datasets/dataset_manifest.csv` (UTF-8, không BOM, ngày ISO), `configs/scenarios.json` và `REPRODUCE.md` từng scenario.
- PCAP/README do người dùng tải từ mirror. `source_url` ghi thư mục chính thức của CTU.
- Hash **chưa đối chiếu được với giá trị công bố chính thức**: CTU không công bố SHA-256. Nội dung README khớp packet (lệnh IRC S04, mốc giờ S13).
- `git check-ignore -v`: PCAP bị `.gitignore:41:*.pcap`; Zeek log bị `.gitignore:52:data/processed/`.

**Ground truth từ README:** `analysis/network-forensics/S04/ground_truth_from_readme.md`, `S13/ground_truth_from_readme.md`.
- README S04 dùng giờ CEST; bot VM chạy đồng hồ UTC+3. Đã quy đổi sang UTC.
- README S13 ghi *"Probable Name: ?"*. "fast-flux" chỉ là ý định của người thu thập.

## 2. Công cụ đã tổng quát hóa

| Thay đổi | File |
|---|---|
| Cấu hình theo scenario (infected, resolver, decode-as, zeek_dir, readme, hash) | `configs/scenarios.json`; `forensics_extract.py --scenario <SID>` |
| Nhận diện giao thức theo payload (HTTP, IRC, SMTP, SOCKS5, TLS, SMB…) | `protocol_by_payload.csv`, `stream_payload_labels.csv.gz` |
| Tự chọn `-d tcp.port==N,http` khi payload là HTTP trên port lạ (S13: 88, 6667) | `extended_summary.json` → `http_decode_ports_auto` |
| Flood candidate (≥ 100 pps, ≥ 500 packet, đếm cả phân mảnh IP) và scan candidate (ngang/dọc, ≥ 20 đích) | `flood_candidates.csv`, `scan_candidates.csv` |
| Crosscheck Zeek hai chiều, sai số 1 ms | `wireshark_zeek_crosscheck.csv` (cột `zeek_orientation`) |
| Đồ thị giao tiếp (matplotlib; INFERRED nét đứt) | `scripts/comm_graph.py`, `configs/comm_graph_roles.json` |
| Đối chiếu cảnh báo detector với packet | `scripts/validate_alerts.py`, `scripts/merge_validation.py` |

**Không hồi quy S01:** 17 file output tuần 1 sinh lại giống từng byte. Kiểm bằng `git diff --quiet HEAD`.

**Kiểm tra review 2026-12-05 (cập nhật 2026-12-06):** `pytest -q` **174 passed**; pyflakes các script/test thay đổi và `git diff --check` đều đạt. Có regression test DNS giữa SYN/HTTP, suffix/prefix domain, loại điều kiện rule khỏi tín hiệu bổ sung và che IRC/SMTP/query. Đã chạy lại pipeline deliverable S01, validator S01/S13 và script evidence trên cả ba PCAP; không chạy lại toàn bộ forensics/Zeek vì phần trích xuất đó không đổi.

## 3. Kết quả chính

### S04 — Rbot (chi tiết: `analysis/network-forensics/S04/network_overview.md`, `packet_evidence.md`)

1. **IRC C2 thật** (OBSERVED, EVD-026/027).
   - Bot NICK/USER → `001` → JOIN `#zar...[len=9]` trên freenode (86.65.39.15:6667).
   - Người điều khiển `pepe...[len=6]` gửi 10 lệnh: `.login`, `.netinfo`, `.synflood`×2, `.tcpflood ack`, `.udpflood`…
   - Zeek `service=irc`, `irc.log` 12 dòng.
2. **UDP DoS theo lệnh** (OBSERVED, EVD-028).
   - `.udpflood 147.32.96.69 … 161` tại 10:32:37.250252Z. Packet flood đầu tiên sau **1.666 ms**.
   - 255 277 packet IP phân mảnh trong 19 phút, đỉnh 252 pps, đích không phản hồi.
3. **SYN/ACK flood được lệnh nhưng không phát** (OBSERVED, EVD-029).
   - 0 packet TCP tới đích. Bot tự báo `Send error <10004>`.
4. **Flood làm mất chính kênh C2** (INFERRED, EVD-030).
   - Ping timeout 10:40:17Z. DNS trong thời gian flood: 250 query, chỉ 60 response.
   - Bot kết nối lại 82.96.64.4 lúc 10:51:32Z, ngay sau khi flood dừng.
5. **Dò open-proxy vào máy nhiễm** khi bot vào IRC (INFERRED, EVD-031).
   - 85.190.0.3, 2 đợt × 207 packet, 28 port proxy, 138 stream REJ.
   - Không phải hành vi của bot.

### S13 – Botnet-54 (malware family chưa xác nhận)

Chi tiết: `analysis/network-forensics/S13/network_overview.md`, `packet_evidence.md`. `scenario-13-virut` là tên thư mục cũ; giữ ghi chú sai lệch manifest tuần 1 để Lâm quyết định tên chính thức.

1. **Spam qua SOCKS5 + SMTP AUTH** (OBSERVED, EVD-032/033).
   - 212.117.171.138:65500 gửi 626 lệnh CONNECT. Cả 140 phiên tcp/587 tới AOL/Yahoo đều đi theo CONNECT.
   - SMTP: 139 AUTH → 235; 693 RCPT tới 124 domain; 43 phản hồi 554 + 48 phản hồi 421.
   - Ngoài ra 6 619 SYN tới 1 034 MX trên tcp/25, đều không được trả lời.
2. **CB2 trên tcp/6667 là HTTP** (OBSERVED, EVD-034).
   - 44 POST tới 25 IP; 42 response `CB2=212.117.171.138:65500`. Giống hệt S01.
   - Wireshark gắn nhãn IRC theo port, nhưng 0 lệnh IRC.
3. **Tải PE giả đuôi** (OBSERVED, EVD-036).
   - 18 response MZ, 12 SHA-256, 11 giả đuôi ảnh/text, trên port 81/82/88/2011/2012.
   - 5 SHA-256 trùng S01.
4. **Ứng viên C2 `/ajax.php`** (INFERRED, EVD-035) — **detector bỏ sót**.
   - 50 POST tới `897234kjdsf4523234.com`, UA rỗng, body mã hóa.
   - Heartbeat 25 byte, xen 3 response ≈ 200 KB.
5. **Ứng viên click-fraud + endpoint chết** (INFERRED, EVD-037/038).
   - 1 726 request quảng cáo, có 390 request mang UA Linux trên máy Windows XP.
   - 64 118 lần thử 184.173.217.40:443: 64 070 REJ và 48 S0.
   - **Fast-flux không xác nhận** (EVD-040). Domain của bot có 1 IP, TTL ổn định.

### S01 — Neris (bổ sung; deliverable DNS/connection của tuần 2 ở `reports/week2/thuong/`)

- Sinh lại output với công cụ mới, không thay đổi.
- Thêm phân loại payload:
  - 331 stream có nhãn port sai
  - 296 stream SOCKS5
  - 31 stream HTTP trên 6667
- Thêm crosscheck Zeek, flood/scan candidate (đều là DNS / quét MX), và đồ thị giao tiếp.

## 4. Zeek ↔ TShark (`analysis/network-forensics/zeek_crosscheck.md`)

- Ghép được 100% stream TShark với conn Zeek, 0 "none". Mọi dòng `conn.log` đều được giải thích:
  - S01: 31 611 + 124 ICMP = 31 735
  - S04: 190 + 1 = 191
  - S13: 87 960 + 88 = 88 048
- 1:n chủ yếu do Zeek tách SYN retry: S01 9 733 stream, S13 6 995.
- HTTP: 100% dòng `http.log` ghép được với request TShark. Phần TShark có mà Zeek không có là:
  - HTTP đi trong SOCKS5 vào máy nhiễm (S01 10, S13 61)
  - SSDP
  - 1 header trích trong ICMP
- DNS: Zeek nhiều dòng hơn vì ghi cả NBNS, bản sao capture và các lần gửi lại. NXDOMAIN khớp 100%.

## 5. Validation detector (`analysis/network-forensics/detector_validation/detector_validation.md`)

| | T1105 | T1571 | T1071.001 |
|---|---|---|---|
| S01 (137 cảnh báo) | 12 / 0 / 4 | 48 / 0 / 4 | 8 / 0 / 61 |
| S13 (152 cảnh báo) | 14 / 0 / 6 | 82 / 0 / 5 | 30 / 0 / 15 |
| S04 | detector lỗi (`http.log` không tồn tại) → 0 cảnh báo | | |

- Mỗi ô = **packet-supported / FP (packet heuristic) / cannot-verify**, không phải confusion matrix theo CTU. Chạy lại 2026-12-05: `packet-supported` cần trường rule đúng và ≥ 2 tín hiệu bổ sung **ngoài điều kiện rule**; nhãn dissector theo port không được tính. Frame S13 117017 chỉ có 1 tín hiệu bổ sung nên là `cannot-verify`.
- Seed 20261123. T1105 kiểm toàn bộ; T1571 và T1071.001 có danh sách mẫu đọc tay ≥ 20 mỗi rule. Lần kiểm tra này chạy TShark tự động, không xác nhận đã đọc tay lại trong GUI. Chưa đối chiếu đầy đủ CTU flow-label, không tính precision/recall/F1.
- **Ứng viên bỏ sót / coverage gap:**
  - CB2 6667: T1071.001 bỏ sót 33 (S01) + 44 (S13).
  - HTTP trong tunnel: 10 + 61.
  - `/ajax.php`: 50 request, 0 cảnh báo.
  - S04: IRC C2 + DoS là **detection coverage gap** của detector HTTP-only; không tự đưa toàn bộ vào FN/confusion matrix.

## 6. Tương quan giữa các scenario (`analysis/network-forensics/cross_scenario_forensics.md`)

- S01 và S13 dùng chung:
  - endpoint CB2/SOCKS5 212.117.171.138:65500
  - 5 PE (theo SHA-256)
  - 61 host HTTP, 674 IP ngoài
- Cả 3 PCAP cùng một VM: cùng IP 147.32.84.165 và MAC `08:00:27:b5:b7:19`.
- Chỉ xác nhận chia sẻ giao thức/hạ tầng/payload quan sát được. Quan hệ họ malware hoặc người vận hành S01/S13 **UNCONFIRMED**; không có binary để xác nhận.
- Ý nghĩa cho detector, tóm tắt từ §4 của file so sánh:
  - nhận diện giao thức theo payload, không theo port
  - cần rule cho IRC và DoS
  - rule flood phải xét phản hồi (S01 và S13 có FP là DNS resolver)

## 7. Chưa làm / giới hạn

- Đã thêm [bằng chứng TShark đã che EVD-026–047](../../../evidence/thuong/README.md), kiểm PCAP/frame/stream; link trực tiếp từ packet evidence. **Ảnh GUI Wireshark chưa chụp**; bản trích TShark không được ghi là ảnh GUI. Danh sách chụp GUI có trong [`handoff.md`](handoff.md) §4; cần GUI hoặc reviewer chấp nhận bản trích trước merge.
- **S04 thiếu `rbot-dos-icmp.pcap`**, kết luận chỉ áp dụng cho capture UDP DoS hiện có.
- **Nhãn flow CTU** (`detailed-bidirectional-flow-labels/`, `*.binetflow`) chưa tải. Cần hỏi trước khi tải; validation này cũng không cần đến chúng.
- Chưa kiểm hash với nguồn chính thức (CTU không công bố SHA-256).
- Số phân mảnh đầu của S04 (139 451) lớn hơn số packet trong lệnh (100 000). Chưa giải thích (UNCONFIRMED).
- Lệch định nghĩa "DNS retransmission" giữa TShark và script (S04 129 vs 232, S13 7 658 vs 7 668) đã được giải thích nhưng chưa khớp tuyệt đối (`data_consistency_check.md` từng scenario).
