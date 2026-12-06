# Handoff tuần 3 — Thương (Network Forensics) · S04 Rbot, S13 + cross-scenario

**Ngày:** 2026-11-30 · **Nhánh:** `thuong/week3` → `dev`

PR: [thuong/week3 #11](https://github.com/phuclam1908/NT140/pull/11)

**Tên dùng trong báo cáo:** S13 – Botnet-54 (malware family chưa xác nhận). `scenario-13-virut` chỉ là tên thư mục cũ; Lâm quyết định tên chính thức sau khi đối chiếu manifest.

**Tài liệu chính:**
- [`S04/packet_evidence.md`](../../../analysis/network-forensics/S04/packet_evidence.md): EVD-026 → 031
- [`S13/packet_evidence.md`](../../../analysis/network-forensics/S13/packet_evidence.md): EVD-032 → 040
- [`cross_scenario_forensics.md`](../../../analysis/network-forensics/cross_scenario_forensics.md)
- [`detector_validation.md`](../../../analysis/network-forensics/detector_validation/detector_validation.md)
- [`zeek_crosscheck.md`](../../../analysis/network-forensics/zeek_crosscheck.md)
- [`network_report.md`](network_report.md)
- Bản gửi sớm cho Thi: [`early_handoff_thi.md`](early_handoff_thi.md)

**Quy ước.**
- Mức nhận định: OBSERVED / INFERRED / UNCONFIRMED. Conf.: Cao / Trung bình / Thấp.
- Finding tạm: NF-08 → NF-18, chờ Lâm cấp số.
- Nick, ident và tên kênh IRC che sau 4 ký tự. Local-part email che. Credential SMTP và `.login` không ghi.
- Thương không sửa file của thành viên khác, không gán TP/FP, không tự cấp IOC-NNN/FND-NNN.

**PCAP:**

| Scenario | File | SHA-256 |
|---|---|---|
| S04 | `datasets/scenario-04-rbot/pcap/botnet-capture-20110815-rbot-dos.pcap` | `6cdc582e…1ee8` |
| S13 | `datasets/scenario-13-virut/pcap/botnet-capture-20110815-fast-flux-2.pcap` | `b04dfbdc…372a` |

Máy nhiễm cả hai: **147.32.84.165**.

## 1. Thi (Malware Communication / timeline)

Thi đã nhận bản sớm (`early_handoff_thi.md`) với 3 luồng mỗi scenario. Bảng dưới là đầy đủ.

| # | Scenario | Việc / sự kiện cho timeline | Frame | Stream | Display filter | EVD | Mức · Conf. |
|---|---|---|---|---|---|---|---|
| 1 | S04 | Bot đăng ký IRC: NICK/USER → `001` → JOIN `#zar...[len=9]` (10:15:28.957871Z) | 19, 34, 253, 261 | tcp 1 | `tcp.stream eq 1 && irc` | EVD-026 | OBSERVED · Cao |
| 2 | S04 | Người điều khiển `pepe...[len=6]` ra lệnh `.login` → `.netinfo` → `.synflood` ×2 → `.tcpflood ack` → `.udpflood` | 290, 294, 354, 361, 371, 448 | tcp 1 | `tcp.stream eq 1 && tcp.srcport==6667 && tcp.payload matches "PRIVMSG #[^ ]+ :[.]"` | EVD-027 | OBSERVED · Cao |
| 3 | S04 | UDP flood tới 147.32.96.69:161 bắt đầu 1.666 ms sau lệnh (10:32:37.251918Z), 255 277 packet IP, 0 phản hồi | 448 → 449; cuối 256169 | udp 8 | `ip.dst==147.32.96.69 && ip.proto==17 && !icmp` | EVD-028 | OBSERVED · Cao |
| 4 | S04 | `.synflood` / `.tcpflood ack` **không phát packet** (bot báo `Send error <10004>`). Ghi "lệnh thất bại" | 354–375; 256494, 256503 | tcp 1, 82 | `ip.dst==147.32.96.69 && tcp` → 0 packet | EVD-029 | OBSERVED · Cao |
| 5 | S04 | Kênh IRC Ping timeout lúc đang flood (10:40:17Z), bot kết nối lại 82.96.64.4 lúc 10:51:32Z | 107926, 107927, 256187 | tcp 1 → 82 | `tcp.stream eq 1 && irc.response contains "Ping timeout"` | EVD-030 | OBSERVED (sự kiện) · INFERRED (nguyên nhân) · Trung bình |
| 6 | S13 | HTTP trên 6667 trả `CB2=212.117.171.138:65500`, bot mở 65500 ngay sau | 1670 → 1673 → 1904 | tcp 88 → 91 | `tcp.stream in {88, 91}` (Decode As 6667 → HTTP) | EVD-034 | OBSERVED · Cao |
| 7 | S13 | SOCKS5 CONNECT `smtp.aol.com:587` → bot mở 587 sau 0.554 s; AUTH → 235 → MAIL/RCPT/DATA; 693 RCPT / 124 domain / 43 lần `554` | 2600 → 2607; 2635–2702; 22772 | tcp 145 → 155; 1543 | `tcp.stream in {145, 155}` | EVD-032, EVD-033 | OBSERVED · Cao |
| 8 | S13 | Tải PE giả đuôi `.jpg` qua `88.perfectexe.com:88`; 18 response PE / 12 SHA-256 (5 trùng S01) | 5972 → 7468; 205936 → 206163 | tcp 271; 16536 | `tcp.stream eq 271` (Decode As 88 → HTTP) | EVD-036 | OBSERVED · Cao |
| 9 | S13 | 50 POST `/ajax.php` (UA rỗng, body mã hóa) tới 91.220.0.52; 3 response ≈ 209–249 KB | 709; 946 → 1331 | tcp 33, 46, 2743, 4434 | `ip.addr==91.220.0.52 && http` | EVD-035 | INFERRED · Trung bình |
| 10 | S13 | HTTP webmail đi **ngược** trong SOCKS5 (C2 → bot); proxy request vào tcp/3389 | 5551; 205371 | tcp 246; 16510 | `tcp.srcport==65500 && http.request` | EVD-039 | OBSERVED · Cao |
| 11 | S13 | 64 118 lần thử (64 070 stream REJ, 48 S0) tới 184.173.217.40:443 suốt 16 h | 6515 … 440623 | tcp 293 … 75870 | `ip.addr==184.173.217.40` | EVD-037 | OBSERVED (đếm) · INFERRED (C2 chết) · Trung bình |
| 12 | S13 | UA Linux giả trên máy Windows XP, 1 726 request quảng cáo, ứng viên click-fraud | 140911 | tcp 10819 | `http.user_agent contains "Linux" && ip.src==147.32.84.165` | EVD-038 | INFERRED · Trung bình |
| 13 | S13 | **Không thấy fast-flux** trên DNS dù tên file là `fast-flux-2` | 8 → 10 | udp 1 | `dns.qry.name in {"kto.gind.at", "jot.tasb.ru", "rcf.tanz.pl"}` | EVD-040 | UNCONFIRMED |

**Khi viết so sánh S01/S13:**
- Dùng bảng §2.2 của `cross_scenario_forensics.md`.
- Chỉ kết luận **chia sẻ giao thức/hạ tầng/payload quan sát được**: CB2, 5 body PE trùng SHA-256, chuỗi SOCKS5 → SMTP. Quan hệ họ malware **UNCONFIRMED**, không có binary để xác nhận.
- "Cùng người vận hành / cùng C2" ở mức **UNCONFIRMED**. Cả 3 scenario chạy trên cùng VM.

## 2. Lâm (Validation / Threat Intel)

| # | Việc | Frame | Stream | Display filter | Evidence | Mức xác minh |
|---|---|---|---|---|---|---|
| 1 | **Cấp số FND** cho NF-08 (IRC C2 Rbot), NF-09 (UDP DoS theo lệnh), NF-12 (SOCKS5 proxy → spam), NF-13 (CB2 6667), NF-15 (PE giả đuôi). Đây là các NF ở mức OBSERVED | xem §1 | — | — | EVD-026/027, 028/029, 032/033/039, 034, 036 | OBSERVED · Cao |
| 2 | **Xem xét, chưa cấp số:** NF-10 (flood làm mất C2), NF-11 (dò proxy vào, bối cảnh), NF-14 (`/ajax.php`), NF-16 (443 REJ), NF-17 (click-fraud), NF-18 (fast-flux không xác nhận) | xem §1 | — | — | EVD-030, 031, 035, 037, 038, 040 | INFERRED / UNCONFIRMED |
| 3 | **IOC đề xuất S04:** 86.65.39.15:6667 và 82.96.64.4:6667 (freenode, **server IRC công cộng**, nên chỉ có giá trị khi đi kèm tên kênh và lệnh, không chặn theo IP); nạn nhân DoS 147.32.96.69:161 (nội bộ CTU, **không** phải IOC) | 19; 256187; 449 | tcp 1, 82; udp 8 | `tcp.port==6667 && irc` | EVD-026, 028, 030 | OBSERVED · Cao |
| 4 | **IOC đề xuất S13:** 212.117.171.138:65500 (trùng IOC S01), 217.34.4.225:6667 (CB2), 60.190.223.75:88, 91.220.0.52:80 + `897234kjdsf4523234.com`, 184.173.217.40:443, 12 SHA-256 PE trong `S13/http_pe_responses.csv` | 1904; 1670; 5972; 709; 6515 | 91; 88; 271; 33; 293 | cột `wireshark_filter` trong `S13/network_connections.csv.gz` | EVD-032…037 | OBSERVED · Cao (PE, CB2, SOCKS5) / Trung bình (ajax, 443) |
| 5 | **Bộ scenario chính thức 1 – 4 – 13.** `README.md:42` (`scenario-05-virut/`) và `reports/week1/lam/dataset_manifest.csv:3` (Scenario-05, Botnet-46) vẫn ghi bộ cũ. Botnet-44 (Scenario 3) không dùng | — | — | — | `configs/scenarios.json`, `datasets/dataset_manifest.csv` | OBSERVED |
| 6 | **Thư mục `scenario-13-virut`:** README CTU của S13 ghi "Probable Name: ?", không ghi "Virut". Tên thư mục giữ theo kế hoạch nhóm, nhưng báo cáo nên ghi "S13 (Botnet-54)" | — | — | — | `S13/ground_truth_from_readme.md` | OBSERVED |
| 7 | **Thiếu `rbot-dos-icmp.pcap`** (phần ICMP của S04). Thương không tự tải được. Nếu Lâm có file, gửi qua kênh nội bộ để bổ sung | — | — | — | — | — |
| 8 | **Ground truth:** nhãn flow CTU (`*.binetflow`) chưa dùng. Ghép với Argus và gán TP/FP là việc của Lâm | — | — | — | `detector_validation.md` §6 | — |

## 3. Quý (Traffic Analytics), để Quý biết

| # | Việc | Evidence | Mức |
|---|---|---|---|
| 1 | Detector HTTP **không chạy được trên S04** (không có `http.log`); đường dẫn `scenario-01-neris` gắn cứng ở 4 file; `transaction_id` gắn cứng `S01-HTTP-` | `detector_validation.md` §3, §5 | OBSERVED |
| 2 | Đề xuất rule: IRC C2 theo payload (NICK/JOIN + PRIVMSG lệnh `.`); DoS theo tỉ lệ packet ra/vào + phân mảnh + không phản hồi; SOCKS5 `05 01 00` trên port lạ; `/?<hex>` không có `=` | `cross_scenario_forensics.md` §4; `detector_validation.md` §5 | OBSERVED (đặc trưng) |
| 3 | Ứng viên bỏ sót (chưa phải FN ground truth): 50 POST `/ajax.php` (S13) không có cảnh báo; 77 request CB2 (S01 33 + S13 44) lọt qua rule long-hex | EVD-035, EVD-034 | OBSERVED |
| 4 | Heuristic flood tốc độ đơn thuần báo nhầm resolver DNS ở S01 và S13; chỉ S04 là DoS thật | `<SID>/flood_candidates.csv` | OBSERVED |

## 4. Ảnh Wireshark Thương phải chụp (W3)

**Cập nhật review 2026-12-05:** đã thêm [ảnh và bản chữ TShark EVD-026–040](../../../evidence/thuong/README.md), link từng EVD từ `packet_evidence.md`, kiểm SHA-256/frame/stream và một số observation trực tiếp từ PCAP. Đây là bản trích được render, **chưa phải ảnh GUI Wireshark**. Danh sách dưới là kế hoạch GUI còn chờ; chỉ đóng mục review ảnh khi đã chụp GUI hoặc reviewer chấp nhận bản trích TShark.

**Cài đặt chung:**
- Mở đúng PCAP của từng scenario (bảng PCAP ở đầu file).
- Đặt giờ UTC (Ctrl+Alt+7).
- Decode As: S13 TCP 6667/88 → HTTP.
- Lưu vào `evidence/thuong/`.
- **Che** tên kênh/nick IRC (chỉ để lộ 4 ký tự đầu), dòng base64 sau `AUTH LOGIN`, local-part email.

| File | Filter / thao tác | Frame chọn |
|---|---|---|
| `EVD-026_irc_register_join.png` | S04 · Follow TCP Stream, stream 1 (NICK → 001 → JOIN) | 19 |
| `EVD-027_irc_operator_commands.png` | S04 · `tcp.stream eq 1 && tcp.srcport==6667 && tcp.payload matches "PRIVMSG #[^ ]+ :[.]"` | 448 |
| `EVD-028_udpflood_command_to_first_packet.png` | S04 · `frame.number >= 446 && frame.number <= 466` | 449 |
| `EVD-029_synflood_no_packets.png` | S04 · `ip.dst==147.32.96.69 && tcp` (thanh trạng thái `Displayed: 0`) | — |
| `EVD-030_ping_timeout_reconnect.png` | S04 · `irc` | 107926, 256187 |
| `EVD-031_proxy_probe_85.190.0.3.png` | S04 · Statistics → Conversations → TCP, `ip.addr==85.190.0.3` | — |
| `EVD-032_socks5_connect_smtp_aol.png` | S13 · Packet Bytes | 2600 |
| `EVD-033_smtp_auth_rcpt_stream155.png` | S13 · Follow TCP Stream 155 (che base64 AUTH) | — |
| `EVD-034_cb2_6667_response.png` | S13 · Decode As 6667 → HTTP, panel body | 1673 |
| `EVD-035_ajax_post_and_large_reply.png` | S13 · `ip.addr==91.220.0.52 && http` | 946, 1331 |
| `EVD-036_bd_jpg_raw_mz.png` | S13 · Packet Bytes, offset 0x115 | 7468 |
| `EVD-037_184.173.217.40_rej_loop.png` | S13 · Conversations → TCP, `ip.addr==184.173.217.40` | — |
| `EVD-038_spoofed_linux_ua.png` | S13 · panel HTTP header | 140911 |
| `EVD-039_webmail_inside_socks.png` | S13 · `tcp.srcport==65500 && http.request` | 5551 |
| `EVD-040_dns_kto_gind_at.png` | S13 · panel Answers (TTL) | 10 |

## 5. Giới hạn

- Kết quả validator sau review: S01 **68 packet-supported / 69 cannot-verify**, S13 **126 / 26**, không có FP heuristic. Không phải TP/FP ground truth. Hai tín hiệu bổ sung phải nằm ngoài điều kiện rule; xem [detector validation](../../../analysis/network-forensics/detector_validation/detector_validation.md).
- S04 là **detection coverage gap** của detector HTTP-only, không tự tính IRC/UDP thành FN/confusion matrix.
- **Trạng thái commit/push (cập nhật 2026-12-05):** các sửa review **đã commit và đã push** lên `origin/thuong/week2` (PR #10) và `origin/thuong/week3` (PR #11); hai nhánh đồng bộ với origin. Link ảnh theo đường dẫn tương đối nay đã truy cập được trên GitHub.
- Theo hướng dẫn của Lâm: merge #10 rồi #11 bằng *Create a merge commit*, **không** chuyển commit qua lại giữa hai nhánh. Sau khi #10 merge, `git merge origin/dev` vào `thuong/week3` để `dev` có đủ bản sửa DNS + evidence (mục R11-8, chưa làm vì #10 chưa merge).
- **Vòng review 2–3 của Lâm (2026-12-05) đã xử lý:** (1) ghép alert↔HTTP chặt hơn — cột `mapping_basis`, so URI **chính xác** (`/api` ≠ `/api2`), mơ hồ/thiếu-timestamp/ngoài-cửa-sổ ⇒ `cannot-verify`; (2) T1105 fallback giới hạn vùng response của chính request, không chắc ⇒ `cannot-verify`, không dùng MZ, không gán FP; (3) T1071.001 đối chiếu **nhóm detector** (`web_behavior_alerts`, khóa gồm đích) + `triggered_signals`, không tự tính per-request; (4) `mask_uri` che mọi giá trị query (ngắn/không `=`) trong cả hai CSV; (5) EVD-028 bổ sung frame 256476 (log kết thúc UDP flood, kênh IRC đã che). **Verdict tổng không đổi — 0/289 cảnh báo bị đảo** (S01 68/69, S13 126/26), xác nhận kết quả trước đúng. Ảnh GUI Wireshark cho các EVD quan trọng **vẫn chờ chụp** (danh sách ở §4 trên).
- **Vòng review của Thi (2026-12-05, 3 lỗi P1) — sửa bổ sung 2026-12-06:** (a) T1105 fallback chuyển sang **ghép FIFO** request↔status line trong cả stream, đúng khi pipelining; số request ≠ số status line hoặc thứ tự lệch ⇒ `cannot-verify`; thêm test pipelining, keep-alive, NO/MZ, thiếu dữ liệu; (b) T1071.001 dùng **đúng khóa nhóm của detector** (thêm `proto`, host chữ thường, port int); không tìm thấy nhóm ⇒ `cannot-verify` thay vì FP; (c) loại **mọi** điều kiện T1071.001 (long-hex, repeated-POST) khỏi tín hiệu bổ sung, kể cả điều kiện không kích hoạt nhóm. Chạy lại validator S01/S13: **verdict không đổi** (S01 68/69, S13 126/26); 2 alert T1105 đi nhánh fallback (5972, 117017) vẫn ghép đúng response (stream 1 request).

- **S04 chỉ có capture chính** (66 phút), thiếu phần ICMP.
- **S13: 3 output lớn hơn 5 MB đã được nén `.gz`** (`network_connections`, `conversations_tcp`, `wireshark_zeek_crosscheck`). Các script tự đọc bản nén.
- **Số phân mảnh đầu của S04** (139 451) lớn hơn số packet trong lệnh (100 000). Chưa giải thích được (UNCONFIRMED).
- **TShark trên máy đã lên 4.6.10** (2026-11-30). Chạy lại cho output giống 4.6.9, trừ dòng phiên bản trong `metadata.txt`.
