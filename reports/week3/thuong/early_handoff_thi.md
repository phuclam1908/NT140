# Handoff sớm cho Thi — S04 Rbot và S13 (tuần 3) · Thương

**Ngày:** 2026-11-30 · **Mục đích:** để Thi bắt đầu timeline và phân tích hành vi S04/S13 trong lúc Thương hoàn thiện phần còn lại.
**Chi tiết đầy đủ:** `analysis/network-forensics/S04/packet_evidence.md` (EVD-026 → 031), `analysis/network-forensics/S13/packet_evidence.md` (EVD-032 → 040).

**Cập nhật review 2026-12-05:** [bằng chứng TShark đã che](../../../evidence/thuong/README.md) có link trực tiếp theo EVD; frame/stream kiểm với PCAP gốc. Đây là bản trích được render, ảnh GUI Wireshark vẫn chờ chụp hoặc reviewer chấp nhận bản trích. Dùng tên **S13 – Botnet-54 (malware family chưa xác nhận)**; không suy ra cùng family/người vận hành với S01. S04 không có HTTP là coverage gap, không tự tính thành FN ground truth.

> **Che dữ liệu.** Nick, ident và tên kênh IRC che sau 4 ký tự (`#zar...[len=9]`, `pepe...[len=6]`), local-part email che (`j***@aol.com`). Mật khẩu `.login` và credential SMTP AUTH không ghi. Khi chép vào báo cáo, giữ nguyên dạng đã che.
> **Mức nhận định:** OBSERVED / INFERRED / UNCONFIRMED. Finding mới đặt tên tạm **NF-08 → NF-18**, chờ Lâm cấp số FND.
> **Wireshark:** View → Time Display Format → UTC Date and Time of Day. Không dùng Export Objects.

## 1. PCAP và máy nhiễm

| | S04 (CTU-13 Scenario 4, Botnet-45, Rbot) | S13 (CTU-13 Scenario 13, Botnet-54) |
|---|---|---|
| PCAP | `datasets/scenario-04-rbot/pcap/botnet-capture-20110815-rbot-dos.pcap` | `datasets/scenario-13-virut/pcap/botnet-capture-20110815-fast-flux-2.pcap` |
| SHA-256 | `6cdc582e723ef70eff0717d890e3ff62d96e21418cf934b14ad0a9b182781ee8` | `b04dfbdcb5735e64f64ea28ba801912c55395efca1c69ab0ac5c2672ebfd372a` |
| Kích thước / packet | 222 379 082 B · 256 712 packet | 114 572 014 B · 440 625 packet |
| Thời gian (UTC) | `2011-08-15T10:13:59.936948Z` → `11:20:10.945482Z` (3 971 s) | `2011-08-15T15:17:05.350965Z` → `2011-08-16T07:35:10.798352Z` (58 685 s) |
| **Máy nhiễm** | **147.32.84.165** | **147.32.84.165** |
| Ghi chú | 99.4 % packet là UDP flood (EVD-028). Thiếu file `rbot-dos-icmp.pcap` (không có trên máy). | Cùng IP **và cùng MAC** `08:00:27:b5:b7:19` với S01 và S04: cùng một VM được dùng lại. **Không** suy ra "cùng botnet" chỉ từ điểm này |

Thi không có PCAP trên máy thì báo Thương. **Không** tải lại từ CTU, vì IP đã bị server chặn.

## 2. S04: 3 luồng nổi bật

| # | Luồng | Frame | Stream | Display filter | EVD | Mức · Conf. |
|---|---|---|---|---|---|---|
| 1 | **IRC C2 thật.** Bot NICK/USER → `001 Welcome` → JOIN kênh `#zar...[len=9]` trên freenode (86.65.39.15:6667), lúc 10:15:28.957871Z | 19, 34, 253, 261 | tcp 1 | `tcp.stream eq 1 && irc` | EVD-026 | OBSERVED · Cao |
| 2 | **Lệnh từ người điều khiển** `pepe...[len=6]` vào kênh, theo thứ tự: `.login` (290) → `.netinfo` (294) → `.synflood` ×2 (354, 361) → `.tcpflood ack` (371) → **`.udpflood`** (448). Bot trả lời ngay sau mỗi lệnh | 280, 290, 294, 354, 361, 371, 448 | tcp 1 | `tcp.stream eq 1 && tcp.srcport==6667 && tcp.payload matches "PRIVMSG #[^ ]+ :[.]"` | EVD-027 | OBSERVED · Cao |
| 3 | **UDP flood bắt đầu 1.666 ms sau lệnh** `.udpflood` (448 → 449), nhắm 147.32.96.69:161, gồm 255 277 packet IP phân mảnh, 0 phản hồi. Flood làm chính kênh IRC bị Ping timeout (107926, 10:40:17Z), sau đó bot kết nối lại server khác lúc 10:51:32Z (tcp 82) | 448 → 449 → 464; 107926; 256187 | tcp 1; udp 8; tcp 82 | `ip.dst==147.32.96.69 && ip.proto==17 && !icmp` | EVD-028, EVD-030 | OBSERVED · Cao (flood); INFERRED · Trung bình (flood là nguyên nhân mất kênh) |

**Không nên ghi là đã xảy ra:**
- `.synflood` và `.tcpflood ack` được ra lệnh nhưng **0 packet TCP** tới 147.32.96.69, và bot báo `Send error <10004>` (EVD-029). Nên ghi "lệnh thất bại", không ghi "SYN flood".
- 85.190.0.3 dò 28 port proxy (138 stream REJ) đúng hai lúc bot vào IRC (EVD-031). Đây là INFERRED, chưa đủ để gọi là của botmaster.

## 3. S13: 3 luồng nổi bật

| # | Luồng | Frame | Stream | Display filter | EVD | Mức · Conf. |
|---|---|---|---|---|---|---|
| 1 | **Endpoint CB2 lấy qua HTTP trên port 6667** (Wireshark gán nhầm là IRC): `POST /?<hex>` tới 217.34.4.225:6667, response body `CB2=212.117.171.138:65500`. Bot mở SYN tới 212.117.171.138:65500 ở frame 1904. Cùng endpoint với S01 (EVD-006/024) | 1670 → 1673 → 1904 | tcp 88 → 91 | `tcp.stream in {88, 91}` (Decode As TCP 6667 → HTTP) | EVD-034 | OBSERVED · Cao (nội dung); INFERRED · Trung bình (vai trò C2) |
| 2 | **SOCKS5 CONNECT → SMTP spam.** 212.117.171.138:65500 gửi CONNECT `smtp.aol.com:587` (2600), bot mở 587 sau 0.554 s (2607). AUTH LOGIN → `235`, MAIL/RCPT/DATA. Tổng 693 RCPT tới 124 domain, 43 phản hồi `554`. 140/140 phiên 587 đều có CONNECT tương ứng | 2600 → 2607; 2635, 2655, 2660, 2668, 2702; 22772 | tcp 145 → 155; 1543 | `tcp.stream in {145, 155}` | EVD-032, EVD-033 | OBSERVED · Cao |
| 3 | **Tải PE giả đuôi qua port phi chuẩn:** `GET /bd.jpg` tới `88.perfectexe.com:88` (60.190.223.75), response `Content-Type: image/jpeg` nhưng body bắt đầu `MZ`. Tổng 18 response PE / 12 SHA-256; 5 SHA-256 trùng với S01 | 5972 → 7468; 205936 → 206163 | tcp 271; 16536 | `tcp.stream eq 271` (Decode As TCP 88 → HTTP) | EVD-036 | OBSERVED · Cao |

**Thêm cho timeline (tuỳ Thi):**
- 50 POST `/ajax.php` tới 91.220.0.52, domain trông ngẫu nhiên, detector **không** cảnh báo (EVD-035, INFERRED · Trung bình).
- 64 118 lần thử (64 070 stream REJ, 48 S0) tới 184.173.217.40:443 suốt 16 giờ (EVD-037).
- UA Linux giả từ máy Windows XP, 1 726 request quảng cáo, ứng viên click-fraud (EVD-038, INFERRED).
- **Không thấy fast-flux** dù tên file là `fast-flux-2` (EVD-040, UNCONFIRMED). Không ghi "fast-flux" vào timeline.

## 4. Lưu ý khi so với S01

- **Đã quan sát:**
  - Cùng endpoint CB2 `212.117.171.138:65500`.
  - Cùng server PE 60.190.223.75.
  - 5 SHA-256 PE trùng nhau.
  - Cùng VM (IP + MAC).
- **UNCONFIRMED:** quan hệ họ malware, cùng người vận hành hoặc cùng một C2/botnet. Chỉ xác nhận các giao thức/hạ tầng/payload trùng nhau quan sát được.
  - CTU dùng lại cùng VM, nên chung đích có thể do môi trường lab.
  - Số liệu so sánh nằm ở `analysis/network-forensics/cross_scenario_forensics.md` (tuần 3).
- **Đơn vị đếm:** packet ≠ TCP stream ≠ Zeek conn ≠ HTTP transaction. Bảng trên ghi rõ đơn vị ở từng số.

Thi cần thêm frame hay filter nào thì nhắn Thương. Bản handoff đầy đủ cho Thi và Lâm nằm ở `reports/week3/thuong/handoff.md`.
