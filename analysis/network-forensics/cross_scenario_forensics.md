# Cross-scenario forensics S01 – S04 – S13 (Network Forensics, tuần 3) · Thương

**Quy tắc.** Protocol xác định theo payload, không theo port. Không gọi C2 / DDoS / spam / fast-flux khi chưa có ≥ 2 đặc trưng độc lập. **Không** suy ra hai scenario chung C2 chỉ vì chung đích.

**Nguồn:** `<SID>/extract_summary.json`, `extended_summary.json`, `communication_graph_edges.csv`, `network_overview.md`, `packet_evidence.md`. Mỗi con số đều ghi đơn vị.

**Đồ thị giao tiếp:** `<SID>/communication_graph.{png,svg,mmd}`. Nét liền = CONFIRMED, nét đứt = INFERRED. Đơn vị cạnh: TCP/UDP stream (TShark).

## 1. Tổng quan

| | S01 (Neris) | S04 (Rbot) | S13 (Botnet-54, README: "fast-flux", tên malware "?") |
|---|---|---|---|
| PCAP | `…20110810-neris.pcap` | `…20110815-rbot-dos.pcap` | `…20110815-fast-flux-2.pcap` |
| Thời lượng | 4 h 48 m (09:01–13:49Z) | 1 h 06 m (10:13–11:20Z) | 16 h 18 m (15:17Z → 07:35Z hôm sau) |
| Packet | 323 154 | 256 712 (99.4% là flood) | 440 625 |
| TCP / UDP stream | 12 859 / 2 758 | 159 / 13 | 75 871 / 2 782 |
| TCP stream có payload | 1 701 | 6 | 3 473 |
| Nhãn port Wireshark ≠ payload (stream) | 331 | 0 | 752 |
| HTTP request (TShark) | 1 393 | 0 | 2 659 |
| Kênh C2 / điều khiển | HTTP trên 6667 (CB2) + SOCKS5 65500 + `/sn.php` | **IRC thật** (freenode, `#zar...[len=9]`) | HTTP 6667 (CB2) + SOCKS5 65500 + `/ajax.php` + 184.173.217.40:443 (REJ) |
| Hành vi chính (≥ 2 đặc trưng) | spam SMTP qua proxy, tải PE, click-fraud ứng viên | **UDP DoS** theo lệnh | spam SMTP qua SOCKS5 (AUTH 587), tải PE giả đuôi, click-fraud ứng viên |
| Máy nhiễm | 147.32.84.165, MAC `08:00:27:b5:b7:19` | **cùng IP, cùng MAC** | **cùng IP, cùng MAC** |

MAC kiểm bằng `tshark -c 2000 -Y "ip.src==147.32.84.165" -T fields -e eth.src` trên cả 3 PCAP: cùng một VM VirtualBox được dùng lại. Vì vậy IP/MAC của máy nhiễm **không** phân biệt được scenario.

## 2. Điểm chung S01 ↔ S13 và mức kết luận

### 2.1 Số liệu trùng (OBSERVED)

| Chỉ số | Giá trị | Cách đếm | EVD |
|---|---:|---|---|
| IP xuất hiện ở cả hai (khác 147.32.84.165) | 674 (669 IP ngoài 147.32.0.0/16) / S01 4 202, S13 1 717 | `network_connections.csv` (S13: `.csv.gz`), cả hai chiều | — |
| HTTP Host chung | 61 | `http_requests.csv`, chữ thường, bỏ port | — |
| SHA-256 body PE (`4D 5A`) chung | 5 / S01 12, S13 12 | `http_pe_responses.csv` | EVD-010, EVD-036 |
| Nội dung CB2 trả về qua HTTP trên tcp/6667 | `CB2=212.117.171.138:65500` (giống hệt) | body response tcp/6667 | EVD-006/024 (S01), EVD-034 (S13) |
| SOCKS5 ngược trên 65500 | S01 321 stream / S13 674 stream, cùng 212.117.171.138 | `communication_graph_edges.csv` | EVD-007/044 (S01), EVD-032 (S13) |
| 60.190.223.75 (server PE port 88/2012 + `/sn.php` port 888) | 13 / 42 stream, mọi port | `network_connections.csv` | EVD-025/045 (S01), EVD-036 (S13) |
| `/sn.php` tới `w.nucleardiscover.com:888` | 10 / 32 stream | `network_connections.csv` (stream tới :888) | EVD-008/042 |

**IP chung tự nó không phải bằng chứng.**
- Phần lớn 669 IP ngoài là MX/DNS/ad server mà bất kỳ máy spam/duyệt web nào cũng chạm tới.
- 61 Host chung cũng gồm nhiều host quảng cáo (`ad.yieldmanager.com`, `pixel.quantserve.com`…).
- Cả 3 scenario chạy trên **cùng một VM** (cùng IP, cùng MAC), trong cùng lab CTU, cách nhau 5 ngày.

**Khác nhau.**
- Chỉ S01 có `212.117.174.7:4506` (902 stream S0).
- Chỉ S13 có `184.173.217.40:443` (64 118 lần thử (64 070 stream REJ, 48 S0)) và `/ajax.php` tới `897234kjdsf4523234.com`.
- Chỉ S13 có RDP vào từ 209.173.182.133.

### 2.2 Kết luận và mức nhận định

| Nhận định | Đặc trưng độc lập ủng hộ | Đặc trưng chống / giới hạn | Mức · Conf. |
|---|---|---|---|
| S01/S13 **chia sẻ giao thức, hạ tầng và payload quan sát được**; quan hệ họ malware **chưa xác nhận** | (1) `POST /?<hex>` trên tcp/6667, trả `CB2=<ip:port>`; (2) **5 body PE** trùng SHA-256; (3) SOCKS5 ngược → SMTP AUTH 587 | README S13 ghi "Probable Name: ?"; cùng VM lab; không có binary để xác nhận family | OBSERVED (điểm trùng) · UNCONFIRMED (family) |
| S01 và S13 **cùng người vận hành / cùng C2** | cùng endpoint CB2 và proxy 212.117.171.138:65500; cùng server PE 60.190.223.75 | Cùng đích có thể do mẫu malware nhúng sẵn đích, không nhất thiết cùng người. Lab dùng lại VM. Không có dữ liệu ngoài PCAP | UNCONFIRMED |
| S04 **khác giao thức/hạ tầng/hành vi quan sát được** so với S01/S13; **không kết luận về họ malware** | (1) **IRC thật** (NICK/JOIN/PRIVMSG có lệnh `.`) thay vì HTTP-on-6667; (2) **0 IP ngoài chung** với S01/S13; (3) hành vi chính là **UDP DoS** theo lệnh, không spam, không tải PE | Chỉ có 1 PCAP 66 phút; thiếu `rbot-dos-icmp.pcap`; không có binary để đối chiếu family | OBSERVED (đặc trưng) · INFERRED (khác biệt quan sát được, không phải family) · Cao |
| S13 là **fast-flux** như tên file | — | DNS không thấy nhiều A đổi liên tục kèm TTL thấp (EVD-040) | UNCONFIRMED (không thấy) |

S04 chỉ chung với S01/S13 các IP nội bộ: resolver 147.32.80.9, 147.32.84.171, 147.32.84.79, broadcast, 147.32.96.45.

## 3. Đặc trưng mạng phân biệt

| Đặc trưng | S01 | S04 | S13 |
|---|---|---|---|
| Lệnh IRC thật trong payload | 0 | 90 packet (NICK/USER/JOIN/PRIVMSG) | 0 |
| HTTP trên port "IRC" 6667 | 31 stream | 0 | 44 stream |
| SOCKS5 (byte `05 01 00`) | 296 stream payload | 0 | 650 stream payload |
| SMTP AUTH thành công (dòng phản hồi 235) | 53 (64 stream 587) | 0 | 139 (140 stream 587) |
| tcp/25 trực tiếp tới MX | 8 489 stream / 1 469 IP | 0 | 6 619 stream / 1 034 IP (toàn S0) |
| PE trong HTTP (MZ) | 12 SHA-256 | 0 | 12 SHA-256 (18 response) |
| Flood candidate (≥ 100 pps, ≥ 500 packet) | 2 nhóm, cả hai là DNS với resolver 147.32.80.9 (**FP heuristic**) | 1 (147.32.96.69, **DoS thật**) | 1 (resolver DNS, **FP heuristic**) |
| IP phân mảnh | không đáng kể | 255 277 packet tới 1 đích | không đáng kể |
| Scan candidate (ngang = 1 port, ≥ 20 đích) | 5: udp/53 2 190 IP, tcp/25 1 469, 6667 478, 80 82, 3128 29 | 1 dọc (85.190.0.3 → máy nhiễm, chiều vào) | 5: tcp/25 1 034, 6667 484, 80 115, 443 51, 3128 30 |
| Fast-flux trên DNS | — | — | không thấy (UNCONFIRMED) |

## 4. Ý nghĩa cho detector

1. **Không dựa vào port để gán giao thức.**
   - 6667 là HTTP ở S01/S13 nhưng là IRC thật ở S04. 88 là HTTP chứ không phải Kerberos. 65500 là SOCKS5 nhưng Zeek gắn `dce_rpc`.
   - Detector IRC theo port sẽ báo nhầm 75 stream HTTP (S01 + S13) và vẫn đúng với S04 chỉ do trùng hợp.
   - Cần nhận diện theo payload: lệnh IRC đầu dòng, `HTTP/1.`, `05 01 00`.
2. **Phạm vi HTTP-only bỏ sót toàn bộ S04.**
   - Detector của Quý dừng với lỗi khi không có `http.log`.
   - Cần ít nhất:
     - một rule IRC C2 (NICK/JOIN rồi PRIVMSG có lệnh `.`)
     - một rule DoS: tỉ lệ packet ra/vào theo đích, phân mảnh, không có phản hồi, ngưỡng ≥ 100 pps duy trì ≥ 60 s
3. **Rule flood phải xét chiều và phản hồi.**
   - Heuristic tốc độ đơn thuần đánh dấu resolver DNS ở cả S01 (2 nhóm) và S13 (15 178 packet), dù có phản hồi đầy đủ. Chỉ S04 là DoS thật.
   - Phân biệt bằng: tỉ lệ response/request, đích nội bộ có phải resolver không, và có phân mảnh không.
4. **Rule spam:** SOCKS5 CONNECT tới port 25/587 + SMTP AUTH + nhiều RCPT là chuỗi đặc trưng ổn định ở S01 và S13. Đặc biệt ở S13, 100% phiên 587 có CONNECT tương ứng.
5. **Rule beacon C2 HTTP:**
   - CV khoảng cách không ổn định giữa các họ (S13 `/ajax.php` CV 2.6).
   - Dùng kết hợp: UA rỗng, POST lặp cùng URI, body base64, domain trông ngẫu nhiên, response kích thước cố định.
6. **Phụ thuộc Zeek.**
   - HTTP trong tunnel (S01 10, S13 61 request) và request vào máy nhiễm không bao giờ có trong matrix.
   - Đánh giá recall cần nêu rõ giới hạn này.
7. **Khử trùng trước khi đếm.**
   - Cả 3 PCAP có bản sao capture < 1 ms: S01 97 742, S04 181, S13 138 676.
   - Zeek giữ các bản sao trong `dns.log`. Nếu không khử, ngưỡng "số query/phút" bị nhân đôi.
8. **Không dùng IP/MAC máy nhiễm làm đặc trưng phân biệt scenario.** Cả 3 dùng cùng VM.
