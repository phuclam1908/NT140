# Bằng chứng hành vi giao tiếp S01, S04 và S13

## Mục tiêu và phương pháp

Đối chiếu cách các máy nhiễm giao tiếp trong S04 và S13 với S01. Dùng frame, địa chỉ, cổng, TCP/UDP stream và nội dung payload từ catalog của Thương. Đối chiếu thêm ảnh Wireshark của Thi và các bảng trích xuất đã có trong repo. Giao thức được xác định theo payload. Mốc timeline là UTC của frame đầu tiên liệt kê trong mỗi hàng. Hàng đo tổng hợp không có frame neo dùng thời điểm mở cửa sổ.

- **OBSERVED** là điều đọc được từ packet, flow hoặc artifact đã dẫn.
- **INFERRED** là diễn giải dựa trên các quan sát.
- **UNCONFIRMED** là kết luận còn thiếu bằng chứng.

## S04

**OBSERVED.** TCP stream 1 có đăng ký IRC, JOIN và PRIVMSG mang lệnh. Frame 448 chứa lệnh UDP flood. Frame 449 là IP fragment đầu tiên tới đích, xuất hiện sau 1,666 ms. Frame 451 là datagram đầu tiên được ráp trên UDP stream 8. Thương ghi 255.277 IP packet và 115.274 UDP datagram ráp được trong toàn đợt. **INFERRED.** Chuỗi lệnh, phản hồi và lưu lượng phù hợp với IRC C2 và UDP flood theo lệnh. **UNCONFIRMED.** Tác động lên dịch vụ đích. [Catalog S04, EVD-026–030](../../../analysis/network-forensics/S04/packet_evidence.md)

**OBSERVED · Thi đo trực tiếp trên Wireshark.** Cửa sổ thời gian tương đối `[1200, 1201)` giây có 240 packet capture. Khi thêm điều kiện nguồn `147.32.84.165` và đích `147.32.96.69`, bộ đếm còn 239 IP packet, tương đương 99,58% trong cửa sổ mẫu. Tử số tính cả IP fragment. Mẫu một giây không đại diện cho toàn capture.

![S04 — 240 packet trong cửa sổ mẫu](../../../evidence/thi/week3/s04/s04_total_240_packets.png)

![S04 — 239 IP packet khớp nguồn và đích](../../../evidence/thi/week3/s04/s04_total_239_packets.png)

![S04 — I/O Graph đếm packet theo giây](../../../evidence/thi/week3/s04/s04_flood_iograph_overview.png)

## S13

Các mốc dưới đây tham chiếu catalog của Thương và đã được đối chiếu với các ảnh local tương ứng. Thống kê toàn capture và các nhận định ngoài ảnh giữ trạng thái `SOURCE_REPORTED`. Tái chạy PCAP S04/S13 tại đợt kiểm tra này là `NOT_RUN` vì không tìm thấy capture gốc trong các vị trí đã kiểm tra. [Catalog S13, EVD-032–040](../../../analysis/network-forensics/S13/packet_evidence.md)

- **OBSERVED.** Frame 1673, TCP stream 88, chứa HTTP 200 và `CB2=212.117.171.138:65500` trên TCP/6667. Wireshark hiện nhãn IRC. Frame 1904, TCP stream 91, ghi SYN từ `147.32.84.165` tới endpoint CB2 sau khoảng 7,966 giây. **INFERRED.** HTTP response có thể chỉ định endpoint liên lạc tiếp theo. **UNCONFIRMED từ riêng frame 1904.** Kết quả bắt tay TCP.
- **OBSERVED.** Frame 2600, TCP stream 145, chứa SOCKS5 CONNECT tới `smtp.aol.com:587`. Frame 2607, TCP stream 155, ghi SYN tới `205.188.186.137:587` sau 0,553968 giây. EVD-033 ghi nhận SMTP AUTH, mã 235 xác thực thành công và các lệnh MAIL, RCPT, DATA. **INFERRED.** Chuỗi hỗ trợ nhận định máy nhiễm được dùng làm proxy cho hoạt động gửi thư hàng loạt. **UNCONFIRMED.** Kết quả phát thư. TCP streams 91, 145 và 155 là các phiên riêng.
- **OBSERVED.** Frame 709, TCP stream 33, là POST `/ajax.php` từ `147.32.84.165` tới `91.220.0.52:80`. Artifact nguồn ghi 50 POST tới endpoint này. **INFERRED.** Giao tiếp tự động đáng nghi. **UNCONFIRMED.** Chức năng C2 của URI.
- **OBSERVED.** TCP stream 16536 có GET `/hn.gif` ở frame 205936 và response ở frame 206163. MIME là `image/gif`, đầu body là `4D 5A`. **INFERRED.** Body có dấu hiệu PE. **UNCONFIRMED.** Tệp thực thi hợp lệ, việc chạy tệp, họ malware của S13 và fast-flux.

![S13 — Frame 1673, HTTP response và CB2](../../../evidence/thi/week3/s13/s13_cb2_http_response.png)

![S13 — Frame 1904, TCP SYN](../../../evidence/thi/week3/s13/s13_cb2_followup_connection.png)

![S13 — Frames 2600 và 2607, SOCKS5 CONNECT và SYN](../../../evidence/thi/week3/s13/s13_socks5_smtp_connection.png)

![S13 — Frame 709, POST với phần form đã cắt khỏi ảnh](../../../evidence/thi/week3/s13/s13_ajax_post.png)

![S13 — TCP stream 16536, MIME image/gif và chữ ký MZ](../../../evidence/thi/week3/s13/s13_pe_disguised.png)

## So sánh S01, S04 và S13

| Đặc trưng | S01 | S04 | S13 |
|---|---|---|---|
| Giao thức và hành vi | HTTP/TCP 6667 trả CB2. EVD-006 ghi frame 2297 và bắt tay TCP ở 2303/2305/2306. | IRC hiện trong payload. UDP flood theo sau lệnh ở frame 448. | HTTP/TCP 6667 trả cùng giá trị CB2. Frame 1904 ghi SYN tiếp theo. |
| SMTP trên TCP/587 | 64 TCP stream, 53 phản hồi 235 | Nguồn không ghi nhận | 140 TCP stream, 139 phản hồi 235 |
| HTTP body có dấu hiệu PE | 12 SHA-256 riêng | Nguồn không ghi nhận | 18 response, 12 SHA-256 riêng. Có 5 hash trùng S01. |

Điểm chung giữa S01 và S13 nằm ở payload CB2, hành vi proxy/SMTP và các hash body. Quan hệ về họ malware hoặc người vận hành vẫn là **UNCONFIRMED**. S04 khác hai scenario về giao thức và hành vi nổi bật trong capture được xét. [Catalog S01](../../../analysis/network-forensics/S01/packet_evidence.md) · [Số liệu so sánh của Thương](../../../analysis/network-forensics/cross_scenario_forensics.md)

## Nguồn bổ trợ

- [Handoff của Thương](../thuong/handoff.md)
- [Phân tích S04 của Thi](malware_communication_analysis.md)
- [Phân tích S13 của Thi](s13_communication_analysis.md)
- [Timeline của Thi](attack_timeline.csv)
