# Malware Communication Analysis — S13
**Scenario:** S13 — Botnet-54
**Role:** Malware Communication Analyst
**Evidence basis:** EVD-032–040, Network Forensics handoff của Thương
**Verification status:** SOURCE_REPORTED — chưa tự kiểm chứng độc lập trên PCAP S13.

## 1. Mục tiêu

Phân tích S13 tập trung vào việc xác định cơ chế giao tiếp của máy nhiễm `147.32.84.165`, bao gồm cách nhận endpoint điều khiển, sử dụng SOCKS5 làm proxy, thực hiện hoạt động SMTP, tải payload và duy trì các kết nối mạng đáng nghi.

Các kết luận phân biệt giữa hành vi quan sát trực tiếp (OBSERVED), diễn giải dựa trên bằng chứng (INFERRED) và nội dung chưa được xác minh (UNCONFIRMED).

## 2. HTTP trên cổng 6667 và cơ chế CB2

**Evidence:** EVD-034
**Frames:** 1670 → 1673 → 1904

Frame 1670 chứa HTTP POST tới `217.34.4.225:6667`. Frame 1673 ghi nhận HTTP response có nội dung:

`CB2=212.117.171.138:65500`

Khoảng 7,966 giây sau phản hồi, frame 1904 ghi TCP SYN từ máy nhiễm tới endpoint CB2 trên TCP stream 91. Frame này ghi nhận lần thử kết nối.

**OBSERVED.** Frame 1673 chứa HTTP response và giá trị CB2 trên TCP/6667 (stream 88). Wireshark có thể hiện nhãn IRC theo cổng.

**INFERRED:** Phản hồi CB2 nhiều khả năng đóng vai trò chỉ định địa chỉ liên lạc tiếp theo cho bot.

Đặc điểm này tương tự S01, trong đó cùng endpoint CB2 cũng xuất hiện. Tuy nhiên, việc dùng chung endpoint chưa đủ để xác nhận cùng họ malware hoặc cùng người điều khiển.

## 3. SOCKS5 proxy và SMTP

**Evidence:** EVD-032, EVD-033, EVD-039
**Frames:** 2600 → 2607; 2635–2702; 5551

Tại frame 2600, phía `212.117.171.138:65500` gửi thông điệp SOCKS5 CONNECT yêu cầu kết nối tới `smtp.aol.com:587`.

Sau 0,553968 giây, frame 2607 ghi SYN từ bot tới 205.188.186.137:587. Frame 2600 thuộc TCP stream 145, frame 2607 thuộc stream 155 và frame 1904 thuộc stream 91.

Trong phiên SMTP, quan sát được chuỗi:

`AUTH LOGIN → 235 Authentication successful → MAIL FROM → RCPT TO → DATA`

Thống kê từ EVD-033 ghi nhận:

- 140 phiên SMTP trên cổng 587, đều có SOCKS5 CONNECT tương ứng.
- 139 phản hồi xác thực thành công với mã 235.
- 693 lệnh RCPT tới 124 domain.
- 43 phản hồi từ chối với mã 554 và 48 phản hồi 421.

Ngoài SMTP, EVD-039 ghi nhận 61 HTTP request tới các dịch vụ webmail được chuyển trong kênh SOCKS5.

**OBSERVED:** Các phiên SOCKS5, SMTP và HTTP webmail tồn tại và có thể liên kết qua frame, stream và địa chỉ kết nối.

**INFERRED — high confidence:** Máy nhiễm được sử dụng như proxy chuyển tiếp cho hoạt động gửi thư hàng loạt.

**UNCONFIRMED.** Kết quả phát thư. Mã 235 xác nhận xác thực SMTP thành công. MAIL, RCPT và DATA cho thấy các bước của giao dịch gửi thư.

## 4. HTTP POST /ajax.php — ứng viên giao tiếp C2

**Evidence:** EVD-035
**First frame:** 709

Máy nhiễm gửi 50 POST tới `/ajax.php` tại `91.220.0.52:80`, với HTTP Host `897234kjdsf4523234.com`.

Những đặc trưng được ghi nhận gồm User-Agent rỗng, body có cấu trúc mã hóa, nhiều response kích thước nhỏ lặp lại và ba response lớn khoảng 209–249 KB.

**OBSERVED:** HTTP POST lặp lại với các đặc điểm payload bất thường.

**INFERRED — medium confidence:** Đây là một ứng viên cho kênh giao tiếp tự động của malware.

Tuy nhiên, chưa xác định được ý nghĩa nội dung mã hóa hay chứng minh các POST là lệnh C2. Do đó không phân loại kênh này là C2 đã xác nhận.

Detector HTTP hiện có không phát cảnh báo cho chuỗi POST này theo EVD-035; đây là vấn đề coverage cần bàn giao cho Quý, không tự gán nhãn false negative khi chưa có ground truth.

## 5. Tải payload với định dạng ngụy trang

**Evidence:** EVD-036
**Frames:** 5972 → 7468; 205936 → 206163; 316866 → 317168

S13 có nhiều HTTP response chứa dấu hiệu `MZ`, là chữ ký thường xuất hiện ở đầu tập tin thực thi Windows.

Hai ví dụ đáng chú ý:

- `/bd.jpg` được tải qua cổng 88, phản hồi khai báo `image/jpeg` nhưng dữ liệu chứa `MZ`.
- TCP stream 16536 có GET /hn.gif ở frame 205936 và HTTP response ở frame 206163. Response khai báo MIME image/gif và body bắt đầu bằng 4D 5A.

Theo EVD-036, có 18 response được phân loại chứa PE, với 12 giá trị SHA-256 khác nhau; năm giá trị trùng với dữ liệu PE đã quan sát trong S01.

**OBSERVED:** Nội dung phản hồi có dấu hiệu PE không phù hợp với một số đuôi tệp và Content-Type được khai báo.

**INFERRED:** Đây là hoạt động chuyển payload thực thi có ngụy trang định dạng.

**UNCONFIRMED.** Với /hn.gif, dấu hiệu MZ chưa xác minh tệp thực thi hợp lệ hoặc đã chạy trên máy. /new.exe có đuôi phù hợp với dấu hiệu nội dung.

## 6. Kết nối TCP bị từ chối kéo dài

**Evidence:** EVD-037

Nguồn ghi 64.118 TCP stream thử kết nối tới 184.173.217.40:443 trong khoảng 16 giờ, gồm 64.070 REJ và 48 S0, không ghi nhận dữ liệu ứng dụng.

**OBSERVED:** Nhiều lần thử kết nối tới cùng endpoint bị từ chối.

**INFERRED:** Endpoint có thể thuộc một cơ chế liên lạc tự động hoặc C2 không khả dụng.

Không có payload để xác định giao thức ứng dụng hay chức năng chính xác của endpoint này.

## 7. Hoạt động quảng cáo và giả User-Agent

**Evidence:** EVD-038

Một số HTTP request sử dụng User-Agent mô tả Linux dù máy nhiễm được xác định là Windows XP.

Evidence còn ghi nhận 1.726 request liên quan đến các mạng quảng cáo trong một khoảng thời gian kéo dài.

**OBSERVED:** Có sự không khớp giữa User-Agent và hệ điều hành, đồng thời xuất hiện lưu lượng quảng cáo lớn.

**INFERRED:** Hai đặc trưng này hỗ trợ giả thuyết click-fraud, nhưng chưa có ground truth để xác nhận số lượt click hay impression thực tế.

## 8. Giới hạn giả thuyết fast-flux

**Evidence:** EVD-040

Mặc dù tên PCAP chứa `fast-flux-2`, kiểm tra DNS chưa phát hiện đầy đủ các đặc trưng như tập IP thay đổi liên tục, phân bố qua nhiều mạng và TTL thấp trên các domain liên quan.

**Assessment: UNCONFIRMED.**

Không gọi S13 là một chiến dịch fast-flux đã được xác nhận chỉ dựa trên tên tập tin.

## 9. Kết luận S13

S13 thể hiện một chuỗi giao tiếp malware phức tạp hơn S04.

Nguồn ghi nhận HTTP trên TCP/6667 trả endpoint CB2, SYN tới endpoint và SOCKS5 CONNECT ở các TCP stream riêng. Các flow SMTP và HTTP webmail tiếp theo hỗ trợ suy luận rằng máy nhiễm chuyển tiếp lưu lượng.

Ngoài ra, máy nhiễm thực hiện các yêu cầu tải dữ liệu có dấu hiệu PE, HTTP POST bất thường và nhiều lần thử kết nối tới một endpoint TCP/443 không phản hồi thành công.

**Kết luận có mức tin cậy cao:**
- HTTP thực sự hoạt động trên cổng 6667.
- Ghi nhận TCP SYN tới endpoint CB2, SOCKS5 CONNECT và các lệnh SMTP ở các stream riêng.
- Các giao dịch SMTP hỗ trợ suy luận về hoạt động gửi hàng loạt qua proxy. Kết quả phát thư chưa được xác minh.
- Có chuyển tải dữ liệu mang dấu hiệu PE, một số trường hợp ngụy trang bằng đuôi ảnh.

**Các nhận định chưa xác nhận:**
- `/ajax.php` là kênh C2 riêng biệt.
- TCP/443 bị từ chối là C2 đã chết.
- Lưu lượng quảng cáo là click-fraud thực tế.
- S13 có cơ chế fast-flux.
- Họ malware S13, gồm giả thuyết Virut, và khả năng S01/S13 chung người vận hành.

Phần phân tích trên dựa vào EVD-032–040 của Thương. Chưa có kết quả đo độc lập từ Thi đối với PCAP S13.

## 10. Evidence và traceability

- [Catalog packet S13](../../../analysis/network-forensics/S13/packet_evidence.md)
- [So sánh forensics của Thương](../../../analysis/network-forensics/cross_scenario_forensics.md)
- [Handoff của Thương](../thuong/handoff.md)
- [Timeline của Thi](attack_timeline.csv)
- [Ảnh đối chiếu S13](cross_scenario_behavior_evidence.md#s13)

Không cấp thêm EVD hoặc FND mới nếu chưa được nhóm thống nhất.
