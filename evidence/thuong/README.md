# Bằng chứng TShark — Thương

Các ảnh dưới là **bản trích TShark thật từ PCAP local được render thành PNG**, không phải ảnh chụp GUI Wireshark. Chưa đóng yêu cầu ảnh Wireshark của review nếu reviewer chưa chấp nhận dạng bằng chứng này.

Mỗi ảnh có PCAP, SHA-256, filter, frame/time/stream và trường packet liên quan; bản `.txt` tương ứng cho phép đọc/search trực tiếp trên GitHub. Query HTTP bị ẩn, IRC nick/ident/channel che sau 4 ký tự, `.login` bỏ mật khẩu, SMTP chỉ giữ cơ chế AUTH và email đã che local-part. Không export object hoặc lưu binary/full payload.

Tái lập tại gốc repo: `.venv/Scripts/python scripts/review_packet_evidence.py` (TShark trong PATH/biến `TSHARK` hoặc đường dẫn Windows mặc định; Python + Pillow). Script kiểm SHA-256 PCAP với `configs/scenarios.json`, frame/stream đã cấu hình, quan sát chính (UDP delay, SMTP 235, CB2, Content-Length, MZ), và lọc toàn capture cho EVD-029/042/043/047. Catalog nằm trong [manifest.json](manifest.json). Các số tổng hợp khác trong báo cáo vẫn cần dùng pipeline chính; một ảnh ví dụ không chứng minh toàn bộ số đếm.

| Scenario | EVD | Ảnh | Bản chữ |
|---|---|---|---|
| S04 | EVD-026 | [PNG](EVD-026_tshark.png) | [TXT](EVD-026_tshark.txt) |
| S04 | EVD-027 | [PNG](EVD-027_tshark.png) | [TXT](EVD-027_tshark.txt) |
| S04 | EVD-028 | [PNG](EVD-028_tshark.png) | [TXT](EVD-028_tshark.txt) |
| S04 | EVD-029 | [PNG](EVD-029_tshark.png) | [TXT](EVD-029_tshark.txt) |
| S04 | EVD-030 | [PNG](EVD-030_tshark.png) | [TXT](EVD-030_tshark.txt) |
| S04 | EVD-031 | [PNG](EVD-031_tshark.png) | [TXT](EVD-031_tshark.txt) |
| S13 | EVD-032 | [PNG](EVD-032_tshark.png) | [TXT](EVD-032_tshark.txt) |
| S13 | EVD-033 | [PNG](EVD-033_tshark.png) | [TXT](EVD-033_tshark.txt) |
| S13 | EVD-034 | [PNG](EVD-034_tshark.png) | [TXT](EVD-034_tshark.txt) |
| S13 | EVD-035 | [PNG](EVD-035_tshark.png) | [TXT](EVD-035_tshark.txt) |
| S13 | EVD-036 | [PNG](EVD-036_tshark.png) | [TXT](EVD-036_tshark.txt) |
| S13 | EVD-037 | [PNG](EVD-037_tshark.png) | [TXT](EVD-037_tshark.txt) |
| S13 | EVD-038 | [PNG](EVD-038_tshark.png) | [TXT](EVD-038_tshark.txt) |
| S13 | EVD-039 | [PNG](EVD-039_tshark.png) | [TXT](EVD-039_tshark.txt) |
| S13 | EVD-040 | [PNG](EVD-040_tshark.png) | [TXT](EVD-040_tshark.txt) |
| S01 | EVD-041 | [PNG](EVD-041_tshark.png) | [TXT](EVD-041_tshark.txt) |
| S01 | EVD-042 | [PNG](EVD-042_tshark.png) | [TXT](EVD-042_tshark.txt) |
| S01 | EVD-043 | [PNG](EVD-043_tshark.png) | [TXT](EVD-043_tshark.txt) |
| S01 | EVD-044 | [PNG](EVD-044_tshark.png) | [TXT](EVD-044_tshark.txt) |
| S01 | EVD-045 | [PNG](EVD-045_tshark.png) | [TXT](EVD-045_tshark.txt) |
| S01 | EVD-046 | [PNG](EVD-046_tshark.png) | [TXT](EVD-046_tshark.txt) |
| S01 | EVD-047 | [PNG](EVD-047_tshark.png) | [TXT](EVD-047_tshark.txt) |

EVD ID giữ nguyên registry trong packet evidence S01/S04/S13, không cấp FND mới. Dải 026–047 không có định nghĩa EVD trùng nhau trong các file đã theo dõi của repo tại thời điểm kiểm; FND chính thức và xác nhận registry toàn nhóm vẫn do Lâm duyệt.
