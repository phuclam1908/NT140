# Bằng chứng TShark — Thương (Tuần 2, S01)

Các ảnh dưới là **bản trích TShark thật từ PCAP local được render thành PNG**, không phải ảnh chụp GUI Wireshark. Chưa đóng yêu cầu ảnh Wireshark của review nếu reviewer chưa chấp nhận dạng bằng chứng này.

Nhánh tuần 2 chỉ chứa bằng chứng S01 (EVD-041–047). Bằng chứng S04/S13 (EVD-026–040) nằm ở nhánh tuần 3.

Mỗi ảnh có PCAP, SHA-256, filter, frame/time/stream và trường packet liên quan; bản `.txt` tương ứng cho phép đọc/search trực tiếp trên GitHub. Query HTTP bị ẩn, `.login` bỏ mật khẩu, SMTP chỉ giữ cơ chế AUTH và email đã che local-part. Không export object hoặc lưu binary/full payload.

Tái lập tại gốc repo: `.venv/Scripts/python scripts/review_packet_evidence.py` (TShark trong PATH/biến `TSHARK` hoặc đường dẫn Windows mặc định; Python + Pillow). Script kiểm SHA-256 PCAP với `configs/scenarios.json`, frame/stream đã cấu hình, quan sát chính (nocomcom TTL 600, body MZ `/p/out/kp.exe`), và lọc toàn capture cho EVD-042/043/047. Catalog nằm trong [manifest.json](manifest.json). Các số tổng hợp khác trong báo cáo vẫn cần dùng pipeline chính; một ảnh ví dụ không chứng minh toàn bộ số đếm.

| Scenario | EVD | Ảnh | Bản chữ |
|---|---|---|---|
| S01 | EVD-041 | [PNG](EVD-041_tshark.png) | [TXT](EVD-041_tshark.txt) |
| S01 | EVD-042 | [PNG](EVD-042_tshark.png) | [TXT](EVD-042_tshark.txt) |
| S01 | EVD-043 | [PNG](EVD-043_tshark.png) | [TXT](EVD-043_tshark.txt) |
| S01 | EVD-044 | [PNG](EVD-044_tshark.png) | [TXT](EVD-044_tshark.txt) |
| S01 | EVD-045 | [PNG](EVD-045_tshark.png) | [TXT](EVD-045_tshark.txt) |
| S01 | EVD-046 | [PNG](EVD-046_tshark.png) | [TXT](EVD-046_tshark.txt) |
| S01 | EVD-047 | [PNG](EVD-047_tshark.png) | [TXT](EVD-047_tshark.txt) |

EVD ID giữ nguyên registry trong packet evidence S01, không cấp FND mới. Dải 041–047 không có định nghĩa EVD trùng nhau trong các file đã theo dõi của repo tại thời điểm kiểm; FND chính thức và xác nhận registry toàn nhóm vẫn do Lâm duyệt.
