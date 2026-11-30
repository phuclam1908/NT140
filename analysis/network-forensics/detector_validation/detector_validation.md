# Detector validation — đối chiếu cảnh báo của Quý với packet (S01, S13; S04 không chạy được)

**Người thực hiện:** Thương (Network Forensics), 2026-11-24.

**Phạm vi.** 3 detector HTTP của Quý ở tuần 2:
- `src/detection/http_nonstandard_port.py` → **T1571**
- `src/detection/http_web_behavior_detector.py` → **T1071.001**
- `src/detection/executable_ingress_detector.py` → **T1105**
- Output được chuẩn hóa bởi `src/evaluation/normalize_http_alerts.py`.

**Không sửa file của Quý.** Trên S13, detector chạy qua một "repo tạm" (lệnh ở `../S13/REPRODUCE.md` §3).

**Seed lấy mẫu:** `20261123`.

**Không tính precision/recall.** Không có ground truth cấp HTTP transaction. Nhãn flow của CTU là nhãn theo IP/flow, không theo request. Ở đây chỉ kiểm tra từng cảnh báo có đúng với packet hay không.

**File kết quả:**
- `alert_packet_validation.csv`: 289 dòng = 1 cảnh báo/dòng. S01 137 + S13 152.
- `detector_fn_candidates.csv`: 214 dòng = ứng viên bỏ sót. S01 52 + S13 162.
- `<SID>/detector_validation_summary.json`
- `S13/detector_outputs_S13/`: output gốc của detector chạy trên S13.

Script: `scripts/validate_alerts.py` (+ `scripts/merge_validation.py`).

## 1. Phương pháp

1. **Ghép cảnh báo với packet.**
   - Mỗi cảnh báo được map: `transaction_id` → dòng `http.log` → (4-tuple, method, thứ tự trong stream) → frame request TShark + frame response.
   - Ghép được 100%: S01 122/122 transaction có cảnh báo; S13 2 586/2 586 dòng matrix.
2. **Kiểm trường mà rule dựa vào, trực tiếp trên packet.**
   - T1571: `tcp.dstport` thực của server.
   - T1071.001: URI/query và chuỗi POST.
   - T1105: 2 byte đầu body = `MZ`, SHA-256 tính trong bộ nhớ.
   - Khi TShark không dựng được HTTP response (client FIN sớm), script đọc tối đa 3 segment thô phía server và tìm `HTTP/1.` + `MZ` sau `\r\n\r\n`. Không ghi gì ra đĩa.
3. **Đếm đặc trưng độc lập** quan sát được trên packet:
   - port phi chuẩn
   - query hex dài
   - host là IP literal
   - UA rỗng hoặc không phải trình duyệt
   - POST lặp cùng URI
   - response chứa `CB2=`
   - body MZ
   - đuôi file giả
   - server phát nhiều PE khác nhau
   - Wireshark gắn nhãn sai theo port
4. **Verdict:**
   - **TP-confirmed**: trường rule đúng trên packet **và** có ≥ 2 đặc trưng độc lập.
   - **FP**: trường rule sai trên packet (ví dụ port thực là 80), hoặc body không phải PE.
   - **cannot-verify**: trường đúng nhưng chỉ có 1 đặc trưng, hoặc capture không có response để kiểm.
5. **Lấy mẫu.**
   - Script kiểm **tất cả** cảnh báo.
   - Ngoài ra chọn mẫu phân tầng để đọc tay trong Wireshark (`manual_review_sample=yes`):
     - T1105: toàn bộ
     - T1571 và T1071.001: ≥ 20 mỗi rule, phân tầng theo (dst_port, host)
6. **Tìm FN** trên toàn bộ `http_requests.csv` của TShark. Mỗi request được phân loại theo lý do không bị cảnh báo (§4).

## 2. Kết quả theo rule

Đơn vị: cảnh báo (1 cảnh báo = 1 rule × 1 HTTP transaction).

| Scenario | Rule | Cảnh báo | Trường đúng trên packet | TP-confirmed | FP | cannot-verify | Mẫu đọc tay |
|---|---|---:|---:|---:|---:|---:|---:|
| S01 | T1105 | 16 | 16 | 16 | 0 | 0 | 16 |
| S01 | T1571 | 52 | 52 | 52 | 0 | 0 | 27 |
| S01 | T1071.001 | 69 | 69 | 61 | 0 | 8 | 20 |
| S13 | T1105 | 20 | 20 | 19 | 0 | 1 | 20 |
| S13 | T1571 | 87 | 87 | 87 | 0 | 0 | 32 |
| S13 | T1071.001 | 45 | 45 | 30 | 0 | 15 | 20 |
| **S04** | — | **0** (detector lỗi, §3) | | | | | |

S01: 137 cảnh báo / 122 transaction. S13: 152 cảnh báo / 112 transaction, trên 2 586 dòng matrix.

**Đặc trưng đi kèm phổ biến nhất ở các cảnh báo TP:**
- **T1571**
  - Port phi chuẩn: 100%.
  - Query hex dài: S01 41/52, S13 74/87.
  - Host IP literal: 37 / 46.
  - Wireshark gắn nhầm `IRC` trên 6667: 31 / 44.
  - Response `CB2=`: 30 / 42.
- **T1071.001 (S01):** UA không phải trình duyệt + POST lặp cùng URI → 53/61 (POST tới `finalcortex.com`); 8 còn lại là GET tới `w.nucleardiscover.com:888`.
- **T1071.001 (S13):** GET tới `w.nucleardiscover.com:888`: port 888 + query hex + server cũng phát PE → 30/30.
- **T1105:** body MZ 16/16 và 19/20.
  - Đuôi giả (`.jpg`/`.gif`/`.txt`/`.php`): 9 và 13.
  - S01: server phát ≥ 2 PE khác nhau ở 9 cảnh báo.

**cannot-verify:**
- **T1071.001, mewgost.com `/sn.php?c=…` và `/list.php?c=…`** (8 ở S01, 15 ở S13)
  - Trên packet chỉ có đúng 1 đặc trưng: query hex dài.
  - Port 80, UA trình duyệt hợp lệ, GET, response nhỏ.
  - Host này có trong IOC của S01 (FND-002 Thi/Lâm), nhưng chỉ nhìn request này thì **không chứng minh được** từ packet. Không coi là FP.
- **T1105, `duo-tonspur.de/new.exe`** (S13 ×1)
  - MZ thật, nhưng đuôi `.exe` khớp nội dung, port 80, server chỉ phát 1 PE.
  - Đúng là tải file thực thi, nhưng chưa đủ 2 đặc trưng để gọi là độc hại.

**Lịch sử sửa script.**
- Lần chạy đầu cho S13 T1105 ra 17 TP / 2 FP / 1 cv.
- 2 "FP" là `bd.jpg` trên port 88: TShark không dựng được response vì client FIN trước. Segment thô vẫn có `HTTP/1.1 200` + `MZ` (frame 7468, offset 277).
- Sau khi thêm bước đọc segment thô: 19 TP / 0 FP / 1 cv. **Không còn FP thật nào.**

## 3. S04 — detector không chạy

- S04 không có HTTP: 0 request TShark, Zeek không tạo `http.log`.
- Cả 3 detector và `normalize_http_alerts.py` dừng ở bước mở `http.log` với `FileNotFoundError`. Không có output nào.
- Hệ quả: **cả kênh IRC C2 thật (EVD-026/027) và UDP DoS 255 277 packet (EVD-028) không được phát hiện.** Đây là FN do thiết kế, vì phạm vi chỉ có HTTP, không phải lỗi ngưỡng.
- Đề xuất cho Quý:
  - Coi `http.log` vắng là 0 dòng.
  - Thêm detector cho IRC: payload có `NICK`/`JOIN`/`PRIVMSG`, hoặc Zeek `irc.log`.
  - Thêm detector cho flood: tỉ lệ packet/đích, phân mảnh, không có phản hồi.
  - Số liệu tham khảo: `../S04/flood_candidates.csv`, `../S04/network_overview.md` §4–5.

## 4. Ứng viên bỏ sót (FN)

Đơn vị: HTTP request TShark (1 dòng `http_requests.csv`). Riêng `non_http_channel_out_of_scope` đếm theo kênh.

| Loại | S01 | S13 | Ý nghĩa |
|---|---:|---:|---|
| `alerted_by_other_rule_only` (thiếu T1071.001) | 33 | 44 | POST `/?<hex≥64>` tới IP:6667 (kênh CB2). T1571 đã bắt, nhưng T1071.001 thì không: query không có dạng `key=value`, nên `parse_qsl` trong heuristic long-hex trả rỗng. |
| `http_inside_reverse_tunnel` | 10 | 61 | HTTP đi **vào** máy nhiễm trong stream SOCKS5 tcp/65500 (webmail Live). Zeek không dựng nên không có trong `http.log`, và không detector HTTP nào thấy |
| `inbound_http_not_in_matrix` | 0 | 1 | `GET http://www.yahoo.com/` từ 90.177.113.3 vào tcp/3389 (dò open-proxy). Có trong `http.log`, nhưng matrix của Quý chỉ lấy orig = máy nhiễm |
| `suspicious_not_alerted` | 0 | **50** | POST `/ajax.php` tới `897234kjdsf4523234.com` (91.220.0.52): UA rỗng + POST lặp cùng URI, có 3 response ≈ 200 KB. **0 cảnh báo** vì CV khoảng cách giữa các POST = 2.6 > `--max-post-cv 0.8` (EVD-035) |
| `non_http_channel_out_of_scope` | 9 | 6 | SOCKS5 65500, SMTP 587, TLS 443, RDP 3389, DNS, TCP port cao. Detector chỉ đọc `http.log`/`files.log` |

Bỏ qua, không tính FN:
- SSDP multicast (baseline lành tính, NF-06)
- 1 header HTTP trích trong ICMP lỗi (S13 frame 186954)

## 5. Đề xuất cho Quý (theo thứ tự ưu tiên)

1. **Bắt lỗi thiếu `http.log`** (S04) và bỏ đường dẫn `scenario-01-neris` gắn cứng ở 4 file (`logs = repo / "data/processed/scenario-01-neris/zeek"`). Thêm tham số `--zeek-dir`.
2. **`transaction_id` gắn cứng tiền tố `S01-HTTP-`** (`normalize_http_alerts.py:172`). Chạy trên S13 vẫn ra `S01-HTTP-L…`, nên gộp kết quả nhiều scenario sẽ trùng ID. Đề xuất `--scenario` → `f"{scenario}-HTTP-L{line_no:06d}"`.
3. **T1071.001 long-hex**: xét cả query không có `=` (`/?<hex>`). Sẽ bắt thêm 33 (S01) + 44 (S13) request CB2.
4. **T1071.001 POST beaconing**: CV khoảng cách không phù hợp với bot ngủ dài rồi gửi dồn. Gợi ý:
   - dùng trung vị khoảng cách, hoặc tỉ lệ khoảng cách nằm trong ±20% trung vị;
   - hoặc gộp đặc trưng UA rỗng + POST lặp cùng URI + body mã hóa.
   - Sẽ bắt `/ajax.php` (50 request).
5. **HTTP trong tunnel / chiều vào**: không detector HTTP nào thấy được. Cần detector riêng cho SOCKS5: payload `05 01 00` trên port lạ, hoặc tỉ lệ conn Zeek `service=dce_rpc` tới IP Internet (`../zeek_crosscheck.md` §3).
6. **Không dùng nhãn port của Wireshark/Zeek làm ground truth** khi đánh giá. Dùng `payload_label` trong `../<SID>/protocol_by_payload.csv`.

## 6. Giới hạn

- TP-confirmed nghĩa là "trường rule đúng trên packet và có ≥ 2 đặc trưng độc lập". **Không** có nghĩa là đã xác nhận độc hại theo ground truth.
- Phần đọc tay trong Wireshark chỉ áp dụng cho mẫu đã đánh dấu. Các cảnh báo còn lại được kiểm tự động bằng lệnh `tshark_cmd` ghi trong từng dòng.
- S13 không có ground truth cấp transaction. Nhãn flow CTU (`detailed-bidirectional-flow-labels/`) chưa tải.
