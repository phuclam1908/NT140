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
3. **Đếm tín hiệu bổ sung** quan sát được trên packet:
   - port phi chuẩn
   - query hex dài
   - host là IP literal
   - UA rỗng hoặc không phải trình duyệt
   - POST lặp cùng URI
   - response chứa `CB2=`
   - body MZ
   - đuôi file giả
   - server phát nhiều PE khác nhau
   - Loại nhãn Wireshark theo port khỏi phép đếm. Loại chính điều kiện rule: T1571 bỏ `nonstandard_port`; T1105 bỏ `pe_body_MZ`; T1071.001 bỏ **mọi** điều kiện đang đúng trong `{repeated_post_same_uri, long_hex_query}` (kể cả khi một POST thoả cả hai), không chỉ theo HTTP method. Khử tín hiệu trùng. CSV ghi `supplementary_features` và `supplementary_count` để kiểm toán; đây là tín hiệu heuristic, không phải chứng minh độc hại độc lập.
4. **Verdict:**
   - **packet-supported**: trường rule đúng trên packet **và** có ≥ 2 tín hiệu bổ sung ngoài điều kiện rule. **Không phải TP theo ground truth.**
   - **FP**: trường rule sai trên packet (ví dụ port thực là 80), hoặc body không phải PE.
   - **cannot-verify**: trường đúng nhưng có < 2 tín hiệu bổ sung, hoặc capture không có response để kiểm. `FP` cũng chỉ là verdict packet/heuristic, không phải nhãn CTU.
5. **Lấy mẫu.**
   - Script kiểm **tất cả** cảnh báo.
   - Ngoài ra chọn mẫu phân tầng để đọc tay trong Wireshark (`manual_review_sample=yes`):
     - T1105: toàn bộ
     - T1571 và T1071.001: ≥ 20 mỗi rule, phân tầng theo (dst_port, host)
6. **Tìm ứng viên bỏ sót** trên toàn bộ `http_requests.csv` của TShark. Mỗi request được phân loại theo lý do không bị cảnh báo (§4).

## 2. Kết quả theo rule

Đơn vị: cảnh báo (1 cảnh báo = 1 rule × 1 HTTP transaction).

| Scenario | Rule | Cảnh báo | Trường đúng trên packet | packet-supported | FP (heuristic) | cannot-verify | Mẫu đọc tay |
|---|---|---:|---:|---:|---:|---:|---:|
| S01 | T1105 | 16 | 16 | 12 | 0 | 4 | 16 |
| S01 | T1571 | 52 | 52 | 48 | 0 | 4 | 27 |
| S01 | T1071.001 | 69 | 69 | 8 | 0 | 61 | 20 |
| S13 | T1105 | 20 | 20 | 14 | 0 | 6 | 20 |
| S13 | T1571 | 87 | 87 | 82 | 0 | 5 | 32 |
| S13 | T1071.001 | 45 | 45 | 30 | 0 | 15 | 20 |
| **S04** | — | **0** (detector lỗi, §3) | | | | | |

S01: 137 cảnh báo / 122 transaction. S13: 152 cảnh báo / 112 transaction, trên 2 586 dòng matrix.

**Chạy lại ngày 2026-12-05 trên PCAP thật (TShark 4.6.10).** Mọi trường rule vẫn khớp packet; số verdict giảm vì loại điều kiện rule khỏi phép đếm, không phải do thay đổi traffic. S01: 68 packet-supported / 69 cannot-verify; S13: 126 / 26; cả hai không có FP heuristic. Không tính Precision/Recall/F1 từ các số này.

- S13 T1571 frame **117017**: `nonstandard_port;dst_also_serves_PE`. Bỏ `nonstandard_port` vì chính là điều kiện T1571, chỉ còn 1 tín hiệu bổ sung → **cannot-verify**.
- S01 POST `finalcortex.com`: sau khi bỏ `repeated_post_same_uri`, chỉ còn UA không phải trình duyệt → 53 cảnh báo chuyển sang cannot-verify.
- T1105: MZ chỉ xác minh điều kiện rule. MZ + đuôi giả chỉ có 1 tín hiệu bổ sung; cần thêm tín hiệu như port phi chuẩn hoặc host phát nhiều PE khác nhau để đạt packet-supported.
- Response `bd.jpg` mà dissector không dựng được vẫn được kiểm bằng segment TCP thô (`HTTP/1.1` + `MZ` sau header); không tự gán FP khi thiếu HTTP reassembly.
- `manual_review_sample=yes` là danh sách mẫu cần đọc tay. Lần chạy này kiểm tự động bằng TShark, không khẳng định đã đọc lại mẫu trong GUI.

**Siết khâu ghép alert ↔ packet (review 2026-12-05, Lâm — vòng 2 & 3).** Số verdict **không đổi** (S01 68/69, S13 126/26; 0/289 cảnh báo bị đảo kết luận) nhưng phương pháp chặt hơn — xác nhận các kết quả trước là đúng chứ không phải sai:
- Cột `mapping_basis`: so URI **chính xác** (cả hai đã cắt 200 ký tự), `/api` **không** khớp `/api2`. Chỉ `uri+time` mới là ghép chắc chắn; URI khác (`uri-mismatch`), mơ hồ (`ambiguous` — hai request cùng URI sát thời gian), thiếu timestamp (`missing-timestamp`), hoặc ngoài cửa sổ ±2 s (`out-of-window`) đều → **cannot-verify**. Lần chạy này cả 289 cảnh báo đều `uri+time`.
- T1105 khi TShark không dựng được HTTP response: đọc mọi segment server→client của `tcp.stream` (bỏ retransmission) rồi **ghép FIFO**: request thứ k ↔ segment mở đầu bằng HTTP status line thứ k (HTTP/1.x trả lời theo thứ tự, kể cả pipelining). Chỉ ghép khi số status line = số request và mỗi status line nằm sau request tương ứng; ngược lại, thiếu header, hoặc body không bắt đầu MZ → **cannot-verify**, không dùng MZ và **không** gán FP. Trên dữ liệu hiện tại chỉ 2 alert S13 (frame 5972, 117017) đi nhánh này, đều là stream 1 request, kết quả không đổi.
- T1071.001 đối chiếu **nhóm của detector** (`web_behavior_alerts.csv`) theo **đúng khóa của detector** `(src, dst, int(dst_port), proto, host.lower(), path)` và `triggered_signals` thực tế, **không** tự tính lại điều kiện per-request. **Mọi** điều kiện của rule (`long_hex_query`, `repeated_post_same_uri`) bị loại khỏi phép đếm bổ sung, kể cả điều kiện không kích hoạt nhóm đó. Không tìm thấy nhóm khớp → **cannot-verify** (không gán FP); hiện 0 trường hợp. `repeated_post_same_uri` cũng đổi sang khóa theo đích để không gộp cùng host/path khác đích.
- Che dữ liệu: `mask_uri` che **mọi** giá trị query (kể cả ngắn và dạng `/?<hex>` không có `=`); áp cho cả `alert_packet_validation.csv` và `detector_fn_candidates.csv`.
- Regression test: `tests/test_validate_alerts.py` (URI chính xác/mơ hồ/thiếu-ts; ghép response FIFO: 1 request, keep-alive, pipelining, segment nối tiếp, thiếu response/status line, thứ tự không nhất quán, header thiếu; khóa nhóm web_behavior giống detector; POST không long-hex trong nhóm long-hex; nhóm có cả hai điều kiện; che query).

## 3. S04 — detector không chạy

- S04 không có HTTP: 0 request TShark, Zeek không tạo `http.log`.
- Cả 3 detector và `normalize_http_alerts.py` dừng ở bước mở `http.log` với `FileNotFoundError`. Không có output nào.
- Hệ quả: **cả kênh IRC C2 thật (EVD-026/027) và UDP DoS 255 277 packet (EVD-028) không được phát hiện.** Đây là **detection coverage gap** vì detector chỉ hỗ trợ HTTP. Không tự tính các kênh/packet này thành FN trong confusion matrix; cần đơn vị đánh giá và ground truth phù hợp.
- Đề xuất cho Quý:
  - Coi `http.log` vắng là 0 dòng.
  - Thêm detector cho IRC: payload có `NICK`/`JOIN`/`PRIVMSG`, hoặc Zeek `irc.log`.
  - Thêm detector cho flood: tỉ lệ packet/đích, phân mảnh, không có phản hồi.
  - Số liệu tham khảo: `../S04/flood_candidates.csv`, `../S04/network_overview.md` §4–5.

## 4. Ứng viên bỏ sót và coverage gap (chưa phải FN ground truth)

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

- `packet-supported` chỉ là trường rule đúng kèm ≥ 2 tín hiệu bổ sung ngoài điều kiện rule. Chưa đối chiếu đầy đủ CTU flow-label; không diễn giải thành TP ground truth hoặc dùng để tính Precision/Recall/F1.
- Phần đọc tay trong Wireshark chỉ áp dụng cho mẫu đã đánh dấu. Các cảnh báo còn lại được kiểm tự động bằng lệnh `tshark_cmd` ghi trong từng dòng.
- S13 không có ground truth cấp transaction. Nhãn flow CTU (`detailed-bidirectional-flow-labels/`) chưa tải.
