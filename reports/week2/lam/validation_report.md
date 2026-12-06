# S01 — Validation report của Lâm, tuần 2

**Phụ trách:** Lâm (`plam`) · **Cập nhật:** 2026-12-06 · **Trạng thái:** Đã làm lại bộ review/bàn giao đúng role Lâm; metrics có kết luận N/A theo evidence hiện có.

Nguồn: `dev@4c084785baf200cba5547b4e7e5e207cd8ad2ca2`, báo cáo tuần 1 của Thi/Thương/Lâm và gói bàn giao Quý tuần 1–2. [ID registry](id_registry.md) quy định mã trong báo cáo này; nguồn tuần 1 giữ nguyên lịch sử.

## 1. Phạm vi đã kiểm tra

Đã đối chiếu transaction IDs, rule flags, alert membership, direct/overlap association, reference giữa registry/IOC và tính lại CV từ event CSV. Lượt làm lại có **38 artifact checks pass**, **12 test cases cụ thể** và **137 dòng review transaction/rule** trên 122 alerted transactions. Tám yêu cầu review của Quý có quyết định trong [review_decisions.csv](artifacts/review_decisions.csv). Kết quả cụ thể ở [test_matrix.md](test_matrix.md).

Snapshot GitHub đã kiểm tra ngày 2026-12-06: `dev@4c084785baf200cba5547b4e7e5e207cd8ad2ca2`, `main@5b879b2e9658d82c5bd9a960d9402aec0ec20d4a`. Lượt làm lại dùng gói bàn giao và CSV nguồn đã khóa; không chạy pipeline/detector hoặc sửa code detection. Kết quả 26 synthetic tests của lượt trước giữ riêng trong [history](artifacts/prior_synthetic_summary.json), không cộng vào kết quả lượt hiện tại.

Test vector frame 4491 được nối với `S01-HTTP-L000076` theo request timestamp và endpoint của timeline Thi. Các frame/body/hash giữ nguồn Thi/Thương/Quý; việc đối chiếu CSV không thay thành xác nhận packet độc lập.

Lượt làm việc này chưa có PCAP, `.binetflow`, `conn.log`, `http.log`, `files.log` gốc. Vì vậy các nội dung packet/hash/body trong report thành viên được ghi là **source-reported**, còn số liệu đếm/tính lại từ CSV được ghi là **artifact-checked**. Chưa tuyên bố thực hiện độc lập packet review hoặc chạy lại detector trên raw Neris traffic.

## 2. Trạng thái theo finding

| Finding | Quan sát đủ căn cứ từ hồ sơ | Quyết định tuần 2 | Phần còn mở |
|---|---|---|---|
| FND-001 | CB2 trả endpoint; SYN sau 45,851 ms. Báo cáo mới mô tả SOCKS5 CONNECT tại frame 3216, liên hệ SMTP stream 141; 31 POST CB2 trên 6667 | Giữ kết luận endpoint handover đã xác nhận trong validation tuần 1; nhận phần mở rộng làm observed/source-reported và proxy-role inferred | Kiểm tra lại PCAP; C2 role không tự xác nhận từ handshake/port. Phiên 141 có 535, không xác nhận gửi thư thành công |
| FND-002 | 16 `/sn.php` request tại hai endpoint; 8 mẫu/nhóm; CV tính lại khớp 2,354637 và 1,196438 | **PROVISIONAL — repeated structured HTTP; periodic beaconing NOT CONFIRMED** | Chưa giải mã query; C2/exfiltration chưa xác nhận; CV cao không loại trừ C2 |
| FND-003 | 16 executable-response candidates; 16 forensic body records, 12 hash được báo cáo; MZ ledger hai responses có frame/UID cụ thể | **Observed executable-like network content transfer**; mở rộng evidence của finding cũ | Hash và body chưa tính lại; MZ/DOS stub không thay đầy đủ PE structural validation; không chứng minh on-disk persistence/execution/maliciousness |
| FND-004 | 1 GET + 53 POST finalcortex, 53 direct + 1 overlap; 53 POST kích hoạt R2 | Artifact-checked; dataset C2 label association được giữ có điều kiện | Nối raw flow và application context; không coi 54 transactions là 54 nhãn flow độc lập |
| FND-005 | 1.930 Zeek conn, forensic report đếm 965 TCP stream, không có reply | Giữ **failed SYN attempts**, không coi SMTP session thành công | Cần crosscheck logs gốc để xác nhận giải thích Zeek tách 2 conn/stream |
| FND-006 | 1.804 Zeek conn, forensic report đếm 902 TCP stream, không có reply | Giữ **failed SYN attempts**, chưa xác nhận C2 | Tính lại timing theo đơn vị được chọn sau khi có raw input |
| FND-007 | Report ghi SMTP AUTH 587: 53 response 235, 10 response 535; 53 phiên có DATA | Source-reported SMTP behavior; giữ riêng failed SYN port 25 | AUTH thành công/DATA không tự chứng minh thư được giao; cần kiểm tra response cuối và phạm vi capture |
| FND-008 | Report ghi 33.396/42.669 query đi thẳng tới DNS ngoài, có MX | Source-reported DNS/MX pattern | Review query dedup/direction và giả thuyết spam engine trên raw PCAP |
| FND-009 | Có các kênh nhị phân volume lớn trong forensic report | **UNDER INVESTIGATION** | Không gán C2/exfiltration chỉ từ volume hoặc payload chưa nhận diện |

## 3. Đính chính hồ sơ cũ

| Vấn đề trong tài liệu tuần 1 / kế hoạch | Cách xử lý trong hồ sơ tuần 2 |
|---|---|
| `nomcom.com` trong IOC, mapping và validation | Sửa thành `nocomcom.com` theo request/DNS evidence và forensic inventory |
| IOC-011/012 thiếu query và sai timestamp | Dùng full URL của inventory; request timestamps từ HTTP matrix: `09:08:36.589166Z` và `09:09:00.057057Z` |
| First-seen IOC-004..009 lẫn mốc quan sát đầu và frame minh họa muộn hơn | Dùng transaction sớm nhất của IP/domain/port/path trong HTTP matrix, ghi cả ID và timestamp vào verification source; frame 4491/899 được ghi rõ là supporting context xuất hiện sau |
| Chưa phân tích responses của requests 1744/2024 | Bổ sung reported response 1918/2241, lengths 93.696/93.184 bytes, MZ |
| "61 IRC packets" / giả định IRC C2 | Báo cáo mới nhận diện HTTP-over-6667; có 31 POST tới 17 peers. Chưa thấy IRC commands trong scope report |
| Stream 89 gọi là unknown raw TCP | Bổ sung SOCKS5 CONNECT/relay; [mapping cập nhật](attack_mapping.md) giữ phân biệt protocol observation với vai trò C2 |
| CV <0,3 tự xác nhận beaconing/C2 | Bỏ điều kiện xác nhận tự động; cần đủ số mẫu, ngữ cảnh và đối chiếu alternatives |
| Background = Normal hoặc tất cả From-Botnet là C2 | Giữ Background chưa rõ; nhãn positive/negative phải theo target của từng rule |
| PCAP botnet-only = mọi hoạt động trong PCAP đều độc hại | Máy nhiễm vẫn có thể phát sinh Google Update/WPAD/SMB có lời giải thích hợp lệ; cần xét từng event |
| `ground_truth_notes.md` ghi start `09:10:48 UTC` | Theo forensic metadata: packet đầu `09:01:40.475792Z`, hoạt động bot đầu được report ghi `09:04:23.241037Z`; giữ tách hai mốc |
| Nhận định quét SMB/NetBIOS 139/445 | Report hiện có 6 SMB browser sessions tới một host:139 và 0 tới 445; chưa đủ căn cứ gọi scan |
| README/notes ghi S05, kế hoạch mới ghi S04 | Hồ sơ tuần 2 theo kế hoạch hiện tại: S01/Neris, S04/Rbot, S13 Botnet-54 (malware family chưa xác nhận); cần cập nhật tài liệu chung khi tích hợp repo |

Nguồn đính chính: [handoff Thương tại commit đã khóa](https://github.com/phuclam1908/NT140/blob/4c084785baf200cba5547b4e7e5e207cd8ad2ca2/reports/week1/thuong/handoff.md), [behavior evidence của Thi](https://github.com/phuclam1908/NT140/blob/4c084785baf200cba5547b4e7e5e207cd8ad2ca2/reports/week1/thi/behavior_evidence.md), [forensic metadata](https://github.com/phuclam1908/NT140/blob/4c084785baf200cba5547b4e7e5e207cd8ad2ca2/analysis/network-forensics/S01/extract_summary.json).

## 4. IOC và detection evaluation

[ioc_report.csv](ioc_report.csv) giữ IOC-001..014, sửa domain/URL/timestamp và bổ sung context từ HTTP cohorts, payload peers và body hashes được báo cáo. [ioc_changes.csv](ioc_changes.csv) lưu từng thay đổi so với bản tuần 1.

`confidence=Confirmed` chỉ dùng trong phạm vi `confidence_scope` của dòng, ví dụ sự xuất hiện trong network evidence hoặc hash do inventory báo cáo. Trạng thái độc hại tách trong `maliciousness_status`; chưa tra reputation hiện tại và chưa xác nhận độc hại cho từng file/peer. IP/port, UA hoặc URL path riêng lẻ không phải verdict malware.

R1 có 52 hits, R2 có 69 hits, R3 có 16 hits. R2 không trigger 31 CB2 transactions trên port 6667; gap đã ghi trong test matrix. Các chỉ số hiệu quả chính thức theo [detection_metrics.md](detection_metrics.md) giữ N/A đến khi đủ target labels/cohort; coverage không đổi tên thành recall.

[alert_review.csv](artifacts/alert_review.csv) giữ một dòng cho mỗi cặp transaction/rule đã alert: endpoint, label/Argus row, match status, observation, evidence IDs và lý do chưa gán confusion class. [metric_readiness.csv](artifacts/metric_readiness.csv) ghi target, positive/negative requirement, số alert direct/overlap và trạng thái N/A theo rule. Đây là kết quả review của Lâm sau khi đã nhận kết quả detector, không phải trạng thái chờ Quý viết/chạy detector lần đầu.

## 5. Phần việc tiếp theo của Lâm

- **Test matrix / validation:** review evidence và kết quả đối chiếu được bàn giao cho các case còn mở; ghi rõ phạm vi source-reported và phần tự kiểm chứng.
- **Detection metrics:** nhận alert CSV, nhãn và cohort đánh giá phù hợp từ Quý; đối chiếu TP/FP/TN/FN, tính chỉ số khi đủ căn cứ, phân tích FP/FN và đề xuất cải thiện rule.
- **FND-002 / IOC / ATT&CK:** giữ kết luận hiện có theo CV; cập nhật IOC và mapping từ DNS/behavior evidence bổ sung của Thương/Thi.
- **Tổng hợp tuần 3:** nhận kết quả S04/S13 từ nhóm để so sánh hành vi, mapping và metrics. Thu thập dataset, chạy pipeline/detector và điều tra forensic thuộc các thành viên phụ trách; đó là đầu vào của báo cáo Lâm.

## 6. Sửa theo review trên dev đã cập nhật

- EVD-026..033 cũ của Lâm chuyển sang EVD-048..055; giữ alias theo namespace và kiểm collision với catalog S01/S04/S13.
- LAM-TC-10: HTTP GET/response **45/48**; LAM-TC-11: **63228/63231**; LAM-TC-12: **81166/81169**. Các frame 37/50 và 63221/81158 không được dùng làm HTTP request/response. Nguồn là catalog và packet-validation CSV đã khóa ở dev `89162e8`.
- Chuẩn hóa đường dẫn/hash basis trong input manifest; kiểm lock chấp nhận thay đổi line ending thuần túy nhưng vẫn từ chối sửa nội dung code/CSV.
- S13 là **Botnet-54; malware family chưa xác nhận**, theo [nguồn README đã bàn giao](sources/catalogs/S13_ground_truth.md). Đối chiếu DNS/HTTP first-seen mở rộng, S04/S13 evaluation và bổ sung ground truth nằm ngoài đợt sửa comment này.
