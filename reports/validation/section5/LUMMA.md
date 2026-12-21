# Phần mở rộng thực nghiệm — Lumma Stealer

## Mục tiêu và dữ liệu

Phần mở rộng kiểm tra khả năng đưa dữ liệu của một ca khác vào các profile NT140 đã khóa, từ extraction và mapping event tới evaluator. Đầu vào là PCAP của bài thực hành ghi ngày 2026-01-31, SHA-256 f755444d0b6eac847e07b73dea0774084b232d8577f536547a12f39b959d7833. Theo [split registry](../../evaluation_datasets/quy/split_registry.json), capture diễn ra ngày 27/01/2026 UTC, từ 23:04:03.908927 đến 23:14:27.834350. Handoff đăng ký Lumma ở split hold-out. Vì nhóm chưa có bằng chứng đăng ký bất biến trước run, báo cáo gọi đây là **hold-out candidate**.

Có hai kết quả tái lập kỹ thuật bổ sung nhau. Receipt lịch sử trong reviewer-replay archive xác minh **exact parity**, 425 decision, 57 file trùng byte, 0 log hash mismatch và tám receipt evaluator khớp. Hai execution logs chỉ khác đường dẫn. Gói portable thiếu byte của 17 log gốc, nên receipt đó xác minh lần chạy đã ghi nhận và chưa thể tự tái lập exact logs trên máy hiện tại. Fresh semantic replay của Thi có crosswalk **425/425**, gồm 393 window decisions và 32 HTTP decisions theo profile trên 189 unit logic. Ba fresh source records vẫn thiếu exact directed packet match, dù có anchor cấp window. Rule locks được giữ nguyên.

## Hành vi quan sát được và phạm vi MITRE ATT&CK

- Hai HTTP GET trả HTML với JavaScript fingerprint. Hai POST tương ứng gửi dữ liệu fingerprint về cùng route và nhận phản hồi HTTP 200. Bằng chứng packet đủ để mô tả thu thập và gửi fingerprint trong trình duyệt. Nó chưa quy được traffic đó cho tiến trình Lumma hoặc chứng minh giao lệnh, lưu kết quả hay C2 ở từng transaction.
- **T1071.001** là giả thuyết cấp ca từ HTTP fingerprint và ngữ cảnh endpoint. Baseline và R2-v2 vẫn giữ UNKNOWN ở các transaction cần quy kết C2. **T1082** là ánh xạ gián tiếp từ thuộc tính hệ thống và phần cứng trong fingerprint. PCAP không cho biết cơ chế lấy dữ liệu hoặc tiến trình.
- Hai favicon có Referrer liên kết với trang fingerprint và response HTML 404 đầy đủ, 555 byte sau giải mã. Đề xuất target-negative T1105 cho hai response này có căn cứ nội dung. Hai GET có script inline và hai POST có reply ngắn vẫn cần phân xử phạm vi công cụ/payload ingress.
- Có các quan sát DNS, TLS/QUIC và một số phân bố byte inbound/outbound bất đối xứng. Chúng là dấu vết cho phân tích tiếp. Chưa có bằng chứng để xác nhận T1071.004, T1573, T1041 hoặc T1105 từ lưu lượng mã hóa. Cả tám HTTP transaction trong census dùng TCP/80, nên T1571 đã xác nhận tám target-negative trong scope cleartext.

## Áp dụng detector theo profile

| Profile | Unit | ALERT / NO_ALERT / UNKNOWN | Kết quả và giới hạn |
|---|---:|---:|---|
| RULE-004 | 74 window | 0 / 73 / 1 | Có một abstention. Quan sát 17,3% cửa sổ một giờ và thiếu xác nhận cadence trọn kỳ. |
| RULE-005 | 1 window | 0 / 1 / 0 | DNS lookup đã quan sát. Chưa xác nhận anomaly target hoặc DNS C2. Cửa sổ một giờ chỉ quan sát một phần. |
| RULE-006 | 106 window | 0 / 106 / 0 | Profile đo outbound payload ở scope frozen. TLS/QUIC và biên capture hạn chế diễn giải lượng dữ liệu và hành vi. |
| RULE-007 | 106 window | 0 / 106 / 0 | Profile đo tổ hợp packet count, duration, rate và reply ratio trên connection. Cần scope và evidence trực tiếp để kết luận về target. |
| RULE-008 | 106 window | 0 / 106 / 0 | Thông lượng và hướng truyền là đặc trưng đầu vào. Nội dung truyền và ngữ nghĩa exfiltration còn thiếu. |
| T1571 baseline | 8 HTTP | 0 / 8 / 0 | Tám TCP/80 nằm trong allowlist của đúng lock. Tám target-negative đã xác nhận. |
| T1105 baseline | 8 HTTP | 0 / 8 / 0 | Bốn target-negative proposals, bốn UNKNOWN. Hai favicon HTML 404 là hai trong bốn proposal âm. |
| T1071.001 baseline | 8 HTTP | 0 / 8 / 0 | Hai target-negative proposals, sáu UNKNOWN. Không suy từ HTTP fingerprint sang confirmed C2. |
| T1071.001 R2-v2 | 8 HTTP | 0 / 8 / 0 | Hai target-negative proposals, sáu UNKNOWN. Native experimental lock riêng, không dùng baseline thay thế. |

Tổng **0 ALERT / 424 NO_ALERT / 1 UNKNOWN** trên 425 quyết định của chín profile. Coverage quan sát là **424/425 (99,76%)**. Pipeline xử lý được nguồn frozen trong capture quan sát.

Với **T1571**, reviewer xác nhận tám giao dịch cleartext TCP/80 là target-negative trong phạm vi quan sát. Frozen predictions có **0 ALERT, 8 NO_ALERT, coverage 8/8** và 0 abstention. **FPR và selective FPR là N/A** vì cả tám giao dịch đều dùng cổng trong allowlist. Protocol yêu cầu đối chứng benign HTTP trên cả cổng chuẩn và phi chuẩn với cùng mức quan sát. Precision, Recall và F1 là N/A do mẫu số bằng 0. Tám profile còn lại giữ N/A ở các metric chưa đủ điều kiện.

Capture quan sát khoảng 623,925 giây. Không thể ngoại suy từ một cửa sổ, host slice hay cleartext request sang toàn ca. Kết quả hiện có cho thấy khả năng tái lập và áp dụng adapter trên dữ liệu mới. Đánh giá hiệu năng ngoài development cần truth đã ký, population đúng scope và bằng chứng preregistration.

[PR #23 · audit forensic](../thi/lumma-holdout/final_pre_pr_audit.md) · [PR #23 · checklist](../thi/lumma-holdout/reviewer_checklist.md) · [Evaluator contract](../lam/evaluation_protocol.md)
