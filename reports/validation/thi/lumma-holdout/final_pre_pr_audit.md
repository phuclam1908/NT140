# Final pre-PR audit · Lumma hold-out

**PASS cho bộ handoff kỹ thuật đã sửa. BLOCKED cho ground truth, metrics, exact historical replay và xác nhận đăng ký bất biến trước run.**

PR #23 chỉ công bố hai tài liệu tóm tắt kỹ thuật (`final_pre_pr_audit.md` và `reviewer_checklist.md`). Toàn bộ implementation và bằng chứng chi tiết nằm trong bộ handoff riêng. Các kết quả PASS về crosswalk, regression tests, summary và checksum được kiểm trên bộ handoff đã xác minh, với đầy đủ tệp cần thiết để reviewer kiểm lại.

| Hạng mục | Kết quả | Căn cứ |
|---|---|---|
| Crosswalk 425/425 | PASS | 393 window decisions và 32 HTTP decisions. 189 unit hai chiều, 0 trùng khóa, mơ hồ hoặc unmatched. Đảo/xáo thứ tự và thay trạng thái prediction trong bộ nhớ cho cùng crosswalk theo event ID. |
| T1571 | PASS | Tám request TCP/80, thuộc allowlist hiệu lực 80/443/8080. Tám target-negative trong census hiện có. Benign controls cần xác nhận riêng. |
| Hai favicon T1105 | PASS | Với cả hai cặp, request/response nối hai chiều, Referer khớp trang mẹ, chunk cuối là 0, gzip giải mã thành cùng HTML đóng đủ 555 byte. Không thấy attachment, redirect, script hay object nhúng, mất segment hoặc overlap xung đột. Căn cứ đủ cho NEGATIVE của hai transaction đã quan sát. |
| Proposal và historical binding | PASS | 425/425 khớp historical ledger, source hash/record, unit, lock và mapping. 0 POSITIVE, 16 NEGATIVE, 409 UNKNOWN. Reviewer và decision UTC để trống. |
| Tái tạo evidence | FAIL trước sửa → PASS | Bỏ logic auto-label. Đầu ra máy dùng tên generated riêng. Regression tests kiểm review và crosswalk giữ nguyên byte, cả khi thấy mapping lỗi. |
| Summary, UTF-8 và report | FAIL trước sửa → PASS | Summary đếm trực tiếp từ CSV. Khôi phục 26 rationale tiếng Việt và hợp nhất phần HTTP. Các receipt cũ được giữ riêng theo provenance. |
| Checksum handoff | PASS | SHA-256 của ZIP khớp giá trị đã công bố và file sidecar. Cả 33 mục trong manifest đều khớp. |
| Privacy và reproducibility | PASS cho bản tóm tắt public | Không phát hiện giá trị token HTTP đã quan sát trong handoff. Code dùng tham số đường dẫn. Private evidence còn chứa định danh mạng và thuộc phạm vi chia sẻ có kiểm soát. |
| Population certification theo Lâm | BLOCKED | 0/9 manifest độc lập hợp lệ trong cohort registry. Artifact census và source hash đã kiểm. Registry cohort còn thiếu certification reviewer, nguồn truth và universe. |
| Immutable pre-run registration | BLOCKED | Local PR registry khớp byte. Chưa có bằng chứng pre-registration bất biến. |
| Exact historical replay | BLOCKED | Thiếu quyền truy cập 17 log gốc đúng hash. Receipt hiện có xác minh fresh semantic replay. |

## Điều kiện certification và metric

T1571 là ứng viên cho chứng nhận **census** tám transaction HTTP quan sát sau khi reviewer xác nhận direct evidence, phạm vi và population manifest. Nếu reviewer ký cả tám target-negative, ký population và xác nhận đầy đủ empty alert/positive universe trong scope này, Precision và Recall vẫn N/A vì mẫu số bằng 0. F1 vẫn N/A. FPR chỉ có thể tính khi có negative universe phù hợp hợp đồng gồm benign HTTP cùng feature visibility, cả port chuẩn và phi chuẩn. Tám target-negative hiện tại không đủ chứng minh universe đó. Confusion matrix còn cần đủ cả ba universe.

T1105 và hai profile C2 vẫn có UNKNOWN. Năm behavioral profile vẫn cần evidence cấp window, truth và controls. Nếu population được chứng nhận, một empty alert universe có thể được xác nhận từ census đầy đủ, nhưng Precision vẫn N/A. Với các profile còn UNKNOWN, evaluator chặn chứng nhận positive/negative completeness. Chưa có metric được công bố.

Ba fresh source records, gồm một conn và hai DNS, còn thiếu exact directed packet match. Mọi window decision vẫn có ít nhất một anchor và một khóa window duy nhất. Capture bao phủ 17,3% cửa sổ một giờ. TLS/QUIC giới hạn quan sát nội dung. Cả ba giới hạn cần xuất hiện trong review. [Hợp đồng evaluator](https://github.com/phuclam1908/NT140/blob/c29d29acfc220bb2c331b750f1a1ab7f0c3552e5/reports/validation/lam/evaluation_protocol.md)

Final audit dùng receipt có sẵn cho extraction và detector. Chỉ kiểm packet từ PCAP cho response completeness, body và quét token trong phạm vi HTTP đã review. Khi kiểm lại ZIP, crosswalk có 425 event ID lịch sử và 425 event ID fresh duy nhất, gồm 393 window decisions và 32 HTTP decisions. Cả 3 regression tests chạy thành công. Summary tạo lại từ CSV trong thư mục tạm khớp nội dung JSON trong ZIP.

## Kiểm tra bộ handoff riêng

**ZIP:** `NT140-Lumma-Thi-Forensic-Handoff-v1.zip`

**SHA-256:** `776e405b9f6df69ef5ae7ac235069b19148541e4822d1e023d8bf88b1db9c904`

1. Nhận `NT140-Lumma-Thi-Forensic-Handoff-v1.zip` và file `.sha256` qua kênh review nội bộ. Trong thư mục chứa ZIP, chạy `sha256sum -c NT140-Lumma-Thi-Forensic-Handoff-v1.zip.sha256` (Linux/WSL), hoặc `Get-FileHash -Algorithm SHA256 ./NT140-Lumma-Thi-Forensic-Handoff-v1.zip` (PowerShell). Đối chiếu SHA-256 với giá trị ở trên trước khi giải nén.
2. Giải nén vào thư mục riêng ngoài Git. Từ thư mục chứa `SHA256SUMS`, chạy `sha256sum -c SHA256SUMS` (Linux/WSL) và xác nhận đủ 33/33 mục `OK`.
3. Từ cùng thư mục, chạy `python3 -B -m unittest -v test_assemble_draft` (Linux/WSL) hoặc `python -B -m unittest -v test_assemble_draft` (PowerShell). Kết quả mong đợi là `Ran 3 tests` và `OK`.

ZIP và bằng chứng chi tiết chỉ được chia sẻ qua kênh review nội bộ đã được phép. Raw PCAP và raw Zeek logs được lưu riêng trong workspace nội bộ.
