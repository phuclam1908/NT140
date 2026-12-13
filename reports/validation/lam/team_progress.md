# Tiến độ nhóm và công việc còn lại

**Adjudication mới của Lâm — 2026-12-10:** đã lập [499-unit ledger](adjudication/README.md), trong đó hai POSITIVE có nguồn độc lập trong published artifacts thuộc một UDP attack flow S04 và hai rule/window decisions; 497 reviewed-unresolved; 54 population units đã được review theo directed flow/time-window và context. Có hai precision point estimates 1/1 trên một alert/rule trong output S04; các metric khác N/A. Annotation hỗ trợ bởi Codex, human approval không được tự nhận. Cần tiếp tục semantic verification/controls/population truth cho phần còn UNKNOWN.

**Cập nhật 2026-12-10:** Đã nhận handoff behavioral-v1.1 từ Quý và kiểm bằng evaluator PR #17 tại `27c354b`: 96.970 capture decisions /15 cohort, 58 synthetic decisions /5 cohort, 234/234 packaged checksums và 16/16 alert crosswalk pass. [Biên bản và kết quả](behavioral/README.md). Việc bàn giao code/config/all-unit outputs đã hoàn tất ở mức artifact; các bước còn lại là independent adjudication, population certification, benign controls, hold-out và external inputs cho raw replay. Bảng ngày 2026-12-09 bên dưới giữ làm snapshot kiểm kê ban đầu.

Đối chiếu ngày 2026-12-09 trên `dev@c541a4038ed1f570f6944b23447c7b33ae7c0ac7`. GitHub cho thấy PR #10–16 đã merge; không có PR mở tại thời điểm bắt đầu lượt kiểm kê này. Phân loại bên dưới nói về artifact/bằng chứng có thể truy cập, không thay lời xác nhận dữ liệu riêng của từng người.

| Thành viên | Đã có trên dev | Cần làm / cần nhận thêm |
|---|---|---|
| Thương — Network Forensics | Catalog S01/S04/S13; DNS S01; PE inventories; packet validation 289 alert; handoff tuần 3 | Full Argus S13 + kiểm clock bằng directed tuple/connection start; ICMP capture S04; hỗ trợ adjudication exact-unit; hoàn thiện mapping S13 sang extraction Quý và reviewer acceptance cho TShark renders/GUI |
| Thi — Malware Communication | PR #13: timeline 24 sự kiện, S04/S13 communication và tám ảnh Wireshark; S13 family/fast-flux giữ unconfirmed | Review chức năng C2 của AJAX, tính độc hại/benign alternatives của transfer, evidence cho ground-truth ledger; chưa thấy artifact modern Lumma/AgentTesla trong snapshot nếu nhánh đó vẫn thuộc kế hoạch nhóm |
| Quý — Traffic & Detection | PR #14: runner đa scenario và analytics; PR #15: R2-v2 in-sample; baseline preserved; audit đã phân biệt lịch sử | Ba behavioral modules mới: chưa thấy code/output/contract trong dev hoặc danh sách nhánh; cần bàn giao theo [handoff](handoff_to_quy.md), all-unit outputs, frozen thresholds, benign/hold-out và v2 transaction outputs |
| Lâm — Threat Intel & Detection Validation | PR #12/#16: registry, IOC/ATT&CK và Week 3 integration đã merge; bộ Mục 5 này bổ sung pipeline evaluation, readiness và ledger | Independent exact-unit adjudication, xác nhận universe, review input mới và cập nhật measured metrics khi đủ evidence; không nhận làm thay detector/forensic của thành viên khác |

Nguồn chính: [handoff Thương](../../week3/thuong/handoff.md), [hành vi Thi](../../week3/thi/cross_scenario_behavior_evidence.md), [handoff Quý](../../week3/quy/handoff_to_lam.md), [dataset inventory Quý](../../week3/quy/dataset_inventory.md), [tổng kết Lâm đã nghiệm thu](../../week3/lam/README.md).

## Các mục audit cũ đã được xử lý

- INT-001/002: branch integration và EVD collision đã được xử lý qua PR #12–16. `EVD-048..055` đã có trong registry; không mở lại như blocker hiện hành.
- INT-003: FND-010..014 cùng CAND/NOTE đã được Lâm cấp trong PR #16.
- INT-004/005/006: README chuẩn hóa S01/S04/S13; family S13 unconfirmed; hồ sơ cũ được supersede và `nocomcom.com` là tên dùng hiện hành. Không sửa âm thầm file lịch sử.
- INT-009: báo cáo tuần 3 của Thi/Lâm đã merge. Không dùng bảng `independent_audit/integration_blockers.csv` lịch sử để kết luận các báo cáo này còn thiếu.
- INT-007 vẫn bị chặn bởi ground truth/controls; INT-008 mới được xác minh một phần qua packet/tuple/time, không có nghĩa đã đủ maliciousness truth.

## Ưu tiên từ snapshot ban đầu

1. Quý xác nhận ba module thực và output all-unit/version locks. Lâm có thể kiểm schema/provenance ngay khi nhận.
2. Nhóm cung cấp full Argus S13, nguồn checksum và evidence timezone; thêm benign HTTP/behavioral controls cùng features. Source hash tính được từ file chưa tự là xác minh độc lập với nguồn tin cậy.
3. Thương/Thi/Lâm adjudicate các alert và missed candidates: AJAX, CB2, MZ, `/inst.exe`, DNS/UDP; chốt positive/negative universes đúng unit.
4. Đăng ký hold-out độc lập, khóa config trước test, chạy framework; giữ phần thiếu dữ liệu là N/A và công bố failure cases.

Ưu tiên 1 đã được kiểm chứng bằng handoff ngày 2026-12-10; ưu tiên 2–4 còn phụ thuộc dữ liệu/ground truth. Ba module thực gồm Beaconing, DNS Anomaly và Outbound Flow; phạm vi năm rule RULE-004..008 được lưu trong bộ behavioral riêng.

Trạng thái tổng thể: **VALIDATED** cho tính nhất quán/hash của các artifact được kiểm; **PARTIALLY_VALIDATED** cho các chuỗi hành vi source/packet-supported; **BLOCKED_BY_DATA** cho malicious/benign performance và independent generalization. Không tuyên bố full scientific validation.
