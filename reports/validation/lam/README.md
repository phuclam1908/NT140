# Mục 5 — Benign vs Malicious & Detection Validation

Lâm · Snapshot `dev@c541a4038ed1f570f6944b23447c7b33ae7c0ac7` · 2026-12-09.

Cập nhật adjudication ngày 2026-12-10: [ground-truth ledger và kết quả có điều kiện](adjudication/README.md) có 499 unit, hai POSITIVE cho cùng một flow S04 ở RULE-006/007; 497 reviewed-unresolved; 54 population units S04 đã có đối chiếu flow/time-window cụ thể. Precision 1/1 mỗi rule chỉ áp dụng trên một emitted alert trong frozen output S04; Recall/F1/FPR vẫn N/A. Annotation là AI-assisted published-artifact review, không tự nhận human approval hoặc raw-PCAP verification.

Điểm vào: [tiến độ cả nhóm](team_progress.md), [final validation của snapshot import](final_validation.md), [validation behavioral đã nhận](behavioral/README.md), [protocol](evaluation_protocol.md), [hợp đồng bàn giao Quý](handoff_to_quy.md).

Đây là bộ đánh giá bổ sung cho Mục 5. Các báo cáo IOC/ATT&CK, historical baseline và ma trận Week 3 giữ nguyên. Số hits hoặc `packet-supported` không được đổi thành Precision.

| Sản phẩm | Nội dung |
|---|---|
| [evaluation_readiness.csv](evaluation_readiness.csv) | 20 cohorts: 9 HTTP baseline, 9 vị trí chờ ba behavioral modules, 2 R2-v2 in-sample |
| [adjudication_ledger.csv](adjudication_ledger.csv) | 426 cặp event/rule từ nguồn thật; 289 alert và 137 cặp không alert; toàn bộ truth hiện là UNKNOWN |
| [evaluation_metrics.csv](evaluation_metrics.csv) | TP/FP/TN/FN và metric theo điều kiện riêng; hiện N/A với lý do cụ thể |
| [confusion_matrices.csv](confusion_matrices.csv) | Chỉ có header hiện tại: chưa có cohort thật đủ nhãn, không tạo matrix giả |
| [case_analysis.md](case_analysis.md), [case_review.csv](case_review.csv) | Phân biệt candidate FP/FN với verdict có ground truth; giữ AJAX, installer, MZ, CB2 và controls chưa xác nhận |
| [dataset_inventory.csv](dataset_inventory.csv) | Full Argus, timezone, controls, positive universe, hold-out và module outputs |
| [cohorts.json](cohorts.json), [rule config](../../../configs/lam_evaluation.json) | Khóa unit/target/direction/version và khai báo completeness có reviewer |
| [source_lock.json](source_lock.json), [source_manifest.json](source_manifest.json), [evaluation_input_manifest.json](evaluation_input_manifest.json) | 30 upstream Git blobs; hash nguồn, code/config, ledger và evidence |

Kết quả của snapshot import ban đầu: **17 BLOCKED_BY_DATA**, **3 NOT_APPLICABLE** (HTTP S04), **0 measured confusion matrices**. Phần kiểm tra cấu trúc/provenance của artifact được xác minh; maliciousness và khả năng khái quát chưa đủ ground truth. Tại thời điểm lập snapshot này, ba tên module thực của Quý chưa xuất hiện trên dev/danh sách nhánh được kiểm; `BEHAVIORAL_PENDING_1..3` là vị trí chờ lịch sử. Kết quả tiếp nhận các rule thực ngày 2026-12-10 được lưu riêng trong [behavioral validation](behavioral/README.md).

## Tái lập trên checkout đầy đủ

```bash
python3 scripts/prepare_lam_evaluation.py
python3 scripts/lam_evaluation.py --out reports/validation/lam/generated/replay
python3 -m unittest discover -s tests -p 'test_lam_evaluation.py' -v
```

Với source checkout ở vị trí khác, thêm `--repo-root /path/to/checkout` vào hai script; preparer đọc `source_lock.json` và từ chối nội dung upstream khác snapshot. Có thể thêm `--data-root /path/to/data-root` để kiểm kê thư mục `data/raw` và `datasets` ngoài checkout. Script không tải PCAP, chạy detector hay gán maliciousness.

Preparer chỉ tái tạo ledger import chưa chỉnh sửa. Nếu reviewer đã chỉnh ledger, preparer sẽ từ chối ghi đè; dùng evaluator với `--ledger`, `--cohorts`, `--config` và `--out` mới. Tạo bản ledger/cohort mới khi có adjudication thay vì sửa nguồn lịch sử. Output mặc định của evaluator ở `generated/`; snapshot hiện tại được giữ riêng trong các file ở thư mục này.

Ví dụ workflow nhận thêm dữ liệu và điều kiện chứng nhận coverage nằm trong [handoff_to_quy.md](handoff_to_quy.md). Chỉ thay N/A khi đúng tập sự kiện, đúng đơn vị và đủ bằng chứng cho chính metric đó.

## Follow-up review PR #17 — 2026-12-10

Đã chặn sử dụng cờ HTTP baseline để scoring R2-v2 và bổ sung independent population manifest đối chiếu toàn bộ in-scope extraction records. Regression tests bao gồm omitted non-alert positives/negatives, manifest scope/hash/size và positive-only Recall. Quy trình đầy đủ nằm trong [protocol](evaluation_protocol.md). Các metric thực vẫn N/A; không tạo independent truth hoặc population certificate cho dữ liệu chưa đủ nhãn.

Đã nhận full extracted handoff của [PR #19](https://github.com/phuclam1908/NT140/pull/19) với Beaconing (RULE-004), DNS Anomaly (RULE-005) và Outbound Flow (RULE-006–008): 234/234 packaged checksums pass; evaluator hiện tại bind thành công 96.970 capture và 58 synthetic decisions, 16/16 alert crosswalk hợp lệ. [Biên bản, metrics và input manifests riêng](behavioral/README.md) giữ provenance và lệnh tái lập. Baseline import 20 cohort cũ giữ nguyên. Ground truth của các decision mới vẫn UNKNOWN, metric N/A; thiếu independent truth/population certification, benign controls và hold-out.
