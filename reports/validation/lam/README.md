# Mục 5 — Benign vs Malicious & Detection Validation

Lâm · Snapshot `dev@c541a4038ed1f570f6944b23447c7b33ae7c0ac7` · 2026-12-09.

Điểm vào: [tiến độ cả nhóm](team_progress.md), [final validation](final_validation.md), [protocol](evaluation_protocol.md), [hợp đồng bàn giao Quý](handoff_to_quy.md).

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

Kết quả hiện tại: **17 BLOCKED_BY_DATA**, **3 NOT_APPLICABLE** (HTTP S04), **0 measured confusion matrices**. Phần kiểm tra cấu trúc/provenance của artifact được xác minh; maliciousness và khả năng khái quát chưa đủ ground truth. Ba tên module thực của Quý chưa xuất hiện trên dev/danh sách nhánh được kiểm; `BEHAVIORAL_PENDING_1..3` chỉ là vị trí chờ, không phải detector đã tồn tại.

## Tái lập trên checkout đầy đủ

```bash
python3 scripts/prepare_lam_evaluation.py
python3 scripts/lam_evaluation.py --out reports/validation/lam/generated/replay
python3 -m unittest discover -s tests -p 'test_lam_evaluation.py' -v
```

Với source checkout ở vị trí khác, thêm `--repo-root /path/to/checkout` vào hai script; preparer đọc `source_lock.json` và từ chối nội dung upstream khác snapshot. Có thể thêm `--data-root /path/to/data-root` để kiểm kê thư mục `data/raw` và `datasets` ngoài checkout. Script không tải PCAP, chạy detector hay gán maliciousness.

Preparer chỉ tái tạo ledger import chưa chỉnh sửa. Nếu reviewer đã chỉnh ledger, preparer sẽ từ chối ghi đè; dùng evaluator với `--ledger`, `--cohorts`, `--config` và `--out` mới. Tạo bản ledger/cohort mới khi có adjudication thay vì sửa nguồn lịch sử. Output mặc định của evaluator ở `generated/`; snapshot hiện tại được giữ riêng trong các file ở thư mục này.

Ví dụ workflow nhận thêm dữ liệu và điều kiện chứng nhận coverage nằm trong [handoff_to_quy.md](handoff_to_quy.md). Chỉ thay N/A khi đúng tập sự kiện, đúng đơn vị và đủ bằng chứng cho chính metric đó.

## Kiểm chứng framework

[validation_checks.csv](validation_checks.csv) ghi 30 source locks, 21 tests evaluation và kết quả toàn snapshot: **271 passed, 2 skipped (Scapy), 13 subtests passed**. Hai lần import/evaluation độc lập tạo 12 output giống byte. Đây là kiểm chứng implementation/provenance; không phải kết quả Precision/Recall trên malware.
