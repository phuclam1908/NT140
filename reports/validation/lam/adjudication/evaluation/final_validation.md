# Mục 5 — Final detection validation

Kết quả được tạo từ rule/config khóa hash, ledger và cohort attestations; số hits và packet-supported không được dùng làm TP.

- Cohorts: 26; trạng thái: `{"BLOCKED_BY_DATA": 21, "NOT_APPLICABLE": 3, "PARTIALLY_VALIDATED": 2}`.
- Confusion matrices đủ nhãn: 0. CSV chỉ có header nếu chưa có cohort đủ điều kiện.
- VALIDATED của một cohort hold-out không chứng minh generalization ngoài phạm vi dataset và target đã đăng ký.
- Kiểm thử engine bằng fixture được lưu riêng trong tests; không trộn vào số đo thực.

**S04 RULE-006 và RULE-007.** Mỗi rule có 1/1 alert khớp cùng một đợt UDP flood. Precision có điều kiện trên artifact development, chờ reviewer xác nhận. Section 4 xét originator trong 147.32.0.0/16. Cửa sổ 60 giây chọn kết nối theo thời điểm bắt đầu. Volume và tốc độ dùng toàn thời gian sống của kết nối. [Frame, flow và hai nhãn](../README.md).

| Cohort | Status | Precision | Recall | F1 | FPR | Generalization |
|---|---|---|---|---|---|---|
| S01:RULE-004 | BLOCKED_BY_DATA | N/A | N/A | N/A | N/A | IN_SAMPLE |
| S01:RULE-005 | BLOCKED_BY_DATA | N/A | N/A | N/A | N/A | IN_SAMPLE |
| S01:RULE-006 | BLOCKED_BY_DATA | N/A | N/A | N/A | N/A | IN_SAMPLE |
| S01:RULE-007 | BLOCKED_BY_DATA | N/A | N/A | N/A | N/A | IN_SAMPLE |
| S01:RULE-008 | BLOCKED_BY_DATA | N/A | N/A | N/A | N/A | IN_SAMPLE |
| S01:T1071.001:baseline:development | BLOCKED_BY_DATA | N/A | N/A | N/A | N/A | IN_SAMPLE |
| S01:T1071.001_R2_V2:development | BLOCKED_BY_DATA | N/A | N/A | N/A | N/A | IN_SAMPLE |
| S01:T1105:baseline:development | BLOCKED_BY_DATA | N/A | N/A | N/A | N/A | IN_SAMPLE |
| S01:T1571:baseline:development | BLOCKED_BY_DATA | N/A | N/A | N/A | N/A | IN_SAMPLE |
| S04:RULE-004 | BLOCKED_BY_DATA | N/A | N/A | N/A | N/A | IN_SAMPLE |
| S04:RULE-005 | BLOCKED_BY_DATA | N/A | N/A | N/A | N/A | IN_SAMPLE |
| S04:RULE-006 | PARTIALLY_VALIDATED | 1.0 | N/A | N/A | N/A | IN_SAMPLE |
| S04:RULE-007 | PARTIALLY_VALIDATED | 1.0 | N/A | N/A | N/A | IN_SAMPLE |
| S04:RULE-008 | BLOCKED_BY_DATA | N/A | N/A | N/A | N/A | IN_SAMPLE |
| S04:T1071.001:baseline:development | NOT_APPLICABLE | N/A | N/A | N/A | N/A | IN_SAMPLE |
| S04:T1105:baseline:development | NOT_APPLICABLE | N/A | N/A | N/A | N/A | IN_SAMPLE |
| S04:T1571:baseline:development | NOT_APPLICABLE | N/A | N/A | N/A | N/A | IN_SAMPLE |
| S13:RULE-004 | BLOCKED_BY_DATA | N/A | N/A | N/A | N/A | IN_SAMPLE |
| S13:RULE-005 | BLOCKED_BY_DATA | N/A | N/A | N/A | N/A | IN_SAMPLE |
| S13:RULE-006 | BLOCKED_BY_DATA | N/A | N/A | N/A | N/A | IN_SAMPLE |
| S13:RULE-007 | BLOCKED_BY_DATA | N/A | N/A | N/A | N/A | IN_SAMPLE |
| S13:RULE-008 | BLOCKED_BY_DATA | N/A | N/A | N/A | N/A | IN_SAMPLE |
| S13:T1071.001:baseline:development | BLOCKED_BY_DATA | N/A | N/A | N/A | N/A | IN_SAMPLE |
| S13:T1071.001_R2_V2:development | BLOCKED_BY_DATA | N/A | N/A | N/A | N/A | IN_SAMPLE |
| S13:T1105:baseline:development | BLOCKED_BY_DATA | N/A | N/A | N/A | N/A | IN_SAMPLE |
| S13:T1571:baseline:development | BLOCKED_BY_DATA | N/A | N/A | N/A | N/A | IN_SAMPLE |

Chi tiết lý do riêng từng metric: [evaluation_metrics.csv](evaluation_metrics.csv). Đầu vào cần bổ sung: [evaluation_readiness.csv](evaluation_readiness.csv), [dataset_inventory.csv](../../dataset_inventory.csv). Protocol và tiến độ nhóm: [evaluation_protocol.md](../../evaluation_protocol.md), [team_progress.md](../../team_progress.md).

**Kết luận hiện tại:** chỉ xác nhận phần mà các trường status/coverage thực sự hỗ trợ. Thiếu độc lập, thiếu positive/negative universe hoặc leakage giữ N/A; không tuyên bố full scientific validation.
