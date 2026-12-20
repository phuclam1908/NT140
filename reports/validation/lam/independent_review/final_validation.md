# Mục 5 — independent review sau PR #17/#19

Snapshot của dev tại `c29d29acfc220bb2c331b750f1a1ab7f0c3552e5`. [Readiness cho 26 cohort](evaluation_readiness.csv) và [metric theo điều kiện xác nhận độc lập](evaluation_metrics.csv) dùng cùng rule lock và split với [kết quả trên artifact của PR #17](../adjudication/evaluation/final_validation.md).

## Phạm vi đã đăng ký

Chọn **S04 RULE-006** vì có catalog kết nối, evidence thí nghiệm và output đầy đủ, đủ nhỏ để reviewer kiểm hết. Lựa chọn sau khi đã biết kết quả development. Cohort bao gồm **toàn bộ 28 cửa sổ có connection start**, 1 ALERT, 21 NO_ALERT và 6 UNKNOWN prediction. Đơn vị là cửa sổ UTC 60 giây theo originator, responder, port, transport, originator thuộc 147.32.0.0/16. Volume tính trên toàn lifecycle của kết nối bắt đầu trong phút. Các phút trống không phải đơn vị detector. Đây là tập development; independent ở đây mô tả nguồn gán nhãn và người review. Chưa có tập hold-out.

[Manifest](population_manifest.json) ghi scope UTC, dataset và rule hash, nguồn output, chiều và hash của [ledger](adjudication_ledger.csv). Đã kiểm SHA-256 của outbound_flow/units.csv trong handoff, lọc toàn bộ RULE-006, đối chiếu tập event ID hai chiều và từng source record với timestamp, direction, rule lock, alert và unit. Census đầy đủ trong artifact; tính đầy đủ của capture và nhãn cần reviewer xác nhận. Mục tiêu là **high originator payload volume**; một phiên IRC của bot vẫn có thể âm với riêng mục tiêu này.

## Ba universe và metric

| Universe | Bằng chứng hiện có | Quyết định cho lượt review độc lập |
|---|---|---|
| Alert | 1/1 alert có proposal dương dựa trên S04-UDP8 | Thi đã ký nhãn POSITIVE; population certification còn thiếu. Precision độc lập N/A |
| Positive | Đã liệt kê 21 NO_ALERT và 6 UNKNOWN prediction để tìm cả missed event | Chưa phân xử toàn population. Recall và F1 N/A |
| Negative | Ba non-alert có proposal âm cho RULE-006, chưa có certified benign controls | Chưa xác minh tất cả negative kể cả trường hợp detector báo. FPR N/A |

Precision 1/1 trong PR #17 vẫn là kết quả có điều kiện theo artifact cho từng RULE-006/007 trên **cùng một flow**. [Independent truth](independent_truth.csv) đã nhận hai quyết định POSITIVE có chữ ký của Thi từ PR #22; xem [biên bản tiếp nhận](review_update.md). PR approval của Thi xác nhận implementation; từng nhãn cần quyết định riêng. Chưa có cohort đủ điều kiện xuất confusion matrix hoặc chạy scoring mới.

## FP/FN và quyết định cần reviewer

[Phiếu quyết định](review_decisions.csv) có tám dòng: hai proposal dương và sáu proposal âm, tách riêng event/rule. RULE-007 được gửi kèm để kiểm bằng chứng chung; số liệu của cohort ưu tiên chỉ lấy RULE-006.

* Thi kiểm intent và target của từng rule: EVD-027/028, frame 448 → 449 → 451 → 464, hướng S04-UDP8 và UTC. Đối chiếu cận payload cho RULE-006 và số gói/thời lượng cho RULE-007. Có chênh 56 gói giữa Zeek và catalog. Chưa xác nhận nguyên nhân hoặc tác động tới nạn nhân.
* Thương kiểm độ phủ ở TCP75 (frame 406–438), TCP156 (256589–256621), TCP1 (14–157991). Catalog ghi 33/33/126 packet cả hai chiều và 3278/3278/7034 frame bytes chiều đi. Ba stream đều EST_FIN, có retransmission và candidate duplicates. Đối chiếu cả các kết nối cùng cửa sổ, handshake/teardown, capture gaps, byte accounting và source start. Nếu chưa thể chứng nhận, ghi UNKNOWN và chỉ rõ phần thiếu.
* Reviewer ghi quyết định POSITIVE/NEGATIVE/UNKNOWN, danh tính, thời gian UTC, lý do, liên kết evidence trên từng dòng hoặc trong PR kèm event ID. Lâm chỉ đưa nhãn vào independent truth khi có direct association và quyết định truy nguồn được. Overlap, lệch chiều và số start không khớp giữ UNKNOWN.
* Chưa có FP/FN độc lập đã xác nhận. Một positive trong non-alert sẽ là FN; một negative trong alert sẽ là FP. Rà toàn bộ 28 unit kể cả ngoài tám dòng ưu tiên. Không suy TN từ NO_ALERT.

## Bàn giao tiếp

Lâm cập nhật truth, ledger và ba attestations theo từng quyết định thật, rồi chạy evaluator hiện có khi từng universe đủ điều kiện. Quý bàn giao benign controls, full outputs và cohort đăng ký cho từng rule, R2-v2 transaction output cùng extraction identity và hold-out với ngưỡng khóa trước. Kiểm source SHA-256, schema, UTC, direction, rule/config lock, source-record binding và split trước scoring. Synthetic chỉ dùng để kiểm logic. Thương hỗ trợ nguồn Argus S13 và timezone khi xét HTTP.

**VALIDATED** cho việc đối chiếu population với frozen output. **PARTIALLY_VALIDATED** cho hai alert trên artifact. **BLOCKED_BY_DATA** cho performance có truth được reviewer xác nhận và generalization. Ba cohort HTTP trên S04 là **NOT_APPLICABLE**.
