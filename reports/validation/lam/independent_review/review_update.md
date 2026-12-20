# Tiếp nhận quyết định S04 và protocol selective evaluation

Đã nhập hai quyết định POSITIVE của `thithikawaii`, ký lúc `2026-12-19T01:07:02Z`, từ PR #22 commit `6909a8fd2a5b801dd308ef5dc0b2d9e5b8182d89`. Nguồn CSV nguyên byte nằm tại `sources/thi_signed_decisions.csv`; receipt ghi commit và SHA-256. Hai quyết định là một quan sát S04-UDP8, development split. Không sửa snapshot adjudication cũ.

Chạy lại từ gốc checkout: `python -B -m scripts.import_signed_s04_review`. Script đối chiếu event, dataset, source hash/record, interval, direction, unit, prediction và frozen rule lock trước khi nhập. Truth chuẩn hóa có liên kết ngược tới từng record trong CSV đã ký. Ledger 28 window RULE-006 hiện có 1 POSITIVE và 27 UNKNOWN; phiếu tám proposal có 2 POSITIVE đã xác nhận và 6 proposal âm còn chờ review. Prediction của RULE-006 là **1 ALERT, 21 NO_ALERT, 6 UNKNOWN**.

## Quy tắc tính sau khi đủ chứng nhận

Theo đồng thuận ở PR #20: prediction UNKNOWN là abstention, không được tính thành TN hoặc FN. Truth UNKNOWN là nhãn chưa phân xử và không được suy thành NEGATIVE.

| Số đo | Mẫu số và xử lý UNKNOWN |
|---|---|
| Precision | TP/(TP+FP), cần đầy đủ alert universe với truth độc lập; prediction UNKNOWN không phải alert |
| Selective recall | TP/(TP+FN) trên positive có prediction ALERT/NO_ALERT; báo riêng số positive bị abstain và positive decision coverage |
| Recall toàn population | N/A nếu còn positive bị abstain, trừ khi nhóm đăng ký trước quy tắc tính riêng; không đổi abstain thành FN |
| Selective FPR | FP/(FP+TN) trên negative có prediction ALERT/NO_ALERT; cần certified negative universe và negative decision coverage |
| FPR toàn population | N/A khi negative còn abstain hoặc chưa chứng nhận đầy đủ |
| Selective F1 | 2TP/(2TP+FP+FN), cùng phạm vi quyết định với selective precision/recall |
| Confusion matrix | Chỉ cho decision subset đã chứng nhận, ghi rõ selective scope; full matrix cần không còn truth/prediction UNKNOWN |

Decision coverage = số ALERT/NO_ALERT chia tổng population; S04 RULE-006 là 22/28 = 78,57%. Abstention rate = 6/28 = 21,43%. Negative decision coverage = số negative có ALERT/NO_ALERT chia tổng negative đã chứng nhận; hiện N/A. Mẫu số bằng 0 trả N/A.

Evaluator xuất `selective_recall`, `selective_fpr` và `selective_f1` trong `evaluation_metrics.csv` khi có đủ chứng nhận cho mẫu số tương ứng. Cột `positive_decision_coverage` và `negative_decision_coverage` cho biết tỷ lệ có quyết định trên từng nhóm nhãn. Confusion matrix có phạm vi `SELECTIVE_DECISIONS_ONLY` khi population đã phân xử đầy đủ và còn abstention. S04 vẫn chờ chứng nhận population và các universe nên các metric hiệu năng độc lập giữ N/A.

## Đầu vào còn thiếu

- RULE-004/008: full `units.csv` S01/S13 cùng extraction identity; chưa tính recall chính thức.
- R2_V2: normalized transaction decisions đúng frozen lock; không dùng baseline flags thay thế.
- PR #23: ZIP nội bộ có SHA-256 `776e405b9f6df69ef5ae7ac235069b19148541e4822d1e023d8bf88b1db9c904`; chưa tìm thấy trong workspace đã kiểm. Không ký chứng nhận từ hai tài liệu tóm tắt.
- Ba quyết định ngữ nghĩa ở README ground truth vẫn chờ nhóm; chưa đổi nhãn.
