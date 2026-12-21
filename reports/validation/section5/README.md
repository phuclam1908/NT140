# 5. Experimental Evaluation

## 5.1 Phạm vi và phương pháp

CTU-13 S01, S04 và S13 là development. CTU6 là validation control theo clock tương đối. Lumma vẫn là hold-out candidate do thiếu preregistration bất biến. Evaluator kiểm exact frozen population, detection unit, rule lock, nguồn nhãn độc lập và từng universe. Prediction UNKNOWN là abstention. Truth UNKNOWN giữ nguyên khi evidence cùng target và unit chưa đủ.

## 5.2 Kết quả chính thức

| Cohort | Scope | TP | TN | FP | FN | Precision | Recall | F1 | Full FPR | Selective FPR | Coverage | Abstention |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| S04 RULE-006 | Development | 1 | N/A | 0 | N/A | 1/1 | N/A | N/A | N/A | N/A | 22/28 | 6/28 |
| S04 RULE-007 | Development | 1 | N/A | 0 | N/A | 1/1 | N/A | N/A | N/A | N/A | 28/28 | 0/28 |
| CTU6 RULE-006 | Validation control | 0 | 263 | 0 | 0 | N/A | N/A | N/A | N/A | 0/263 | 263/273 | 10/273 |
| Lumma T1571 | Hold-out candidate | 0 | 8 | 0 | 0 | N/A | N/A | N/A | N/A | N/A | 8/8 | 0/8 |

S04 có 1 TP và 0 FP trong alert universe của mỗi rule. Hai alert thuộc cùng một flow development. Precision 1/1 có mẫu số một và không hỗ trợ khái quát hóa. Mỗi rule giữ 27 truth UNKNOWN, nên TN, FN, Recall, F1, FPR và matrix đầy đủ là N/A.

CTU6 có 273 target negatives trong capture clock tương đối, gắn với 1.200 Zeek records và cận byte của cặp IP có hướng. Evaluator trả selective FPR 0/263, negative decision coverage 263/273 và selective confusion matrix có 263 TN. Mười abstention thuộc negative universe nên full FPR là N/A. Precision, Recall và F1 là N/A do lớp dương và alert universe rỗng.

Lumma T1571 có 0 ALERT, 8 NO_ALERT và coverage 8/8 trong tám giao dịch cleartext TCP/80 vào ngày 27/01/2026 UTC. Các ô đếm TP, TN, FP và FN chỉ mô tả tám giao dịch này. FPR và selective FPR là N/A vì protocol yêu cầu benign HTTP trên cả cổng chuẩn và phi chuẩn với cùng mức quan sát. Precision, Recall và F1 là N/A do alert và positive universe rỗng. Tám profile Lumma khác giữ N/A tại những metric thiếu xác nhận.

## 5.3 Phạm vi quan sát và giới hạn

Native R2-v2 S01 có 83 ALERT và 1.294 NO_ALERT trong 1.377 transaction. S13 có 57 ALERT và 2.529 NO_ALERT trong 2.586 transaction. Packet witnesses và nhãn đề xuất chỉ phục vụ adjudication. Hai alert S13 còn thiếu server response cùng transaction. Chưa đủ căn cứ tính hiệu năng native R2-v2. Các cohort CTU-13 khác thiếu population, mục tiêu tương thích hoặc universe đã xác nhận được giữ N/A.

Lumma có 0 ALERT, 424 NO_ALERT và 1 UNKNOWN trên 425 quyết định của chín profile. Coverage quan sát 424/425 mô tả khả năng xử lý dữ liệu. Capture chỉ phủ khoảng 17,3% một cửa sổ một giờ, có TLS/QUIC và gói portable còn thiếu 17 log gốc để tái lập exact replay. S04 có 28 frozen Zeek windows mỗi rule và 35 windows dựng từ packet; phạm vi chấm là census frozen đã chứng nhận. CTU6 không có clock UTC tuyệt đối để ngoại suy theo thời gian thu thập.

## 5.4 Đóng góp và tái lập

NT140 nối packet evidence với detection unit, khóa phiên bản rule và chấm theo universe. S04 kiểm alert đã phân xử trên development. CTU6 minh họa xử lý abstention trong negative control. Lumma kiểm khả năng áp dụng pipeline trên capture khác và ghi nhận dự đoán trên phạm vi quan sát. Hướng phát triển là đối chiếu Zeek gốc, có đối chứng cùng mức visibility và đăng ký capture độc lập trước khi đánh giá.

[Final metrics](official-results.csv) ? [Lumma](LUMMA.md) ? [Reproduction](REPRODUCIBILITY.md) ? [Evaluator contract](../lam/evaluation_protocol.md)
