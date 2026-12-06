# Đầu vào bổ sung cho evaluation của Lâm

**Cập nhật:** 2026-12-06 · **Scenario:** S01 / Neris.

Lâm đã nhận alert matrix, association/label CSV, CV `/sn.php`, manual MZ ledger và báo cáo evidence của nhóm. Các thiếu hụt dưới đây giới hạn kết luận về metrics và maliciousness; chúng không phải yêu cầu Lâm dựng lại pipeline hoặc tự điều tra toàn bộ dataset.

| Đầu vào cần bàn giao | Trường / bằng chứng cần có | Mục đích Lâm sử dụng |
|---|---|---|
| Ledger verdict theo target mỗi rule | transaction/group ID, rule, positive/negative/unknown, evidence ID, analyst rationale | Đối chiếu TP/FP/TN/FN; review alerted và missed events |
| Positive universe đầy đủ | Danh sách events thuộc target, gồm cả events không alert; phạm vi capture/cohort rõ | Xác định mẫu số Recall/FN |
| HTTP Normal cùng feature visibility | Nguồn, nhãn, split, HTTP/MIME/URI/timing features và kết quả detector | Review FP/TN và FPR; kiểm legitimate repeated HTTP, update và executable download |
| Chứng cứ chất lượng association | Tuple có hướng, timestamps/timezone, direct/overlap/ambiguous status; xác nhận nguồn logs cùng run | Xác định trường hợp nào đủ căn cứ dùng nhãn flow cho transaction |
| Evidence bổ sung DNS/behavior | Query/answer hoặc frame/stream/time, finding/evidence ID, phạm vi kết luận | Cập nhật IOC, FND-002 và ATT&CK khi có căn cứ mới |

Trong dữ liệu hiện có: 1.336 direct và 41 overlap HTTP associations; 0 From-Normal. `Background`, HTTP-Ad, HTTP-WEB và Google Update trên máy nhiễm không tự là independent Normal. Các yêu cầu kết quả detector/cohort thuộc Quý; packet/DNS/behavior evidence thuộc phần bàn giao của Thương/Thi. Lâm nhận, đối chiếu và tích hợp.

## Thông tin provenance cần giữ khi bàn giao

- Scenario/source commit, hash các input và định danh Zeek run nếu có UID/FUID.
- ID transaction/rule, Argus row/label và trạng thái association; giữ đơn vị alert/ground truth.
- Frame/stream/timestamp của observation; phân biệt quan sát, suy luận và verdict.
- Cấu hình detector và phạm vi dữ liệu đã dùng phát triển/đánh giá; ghi N/A cho phần chưa xác định.

PCAP tham chiếu theo hồ sơ forensic: `botnet-capture-20110810-neris.pcap`, 58.266.506 bytes, SHA-256 `b89cd5931f62d87ceff266568c97c6e36e56dd0330813cacadbc14a6c5576a36`. Đây là hash capture được báo cáo, khác malware sample hash; Lâm chưa tự tính lại từ raw PCAP.

## Ảnh hưởng đến báo cáo hiện tại

Lâm đã hoàn tất review và ghi lý do N/A theo từng rule trong [detection_metrics.md](detection_metrics.md), [metric_readiness.csv](artifacts/metric_readiness.csv). Các rule hits có context/evidence trong [alert_review.csv](artifacts/alert_review.csv). Khi nhận đủ truth/cohort, cập nhật verdict và metrics với provenance tương ứng; giữ lịch sử quyết định cũ.
