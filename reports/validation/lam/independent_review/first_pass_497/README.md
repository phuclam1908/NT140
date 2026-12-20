# Lượt đánh giá đầu của Lâm — 497 cặp event/rule

Nguồn là ledger adjudication trên dev c29d29ac và behavioral handoff v1.1. Mỗi dòng đã được nối lại với record của detector bằng event/transaction ID, timestamp và hash file nguồn. Cột forensic_ref ghi nguồn và locator khi có đối chiếu riêng cho event. context_sources là tài liệu bối cảnh của nhóm case. Các số đo từ adapter vẫn cần đối chứng độc lập. Không gộp sample giữa các rule.

| Rule | Dòng | Đề xuất dương | Đề xuất âm | Giữ UNKNOWN |
|---|---:|---:|---:|---:|
| [T1071.001](T1071.001.csv) | 243 | 2 | 0 | 241 |
| [T1571](T1571.csv) | 143 | 2 | 4 | 137 |
| [T1105](T1105.csv) | 40 | 0 | 2 | 38 |
| [RULE-004](RULE-004.csv) | 14 | 0 | 1 | 13 |
| [RULE-005](RULE-005.csv) | 1 | 0 | 1 | 0 |
| [RULE-006](RULE-006.csv) | 27 | 0 | 3 | 24 |
| [RULE-007](RULE-007.csv) | 27 | 0 | 3 | 24 |
| [RULE-008](RULE-008.csv) | 2 | 0 | 1 | 1 |

**Đề nghị Thương review** cột lam_proposal theo từng event/cohort, ghi quyết định POSITIVE/NEGATIVE/UNKNOWN, evidence (file/hash/record, frame hoặc stream), rationale và UTC vào bốn cột thuong_*. Có thể trả lời trên PR bằng cùng khóa. Nếu giữ UNKNOWN, ghi bằng chứng cần bổ sung.

Ưu tiên 15 đề xuất âm: 4 HTTP chuẩn port 80, 2 response 204 có body length 0, 6 cặp TCP S04 đã đóng, 2 cặp RULE-004/008 cùng flow UDP8 nhưng số connection start thấp hơn ngưỡng, và 1 resolver window với catalog toàn capture chỉ có hai tên. Kiểm coverage, hướng và cách tách connection trước khi chốt cận trên. Bốn đề xuất dương CB2 thuộc hai transaction, mỗi transaction xét hai rule; cần phân xử semantics C2 bằng evidence ngoài dấu hiệu port hoặc endpoint follow-up. Các giả thuyết benign dựa vào installer/domain vẫn để UNKNOWN nếu chưa có bằng chứng cho đúng transaction.

Các proposal chưa tham gia scoring. Hai nhãn dương S04 đã có từ đợt trước nằm ngoài 497 dòng. File chứa hash nguồn và thông tin mạng lịch sử từ dataset CTU-13.
