# S01 — Detection metrics và điều kiện chấm điểm

**Phụ trách:** Lâm (`plam`) · **Cập nhật:** 2026-12-06 · **Snapshot:** `dev@4c084785` + gói bàn giao Quý tuần 1–2.

**Kết luận hiện tại:** Có thể báo cáo số alert, độ phủ theo nhãn liên hệ và tính nhất quán của artifact. Bộ Precision/Recall/F1/FPR cho phát hiện malware chưa được chốt. Lượt kiểm tra này không chạy lại raw PCAP/Zeek/Argus.

Lâm đã nhận và review kết quả detector của Quý: HTTP alert matrix, Argus association, label audit, CV và MZ ledger. Đã lập [alert_review.csv](artifacts/alert_review.csv) cho **137 cặp transaction/rule thuộc 122 transactions**, [metric_readiness.csv](artifacts/metric_readiness.csv) cho ba rule và [review_decisions.csv](artifacts/review_decisions.csv) cho tám yêu cầu review. Các alert có observation/evidence context; verdict malware và confusion class vẫn chưa đủ căn cứ để gán.

## 1. Đơn vị và cohort

| Đơn vị / cohort | Số lượng | Cách sử dụng |
|---|---:|---|
| HTTP transaction | 1.377 | Đơn vị alert; `transaction_id` theo dòng HTTP log |
| Zeek connection UID | 1.236 | Đơn vị nối sang Argus; có connection chứa nhiều transactions |
| Direct transactions | 1.336 | Cohort chính cho bảng mô tả; 1.195 UID |
| Overlap-only transactions | 41 | Cohort phụ riêng; 41 UID; không tính như independent direct flow match |
| Alerted direct transactions | 121 | Nhãn liên hệ còn cần chính sách theo từng rule |
| Alerted overlap-only transactions | 1 | Giữ visible trong báo cáo, chưa đưa vào chấm điểm chính |
| From-Normal HTTP associations | 0 | Chưa có tập negative quan sát được bằng cùng HTTP/MIME features |

Khóa association: directed 5-tuple + thời điểm bắt đầu **connection** trong cửa sổ ±2 giây; Argus timestamps diễn giải theo `Europe/Prague` rồi đổi UTC. Đây là giả thuyết cần xác minh rộng hơn trên raw data. UID chỉ ổn định trong một Zeek run.

Case sport 2275 cho thấy một Argus row liên hệ hai Zeek connections: direct `S01-HTTP-L000512`, overlap `S01-HTTP-L000656`. Không gộp chúng thành hai flow ground truth độc lập.

## 2. Số alert đã kiểm tra lại

| Rule | Transaction hits | Direct | Overlap |
|---|---:|---:|---:|
| R1 / T1571 hypothesis | 52 | 52 | 0 |
| R2 / T1071.001 hypothesis | 69 | 68 | 1 |
| R3 / T1105 hypothesis | 16 | 16 | 0 |
| Tổng rule hits | 137 | 136 | 1 |
| Transactions có ít nhất một alert | 122 | 121 | 1 |

Có 107 transactions kích hoạt một rule, 15 transactions kích hoạt hai rule và 1.255 transactions không có alert. Số 137 không được dùng làm số transaction cảnh báo.

## 3. Độ phủ theo label family

Tên family dưới đây do bảng `label_audit_for_lam.csv` bàn giao cung cấp. Giữ nguyên phân nhóm này để so sánh kết quả; chưa coi family là binary truth cho từng rule. Tất cả records trong association CSV đều có prefix `From-Botnet`, kể cả các hoạt động HTTP Google/Ad/WEB.

| Cohort | Family | Transactions | Any alert | R1 | R2 | R3 | Coverage |
|---|---|---:|---:|---:|---:|---:|---:|
| ALL_ASSOCIATIONS | CTU_BINARY_DOWNLOAD | 16 | 16 | 7 | 0 | 16 | 100,00% |
| ALL_ASSOCIATIONS | CTU_C2 | 318 | 92 | 39 | 61 | 0 | 28,93% |
| ALL_ASSOCIATIONS | CTU_HTTP_AD | 918 | 0 | 0 | 0 | 0 | 0,00% |
| ALL_ASSOCIATIONS | CTU_OTHER | 22 | 6 | 6 | 0 | 0 | 27,27% |
| ALL_ASSOCIATIONS | CTU_WEB | 103 | 8 | 0 | 8 | 0 | 7,77% |
| DIRECT_ONLY | CTU_BINARY_DOWNLOAD | 16 | 16 | 7 | 0 | 16 | 100,00% |
| DIRECT_ONLY | CTU_C2 | 283 | 91 | 39 | 60 | 0 | 32,16% |
| DIRECT_ONLY | CTU_HTTP_AD | 912 | 0 | 0 | 0 | 0 | 0,00% |
| DIRECT_ONLY | CTU_OTHER | 22 | 6 | 6 | 0 | 0 | 27,27% |
| DIRECT_ONLY | CTU_WEB | 103 | 8 | 0 | 8 | 0 | 7,77% |

`Coverage = transactions có alert / transactions trong family`. 100% ở binary-download cohort là kết quả trên 16 candidate đã liên hệ nhãn trong snapshot S01, chưa phải recall độc lập hoặc khả năng phát hiện malware tổng quát. [CSV tính lại](artifacts/label_coverage.csv).

## 4. Chính sách đánh giá theo rule

| Rule | Mục tiêu kỹ thuật đang triển khai | Positive cần chứng minh | Negative/control phù hợp | Hiện trạng |
|---|---|---|---|---|
| R1 | HTTP trên port ngoài allowlist | HTTP được xác nhận trên port ngoài allowlist; nếu đánh giá malicious C2 thì phải có thêm truth về vai trò C2 | HTTP cùng đầu vào trên port chuẩn; benign HTTP trên port phi chuẩn cần để đo nhiễu trong bối cảnh C2 | Consistency của điều kiện protocol/port được kiểm; chưa chấm malware performance |
| R2 | Repeated long-hex query hoặc repeated POST với CV theo ngưỡng | C2 communication do analyst/ground truth thích hợp xác nhận, có thể truy vết transaction/group | Legitimate HTTP lặp, telemetry và update có cùng metadata quan sát được | 8 CTU_WEB alerts chưa tự là FP; 31 CB2 không alert chưa tự là FN |
| R3 | Successful executable-like HTTP response | Nội dung executable-like và hướng ingress được xác nhận; nếu mục tiêu là malware download thì cần thêm ngữ cảnh về nội dung | Benign executable download cùng MIME/FUID metadata và response không phải executable | 16 candidate liên hệ CTU_BINARY_DOWNLOAD; nhãn không tự chứng minh file độc hại hay execution |

Giữ `Background`, ambiguous, unmatched và overlap-only ngoài cohort chấm điểm chính, kèm số lượng và lý do. Không biến HTTP-Ad/WEB thành Normal. Google Update trên máy nhiễm là control về hành vi của rule; chưa là independent benign ground truth.

## 5. Chỉ số chưa chốt và lý do

| Chỉ số | Giá trị hiện tại | Điều kiện còn thiếu |
|---|---|---|
| TP / FP / TN / FN | N/A | Mục tiêu dự đoán và positive/negative truth theo rule; association được xác minh đúng đơn vị |
| Precision = TP/(TP+FP) | N/A | Chưa có verdict độc lập đầy đủ cho alerted events theo target của từng rule |
| Recall = TP/(TP+FN) | N/A | Chưa chốt toàn bộ positive universe theo target của từng rule; positive labels và association còn cần review |
| F1 | N/A | Phụ thuộc Precision và Recall hợp lệ |
| FPR = FP/(FP+TN) | N/A | Chưa có verified-normal HTTP cohort; không lấy Background thay cho Normal |

Thiếu negative không tự ngăn mọi phép tính recall trên một positive cohort đã xác minh. Tuy nhiên cohort và target đó chưa được chốt ở snapshot này. Mẫu số bằng 0 hoặc thiếu dữ liệu phải ghi N/A, không thay bằng 0% hoặc 100%.

S01 đã được dùng phát triển rules/ngưỡng, nên kết quả tại đây thuộc development evaluation. Để đánh giá khái quát, khóa cấu hình trước lượt thử S04/S13; không chỉnh ngưỡng trên test rồi báo kết quả như hold-out. Các HTTP transactions chung connection/flow không phải mẫu thống kê độc lập.

## 6. Kết quả review và đầu vào cần bổ sung

| Phần Lâm đã review | Quyết định | Phần evidence còn thiếu |
|---|---|---|
| Đơn vị và association | Dùng HTTP transaction; direct là cohort mô tả chính, overlap riêng | Xác nhận chất lượng liên hệ nhãn cho từng event đủ điều kiện chấm điểm |
| Target từng rule | R1: malicious HTTP C2 trên port phi chuẩn; R2: malicious HTTP C2; R3: malware/tool ingress qua HTTP | Ledger positive/negative/unknown theo đúng target, có evidence và lý do analyst |
| 137 rule hits | Đã gắn context/evidence và giữ nhãn dataset; `malware_verdict=UNADJUDICATED` | Verdict độc lập cho alert để tính Precision; label association riêng chưa đủ |
| Các events không alert | Universe 1.377 transactions được giữ trong matrix; không tự gọi 1.255 unalerted là TN/FN | Positive universe đủ phạm vi để chốt FN/Recall |
| Normal availability | 0 From-Normal trong bộ HTTP associations; không đổi Background/Ad/WEB thành Normal | Cohort negative phù hợp cùng features, kết quả detector và provenance để đánh giá FP/TN/FPR |

N/A là kết luận review của Lâm trên đầu vào hiện có, phù hợp yêu cầu bàn giao của Quý “complete metrics, or document N/A”. Việc chuẩn bị/chạy detector/cohort thuộc thành viên phụ trách; Lâm tiếp nhận, đối chiếu và cập nhật số đo khi evidence đủ căn cứ. Các trường cần bàn giao ghi tại [data_requirements.md](data_requirements.md).

## 7. Đề xuất từ kết quả review

- **R2 / CB2:** đề nghị Quý review một nhánh candidate phù hợp với HTTP-over-6667, bare-hex query và nhóm chia theo peer. Cần kiểm tra legitimate traffic trước khi kết luận hiệu quả; hiện chỉ ghi detection gap.
- **R2 / noise:** repeated POST hoặc long-hex có thể xuất hiện trong telemetry/update hợp lệ. Đây là giả thuyết cần kiểm tra trên negative cohort, chưa phải nguyên nhân FP đã được xác nhận trong gói.
- **R3 / content:** giữ riêng nhãn executable-like transfer và malware download; benign installer/download cần có trong evaluation trước khi diễn giải alert thành malware.
- **Báo cáo:** giữ verdict chưa rõ và overlap riêng; không đổi label coverage thành Recall hoặc unit-test pass thành detection performance.

Số liệu được tạo lại bằng [lam_week2_review.py](../../../scripts/lam_week2_review.py); [review_summary.json](artifacts/review_summary.json) và [input_manifest.json](artifacts/input_manifest.json) ghi kết quả và hash đầu vào.
