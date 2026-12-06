# Test matrix tuần 2 — Lâm

**Cập nhật:** 2026-12-06 · **Scenario:** S01 / Neris · **Nguồn:** kết quả Quý bàn giao tại `dev@4c084785` và evidence Thi/Thương.

Lâm đối chiếu input/evidence với kết quả ba rule đã được Quý chạy. Ma trận này chốt expected/actual của rule flags, frame/transaction references và điều kiện dùng nhãn cho evaluation.

## Hợp đồng của từng rule

| Rule | Expected behavior dùng để đối chiếu | Phạm vi kết luận |
|---|---|---|
| R1 / T1571 hypothesis | HTTP trên port ngoài allowlist `{80,443,8080}` có R1=1 | Quan sát protocol/port; cần thêm evidence để kết luận malicious C2 |
| R2 / T1071.001 hypothesis | Nhóm src/dst/port/proto/Host/path có long-hex hoặc repeated POST theo ngưỡng | Pattern candidate; chưa tự xác nhận C2 hoặc periodic beaconing |
| R3 / T1105 hypothesis | Successful HTTP executable-like response theo MIME/FUID hoặc executable URI suffix | Content-transfer candidate; chưa tự chứng minh file độc hại hoặc execution |

R2 hex: n≥4, query **value** hex ≥64 ký tự, fraction≥0,75, ≥3 giá trị khác nhau. Nhánh POST: ≥10 POST, fraction≥0,8, population CV≤0,8. CV dùng các IAT dương của toàn bộ request trong nhóm, kể cả GET, cần ít nhất hai IAT dương. Các ngưỡng mô tả snapshot đã nhận; Lâm không sửa detector/ngưỡng.

## Test vectors cụ thể

Trong bảng, flags theo thứ tự **R1/R2/R3**. Các frame/stream là **source-reported**. File [lam_test_cases.csv](artifacts/lam_test_cases.csv) có đủ UID, timestamp, expected và actual cho 12 cases.

| Case | Transaction | Request / response frame; stream | Expected | Actual | Quyết định review |
|---|---|---|---|---|---|
| LAM-TC-01 | L000029 | 2294 / 2297; 88 | 1/0/0 | 1/0/0 | HTTP CB2/6667 được R1 bắt; ghi gap R2 |
| LAM-TC-02 | L000076 | 4491 / 4495; 208 | 1/1/0 | 1/1/0 | `/sn.php` trên 888; periodicity chưa xác nhận |
| LAM-TC-03 | L000015 | Chưa nối frame; EVD-008/055 | 0/1/0 | 0/1/0 | `/sn.php` trên port 80; giữ R1=0 |
| LAM-TC-04 | L000021 | EVD-011/054; chưa nối frame | 0/0/0 | 0/0/0 | GET `/snapbn/ip.php` là control ngoài nhóm POST |
| LAM-TC-05 | L000014 | 718 / 899; 13 | 0/0/1 | 0/0/1 | `/temp/3425.exe`; reported executable-like body |
| LAM-TC-06 | L000022 | 1744 / 1918; 63 | 0/0/1 | 0/0/1 | `/bl/client.exe`; reported response 93.696 bytes |
| LAM-TC-07 | L000026 | 2024 / 2241; 81 | 0/0/1 | 0/0/1 | `/sv/fjuivgfhurew.exe`; reported response 93.184 bytes |
| LAM-TC-08 | L000070 | 3820 / 3895; 196 | 1/0/1 | 1/0/1 | `/bd.jpg` trên 88; reported MIME/content mismatch |
| LAM-TC-09 | L000003 | 171 / 251; 3 | 1/0/1 | 1/0/1 | `/p/out/kp.exe`; UID/FUID/MZ ledger của Quý |
| LAM-TC-10 | L000001 | 45 / 48; 0 | 0/0/0 | 0/0/0 | Google Update control; chưa gán TN |
| LAM-TC-11 | L000512 | 63228 / 63231; 3405 | 0/1/0 | 0/1/0 | POST sport 2275: direct association |
| LAM-TC-12 | L000656 | 81166 / 81169; 4302 | 0/1/0 | 0/1/0 | POST sport 2275 tái sử dụng: overlap-only |

Prefix transaction đầy đủ là `S01-HTTP-`. **12/12 PASS_ARTIFACT**. Frame 4491 được nối với `S01-HTTP-L000076` qua request timestamp `2011-08-10T09:13:36.790287Z` và hai endpoint từ [timeline Thi](sources/thi_malware_timeline.csv); request `/sn.php` đầu của endpoint trong CSV là một transaction khác.

Một case chỉ PASS khi rule flags và frame reference đều khớp; sai request/response frame hoặc stream bị FAIL dù flags vẫn đúng. Frame references được nối bằng tuple/time/method/host/path với nguồn packet độc lập, không dựa vào UID của Zeek run khác. Expected flags là hợp đồng hành vi kỹ thuật, không phải TP/FP/TN/FN. Các trường confusion class giữ **N/A** đến khi có truth phù hợp với target từng rule. Không dùng Google Update hoặc HTTP-Ad/WEB làm verified Normal chỉ từ tên hoạt động.

## Đối chiếu toàn bộ kết quả đã nhận

| Cohort / điều kiện | Expected | Actual | Trạng thái |
|---|---|---|---|
| Universe / ID | 1.377 transactions duy nhất; cùng ID/flags giữa matrix, alignment và audit | Khớp; 1.236 UID | PASS_ARTIFACT |
| Alert membership | 52 R1, 69 R2, 16 R3; 137 hits trên 122 transactions | Khớp; 15 transactions có hai rule | PASS_ARTIFACT |
| HTTP-over-6667 | 31 transactions; ghi nhận hành vi của từng rule | R1=31/31, R2=0/31 | GAP_RECORDED; chưa gán FN |
| finalcortex POST | R2 cho nhóm 53 POST `/snapbn/gate.php` | 53/53; CV nguồn 0,541497 | PASS_ARTIFACT |
| `/sn.php` | Hai endpoint ×8 requests; R2 long-hex | R2=16, R1=8; CV tính lại 2,3546368614 / 1,1964383336 | PASS_ARTIFACT; FND-002 provisional |
| Executable-like responses | 16 event có membership/FUID metadata khớp | 16 R3; inventory nguồn có 16 bodies, 12 hashes | PASS_ARTIFACT; hash/body source-reported |
| Association policy | Tách direct và overlap | 1.336 / 41 transactions; 1.195 / 41 UID | PASS_ARTIFACT |
| Negative availability | Chỉ dùng Normal có provenance/visibility phù hợp | 0 From-Normal HTTP associations trong gói | DOCUMENTED_NA cho malware metrics |
| Review từng rule hit | Một dòng cho mỗi cặp alerted transaction/rule | 137 dòng, 122 transactions | PASS_ARTIFACT |

[review_checks.csv](artifacts/review_checks.csv) chứa **38 checks pass, 0 fail**; [alert_review.csv](artifacts/alert_review.csv) giữ label, match status, evidence và quyết định phạm vi cho từng rule hit.

## Kết luận của Lâm và dữ liệu bổ sung

Chấp nhận tính nhất quán của bộ CSV và policy direct/overlap cho báo cáo mô tả. FND-002 tiếp tục provisional; 31 CB2 không trigger R2 là detection gap cần giữ trong báo cáo. Quý có thể review khả năng nhận bare-hex query/peer-distributed CB2 trong lần chỉnh rule sau, kèm kiểm tra legitimate traffic.

Để Lâm chấm confusion matrix, cần verdict/positive universe theo target từng rule và cohort Normal cùng HTTP/MIME visibility. [data_requirements.md](data_requirements.md) ghi đầu vào cần bàn giao. Lâm review các đầu vào đó khi nhận được; các bước chuẩn bị dataset/chạy pipeline/điều tra mới thuộc thành viên phụ trách.

Tái lập bằng `python scripts/lam_week2_review.py --out reports/week2/lam/artifacts`. Lượt này audit CSV và lập các bảng review; các tests tổng hợp từ lượt trước được lưu riêng trong [history](artifacts/prior_synthetic_summary.json).
