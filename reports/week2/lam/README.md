# Bàn giao tuần 2 — Lâm / Threat Intelligence & Integration

**Cập nhật:** 2026-12-06 · **Scenario:** S01 / Neris · **Nguồn:** `dev@4c084785baf200cba5547b4e7e5e207cd8ad2ca2`.

Bộ này thực hiện phần Lâm theo kế hoạch: review kết quả Quý bàn giao, test matrix, detection evaluation, trạng thái FND-002, IOC, ATT&CK và tích hợp evidence của Thi/Thương. Kết quả detector và tài liệu nguồn đã được tiếp nhận; các quyết định dưới đây dựa trên bộ bàn giao hiện có.

## Sản phẩm bàn giao

| Yêu cầu của Lâm | Sản phẩm | Kết quả |
|---|---|---|
| Test matrix từng rule, test vector cụ thể | [test_matrix.md](test_matrix.md), [12 test cases](artifacts/lam_test_cases.csv) | 12 cases khớp expected/actual trên CSV; có frame/stream khi nguồn hỗ trợ |
| Review alert và ground truth | [alert_review.csv](artifacts/alert_review.csv) | 137 cặp transaction/rule thuộc 122 alerted transactions; giữ nhãn và direct/overlap |
| Precision/Recall/F1/FPR | [detection_metrics.md](detection_metrics.md), [metric_readiness.csv](artifacts/metric_readiness.csv) | Đã review; N/A có lý do theo từng rule vì truth/adjudication chưa đủ |
| Chốt FND-002 | [validation_report.md](validation_report.md) | PROVISIONAL; timing irregular; periodic beaconing/C2 chưa xác nhận |
| Cập nhật IOC | [ioc_report.csv](ioc_report.csv), [ioc_changes.csv](ioc_changes.csv) | 58 contextual records; giữ 14 ID gốc, sửa `nocomcom.com` và URL/timestamp |
| ATT&CK mapping | [attack_mapping.md](attack_mapping.md) | Mapping có điều kiện theo evidence; giữ rõ phần quan sát và suy luận |
| Tích hợp ID/evidence và tám yêu cầu review của Quý | [id_registry.md](id_registry.md), [review_decisions.csv](artifacts/review_decisions.csv) | Đã ghi tám quyết định, gồm phần còn thiếu căn cứ chấm điểm |

**Kiểm tra hiện tại: 38 PASS_ARTIFACT, 0 fail.** Đây là kiểm tra trên dữ liệu bàn giao; kết quả không tự xác nhận TP/FP hoặc hiệu quả phát hiện malware.

## Quyết định đánh giá của Lâm

- Đơn vị alert là HTTP transaction: 1.377 transactions, 1.236 connection UIDs. Ground truth nguồn nằm trên Argus flow; giữ thông tin liên hệ 1:n.
- Dùng 1.336 direct transactions làm cohort mô tả chính; trình bày riêng 41 overlap-only transactions. Các association này chưa được review lại từ raw logs.
- R1/R2/R3 có 52/69/16 transaction hits. Tổng 137 rule hits thuộc 122 transactions; 15 transactions có hai rule.
- FND-002 có 8 request/endpoint; CV lần lượt 2,3546368614 và 1,1964383336. Giữ provisional, chưa xác nhận periodic beaconing.
- Ghi gap R2 trên 31 CB2 transactions port 6667: R1=31, R2=0. Chưa gán thành 31 FN.
- Nhãn `From-Botnet`, HTTP-Ad/WEB và Google Update không tự thành positive/negative truth của từng rule. Bộ liên hệ HTTP hiện có 0 `From-Normal`.

`alert_review.csv` ghi quyết định về phạm vi quan sát và evidence cho từng rule hit; `malware_verdict=UNADJUDICATED`, `confusion_class=N/A` giữ rõ việc chưa có verdict độc hại đủ căn cứ. Các lý do và đầu vào bổ sung nằm trong [detection_metrics.md](detection_metrics.md) và [data_requirements.md](data_requirements.md).

## Tái lập phần review của Lâm

Từ workspace root:

```bash
python scripts/prepare_lam_iocs.py
python scripts/lam_week2_review.py --out reports/week2/lam/artifacts
```

Runner kiểm CSV/ID/evidence, tính lại CV/coverage và tạo các bảng review. Chỉ cần Python standard library; các CSV đầu vào cần thiết được giữ nguyên trong `sources/handoff/`, kèm SHA-256 trong source lock. `.gitattributes` giữ byte của snapshot nguồn; source-lock checker cũng nhận chuyển đổi LF/CRLF khi và chỉ khi khôi phục được đúng hash đã khóa, gồm code upstream khi dùng `--source-root`. Các thay đổi nội dung thực sự vẫn bị từ chối. `--handoff-root` vẫn nhận gói ngoài theo cấu trúc cũ khi cần. Có thể truyền `--handoff-root`, `--report-root` hoặc `--out` khi lưu ở nơi khác. Lượt hiện tại chỉ đọc kết quả bàn giao, không chạy detector hoặc pipeline nguồn.

IOC generator cũng hỗ trợ `python -m scripts.prepare_lam_iocs`. Kiểm tra regression về first-seen/provenance, cách gọi script/module và log side effects bằng `python -m unittest discover -s tests -p test_prepare_lam_iocs.py -v`. Khi không truyền `--source-root`, summary ghi synthetic tests là `NOT_RUN` và runner không tạo/ghi đè hai synthetic log.

Kết quả máy đọc được: [review_summary.json](artifacts/review_summary.json), [review_checks.csv](artifacts/review_checks.csv), [label_coverage.csv](artifacts/label_coverage.csv), [input_manifest.json](artifacts/input_manifest.json). `artifacts/` lưu snapshot review trong Git để đọc ngay trên PR. Output mặc định `generated/` vẫn là thư mục ngoài Git theo quy ước repo; dùng `--out` như trên để tạo lại snapshot review. [source_lock.json](source_lock.json) khóa ba CSV nguồn và các code/test upstream được review trước đó.

Các tests tổng hợp đã chạy ở lượt trước được giữ trong [prior_synthetic_summary.json](artifacts/prior_synthetic_summary.json). Chúng là kiểm tra bổ sung trong lịch sử; lượt review hiện tại ghi hai nhóm synthetic tests là `NOT_RUN`.

## Trạng thái và phụ thuộc

Bộ tài liệu review tuần 2 của Lâm đã được làm lại trên đầu vào hiện có. Báo cáo metrics có kết luận N/A rõ ràng; chưa có số đo hiệu quả malware hợp lệ. Lâm tiếp tục đối chiếu khi nhận được ledger nhãn/verdict và cohort đánh giá phù hợp từ nhóm. Phần chuẩn bị dữ liệu, vận hành detector và điều tra forensic do thành viên phụ trách bàn giao.


Bộ này được chuẩn bị cho branch riêng và PR review vào `dev`. `Confirmed` trong IOC chỉ có nghĩa trong `confidence_scope`; 58 records không đồng nghĩa 58 IOC độc hại được xác nhận. Frames, body/hash và application semantics lấy từ evidence thành viên; phải giữ phân biệt với số liệu Lâm tự đếm/tính lại từ CSV.

## Kiểm tra bổ sung theo review

EVD-048..055 được đối chiếu với catalog S01/S04/S13 tại `integration_commit=89162e8`; dữ liệu HTTP S01 vẫn theo source commit `4c084785`. [frame_reference.csv](sources/frame_reference.csv) khóa request/response HTTP và stream cho 10 cases có frame; hai cases còn lại ghi NOT_JOINED. UID khác Zeek run không được dùng để join frame; kiểm tuple có hướng, request timestamp, method, host và path.

Input manifest dùng đường dẫn POSIX tương đối, không có đường dẫn máy cá nhân. `source-root/` là alias của `--source-root`; hash các nguồn đã khóa dùng đúng byte gốc, các input UTF-8 khác dùng LF-normalized bytes với `hash_basis` rõ ràng.

Chạy regression mới bằng `python -m unittest discover -s tests -p test_lam_review_provenance.py -v`; có test đưa SYN/nhầm frame trở lại và test tạo EVD collision để xác nhận chúng bị chặn. S13 được gọi là **Botnet-54, malware family chưa xác nhận**, theo [ground truth nguồn](sources/catalogs/S13_ground_truth.md).
