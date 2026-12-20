# Protocol evaluation — target, unit, truth và split

## 1. Đơn vị và positive/negative

| Profile | Evaluation unit | Positive cần xác minh độc lập | Negative phù hợp |
|---|---|---|---|
| T1571 baseline | HTTP transaction, request do infected host khởi tạo | Adversary/malicious HTTP trên port ngoài allowlist; port lạ đơn lẻ chưa đủ | Benign HTTP trên cả port chuẩn và phi chuẩn, có cùng feature visibility |
| T1071.001 baseline | HTTP transaction, thuộc group của detector trong cùng extraction | Giao dịch thuộc C2 HTTP được chứng minh độc lập; hex/POST/CV không phải truth | Telemetry, updater, API/POST lặp và web hợp lệ đã adjudicate |
| T1105 baseline | HTTP transaction, request-origin là infected host; body response ingress | Tool/payload ingress độc hại được chứng minh theo ngữ cảnh và nội dung | Benign executable/software update cùng MIME/FUID/HTTP schema và các response khác |
| T1071.001 R2-v2 | HTTP transaction, profile experimental riêng | Cùng target C2; giữ nguyên ngưỡng/version trước khi xem tập test | Benign automation độc lập; không dùng development captures làm hold-out |
| Ba behavioral module Quý | Chưa được bàn giao; phải khai báo flow/transaction/endpoint/time_window | Target, direction, timestamp và positive universe do nhóm chốt trước khi score | Controls cùng protocol/features/unit và phạm vi thời gian |

Thời điểm HTTP là request UTC với timezone tường minh. Direction `request_origin_http` chỉ hướng khởi tạo transaction, không nói payload response đi ra ngoài. Cohort khai báo `origin_hosts`: CTU dùng infected host, benign controls dùng client được chọn và đã review độc lập. Flow phải có directed tuple/flow reference và thời gian bắt đầu/kết thúc; endpoint/time window cần aggregation scope và `window_seconds` cố định trong contract; interval output phải khớp thời lượng này. Không đếm các packet phân mảnh, TCP streams, Zeek UIDs, HTTP transactions và time windows như cùng một đơn vị.

CTU-13 cung cấp nhãn **flow-level**. `From-Botnet`, `From-Normal`, `Background`, `HTTP-Ad/WEB` không tự thành C2 truth ở cấp request. Background không mặc định benign; infected host cũng có hoạt động hợp lệ. Nguồn hiện có chứa 1.336 direct và 41 overlap associations S01, 0 From-Normal HTTP associations; đó là mô tả association, không phải confusion matrix.

## 2. Identity, evidence và adjudication

Khóa scoring là `(cohort_id, event_id)`, đi kèm dataset/source hash và frozen rule lock. HTTP event ID thêm scenario và dòng extraction. S13 forensic matrix có tiền tố lịch sử `S01-HTTP-`; ledger giữ nó ở `source_event_id`, không dùng tiền tố đó làm global ID. UID và transaction ID chỉ nối trong cùng extraction; liên extraction phải kiểm directed tuple + timestamp UTC + HTTP fields.

Ledger giữ riêng `association_status` (direct/overlap/ambiguous/unknown), `flow_association_status`, `original_flow_label` và `packet_validation`. Frame/stream chỉ được gắn khi tuple, method, host, URI path và timestamp khớp packet table (`uri+time`, ±2 s); không nối theo UID khác extraction. Ground truth ban đầu của cả 426 dòng là UNKNOWN, kể cả 194 dòng có packet-supported.

Verdict có nhãn xác nhận phải có: cùng ground-truth unit, direct association, reviewer độc lập khác rule author, rationale, source file/hash và CSV record ground truth. Source record phải khớp event, dataset, rule/version, label/unit và reviewer. Evidence frame/flow hoặc ID là bắt buộc. Một packet khớp feature rule không thỏa điều kiện độc lập này.

Các cột tối thiểu của truth CSV:

```text
event_id,dataset_sha256,rule_id,rule_lock_id,ground_truth_label,ground_truth_unit,reviewer,independent_verification
```

Giữ `truth_source_record=csv_record:N` (header là record 1). Ground truth `POSITIVE`/`NEGATIVE` chỉ được score với `CONFIRMED`; `UNKNOWN`, PENDING, overlap và ambiguous không được suy thành benign hoặc TP. Nhãn NOT_APPLICABLE không tạo mẫu số bằng 0 giả.

## 3. Điều kiện cho từng metric

`cohorts.json` có ba chứng nhận riêng: `alert_universe`, `positive_universe`, `negative_universe`. Mỗi chứng nhận cần danh sách event IDs đầy đủ, reviewer/rationale độc lập, source file và SHA-256. `complete=false` cùng danh sách rỗng có nghĩa **chưa biết universe**, không phải không có positive/negative.

Mỗi cohort muốn đo metric còn phải có `population_manifest={"source_path":"...json","source_sha256":"..."}` do reviewer độc lập chứng nhận. JSON này khai báo `schema_version=lam-evaluation-population-v1`, `complete=true`, `independent=true`, `independent_verification=CONFIRMED`, reviewer/rationale; scenario, dataset ID/hash, split, rule ID/lock, unit và direction phải trùng contract. Phạm vi thời gian UTC là `[start_timestamp_utc,end_timestamp_utc)`, kèm `population_size`, `sources` (map đường dẫn extraction CSV → SHA-256), `events_source_path` và `events_source_sha256`.

CSV population độc lập dùng các cột [adjudication ledger](adjudication_ledger.csv), liệt kê **toàn bộ** event/rule trong phạm vi, bao gồm NO_ALERT và UNKNOWN; không lấy danh sách này từ queue chọn mẫu. Mỗi event giữ timestamp, source event ID, đường dẫn/hash/record nguồn và truth CSV/hash/record nếu nhãn đã xác nhận. Engine kiểm từng dòng với output và truth thật; đối chiếu toàn bộ source records trong thời gian/unit/direction đã đăng ký; kiểm size, duplicate, source identities và khóa version. Manifest phải khai báo đủ extraction sources trong dataset registry. Positive/negative universe phải bằng đúng tập nhãn tương ứng trong population, kể cả event chưa nhập ledger. Bỏ một event khỏi cả ledger lẫn universe cũng không làm nó biến mất khỏi mẫu số. Nhãn UNKNOWN trong population chặn chứng nhận positive/negative completeness.

Alert universe phải khớp toàn bộ ALERT trong population. Thiếu manifest giữ N/A; manifest sai hash/scope/count/source records hoặc universe trái population bị từ chối. Hash và đối chiếu records xác minh cấu trúc; reviewer vẫn phải chứng minh extraction đầy đủ và nhãn độc lập. Không tự sinh chứng nhận độc lập từ detector hoặc coi source-reported PCAP lineage là đã xác minh. Snapshot hiện tại chưa có manifest đủ nhãn, nên các metric thực vẫn N/A. `evaluation_input_manifest.json` ghi cả hash manifest, population CSV và extraction sources khi được cung cấp.

| Số đo | Điều kiện |
|---|---|
| Precision = TP/(TP+FP) | Toàn bộ alert của cohort được liệt kê và adjudicate độc lập đúng unit |
| Recall = TP/(TP+FN) | Positive universe đầy đủ đã được xác minh, bao gồm các event NO_ALERT; không cần mặc định có negative controls |
| FPR = FP/(FP+TN) | Negative universe phù hợp đầy đủ, cả benign alert lẫn benign không alert |
| F1 = 2TP/(2TP+FP+FN) | Precision và Recall có nghĩa; không dùng hits/packet-supported thay TP |
| Confusion matrix | Cả ba universe đủ điều kiện, positive/negative phân hoạch đầy đủ cohort, không còn unknown/missing unit và khớp observation population đã đăng ký |

Mẫu số bằng 0 trả N/A với `ZERO_DENOMINATOR`. Chỉ ghi count 0 khi universe được xác nhận đầy đủ và thực sự quan sát count đó. Thiếu nhãn không được ghi TP=0 hoặc FPR=0. Các metric có thể được hỗ trợ khác nhau: ví dụ Recall có thể measured trên positive universe độc lập dù FPR vẫn N/A. Không suy full validation từ một metric measured.

## 4. Split và generalization

S01/S13 đã dùng để phát triển HTTP rules; các cohort hiện tại là **development**. R2-v2 69→83, 45→57 chỉ là reported rule hits in-sample, không phải tăng Precision. Đầu ra v2 cấp transaction chưa được bàn giao trong repo; hai cohort riêng giữ BLOCKED_BY_DATA.

Profile `T1071.001_R2_V2` chỉ chấp nhận `source_adapter=normalized_csv`, `output_version=r2-v2`, không có `alert_field` baseline. Khi nhận output, cohort phải khai báo `output_version=r2-v2`, `output_rule_lock_id` bằng frozen contract lock và `output_status=VERIFIED_ARTIFACT`; từng source row cũng phải mang đúng lock. Đổi mỗi trạng thái cohort hoặc re-lock contract dùng `http_matrix/t1071_001` không thể mở scoring v2. Nguồn R2-v1 không được dùng thay transaction decisions R2-v2.

Engine chặn validation/hold-out nếu dataset hash trùng development registration và chặn cùng rule/event xuất hiện trong nhiều split. Thay đổi code/config phải tạo rule lock mới và đăng ký rõ version; không tinh chỉnh theo hold-out rồi gọi là out-of-sample. Duplicate alert giống hệt được đếm một lần; duplicate có metadata/verdict mâu thuẫn bị từ chối.

Không tự coi S04 là negative HTTP traffic: ba HTTP profiles vẫn NOT_APPLICABLE. IRC, UDP/DNS, SOCKS5 và HTTP trong tunnel cần module/unit/universe khác. Toàn bộ 255.277 IP fragments của UDP flood không được biến thành 255.277 FN của HTTP rules. DNS resolver traffic chưa được review độc lập không tự là benign hoặc DoS.

## 5. Kiểm kê và scope kết luận

Full `capture20110815-3.binetflow` chưa có trong snapshot/workspace được kiểm; không thể tự tính lại hash hay xác minh timezone S13. Kích thước 262.668.288 bytes là source-reported. Prefix 3,65 MB trong báo cáo Quý không phải full Argus và không đủ chọn timezone. S01 timezone Europe/Prague vẫn là giả thuyết source-reported đã dùng ở snapshot cũ; không được tự áp sang S13.

Thiếu benign HTTP cùng schema, positive universe, độc lập adjudication, ICMP PCAP S04 và hold-out. Ba module mới chưa có contract/output trên dev và danh sách nhánh đã đọc. Đây là giới hạn **đầu vào có thể truy cập**, không khẳng định không ai trong nhóm giữ dữ liệu riêng.

Framework và kiểm tra artifact có thể VALIDATED bằng tests/hash; interpretation của packet là PARTIALLY_VALIDATED; hiệu năng malicious/benign hiện BLOCKED_BY_DATA. Các báo cáo tuần 2–3 và IOC/ATT&CK không bị sửa đè.

## Bổ sung 2026-12-20: selective evaluation

Evaluator báo decision coverage, số abstention và các metric selective theo [quy tắc về UNKNOWN và mẫu số](independent_review/review_update.md). S04 RULE-006 có sáu abstention trên 28 window. Các metric hiệu năng độc lập của cohort này vẫn chờ chứng nhận.
