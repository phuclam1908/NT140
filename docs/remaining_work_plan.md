# NT140 — Công việc còn thiếu và kế hoạch tiếp theo

**Cập nhật:** 2026-12-09. **Snapshot đối chiếu:** `dev@c541a4038ed1f570f6944b23447c7b33ae7c0ac7`.

Kế hoạch này bám yêu cầu **Mục 5 – Benign vs Malicious & Detection Validation** đã gửi cho Lâm, gồm: rà soát evaluation, định nghĩa ground truth/unit, kiểm kê dữ liệu, adjudication ledger, metrics, generalization và nhận output ba behavioral modules từ Quý. Phần modern malware ở cuối là hạng mục bổ sung trong kế hoạch trước đó, cần nhóm xác nhận tiếp tục thực hiện.

Mục tiêu còn lại là có kết luận truy được về nguồn và đánh giá đúng phạm vi. Không bắt buộc phải có số Precision/Recall/F1/FPR nếu thực tế chưa đủ ground truth; khi đó phải chỉ rõ vì sao N/A và cần thêm dữ liệu gì.

## 1. Hiện tại nhóm đã làm đến đâu?

| Thành viên | Đã có trên dev | Phần cần tiếp tục |
|---|---|---|
| **Thương — Network Forensics** | Phân tích S01/S04/S13; catalog frame/stream; DNS, PE inventories và packet validation | Hỗ trợ xác minh Argus/timezone, ánh xạ evidence theo extraction và review các case cần ground truth |
| **Thi — Malware Communication** | Timeline, phân tích hành vi S04/S13 và ảnh Wireshark; PR #13 đã merge | Review chức năng C2, giao tiếp AJAX, transfer và benign alternatives để hỗ trợ adjudication |
| **Quý — Traffic & Detection** | Runner đa scenario, ba HTTP rules, analytics và R2-v2; PR #14/#15 đã merge | Bàn giao ba behavioral modules mới, output đầy đủ, rule/config locks và dữ liệu đối chứng |
| **Lâm — Threat Intel & Detection Validation** | Validation tuần 2, IOC/ATT&CK, registries và tổng hợp tuần 3; PR #12/#16 đã merge | Hoàn thiện Mục 5, tiếp nhận output Quý, chốt ledger/universes và chỉ tính metrics đủ căn cứ |

**Phần đang chờ review:** [PR #17 — evaluation framework của Lâm](https://github.com/phuclam1908/NT140/pull/17) đã được mở nhưng **chưa merge vào dev** tại thời điểm đối chiếu. PR này có readiness, ledger, evaluator, case analysis và test. Không coi các file trong PR #17 là sản phẩm đã có trên dev.

Snapshot PR #17 có **426 cặp event/rule** từ nguồn thật: 289 alert và 137 trường hợp không alert, tất cả giữ ground truth `UNKNOWN`. Có 20 cohort: 3 HTTP/S04 `NOT_APPLICABLE`, 17 cohort còn `BLOCKED_BY_DATA`; chưa có confusion matrix đủ nhãn. Test pass chỉ kiểm chứng framework/implementation, không chứng minh detector có Precision cao.

Nguồn đối chiếu trên dev:

- [Yêu cầu dữ liệu evaluation tuần 2](../reports/week2/lam/data_requirements.md) và [giới hạn metrics](../reports/week2/lam/detection_metrics.md).
- [Tổng kết detection tuần 3 của Lâm](../reports/week3/lam/detection_summary.md) và [ma trận lịch sử 3×3](../reports/week3/lam/artifacts/detection_matrix_3x3.csv).
- [Metric audit của Quý](../reports/week3/quy/independent_audit/metric_audit.csv), [dataset inventory](../reports/week3/quy/dataset_inventory.md) và [ghi chú R2-v2](../reports/week3/quy/r2_v2_notes.md).
- [Packet validation của Thương](../analysis/network-forensics/detector_validation/detector_validation.md), [hành vi của Thi](../reports/week3/thi/cross_scenario_behavior_evidence.md) và [scenario config](../configs/scenarios.json).

## 2. Những phần chưa có hoặc chưa đủ căn cứ

“Chưa có” dưới đây nghĩa là chưa thấy trong dev, danh sách nhánh và workspace được kiểm; không khẳng định thành viên không giữ dữ liệu riêng.

| ID | Đầu vào / công việc còn thiếu | Người phụ trách chính / phối hợp | Sản phẩm cần nhận | Điều kiện hoàn thành |
|---|---|---|---|---|
| **G01** | Ba behavioral modules mới chưa có tên/rule_id, contract và output trong nguồn truy cập | **Quý**; Lâm tiếp nhận | Code/commit, rule_id thực, config/threshold, hash, unit/direction, feature schema, output tất cả evaluated units | Lâm kiểm được schema, UTC, feature values và alert-to-evidence references; không tự đoán tên module |
| **G02** | Full Argus S13 `capture20110815-3.binetflow` và timezone chưa được xác minh | **Quý / Thương**; Lâm kiểm chứng | File đầy đủ, nguồn checksum, hash tính lại, bằng chứng đối chiếu clock | Xác nhận file không phải prefix/partial; kiểm directed 5-tuple và connection-start time trước khi chọn timezone |
| **G03** | Chưa có benign/From-Normal HTTP controls độc lập với cùng feature schema | **Quý và nhóm chuẩn bị dữ liệu**; Thương/Thi review context; Lâm chốt cohort | Benign HTTP/behavioral inputs, provenance, labels, fixed-rule outputs | Chứng minh benign đúng target/unit; không dùng Background, Google/update trên bot hoặc không alert làm negative mặc định |
| **G04** | Chưa có positive universe đầy đủ cho từng rule | **Quý** cung cấp toàn bộ evaluated units; **Thi/Thương/Lâm** adjudicate | Danh sách positives, gồm cả sự kiện detector không bắt được; scope/time/direction rõ | Positive universe được xác minh độc lập và truy ngược nguồn, đủ để xác định FN/Recall |
| **G05** | Chưa có verdict malicious/benign độc lập cho các case cần review | **Lâm** chủ trì; **Thi/Thương** hỗ trợ evidence | Truth source, ledger, reviewer, rationale, frame/flow reference, split và verification status | Đúng detection unit, liên kết nguồn trực tiếp; không dùng packet-supported hay feature rule làm TP |
| **G06** | Evidence linkage còn cần review theo đúng extraction; acceptance ảnh chưa đóng hết | **Thương / Thi / Quý**; Lâm đối chiếu | Tuple/time/HTTP mapping, frame/stream, extraction ID; ảnh GUI hoặc reviewer acceptance cho TShark renders | Không nối UID/transaction ID giữa các Zeek runs khác nhau; loại ambiguous/overlap khỏi chấm điểm trực tiếp |
| **G07** | Chưa có hold-out độc lập và hồ sơ khóa ngưỡng trước test | **Quý / Lâm** | Dataset/split registration, development history, code/config locks và test output | Không dùng lại capture đã chỉnh ngưỡng làm hold-out; ghi nhận leakage và failure cases |
| **G08** | Thiếu ICMP PCAP riêng của S04 trong dữ liệu được kiểm | **Nhóm điều phối dữ liệu / Thương** | `botnet-capture-20110815-rbot-dos-icmp.pcap`, metadata và source hash | Chỉ đóng được phần đánh giá mở rộng có liên quan ICMP khi nhận đủ file; không lấy việc này làm lý do đổi HTTP S04 khỏi NOT_APPLICABLE |

### Các case cần ưu tiên adjudication

- **S13 `/ajax.php`:** 50 POST là ứng viên C2; repetition/CV không tự chứng minh C2. Phân biệt trường User-Agent vắng với UA được ghi rõ là rỗng.
- **S13 `down.360safe.com/inst.exe`:** kiểm benign installer, nội dung và signature khi có nguồn phù hợp; không gán malicious chỉ vì `.exe` hoặc MIME/MZ.
- **Transfer có MZ:** phân biệt executable-like transfer, tính độc hại và bằng chứng thực thi trên endpoint.
- **CB2 không có R2 alert:** cần review đúng target; candidate missed event chưa tự là FN. Không bỏ các event không alert ra khỏi positive universe.
- **DNS/UDP và reverse tunnel:** cần unit, direction và ground truth riêng; DNS resolver traffic không tự là DoS, UDP volume không tự là exfiltration.

## 3. Kế hoạch thực hiện theo thứ tự phụ thuộc

Chưa đặt ngày hoàn thành thay nhóm. Các mốc dưới đây có điều kiện đầu vào và đầu ra để giao việc, review và cập nhật tiến độ.

### Mốc 1 — Chốt phần có thể làm ngay

- [ ] Nhóm review PR #17 và chốt target/unit/label policy cho các HTTP profiles.
- [ ] Quý xác nhận tên/rule_id thực của ba module, unit và nơi bàn giao output.
- [ ] Lâm cập nhật readiness: file nào đã nhận, hash/version nào đang dùng, mục nào còn thiếu.
- [ ] Chốt người review ground truth và quy ước development / validation / hold-out.

**Đầu ra:** framework được review; hợp đồng dữ liệu đã thống nhất. Vẫn có thể giữ metric N/A.

### Mốc 2 — Chuẩn bị dữ liệu và evidence, làm song song

- [ ] Quý/Thương cung cấp full Argus S13 và bằng chứng checksum/clock.
- [ ] Quý cung cấp benign controls cùng feature visibility và toàn bộ output ALERT/NO_ALERT.
- [ ] Thi/Thương chuẩn bị evidence cho các case ưu tiên; ghi observed/inferred/unconfirmed và benign alternatives.
- [ ] Nhóm đăng ký positive/negative universes theo từng rule; xác định phần observation không nằm trong detector scope.

**Đầu ra:** inventory có nguồn thật và mức kiểm chứng, danh sách input còn thiếu có owner. Không dùng file partial hoặc nhãn suy đoán để lấp chỗ trống.

### Mốc 3 — Tích hợp output ba behavioral modules

- [ ] Lâm kiểm schema, timestamp UTC, direction, feature values và source record references.
- [ ] Khóa code/config/threshold và extraction identity của từng module.
- [ ] Tạo cohort riêng cho module, giữ đầy đủ các event không alert để có thể kiểm FN/TN.
- [ ] Kiểm duplicate alerts, unit mismatch, missing labels và association direct/overlap/ambiguous/unknown.

**Đầu ra:** output được kiểm về mặt kỹ thuật, ledger có provenance. Nếu chưa có ground truth, ghi **PARTIALLY_VALIDATED** cho kỹ thuật và **BLOCKED_BY_DATA** cho performance.

Ba HTTP rules trên S04 vẫn **NOT_APPLICABLE**. Module mới được xét applicability riêng, không đưa IRC/UDP packet vào confusion matrix HTTP.

### Mốc 4 — Adjudication và metrics đủ điều kiện

- [ ] Lâm cùng reviewer kiểm từng verdict bằng evidence độc lập đúng đơn vị.
- [ ] Chứng nhận riêng alert universe, positive universe và negative universe; giữ UNKNOWN nếu chưa đủ căn cứ.
- [ ] Tính Precision khi đủ verdict của alerted cohort; Recall khi đủ positive universe gồm missed events; FPR khi đủ negative universe phù hợp; F1 khi Precision/Recall có nghĩa.
- [ ] Tạo confusion matrix chỉ cho cohort đủ nhãn; phân tích các FP/FN thật, tách khỏi candidate hoặc detection gap.

**Đầu ra:** metric hợp lệ hoặc N/A kèm lý do và input cần bổ sung. Thiếu negative controls không tự cấm Recall nếu positive universe độc lập đã đủ.

### Mốc 5 — Generalization và báo cáo cuối

- [ ] Quý chạy rule với config khóa trước trên tập validation/hold-out phù hợp.
- [ ] Lâm kiểm split/leakage; nếu đã chỉnh ngưỡng theo tập test thì đăng ký lại development history và dùng tập test mới.
- [ ] Ghi cả failure cases và giới hạn applicability; không trình bày R2-v2 69→83 hoặc 45→57 như tăng Precision.
- [ ] Mỗi thành viên hoàn thiện phân tích thuộc vai trò mình; Lâm tích hợp validation và limitations của Mục 5.

**Đầu ra:** final validation truy được nguồn; phân biệt kết quả đo được, kết quả in-sample và phần chưa thể kết luận.

## 4. Sản phẩm Lâm cần bàn giao / cập nhật

| Sản phẩm | Đã chuẩn bị | Việc còn tiếp tục |
|---|---|---|
| `evaluation_readiness.csv` | Có trong PR #17 | Cập nhật khi nhận module, dữ liệu và ground truth mới |
| `adjudication_ledger.csv` | Review queue có nguồn thật, toàn bộ UNKNOWN | Adjudicate với reviewer/evidence/split; không tự gán nhãn từ feature |
| `evaluation_metrics.csv` | Evaluator có điều kiện cho từng metric | Chạy lại trên cohort đủ điều kiện hoặc giữ N/A có lý do |
| Confusion matrices | Chưa có cohort thật đủ nhãn | Chỉ xuất số khi đã xác nhận đầy đủ universe và verdict |
| FP/FN case report | Có danh sách candidate và lý do chưa score | Bổ sung FP/FN thật sau adjudication, giữ failure cases |
| Script/config/tests | Có trong PR #17 | Kiểm thêm schema/unit thực của ba module khi bàn giao |
| Final validation | Có bản ghi các giới hạn hiện tại trong PR #17 | Cập nhật HTTP và module mới mà không sửa đè baseline/báo cáo lịch sử |

Entry point của framework đang review: [README tại commit PR #17](https://github.com/phuclam1908/NT140/blob/b7b4a326771f6e03f99955f5f9b0a1ca9f60c033/reports/validation/lam/README.md).

## 5. Hạng mục modern malware theo kế hoạch bổ sung

Nếu nhóm xác nhận tiếp tục hạng mục này, phân công theo kế hoạch đã gửi:

| Thành viên | Công việc |
|---|---|
| Thi | Lumma Stealer: provenance, network behavior, timeline và evidence |
| Thương | AgentTesla: FTP/SMTP, packet evidence và kiểm chứng giả thuyết exfiltration |
| Quý | Chạy rule hiện có trên log tương thích với ngưỡng khóa trước; ghi rõ unsupported protocol/features |
| Lâm | Review evidence, đối chiếu CTU-13, tổng hợp compatibility và limitations |

Chưa thấy các artifact tương ứng trong snapshot dev được kiểm. Khi bắt đầu cần xác minh nguồn và hash dataset, chia split trước khi thử rule. Dataset malware mới không tự cung cấp benign controls và không tự trở thành hold-out độc lập nếu đã dùng để chỉnh rule.

Deliverables dự kiến theo kế hoạch: `reports/external_validation/modern_malware_evidence.md`, `modern_malware_iocs.csv`, `detection_compatibility.md` và ảnh evidence. Đây là tên file dự kiến, chưa phải liên kết đến sản phẩm đã có. Không lấy hạng mục này làm lý do mở lại IOC/ATT&CK tuần 3 đã nghiệm thu.

## 6. Tiêu chí kết thúc và cách báo cáo trạng thái

| Trạng thái | Chỉ sử dụng khi |
|---|---|
| **VALIDATED** | Nêu rõ phần đã kiểm: schema/hash/reproducibility hoặc một metric/cohort đủ ground truth và điều kiện; không suy ra toàn bộ hệ thống đã validated |
| **PARTIALLY_VALIDATED** | Đã kiểm được output/evidence kỹ thuật nhưng còn thiếu adjudication, phạm vi dữ liệu hoặc kiểm thử độc lập |
| **BLOCKED_BY_DATA** | Thiếu đầu vào cần thiết để kết luận; ghi rõ file/schema/evidence nào, ai bàn giao và metric nào bị chặn |
| **NOT_APPLICABLE** | Detector/target không áp dụng cho cohort đã xác minh, ví dụ HTTP S04; không thay bằng performance 0% |

- [ ] Framework tái chạy được; input/rule/config có provenance và version locks.
- [ ] Ground truth và evaluation unit tương thích; không mặc định Background benign hoặc bot traffic malicious.
- [ ] Không dùng hits/packet-supported làm Precision; không tự điền 0 khi thiếu dữ liệu hoặc mẫu số không có nghĩa.
- [ ] Development và independent evaluation được tách rõ; có báo cáo leakage, FP/FN và detection gaps.
- [ ] Có kết luận cho cả phần đo được và phần chưa đo được, kèm đầu vào cần bổ sung.

Không tuyên bố **full scientific validation** khi ground truth chưa đủ mạnh. Các trạng thái audit lịch sử đã được PR #12–16 xử lý không được mở lại như blocker hiện hành chỉ vì CSV audit cũ còn ghi OPEN.
