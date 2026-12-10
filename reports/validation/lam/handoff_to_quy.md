# Bàn giao / nhận output cho Mục 5

**Tiếp nhận 2026-12-10:** code/config, all-unit exports, scope-specific registrations và alert crosswalk của behavioral-v1.1 đã nhận và kiểm tra. Xem [biên bản tiếp nhận và evaluation](behavioral/README.md). Các yêu cầu 1–4 dưới đây đã có trong gói ở mức artifact; yêu cầu 5 về truth/universes độc lập còn BLOCKED_BY_DATA. Snapshot lịch sử và hợp đồng đầu vào tiếp tục được giữ để tái lập.

Snapshot đang kiểm: `dev@c541a40`. Không có tên, code hoặc output của ba behavioral modules mới trong snapshot và các nhánh GitHub đã liệt kê ngày 2026-12-09. Các ID `BEHAVIORAL_PENDING_1..3` chỉ phục vụ readiness; khi nhận module phải thay bằng rule_id thực, không đoán đó là IRC/DNS/UDP/SOCKS5.

## Quý cần bàn giao

1. Module identity, target, rule author, commit, code SHA-256 và config/threshold JSON; thời điểm khóa trước test.
2. Unit cụ thể (flow, HTTP transaction, endpoint hoặc time_window), direction, protocol, timestamp UTC, time interval/aggregation scope và các feature names/types/units. Với window cần quy ước ranh giới, stride và cách xử lý retransmission/fragment/overlap.
3. Dataset/extraction ID, raw/source hashes, infected cohort và split; ghi rõ các dataset đã dùng phát triển ngưỡng.
4. Output **all evaluated units** (cả ALERT/NO_ALERT), stable event_id, original alert IDs, evidence/frame/flow references và feature values. Nếu chỉ gửi alert thì chỉ có thể mở đường review Precision, chưa đủ Recall/FPR.
5. Independent positive/negative universe, controls cùng schema và candidate cần manual review; không gán truth từ chính rule features.

## Schema adapter chuẩn hóa

Giữ output gốc bất biến; tạo CSV adapter với ít nhất:

```text
event_id,timestamp_utc,end_timestamp_utc,direction,detection_unit,alert_status,rule_lock_id,feature_values
```

`feature_values` là JSON object có kiểu hợp lệ; không NaN/Infinity. `alert_status` là ALERT hoặc NO_ALERT (UNKNOWN được giữ chưa score). Không đổi timestamps naive/local sang UTC bằng phỏng đoán. Các nguồn/số dòng adapter phải được hash và đăng ký trong dataset entry của [config](../../../configs/lam_evaluation.json).

Trong config, thêm rule contract với `source_adapter=normalized_csv`, source code/config hashes, feature_schema, target và development dataset hashes. Dùng `scripts.lam_evaluation.rule_lock(rule)` để tính lock_id sau khi hoàn tất contract. Mỗi ledger row phải trùng lock và dữ liệu adapter tại `source_record=csv_record:N`; engine đối chiếu timestamp, unit, direction, alert và feature values với CSV nguồn.

Đây là adapter evaluation, không phải yêu cầu Quý đổi detection logic hay thay historical baseline. Các module dùng ma trận riêng; không áp HTTP NOT_APPLICABLE của S04 cho module mới.

## Phần Lâm tiếp nhận

- Kiểm schema/hash/time/features và alert-to-evidence refs; giữ unverified/missing/ambiguous riêng.
- Lập bản ledger mới với independent truth CSV record, reviewer, rationale, evidence và split. CTU flow labels không tự truyền sang transaction C2 truth.
- Chốt completeness của ba universe, không chỉ đọc alert list. Mẫu không alert nhưng positive phải tồn tại để tính FN/Recall.
- Trước khi scoring, nhận independent population manifest và CSV toàn bộ population (schema/UTC scope/source records trong [protocol](evaluation_protocol.md)). Engine đối chiếu mọi in-scope extraction record, population size và positive/negative sets; một queue chỉ chứa alert không thể tự chứng nhận universe đầy đủ.
- R2-v2 cần normalized output đúng `r2-v2`, cohort `output_rule_lock_id` và source rows trùng frozen lock. Cờ baseline `t1071_001` trong HTTP matrix bị cấm cho profile v2.
- Chạy evaluator với input/outputs riêng:

```bash
python3 scripts/lam_evaluation.py \
  --config configs/lam_evaluation.json \
  --cohorts path/to/new_cohorts.json \
  --ledger path/to/new_adjudication_ledger.csv \
  --out reports/validation/lam/generated/new-review
```

Khi đã adjudicate, không chạy preparer để ghi đè ledger. Bản import hiện tại chỉ là review queue UNKNOWN; source-reported số hits không mở khóa metric. Handoff này được lưu trong PR để phối hợp, chưa tự gửi tin nhắn tới thành viên.
