# NT140 Tuần 3 — Tổng kết Đánh giá Detection Đa Kịch bản (S01, S04, S13)

**Phụ trách:** Lâm (`plam`) · **Cập nhật:** 2026-12-07 · **Nguồn khóa:** `dev@19bef66b31fba72bf0c4dac941a3d9aebba88428`  
**Đối chiếu:** [Báo cáo Quý](../quy/cross_scenario_detection.md), [Ghi chú R2-v2](../quy/r2_v2_notes.md), [Review độc lập R2-v2](../quy/r2_v2_review.md), [Metric audit](../quy/independent_audit/metric_audit.csv), [Detector validation của Thương](../../../analysis/network-forensics/detector_validation/detector_validation.md).

---

## 1. Ma trận đánh giá 3 × 3 (Frozen Baseline vs Experimental vs Packet Validation)

Kết quả chi tiết được khóa trong [detection_matrix_3x3.csv](artifacts/detection_matrix_3x3.csv). **Frozen Baseline** (`--version baseline`) giữ nguyên hoàn toàn 3 rule Tuần 2 trên S01, S04 và S13; phiên bản **Experimental R2-v2** (`PR #15`, số liệu đọc từ bảng trong ghi chú Quý đã khóa hash) và bản cũ `96fbf8a` được trình bày tách riêng, không trộn vào baseline.

| Scenario | HTTP tx (`orig=.165`) | Rule | Baseline (`v1`) | Exp. `96fbf8a` | Exp. `R2-v2` (`PR #15`) | Packet-supported (Thương) | Cannot-verify (Thương) | Precision / Recall / F1 / FPR | Trạng thái dữ liệu & lý do `N/A` |
|---|---:|---|---:|---:|---:|---:|---:|---|---|
| **S01** (Neris) | 1.377 | **T1571** | 52 | 52 | 52 | 48 | 4 | **N/A** | Chỉ có nhãn flow Argus (`1.336` direct / `41` overlap), `0` `From-Normal` HTTP, chưa có transaction verdict; rule phát triển trên S01 (in-sample) |
| **S01** (Neris) | 1.377 | **T1071.001** | 69 | 100 | **83** (`+14`) | 8 | 61 | **N/A** | Nt.; +14 hits R2-v2 nằm ở `tcp/6667` đã được T1571 cảnh báo (`+0` unique tx); `53` POST `finalcortex` là cannot-verify sau khi loại điều kiện rule |
| **S01** (Neris) | 1.377 | **T1105** | 16 | 16 | 16 | 12 | 4 | **N/A** | Nt.; 16 MZ candidates có `files.log` FUID khớp nhưng chưa chứng minh tính độc hại/thực thi của file |
| **S04** (Rbot) | **0** | **T1571 / T1071.001 / T1105** | **0** (`NOT_APPLICABLE`) | 0 | 0 | N/A | N/A | **N/A** | Xác minh 0 giao dịch HTTP bằng Zeek + TShark + Thương (`FND-010`/`FND-011` là IRC thật + UDP flood ngoài phạm vi detector HTTP) |
| **S13** (Botnet-54) | 2.586 | **T1571** | 87 | 87 | 87 | 82 | 5 | **N/A** | Thiếu full Argus `capture20110815-3.binetflow` và múi giờ; capture botnet-only (`0` `From-Normal` HTTP); chưa có adjudication ledger |
| **S13** (Botnet-54) | 2.586 | **T1071.001** | 45 | 139 | **57** (`+12`) | 30 | 15 | **N/A** | Nt.; +12 hits R2-v2 nằm ở `tcp/6667` đã có T1571 (`+0` unique tx); R2-v2 tinh chỉnh trên S01/S13 (in-sample data leakage) |
| **S13** (Botnet-54) | 2.586 | **T1105** | 20 | 20 | 20 | 14 | 6 | **N/A** | Nt.; gồm 2 lượt `down.360safe.com/inst.exe` (`566.920` B) cần adjudication để không quy chụp trình cài đặt hợp pháp |

- **Tổng hợp unique alerted transactions (Baseline):** S01 **`122 / 1.377`** (137 hits, 15 double-rule), S04 **`0`** (`NOT_APPLICABLE`), S13 **`112 / 2.586`** (152 hits, 40 double-rule).
- **Packet Validation (Thương, `0` heuristic FP trên tổng `289` cảnh báo):** S01 `68 packet-supported / 69 cannot-verify`, S13 `126 packet-supported / 26 cannot-verify`. Theo đúng kỷ luật [detector_validation.md](../../../analysis/network-forensics/detector_validation/detector_validation.md), `packet-supported` chỉ xác nhận trường của rule khớp packet cùng ≥2 tín hiệu phụ, **không** thay thế TP ground truth.

---

## 2. Đánh giá Experimental R2-v2 (`PR #15`) vs Baseline & `96fbf8a`

1. **Cải thiện kỹ thuật đáng ghi nhận ở R2-v2 ([r2_v2_notes.md](../quy/r2_v2_notes.md), [r2_v2_review.md](../quy/r2_v2_review.md)):**
   - Hỗ trợ bare-hex query (`/?<hex≥64>`) từ raw query trước khi `urlsplit` lược bỏ `\t`/`\r`/`\n`, đồng thời **bỏ pooling xuyên destination IP** (`distributed_bare_hex_post` ở bản `96fbf8a`), giữ chặt khóa nhóm `(src, dst, port, proto, host, path)` và ngưỡng v1 (`n ≥ 4`, `fraction ≥ 0,75`, `≥ 3` unique).
   - Đổi `missing_ua` thành `blank_ua` tường minh (`isinstance(ua, str) and not ua.strip()`) để không đánh đồng key `user_agent` bị Zeek JSON bỏ qua với UA rỗng chủ đích, và giữ sàn tối thiểu `max(v1, experimental)`.
2. **Hiệu quả thực tế & giới hạn:**
   - R2-v2 bắt thêm `14` giao dịch CB2 trên S01 (`69 → 83`) và `12` trên S13 (`45 → 57`), **không làm mất cảnh báo v1 nào**, nhưng tất cả đều đã có T1571 cảnh báo trước → **`+0` unique alerted transactions** (`122 → 122` S01, `112 → 112` S13).
   - Nhánh high-CV blank-UA (`irregular_post_with_large_successful_responses_and_blank_ua`) kích hoạt **0 lần** trên toàn bộ `3.963` dòng HTTP của S01 + S13 (vì Zeek JSON lược bỏ key `user_agent` thay vì ghi `""`), hiện mới kiểm chứng trên synthetic fixtures.
   - Do vậy R2-v2 tiếp tục giữ ở trạng thái **experimental / in-sample**, chưa thay thế baseline `R2-v1`.

---

## 3. Tổng hợp Detection Gaps và giới hạn hạ tầng

Từ [detection_gap_cases.csv](../quy/detection_gap_cases.csv) và đối chiếu cross-scenario:

| Loại gap / giới hạn | Phạm vi ảnh hưởng | Nguyên nhân kỹ thuật | Hướng xử lý |
|---|---|---|---|
| **HTTP-only blindness trên S04** | Toàn bộ S04 (`FND-010`, `FND-011`) | S04 dùng IRC thật + UDP flood, 0 HTTP (`http.log` vắng) | Giữ S04 là `NOT_APPLICABLE` cho HTTP matrix; xây detector tách biệt cho IRC & DoS |
| **Bare-hex query CB2 ít mẫu (`n < 4`)** | S01 `17` tx + S13 `32` tx còn lại (trong `31`/`44` CB2) | Mỗi peer `tcp/6667` chỉ nhận 1–3 request trong capture; T1571 vẫn bắt đủ 31/44 | Chấp nhận coverage tại T1571 thay vì nới pooling đa đích dễ gây FP |
| **`/ajax.php` S13 (`CAND-002`)** | `50` POST tới `91.220.0.52:80` (`EVD-035`) | CV `2,600688 > 0,8` và `0/50` Zeek JSON có key `user_agent` | Giữ ứng viên review thủ công; nếu mở rộng rule cần kiểm soát trên benign API/telemetry |
| **HTTP trong reverse SOCKS5 & inbound proxy** | S01 `10` tx, S13 `61` + `1` inbound tx (`EVD-039`) | Zeek `http.log` không bóc lưu lượng trong tunnel `65500`; matrix lọc theo `orig=.165` | Cần detector SOCKS5 riêng (`05 01 00` / `dce_rpc` tới IP ngoài) |
| **Capture duplication & đồng bộ ID** | S01 `97.742`, S04 `181`, S13 `138.676` bản sao `<1 ms` | TShark vs Zeek xử lý trùng lặp và `argus_row_number` khác nhau giữa bản subset W2 (`neris_labeled_flows.csv`) và full Argus W3 | Khử trùng trước khi tính rate; chỉ dùng `transaction_id` trong cùng một lần trích xuất; giữa các lần trích xuất dùng directed 5-tuple + timestamp + trường HTTP |

---

## 4. Đề xuất cải thiện (Tuần 4 / Hướng phát triển) & Khối mở khóa Metrics

1. **Mở khóa bộ chỉ số Precision / Recall / F1 / FPR (`INT-007`):**
   - Thu thập đủ `capture20110815-3.binetflow` cho S13 (kiểm SHA-256 + xác minh múi giờ Argus).
   - Bổ sung tập HTTP `From-Normal` tương thích cùng lược đồ Zeek (`http.log` + `files.log`, gồm traffic updater, API tự động và tải trình cài đặt hợp lệ) để đo FPR thay vì lấy `Background`.
   - Thực hiện adjudication độc lập theo target từng rule (bao gồm xác minh `down.360safe.com/inst.exe` trên S13) trên tập **hold-out** không trùng S01/S13.
2. **Mở rộng detector ngoài HTTP (tách ma trận đánh giá riêng):**
   - **IRC C2:** phát hiện theo payload (`NICK`/`JOIN` + `PRIVMSG` chứa lệnh `.`), không gán theo port `6667`.
   - **DoS / Flood:** tính theo hướng gửi ra, tỷ lệ phản hồi ≈ 0, IP fragmentation và **loại trừ DNS resolver nội bộ** (`147.32.80.9`) để tránh FP như S01/S13.
   - **SOCKS5 Proxy:** nhận diện chuỗi byte `05 01 00` trên port phi chuẩn / tương quan kết nối SMTP 587 kế tiếp.
3. **Trạng thái kiểm thử bổ sung (Modern Malware — Mục V):** Chưa có nhánh hoặc artifact cho Lumma Stealer / AgentTesla trên `dev@19bef66`. Khi nhóm bàn giao PCAP/Zeek/timeline, Lâm sẽ thực hiện đối chiếu và áp dụng cùng quy trình provenance này.
