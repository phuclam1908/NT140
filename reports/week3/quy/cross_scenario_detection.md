# NT140 Tuần 3 — Phát hiện và Phân tích Lưu lượng HTTP Đa kịch bản (S01, S04, S13)

> **Phạm vi phiên bản.** Các số liệu experimental trong tài liệu này thuộc checkpoint Week 3 `96fbf8a` (S01 100, S13 139 R2 hits). Chạy `--version experimental` trên nhánh `feature/dquy-r2-v2` dùng bản R2-v2 (83/57). Baseline giữ 69/45. [So sánh ba phiên bản và tái lập](r2_v2_notes.md)

- **Phụ trách kỹ thuật:** Nguyễn Đình Quý (Traffic Analytics & Detection Engineer)
- **Kiểm định độc lập & rà soát:** Independent Technical Audit (2026-12-06 UTC)
- **Nhánh làm việc:** `feature/dquy-week3` (merge cục bộ `4f80c3c` từ `origin/dev@6dd698c`, đã bao gồm PR #12 của Lâm)
- **Phạm vi kịch bản chính thức:** CTU-13 **S01 (Neris)**, **S04 (Rbot)** và **S13 (Botnet-54 — malware family chưa xác nhận)**
- **Tài liệu đối chiếu đi kèm:** [`dataset_inventory.md`](dataset_inventory.md), [`README.md`](README.md), [`detection_gap_cases.csv`](detection_gap_cases.csv), [`independent_validation_report.md`](independent_validation_report.md), [`REVIEW_FINDINGS.md`](REVIEW_FINDINGS.md), [`final_acceptance_checklist.md`](final_acceptance_checklist.md), và các [bảng audit độc lập trước sửa](independent_audit/README.md)

> **Nguyên tắc phân biệt cấp độ nhận định (theo [`docs/evidence_standards.md`](../../../docs/evidence_standards.md)):** Báo cáo phân tách rạch ròi giữa **OBSERVED** (quan sát trực tiếp trên PCAP/Zeek/Argus), **INFERRED** (suy luận có căn cứ kỹ thuật) và **UNCONFIRMED** (chưa đủ chứng cứ). Mọi giá trị thiếu dữ liệu hoặc chưa đủ mẫu số được ghi **`N/A`** kèm lý do; không điền số giả định.

---

## 1. Mục tiêu nghiên cứu

Mục tiêu của Tuần 3 là mở rộng hệ thống phát hiện lưu lượng HTTP từ Tuần 2 (vốn phát triển trên CTU-13 Scenario 1 – Neris) sang đánh giá đa kịch bản trên **S01, S04 và S13** với 5 mục tiêu cụ thể:

1. **Bảo toàn và tái lập baseline Tuần 2:** Đảm bảo 3 rules HTTP (`T1571`, `T1071.001`, `T1105`) và bộ chuẩn hóa giao dịch (`http_transaction_alert_matrix.csv`) giữ nguyên định nghĩa feature và tái lập chính xác số liệu S01 đã bàn giao cho Lâm.
2. **Đánh giá khả năng áp dụng đa kịch bản (cross-scenario applicability):** Chạy cùng bộ detector và định nghĩa đơn vị đánh giá trên S04 và S13; phân biệt rạch ròi giữa kịch bản không có HTTP (`NOT_APPLICABLE`), thiếu đầu vào (`INPUT_MISSING`), trích xuất chưa hoàn chỉnh (`EXTRACTION_INCOMPLETE`) và quan sát 0 cảnh báo (`SUCCESS_NO_ALERTS`).
3. **Phân tích lưu lượng và timing giữa 3 kịch bản:** Chuẩn hóa theo thời lượng capture (rates/hour), tách phân bố giao thức/cổng/trạng thái theo hướng so với máy nhiễm và khảo sát inter-arrival time (IAT) / coefficient of variation (CV) của các nhóm HTTP và connection trọng tâm.
4. **Phân tích khoảng trống phát hiện (detection gaps) và kiểm thử cải tiến thực nghiệm:** Phân loại rõ lỗi cài đặt (implementation bug), giới hạn heuristic, giới hạn quan sát của Zeek/HTTP-only, giao thức ngoài phạm vi và điểm nghẽn ground truth; cô lập hoàn toàn các thay đổi thực nghiệm khỏi baseline đã khóa.
5. **Đánh giá mức độ sẵn sàng metric và bàn giao cho Lâm:** Xây dựng ma trận `3 rules × 3 scenarios` phân tách giữa số alert, applicability, độ phủ nhãn liên hệ, metric readiness và hiệu năng thực (Precision/Recall/F1/FPR), làm đầu vào sạch cho bước tổng hợp Threat Intelligence và Validation của Lâm.

---

## 2. Nguồn gốc và kiểm kê dữ liệu (Dataset Provenance)

Phạm vi chính thức được khóa tại [`configs/scenarios.json`](../../../configs/scenarios.json) và [`datasets/dataset_manifest.csv`](../../../datasets/dataset_manifest.csv). Cả 3 file PCAP công bố đều là **infected-VM interface captures** (chỉ thu lưu lượng tại giao diện máy ảo Windows XP nhiễm `147.32.84.165`, cùng MAC `08:00:27:b5:b7:19` — do cùng một VM VirtualBox được lab CTU tái sử dụng), **không phải** PCAP tổng của router mạng trường.

### 2.1. Kiểm kê PCAP thô (đã xác minh độc lập bằng `sha256sum` và `TZ=UTC capinfos -M`)

| Scenario | Tên gọi chính thức & lưu ý attribution | Capture / PCAP | Dung lượng (bytes) | SHA-256 (đã xác minh) | Khung thời gian UTC (`capinfos -M`) | Thời lượng | Tổng packets |
|---|---|---|---:|---|---|---:|---:|
| **S01** | **Neris** (`CTU-13 Scenario 1`) | `CTU-Malware-Capture-Botnet-42` · `botnet-capture-20110810-neris.pcap` | 58.266.506 | `b89cd5931f62d87ceff266568c97c6e36e56dd0330813cacadbc14a6c5576a36` | `2011-08-10 09:01:40.475792` → `13:49:29.289628` | 17.268,81 s (4,797 h) | 323.154 |
| **S04** | **Rbot** (`CTU-13 Scenario 4`) — thiếu bản ICMP riêng | `CTU-Malware-Capture-Botnet-45` · `botnet-capture-20110815-rbot-dos.pcap` | 222.379.082 | `6cdc582e723ef70eff0717d890e3ff62d96e21418cf934b14ad0a9b182781ee8` | `2011-08-15 10:13:59.936948` → `11:20:10.945482` | 3.971,01 s (1,103 h) | 256.712 |
| **S13** | **Botnet-54 (malware family chưa xác nhận)** *(kế hoạch gọi Virut; thư mục `scenario-13-virut` giữ theo quy ước cũ; README gốc ghi `Probable Name: ?`)* | `CTU-Malware-Capture-Botnet-54` · `botnet-capture-20110815-fast-flux-2.pcap` | 114.572.014 | `b04dfbdcb5735e64f64ea28ba801912c55395efca1c69ab0ac5c2672ebfd372a` | `2011-08-15 15:17:05.350965` → `2011-08-16 07:35:10.798352` | 58.685,45 s (16,302 h) | 440.625 |

### 2.2. Nguồn Zeek logs và Argus labeled flows

| Scenario | Zeek logs (JSON-lines, Zeek 9.0.1) | Số dòng `conn` / `http` / `dns` / `files` / `irc` | Argus labeled flows | MZ packet ledger gắn UID |
|---|---|---|---|---|
| **S01** | Giữ nguyên bản trích Tuần 1 (`data/processed/scenario-01-neris/zeek`) để bảo toàn UID khớp ledger MZ | `31.735` / `1.377` / `59.413` / `1.104` / không có | `capture20110810.binetflow` (386.629.271 B, SHA-256 `be09f7f6...49be5430`, 2.824.636 flows) | 2 giao dịch (`reports/week2/quy/packet_mz_evidence.csv`) |
| **S04** | Trích xuất offline mới bằng `scripts/extract_week3_zeek.sh` (Docker `zeek/zeek:lts`, `--network none`, read-only PCAP); đã tái trích độc lập xác nhận trùng khớp | `191` / **không tạo `http.log`** / `297` / không có / `12` | Không áp dụng cho cohort HTTP rỗng (`NOT_APPLICABLE`) | Không áp dụng |
| **S13** | Trích xuất offline mới bằng `scripts/extract_week3_zeek.sh` (Zeek 9.0.1, JSON-lines) | `88.048` / `2.587` (`2.586` origin nhiễm + `1` inbound) / `15.447` / `2.365` / không có | **`INPUT_MISSING`** — bản đầy đủ `capture20110815-3.binetflow` (262.668.288 B) chưa tải đủ; probe prefix 3.645.419 B cho 0 match ở cả UTC và `Europe/Prague` | `0` hàng gắn UID cho lần trích này (bằng chứng PE packet của Thương nằm ở catalog riêng `EVD-036` / `S13/http_pe_responses.csv`) |

### 2.3. Nguồn commit và phân biệt artifact đã merge vs đề xuất chưa merge

| Nguồn | Commit / Hash | Trạng thái trên repo |
|---|---|---|
| PR #4 (Quý Week 1–2 detectors & evaluation) | `eb70b38`, merge `742efdd` | Đã merge vào `dev` & `main` |
| PR #8, #10, #11 (Thương Week 1–3 forensics & alert validator) | `adc2586`, `84e03f6`, `8b90142` (merge `89162e8`) | Đã merge vào `dev` và `HEAD` nhánh hiện tại |
| PR #9 (Thi Week 2 behavior evidence) | `d43c9dd`, merge `4c08478` | Đã merge vào `dev` |
| PR #12 (Lâm Week 2 validation, ID registry `EVD-048..055`, boundary tests) | `a73efb0`, merge `6dd698c` | Đã merge vào `dev` và tích hợp cục bộ qua `4f80c3c` |
| Bản cài đặt Tuần 3 của Quý (Codex) | Commit triển khai `e57d0cc`, đã tích hợp cục bộ | **`ACCEPTED_WITH_LIMITATIONS`** theo Antigravity |

---

## 3. Kiến trúc pipeline đa kịch bản

Pipeline Tuần 3 tổ chức tách biệt 3 tầng: **(1) Trích xuất offline**, **(2) Thực thi detector & chuẩn hóa theo kịch bản/phiên bản**, và **(3) Phân tích lưu lượng & đối chiếu trước/sau**.

```mermaid
flowchart LR
    PCAP["Raw PCAP (read-only)\nS01 / S04 / S13"] --> EXT["scripts/extract_week3_zeek.sh\nDocker Zeek 9.0.1 (--network none)\n+ capinfos + TShark check"]
    EXT --> ZEEK["Zeek JSON-lines\nconn.log, http.log, files.log,\ndns.log, irc.log"]
    CFG["configs/scenarios.json\n+ week3_http_experimental.json"] --> RUN["src/analysis/week3_detection.py\n--version baseline | experimental\n--out <isolated_dir>"]
    ZEEK --> RUN
    ARGUS["Argus .binetflow\n(S01 verified; S13 INPUT_MISSING)"] --> RUN
    MZ["packet_mz_evidence.csv\n(S01 Week 2 UID ledger)"] --> RUN

    RUN --> D1["R1: http_nonstandard_port.py"]
    RUN --> D2["R2: http_web_behavior_detector.py"]
    RUN --> D3["R3: executable_ingress_detector.py"]
    D1 & D2 & D3 --> NORM["normalize_http_alerts.py\nID: <SID>-HTTP-L<line>"]
    NORM --> ALIGN["align_http_argus.py\n+ label_coverage_report.py"]
    ALIGN --> OUT["Isolated outputs:\nrun_manifest.json, cross_scenario_*.csv,\ncross_scenario_rule_matrix.csv,\nalignment_summary.csv, <SID>/*.csv"]
    OUT --> TRF["src/analysis/week3_traffic.py\ntraffic_comparison.csv,\nconnection_distributions.csv,\nbeaconing_comparison.csv,\nbefore_after.csv, PNG charts"]
```

### Đặc điểm kiến trúc và điểm cần khắc phục sau kiểm toán
- **Cô lập đầu ra (Output Isolation):** `week3_detection.py` từ chối ghi đè nếu `--out/<version>` đã tồn tại, và ghi mỗi kịch bản vào `<out>/<version>/<SID>/`, không chạm vào `reports/week1/` hay `reports/week2/`.
- **Phân biệt thiếu dữ liệu với 0 quan sát:** Kiểm tra sự tồn tại của `conn.log`, tính không rỗng của `conn.log`, dấu vết hoàn tất trích xuất (`extraction_complete.txt`), tính toàn vẹn join `http_uids ⊆ conn_uids`, dịch vụ `http` trong `conn.log` và xác nhận vắng mặt HTTP (chứng thực `pcap.sha256` + `tshark_http_frames.txt` rỗng) trước khi gán `NOT_APPLICABLE` và sinh CSV chỉ có header.
- **Định danh ổn định trong một lần trích xuất:** `transaction_id = f"{scenario}-HTTP-L{line_no:06d}"` giúp hợp nhất nhiều kịch bản không trùng ID (khắc phục lỗi gắn cứng `S01-HTTP-` trước đó). Lưu ý `line_no` và `zeek_uid` gắn với đúng một lần trích xuất Zeek; khi đối chiếu liên phiên giữa các lần trích xuất khác nhau (như giữa Zeek của Quý và TShark/Zeek của Thương), phải ghép theo directed 5-tuple + timestamp + trường HTTP.
- **Thay đổi sau review:** Sáu CLI standalone hỗ trợ đường dẫn và scenario riêng. Runner kiểm PCAP hash khi extraction có khai báo hash. Manifest ghi dirty status, hashes và thông số dùng chung. Traffic analytics lấy Zeek directory và host set từ manifest, có khóa HTTP sáu trường gồm `http_host`. [Kết quả xử lý review](review_resolution.md)

---

## 4. Định nghĩa feature và detection rules

### 4.1. Đơn vị phân tích và tập đối tượng (Cohort)
- **Đơn vị cảnh báo (Alert unit):** 1 **HTTP transaction** = 1 dòng trong Zeek `http.log` đã join thành công với `conn.log` theo `uid` và có `id.orig_h` thuộc tập `infected` trong `configs/scenarios.json` (`147.32.84.165` cho cả 3 kịch bản).
- **Đơn vị kết nối (Connection unit):** 1 **Zeek connection UID** (một kết nối HTTP keep-alive/pipelining có thể chứa nhiều HTTP transactions: S01 có `1.377` transactions / `1.236` UIDs; S13 có `2.586` transactions / `2.185` UIDs).
- **Quy tắc đếm:** `rule_hits` là số cặp `(transaction_id, rule)`; `unique_alerted` là số `transaction_id` kích hoạt ít nhất 1 rule. Hai đại lượng này không bao giờ được đánh đồng.

### 4.2. Ba rules Baseline (đóng băng theo logic Tuần 2)

| Rule | Giả thuyết MITRE ATT&CK | File nguồn | Feature đầu vào (Zeek JSON) | Điều kiện kích hoạt Baseline | Giới hạn bản chất |
|---|---|---|---|---|---|
| **R1** | `T1571` (Non-Standard Port) | `src/detection/http_nonstandard_port.py` | Zeek DPD nhận diện HTTP (`http.log`), `conn.id.resp_p`, nhóm theo `(src_ip, dst_ip, dst_port, proto, http_host, uri.split("?", 1)[0])` | `dst_port ∉ {80, 443, 8080}` | Chỉ cờ hóa HTTP trên cổng phi chuẩn; không tự phân biệt cổng phi chuẩn độc hại với dịch vụ web hợp lệ trên cổng lạ. |
| **R2** | `T1071.001` (Web Protocols) | `src/detection/http_web_behavior_detector.py` (`HTTP_WEB_BEHAVIOR_V1`) | Nhóm 6-tuple `(src_ip, dst_ip, dst_port, proto, http_host.lower(), urlsplit(uri).path or "/")`; `parse_qsl(query)` với regex `^[0-9A-Fa-f]+$`; `method`, positive IAT, population CV (`ddof=0`) | **(a) Long-hex:** `n ≥ 4`, tỷ lệ request có giá trị hex `≥ 64` ký tự `≥ 0,75`, số giá trị hex duy nhất `≥ 3`; **HOẶC (b) Repeated POST:** `post_count ≥ 10`, `post_ratio ≥ 0,8`, có `≥ 2` positive IAT và `CV ≤ 0,8` | Bỏ sót query hex trần dạng `/?<hex>` (không có `=`) do `parse_qsl`; bỏ sót POST lặp phân tán mạnh (`CV > 0,8`); không có nghĩa là xác nhận C2. |
| **R3** | `T1105` (Ingress Tool Transfer) | `src/detection/executable_ingress_detector.py` (`HTTP_EXECUTABLE_RESPONSE_V1`) | `status_code`, `response_body_len`, `resp_mime_types` (`http.log`), `mime_type` qua `resp_fuids` (`files.log`), đuôi `uri_path` | `200 ≤ status_code < 300`, `response_body_len ≥ 1`, VÀ (MIME thuộc `{application/x-dosexec, application/x-msdownload, application/vnd.microsoft.portable-executable, application/x-msdos-program}` HOẶC `uri_path` kết thúc bằng `.exe/.dll/.scr/.sys`) | Chỉ dựa trên metadata Zeek (`zeek_pe_mime` hoặc `uri_extension_only`); **không** đọc byte thô `4D 5A` (trừ khi ghép ledger MZ thủ công), **không** chứng minh tải đủ, lưu đĩa, thực thi hay tính độc hại. |

### 4.3. Hai nhánh Experimental cho R2 (cô lập bằng `--version experimental`)
Được cấu hình tại [`configs/week3_http_experimental.json`](../../../configs/week3_http_experimental.json) (`rule_id = HTTP_WEB_BEHAVIOR_W3_EXPERIMENTAL`, trạng thái `unvalidated`):
1. **`distributed_bare_hex_post` + sửa parser bare-hex:** Nhận thêm token hex trần `≥ 64` ký tự không chứa `=` trong query (không ghi giá trị hex ra CSV); gộp pool `POST` chứa `(bare)` theo `(src, dst_port, proto, uri_path)` nếu có `≥ 2` destination IPs, tổng request `≥ 4` và `≥ 3` giá trị hex duy nhất.
2. **`irregular_post_with_large_successful_responses_and_missing_ua`:** Với nhóm có `CV > 0,8`, kích hoạt khi `post_count ≥ 10`, `post_ratio ≥ 0,8`, tỷ lệ `user_agent` rỗng trên POST `≥ 0,8`, và có `≥ 3` phản hồi HTTP `2xx` với `response_body_len ≥ 131.072` bytes (128 KiB).

---

## 5. Khả năng tái lập (Reproducibility)

### 5.1. Phiên bản công cụ đã kiểm định độc lập
- **OS / Python:** Linux · Python `3.14.4` (`.venv`: `pandas 3.1.0`, `numpy 2.5.4`, `matplotlib 3.11.2`, `tzdata 2026.6`)
- **Zeek:** `zeek/zeek:lts` (`zeek version 9.0.1`), image digest `sha256:524cb0ce29f26a6a954fb9c357a8f92b95812476d8240f0ece26617ace249dd0`
- **Packet tools:** `TShark (Wireshark) 4.6.4`, `capinfos 4.6.4`

### 5.2. Lệnh tái lập độc lập (dùng thư mục đầu ra riêng, không ghi đè kết quả cũ)

```bash
# 1. Xác minh toàn vẹn PCAP và khung thời gian UTC
sha256sum data/raw/*/pcap/*.pcap data/raw/scenario-01-neris/labeled-flows/capture20110810.binetflow
TZ=UTC capinfos -M -a -e -c -u -s data/raw/*/pcap/*.pcap

# 2. (Tùy chọn) Tái trích xuất offline S04/S13 vào thư mục sạch
bash scripts/extract_week3_zeek.sh \
  data/raw/scenario-04-rbot/pcap/botnet-capture-20110815-rbot-dos.pcap \
  "$(mktemp -d)/zeek_s04_verify"

# 3. Chạy độc lập baseline, experimental và traffic analytics
OUT=$(mktemp -d reports/week3/quy/generated/replay.XXXXXX)
.venv/bin/python -m src.analysis.week3_detection --out "$OUT" --version baseline
.venv/bin/python -m src.analysis.week3_detection --out "$OUT" --version experimental
.venv/bin/python -m src.analysis.week3_traffic \
  --run "$OUT/baseline" --experimental-run "$OUT/experimental"

# 4. Cài và chạy toàn bộ pytest
.venv/bin/python -m pip install -r requirements-dev.txt
env -u PYTHONPATH .venv/bin/python -m pytest -q
git diff --check
```

### 5.3. Kết quả kiểm tra tái lập độc lập & lưu ý môi trường
- **Tái kiểm Antigravity:** `ACCEPTED_WITH_LIMITATIONS`, 191 tests trên nhánh review, 225 tests và 11 subtests trên snapshot `origin/dev@6dd698c`. Cả 12 matrix/alert CSV khớp byte, và 1.377/1.377 S01 Argus source rows khớp về ngữ nghĩa. [Final review](FINAL_REVIEW.md)
- **Parity giữa Codex (`generated/verified/`) và tái chạy độc lập (`generated/independent_replay/`):** Khớp **100% theo byte** trên **29/33 file baseline** và **25/29 file experimental**; 4 file khác duy nhất ở mỗi chế độ là `S01/S04/S13 execution.log` và `run_manifest.json` (chỉ khác đường dẫn `--out`).
- **Parity S01 sau sửa:** 6/7 CSV khớp byte với Week 2. `web_behavior_alerts.csv` khớp lại khi dùng `burst_gap_s=60.0`. CSV alignment vẫn khác `argus_row_number` do dùng full binetflow và khác ghi chú trên các dòng direct. Counts và các trường association còn lại khớp.
- **Tái trích xuất S04 độc lập:** Thành công với `conn.log=191`, `dns.log=297`, `irc.log=12`, không tạo `http.log`/`files.log`, `tshark_http_frames.txt=0`.
- **Kiểm thử tự động sau sửa:** Dependencies phát triển đã được pin trong `requirements-dev.txt`. Test log và kết quả trên snapshot `origin/dev` được ghi trong báo cáo xử lý review.
- **Lưu ý đường dẫn artifact bị Git ignore:** Theo `.gitignore`, thư mục `reports/**/generated/` không được đẩy lên Git. Các bảng kiểm toán gọn được lưu theo dõi tại [`independent_audit/`](independent_audit/) để mọi liên kết đều mở được trên GitHub.

---

## 6. Kết quả baseline đa kịch bản

Đối chiếu kết quả baseline trong [Final Review](FINAL_REVIEW.md). Bảng [baseline comparison](independent_audit/baseline_comparison.csv) và lượt `generated/independent_replay/` lưu dữ liệu audit trước sửa.

| Scenario | Trạng thái thực thi | HTTP tx (origin nhiễm) | Unique Zeek UIDs | `files.log` | R1 (`T1571`) | R2 (`T1071.001`) | R3 (`T1105`) | Tổng rule hits | Unique alerted tx | MZ ledger matches | Đối chiếu tham chiếu |
|---|---|---:|---:|---|---:|---:|---:|---:|---:|---:|---|
| **S01 (Neris)** | `SUCCESS_WITH_ALERTS` | 1.377 | 1.236 | Có | 52 | 69 | 16 | 137 | 122 | 2 | Khớp 100% số liệu Tuần 2 & PR #12 của Lâm (`52/69/16`, `122` unique) |
| **S04 (Rbot)** | `NOT_APPLICABLE` | 0 | 0 | Không | 0 | 0 | 0 | 0 | 0 | 0 | Khớp xác minh Zeek + TShark + payload audit của Thương (0 HTTP) |
| **S13 (Botnet-54)** | `SUCCESS_WITH_ALERTS` | 2.586 | 2.185 | Có | 87 | 45 | 20 | 152 | 112 | 0 | Khớp 100% `detector_outputs_S13` của Thương (`87/45/20`, `112` unique); ID đổi sang `S13-HTTP-L...` |

### Điểm nhấn phân tích baseline
- **S01:** Có `107` giao dịch kích hoạt 1 rule và `15` giao dịch kích hoạt đồng thời 2 rules (`107 + 2×15 = 137` hits). Nhóm R2 baseline gồm `finalcortex.com/snapbn/gate.php` (`53` POST, `CV=0,541497`), `w.nucleardiscover.com:888/sn.php` (`8` GET, long-hex) và `mewgost.com/sn.php` (`8` GET, long-hex). Hai MZ ledger matches thuộc `60.190.223.75:2012/p/out/kp.exe` (`EVD-045`, frames 251 và 60954, đều xác minh độc lập prefix `4d5a9000...`, không có chứng cứ thực thi).
- **S04:** Toàn bộ 3 rules được đánh dấu `NOT_APPLICABLE` với file CSV chỉ gồm header (0 dòng dữ liệu). Không gán thành "0 FP" hay "0 FN" vì không tồn tại cohort HTTP để đánh giá.
- **S13:** Tổng `http.log` có `2.587` dòng; `1` dòng bị loại bởi bộ lọc origin máy nhiễm là `GET http://www.yahoo.com/` từ `90.177.113.3` vào `147.32.84.165:3389` (dò open-proxy chiều vào, frame 205371, `EVD-039`). R2 baseline kích hoạt trên 4 nhóm `repeated_long_hex_query`: `w.nucleardiscover.com:888` (`/sn.php` 21, `/list.php` 9) và `mewgost.com` (`/sn.php` 8, `/list.php` 7) = `45` hits. R3 kích hoạt `20` giao dịch (tất cả đều đạt mức `zeek_pe_mime` = `application/x-dosexec`), trong đó có **2 giao dịch tải `down.360safe.com/inst.exe` (566.920 bytes)** bắt buộc phải qua thẩm định độc lập (adjudication) vì có thể là bộ cài phần mềm lành tính/PUP thay vì malware payload.

---

## 7. Phân tích lưu lượng và timing đa kịch bản (Cross-Scenario Traffic Analytics)

Mọi phép so sánh giữa S01, S04 và S13 phải tính đến chênh lệch lớn về **thời lượng capture** (`4,797 h` vs `1,103 h` vs `16,302 h`) và **phạm vi giao thức hiện diện**.

### 7.1. Tổng quan lưu lượng chuẩn hóa theo giờ (từ `traffic_comparison.csv`)

| Scenario | Thời lượng | Zeek `conn.log` (TCP / UDP / ICMP) | Conn / giờ | HTTP origin nhiễm / giờ | DNS records (có query / NXDOMAIN) | Zeek `irc.log` | Payload gửi / nhận (bytes) · Tỷ số ra/vào | Trung vị duration outbound (s) |
|---|---:|---|---:|---:|---|---:|---|---:|
| **S01** | 4,797 h | 31.735 (22.660 / 8.951 / 124) | 6.615,74 | 287,06 | 59.413 (58.778 / 330) | — | 8.642.137 / 19.874.980 · **0,435** | 0,363 (`n=31.339`) |
| **S04** | 1,103 h | 191 (163 / 27 / 1) | 173,16 | `N/A` *(0 HTTP — `NOT_APPLICABLE`)* | 297 (284 / 0) | 12 | 172.328.432 / 47.913 · **3.596,695** | 2,959 (`n=27`) |
| **S13** | 16,302 h | 88.048 (82.931 / 5.029 / 88) | 5.401,22 | 158,64 | 15.447 (15.402 / 128) | — | 21.528.640 / 39.009.376 · **0,552** | 0,146 (`n=87.565`) |

**Diễn giải kỹ thuật thận trọng:**
- **S04 tỷ số outbound/inbound = 3.596,695 (`172,33 MB` ra vs `47,9 KB` vào):** Kiểm tra trực tiếp `conn.log` (UID `CQOg4vtNS3OsZ5uc1`, `147.32.84.165 → 147.32.96.69:161/udp`, `orig_bytes=172.307.588`, `orig_pkts=115.218`, `resp_pkts=0`) và TShark PCAP (`255.277` IP packets gồm `115.826` phân mảnh có offset khác 0, 0 gói phản hồi, 0 gói TCP tới đích, `EVD-028`/`EVD-029`) chứng minh lưu lượng chiều ra bất thường này là **UDP DoS flood** theo lệnh IRC, **không phải** data exfiltration.
- **S13 cường độ failed TCP cực cao (`79.155` outbound TCP records trạng thái `S0/REJ/RSTOS0/SH`):** Chiếm ưu thế bởi đích `184.173.217.40:443` (`64.162` Zeek connection starts = `64.070 REJ + 92 S0`, so với `64.118` TCP streams TShark của Thương do cách tách SYN/retransmission) và các nỗ lực SMTP `tcp/25` đều thất bại (`S0`). Đây là các lần thử kết nối lặp, không phải phiên giao tiếp thành công.
- **Khác biệt đơn vị DNS giữa Zeek và TShark:** Zeek ghi cả NBNS (`udp/137`) và các bản sao capture trùng `< 1 ms` vào `dns.log` (`59.413` / `297` / `15.447` dòng) so với số query đã khử trùng của TShark (`42.669` / `272` / `7.647`, theo [`zeek_crosscheck.md`](../../../analysis/network-forensics/zeek_crosscheck.md)); chỉ số `NXDOMAIN` khớp hoàn toàn giữa hai công cụ (`330` / `0` / `128`).

### 7.2. So sánh phân bố timing (IAT & CV, chỉ tính khoảng thời gian dương `> 0`, `ddof=0`)

| Nhóm quan sát (đơn vị & đích) | Số events | Positive IATs | Mean IAT (s) | Median IAT (s) | Population SD (s) | CV (`σ/μ`) | Nhận định thận trọng |
|---|---:|---:|---:|---:|---:|---:|---|
| S01 HTTP `finalcortex.com` (`/snapbn/gate.php`, `31.192.109.167:80`) | 53 | 52 | 146,752 | 123,462 | 79,466 | **0,541497** | POST lặp có chu kỳ trung vị ~123 s nhưng bị kéo lệch bởi khoảng trống dài (max 424 s); không tự kết luận C2 chỉ từ CV |
| S01 HTTP `w.nucleardiscover.com:888` (`/sn.php`, `60.190.223.75:888`) | 8 | 7 | 57,971 | 1,381 | 136,501 | **2,354637** | Irregular, số mẫu nhỏ (`n=8`); khớp CV Tuần 2 (`FND-002` giữ `PROVISIONAL`) |
| S01 HTTP `mewgost.com` (`/sn.php`, `94.63.150.20:80`) | 8 | 7 | 19,032 | 10,941 | 22,770 | **1,196438** | Irregular, số mẫu nhỏ (`n=8`); khớp CV Tuần 2 |
| S13 HTTP `w.nucleardiscover.com:888` (`/sn.php`, `60.190.223.75:888`) | 21 | 20 | 305,311 | 66,493 | 1.127,930 | **3,694358** | Phân tán rất mạnh suốt 16,3 h; không có dấu hiệu periodic beaconing chặt |
| S13 HTTP `mewgost.com` (`/sn.php`, `94.63.150.63:80`) | 8 | 7 | 5.097,524 | 20,929 | 12.440,879 | **2,440573** | Irregular, số mẫu nhỏ (`n=8`) |
| S13 HTTP `897234kjdsf4523234.com` (`/ajax.php`, `91.220.0.52:80`) | 50 | 49 | 281,812 | 30,224 | 732,904 | **2,600688** | Phân tán mạnh (burst rồi ngủ dài, vượt ngưỡng `CV ≤ 0,8`); không kết luận C2 chỉ từ lặp POST |
| S13 Zeek conn starts → `184.173.217.40:443` (TCP) | 64.162 | 64.161 | 0,905 | 0,601 | 1,869 | **2,065019** | Vòng lặp retry bị từ chối (`REJ/S0`), không phải phiên C2 thành công |

> **Timing sau sửa:** CSV mới nhóm theo từng `http_host`. Với S13 `173.192.170.88:80 /g1.php`, giá trị gộp lịch sử `0,282972` tách thành `0,314962` cho `www.lddwj.com` (166 events) và `1,185255` cho `www.zkaoo.com` (7 events). Các nhóm `/sn.php` và `/ajax.php` trong bảng giữ nguyên CV. Output mới ở đường dẫn cục bộ `generated/review-resolution/baseline/beaconing_comparison.csv`.

---

## 8. Đối chiếu ground truth và liên kết Argus–Zeek (Ground Truth Alignment)

### 8.1. Phương pháp ghép bảo thủ (Conservative Alignment)
1. Ghép mỗi HTTP transaction trong `http.log` với Zeek `conn.log` cùng lần trích xuất theo `uid`.
2. Ghép Zeek connection sang Argus flow theo **directed 5-tuple** `(src_ip, src_port, dst_ip, dst_port, proto)` và mốc **bắt đầu connection** (`conn.ts`) trong cửa sổ thăm dò `±2,0 s`.
3. **Chống nhận trùng (Single-claimant gate):** Một Argus flow chỉ được coi là `direct_unique_start` khi có đúng 1 ứng viên Argus cho Zeek connection đó VÀ chỉ có đúng 1 Zeek connection nhận Argus flow đó. Mọi trường hợp trùng nhận bị hạ xuống `ambiguous_multi_claim` hoặc `ambiguous_start`.
4. **Phân tách `overlap_association_only`:** Các kết nối tái sử dụng 5-tuple nằm trong khoảng thời gian của một Argus flow dài hơn (như trường hợp `src_port=2275` của `finalcortex.com`: direct `S01-HTTP-L000512`, overlap `S01-HTTP-L000656`) được giữ tách biệt ở mức độ tin cậy thấp hơn, không tính như 2 flow ground truth độc lập.
5. **Múi giờ theo từng kịch bản:** S01 sử dụng giả thuyết `Europe/Prague` đã kiểm chứng ở Tuần 1 trên 53 cặp HTTP-C2 (độ lệch trung bình Argus − Zeek `+0,478 s`). Không tự áp `Europe/Prague` sang S13 nếu chưa xác minh trực tiếp trên bản Argus S13 đầy đủ.

### 8.2. Kết quả alignment theo kịch bản

| Scenario | Trạng thái alignment | Direct tx (Unique UIDs) | Overlap-only tx (Unique UIDs) | Unmatched / Ambiguous | Confirmed `From-Normal` HTTP | Ghi chú quan trọng |
|---|---|---:|---:|---:|---:|---|
| **S01** | `ASSOCIATED_FOR_REVIEW` | 1.336 (1.195) | 41 (41) | 0 | **0** | R1/R2/R3 baseline: `52/68/16` direct hits và `0/1/0` overlap-only hits. Toàn bộ 1.377 giao dịch đều liên hệ nhãn prefix `From-Botnet` (gồm cả HTTP-Ad/WEB/Google Update). `argus_row_number` bản Tuần 3 lấy từ `capture20110810.binetflow` đầy đủ (khác chỉ số dòng `neris_labeled_flows.csv` ở Tuần 2). |
| **S04** | `NOT_APPLICABLE` | — | — | — | — | Cohort HTTP rỗng (0 giao dịch). |
| **S13** | `INPUT_MISSING` | — | — | — | — | Thiếu bản đầy đủ `capture20110815-3.binetflow` (262,67 MB). Probe prefix 3,65 MB cho 0 match ở cả `UTC` và `Europe/Prague`. |

---

## 9. Ma trận đánh giá 3 rules × 3 scenarios (Evaluation Matrix)

Nguồn: [`independent_audit/metric_audit.csv`](independent_audit/metric_audit.csv). Bảng phân tách rạch ròi 5 lớp thông tin: **khả năng áp dụng (applicability)**, **số lượng phát hiện (baseline / experimental)**, **tỷ lệ phủ cohort (`alert_coverage_pct`)**, **mức sẵn sàng metric (`metric_readiness`)** và **chỉ số hiệu năng (Precision/Recall/F1/FPR)**.

| Scenario | Rule | Applicability | HTTP tx | Baseline hits (`coverage %`) | Experimental hits | Direct / Overlap (Baseline) | Trạng thái Ground Truth & Negative Controls | Metric Readiness | Precision / Recall / F1 / FPR | Lý do `N/A` |
|---|---|---|---:|---|---:|---|---|---|---|---|
| **S01** | `T1571` | `APPLICABLE` | 1.377 | 52 (3,78%) | 52 | 52 / 0 | Flow-level only; 0 `From-Normal` HTTP | `NOT_READY` | **N/A** | Thiếu verdict độc lập cho HTTP phi chuẩn độc hại vs lành tính |
| **S01** | `T1071.001` | `APPLICABLE` | 1.377 | 69 (5,01%) | 100 | 68 / 1 | Flow-level only; 0 `From-Normal` HTTP; rule phát triển trên S01 | `NOT_READY` | **N/A** | Thiếu adjudication C2/non-C2 cấp transaction và mẫu âm độc lập |
| **S01** | `T1105` | `APPLICABLE` | 1.377 | 16 (1,16%) | 16 | 16 / 0 | Flow-level only; 2/16 có MZ ledger; 0 `From-Normal` HTTP | `NOT_READY` | **N/A** | Thiếu verdict chuyển tải độc hại/lành tính và mẫu số bỏ sót |
| **S04** | `T1571` | `NOT_APPLICABLE` | 0 | 0 (—) | 0 | — | Không có cohort HTTP | `NOT_APPLICABLE` | **N/A** | Capture Rbot có 0 giao dịch HTTP (IRC + UDP DoS) |
| **S04** | `T1071.001` | `NOT_APPLICABLE` | 0 | 0 (—) | 0 | — | Không có cohort HTTP | `NOT_APPLICABLE` | **N/A** | Capture Rbot có 0 giao dịch HTTP |
| **S04** | `T1105` | `NOT_APPLICABLE` | 0 | 0 (—) | 0 | — | Không có cohort HTTP | `NOT_APPLICABLE` | **N/A** | Capture Rbot có 0 giao dịch HTTP |
| **S13** | `T1571` | `APPLICABLE` | 2.586 | 87 (3,36%) | 87 | — | Argus `INPUT_MISSING`; botnet-only PCAP | `BLOCKED_BY_DATA` | **N/A** | Thiếu Argus S13 + thiếu verdict độc lập + thiếu benign controls |
| **S13** | `T1071.001` | `APPLICABLE` | 2.586 | 45 (1,74%) | 139 | — | Argus `INPUT_MISSING`; experimental tinh chỉnh trên S13 | `BLOCKED_BY_DATA` | **N/A** | Thiếu Argus S13 + thiếu adjudication C2/non-C2 + data leakage |
| **S13** | `T1105` | `APPLICABLE` | 2.586 | 20 (0,77%) | 20 | — | Argus `INPUT_MISSING`; gồm 2 `down.360safe.com/inst.exe` | `BLOCKED_BY_DATA` | **N/A** | Thiếu Argus S13 + thiếu verdict cho `/inst.exe` và phần bỏ sót |

> **Khẳng định phương pháp luận:** Các số `packet-supported` trong báo cáo kiểm tra packet của Thương (`S01: 68/137`, `S13: 126/152`) kiểm chứng tính khớp trường rule với gói tin cộng thêm ≥ 2 tín hiệu bổ sung; đó **không phải** TP/FP ground truth và không được chuyển đổi thành Precision = 100% hay Recall.

---

## 10. Phân tích khoảng trống phát hiện (Detection Gaps)

Tổng hợp đối chiếu độc lập với raw PCAP (TShark 4.6.4) và catalog bằng chứng của Thương (chi tiết tại [`detection_gap_cases.csv`](detection_gap_cases.csv) và [`independent_audit/evidence_crosscheck.csv`](independent_audit/evidence_crosscheck.csv)):

| Nhóm nguyên nhân | Kịch bản | Trường hợp cụ thể | Đơn vị quan sát | Số lượng xác minh | Bằng chứng & trạng thái xác minh |
|---|---|---|---|---:|---|
| **1. Implementation bug** | S01, S13 | Kênh CB2 `POST /?<hex≥64>` trên `tcp/6667` lọt qua R2 baseline vì `parse_qsl` bỏ qua token trần không có `=` (R1 đã bắt toàn bộ) | Zeek HTTP tx / TShark stream | S01: **31** · S13: **44** | `EVD-001/006/024` (S01 frame 2294/2297), `EVD-034` (S13 frame 1670/1673) — **INDEPENDENTLY_VERIFIED**. (Số 33 `alerted_by_other_rule_only` của Thương ở S01 gồm 31 port 6667 + 2 `/list.php` port 888 ở frames 267, 3909 dưới ngưỡng `min_requests=4`.) |
| **2. Heuristic limitation** | S13 | 50 `POST /ajax.php` tới `91.220.0.52:80` (`897234kjdsf4523234.com`), UA rỗng, 3 phản hồi `209–249 KB`, `CV=2,600688 > 0,8` nên lọt qua R2 baseline | Zeek HTTP tx / TCP stream | **50** *(51 TShark frames vì frame 186954 nằm trong gói ICMP lỗi trích stream 14714)* | `EVD-035` (frames 709, 946, 1331; stream 14714 frames 186954/187121) — **INDEPENDENTLY_VERIFIED**. |
| **3. Observation limitation** | S01, S13 | HTTP đi ngược bên trong tunnel SOCKS5 `tcp/65500` (ví dụ S13 frame 5551 `GET mail.live.com/default.aspx`) không được Zeek dựng thành `http.log` | TShark HTTP request | S01: `10` · S13: `61` *(tổng số do Thương báo cáo; mẫu frame 5551 đã xác minh độc lập)* | `EVD-007/044`, `EVD-032/033/039` — không cộng vào mẫu số FN của rule HTTP-on-Zeek. |
| **3. Observation limitation** | S13 | 1 request HTTP chiều vào dò open-proxy (`90.177.113.3 → 147.32.84.165:3389`, `GET http://www.yahoo.com/`) bị lọc khỏi cohort vì không xuất phát từ máy nhiễm | Zeek HTTP tx | **1** | Frame 205371 (stream 16510, Zeek `http.log` dòng 387, UID `CqvdBRj4JR69p6BMb`) — **INDEPENDENTLY_VERIFIED**. |
| **3. Observation limitation** | S01, S04, S13 | Gói trùng capture `< 1 ms` và TCP retransmission làm lệch số đếm packet/DNS/stream giữa TShark và Zeek | Packet / DNS row | S01: `97.742` · S04: `181` · S13: `138.676` *(source-reported)* | `EVD-023`, `zeek_crosscheck.md`. |
| **4. Unsupported protocol** | S04 | Kênh **IRC thật** trên `tcp/6667` (`NICK/USER/JOIN/PRIVMSG`) và **UDP DoS flood** (`255.277` IP packets tới `147.32.96.69:161`) nằm ngoài phạm vi 3 rule HTTP | Zeek `irc.log` / IP packet | `12` IRC records · `255.277` UDP flood packets | `EVD-026/027/028/029/030` — **INDEPENDENTLY_VERIFIED**; không tính thành FN trong ma trận HTTP. |
| **5. Unresolved ground truth** | S01, S13 | Chuyển tải PE/MIME (`bd.jpg` giả đuôi ảnh ở S13 frame 7468 có `MZ + PE\0\0 + UPX0/UPX1`, các `.exe` ở `nocomcom.com`, và 2 lần tải `down.360safe.com/inst.exe`) cần verdict độc lập về tính độc hại | Zeek HTTP tx | S01: `16` · S13: `20` | `EVD-004/009/010/045`, `EVD-036` — **INDEPENDENTLY_VERIFIED** về byte transfer, **UNCONFIRMED** về thực thi endpoint & maliciousness verdict toàn diện. |

---

## 11. Cải tiến thực nghiệm và đối chiếu trước/sau (Experimental Improvements)

Baseline Tuần 2 (`--version baseline`) được giữ đóng băng hoàn toàn làm mặc định. Mọi thay đổi thực nghiệm chỉ kích hoạt khi truyền `--version experimental`.

### 11.1. Bảng đối chiếu trước/sau (từ `independent_replay/experimental/before_after.csv`)

| Scenario | Rule | Baseline hits | Experimental hits | Thêm (`+`) | Bớt (`-`) | Diễn giải kỹ thuật |
|---|---|---:|---:|---:|---:|---|
| **S01** | `T1571` | 52 | 52 | 0 | 0 | Không đổi |
| **S01** | `T1071.001` | 69 | **100** | **+31** | 0 | Bắt toàn bộ 31 giao dịch CB2 `tcp/6667` (14 qua `repeated_long_hex_query` + 17 qua `distributed_bare_hex_post`) |
| **S01** | `T1105` | 16 | 16 | 0 | 0 | Không đổi |
| **S01** | `ANY` (unique tx) | 122 | **122** | **0** | 0 | Toàn bộ 31 giao dịch CB2 đã có cờ `T1571` ở baseline → không tăng số giao dịch cảnh báo duy nhất |
| **S04** | Tất cả rules | — | — | — | — | `NOT_APPLICABLE` (0 HTTP) |
| **S13** | `T1571` | 87 | 87 | 0 | 0 | Không đổi |
| **S13** | `T1071.001` | 45 | **139** | **+94** | 0 | `+44` CB2 `tcp/6667` (đã có `T1571`) và **`+50` `/ajax.php`** (`irregular_post_with_large_successful_responses_and_missing_ua`) |
| **S13** | `T1105` | 20 | 20 | 0 | 0 | Không đổi |
| **S13** | `ANY` (unique tx) | 112 | **162** | **+50** | 0 | Tăng 50 giao dịch duy nhất, hoàn toàn đến từ `/ajax.php` |

### 11.2. Đánh giá khoa học đối với phiên bản Experimental
- **Lỗ hổng rò rỉ dữ liệu (Data Leakage / Overfitting):** Cả `distributed_bare_hex_post` lẫn `irregular_post_with_large_successful_responses_and_missing_ua` (5 ngưỡng đồng thời trong `configs/week3_http_experimental.json`) đều được thiết kế dựa trên chính S01 và S13 rồi đo lại trên chính S01 và S13. Đặc biệt, nhánh `/ajax.php` có nguy cơ tạo False Positive trên các API/telemetry/backup tự động hợp lệ không gửi `User-Agent` và nhận payload `≥ 128 KiB`.
- **Kiểm thử experimental:** Case positive, UA hiện diện, body nhỏ, body sai kiểu, status ngoài 2xx và timestamp trùng đều có regression. CV không xác định giữ ở trạng thái thiếu bằng chứng timing.
- **Quyết định:** Giữ các thay đổi này ở trạng thái **`EXPERIMENTAL / UNVALIDATED`**; **không** nâng cấp thành production/validated detector khi chưa có tập hold-out độc lập và tập benign controls.

---

## 12. Giới hạn (Limitations)

1. **Phân biệt họ mã độc và quy kết nguồn gốc:**
   - **S01 (Neris)** và **S04 (Rbot)** có xác nhận từ tài liệu capture CTU-13. **S13 (Botnet-54)** có README ghi `Probable Name: ?`; việc S01 và S13 trùng endpoint CB2 (`212.117.171.138:65500`), trùng máy chủ PE (`60.190.223.75`) và trùng 5 SHA-256 body PE (do Thương báo cáo) là **quan sát về hạ tầng/giao thức/payload trùng nhau**, **không** tự chứng minh cùng malware family hay cùng người vận hành (cả 3 chạy trên cùng VM lab).
2. **Không suy diễn quá phạm vi chứng cứ mạng:**
   - Không suy ra C2 chỉ từ tính chu kỳ hoặc lặp POST; không suy ra data exfiltration chỉ từ lượng byte chiều ra (như UDP DoS 172 MB ở S04); không suy ra thực thi mã độc trên endpoint từ bằng chứng truyền tải HTTP (`MZ`/`PE`).
3. **Giới hạn dữ liệu đầu vào (`BLOCKED_BY_DATA`):**
   - Thiếu file Argus đầy đủ cho S13 (`capture20110815-3.binetflow`, 262,67 MB).
   - Thiếu bản PCAP ICMP của S04 (`botnet-capture-20110815-rbot-dos-icmp.pcap`).
   - Không có tập HTTP `From-Normal` độc lập (0 giao dịch ở S01; botnet-only PCAP ở S04/S13) và chưa có adjudication ledger theo từng rule.
4. **Giới hạn tích hợp:** Merge cục bộ đã qua 226 tests và 11 subtests. Các đầu việc đánh giá và tích hợp nhóm vẫn mở. [Trạng thái review](review_resolution.md)
5. **Giới hạn ảnh bằng chứng:** Các ảnh `EVD-026..047` trong `evidence/thuong/` là bản trích TShark có che thông tin nhạy cảm (không phải ảnh chụp Wireshark GUI); báo cáo không mô tả chúng như ảnh GUI.

---

## 13. Bàn giao tích hợp cho Lâm (Handoff to Lâm)

### 13.1. Các sản phẩm sẵn sàng cho bước tổng hợp của Lâm
- **Kết quả xác minh và trạng thái bàn giao sau sửa.** [Final Review](FINAL_REVIEW.md) · [Review Resolution](review_resolution.md) · [Final Acceptance Checklist](final_acceptance_checklist.md)
- **Số liệu đối chiếu ở lượt audit trước sửa và danh sách detection gaps.** [Audit lịch sử](independent_audit/README.md) · [Detection gaps](detection_gap_cases.csv)
- **Bảng đối chiếu packet độc lập & danh sách điểm nghẽn tích hợp toàn nhóm:** [`independent_audit/evidence_crosscheck.csv`](independent_audit/evidence_crosscheck.csv), [`independent_audit/integration_blockers.csv`](independent_audit/integration_blockers.csv), [`independent_audit/independent_run_manifest.json`](independent_audit/independent_run_manifest.json).

### 13.2. Các lưu ý tương thích bắt buộc khi Lâm tích hợp
1. **Hệ quy chiếu Evidence ID (đã xử lý collision trên `origin/dev`):** PR #12 (`6dd698c`) đã chuyển 8 ID của Lâm từ `EVD-026..033` sang **`EVD-048..055`**, giữ nguyên `EVD-026..031` (S04), `EVD-032..040` (S13) và `EVD-041..047` (S01 Thương). Nhánh `feature/dquy-week3` đã tích hợp registry và tests của Lâm qua merge commit `4f80c3c`.
2. **Tương thích `source_lock.json` Tuần 2:** Tuần 3 chỉnh sửa 6 file trong `src/detection/*` và `src/evaluation/*`, làm thay đổi git blob SHA so với khóa Tuần 2 (`4c084785`). Bộ test của Lâm không truyền `--source-root` vẫn chạy bình thường; khi chạy tái kiểm Tuần 2 có `--source-root`, cần trỏ về commit Tuần 2 `4c084785`.
3. **Thay đổi chỉ số dòng `argus_row_number` ở S01:** Pipeline Tuần 3 đối chiếu trực tiếp file `capture20110810.binetflow` đầy đủ (row `675879`, …) thay vì tập con `neris_labeled_flows.csv` (row `12`, …). Khi nối dữ liệu giữa Tuần 2 và Tuần 3, dùng khóa `transaction_id` hoặc `(5-tuple, timestamp)` thay vì `argus_row_number`.
4. **Các đầu mục tích hợp nhóm còn mở (xem `integration_blockers.csv`):**
   - Cấp mã `FND-NNN` chính thức cho `NF-08..NF-18` của Thương;
   - Cập nhật/đánh dấu hết hạn các manifest cũ (`README.md`, `reports/week1/lam/dataset_manifest.csv` còn ghi `Scenario-05` và metadata S13 sai; legacy `nomcom.com` ở tài liệu Tuần 1 đã được đính chính thành `nocomcom.com` ở PR #12);
   - Đối chiếu evidence Week 3 của Thi khi PR #13 được tích hợp. GitHub xác nhận PR #13 đang mở tại `ff9bd9c`. [PR #13](https://github.com/phuclam1908/NT140/pull/13)
   - Bổ sung Argus S13 đầy đủ, benign HTTP controls và adjudication ledger (bao gồm verdict cho `down.360safe.com/inst.exe`) để mở khóa tính Precision/Recall/F1/FPR.

---

## 14. Kết luận và hướng phát triển (Conclusions and Future Work)

### Kết luận
- Hệ thống phát hiện HTTP baseline của Tuần 2 tái lập chính xác số lượng phát hiện trên **S01 (`1.377` tx · `52/69/16` hits · `122` unique)** và **S13 (`2.586` tx · `87/45/20` hits · `112` unique)**, đồng thời phân loại trung thực **S04** là **`NOT_APPLICABLE`** (0 HTTP, IRC + UDP DoS) thay vì bịa đặt lỗi 0%.
- Phiên bản thực nghiệm xác nhận nguyên nhân bỏ sót `31` (S01) + `44` (S13) giao dịch CB2 `tcp/6667` (lỗi parser bare-hex) và cô lập nhóm `50` giao dịch `/ajax.php` (S13), nhưng chưa thể công nhận là detector đã kiểm chứng do rò rỉ dữ liệu phát triển và thiếu mẫu âm độc lập.
- Antigravity chấp nhận **ACCEPTED_WITH_LIMITATIONS**. Tích hợp cục bộ đã qua kiểm thử. Precision/Recall/F1/FPR vẫn `BLOCKED_BY_DATA`. [Trạng thái chấp nhận sau sửa](review_resolution.md)

### Hướng phát triển (Tuần 4 / Giai đoạn tiếp theo)
1. **Tái kiểm và tích hợp:** Đối chiếu commit merge đã kiểm thử và chờ phê duyệt công bố PR.
2. **Hoàn thiện dữ liệu đánh giá:** Tải đủ `capture20110815-3.binetflow` (kiểm SHA-256 và múi giờ độc lập), bổ sung tập HTTP lành tính (benign automated APIs, software updaters, normal browsing) và thiết lập adjudication ledger theo từng rule với Lâm.
3. **Mở rộng phạm vi giao thức ngoài HTTP (tách ma trận đánh giá riêng):** Thiết kế detector riêng có đơn vị và ground truth tương ứng cho **IRC C2** (payload `NICK/JOIN/PRIVMSG` lệnh `.`), **DoS flood** (xét hướng, tỷ lệ phản hồi = 0, IP fragmentation và loại trừ DNS resolver) và **SOCKS5 proxy** (`05 01 00` trên cổng phi chuẩn), không trộn chung vào ma trận HTTP.
