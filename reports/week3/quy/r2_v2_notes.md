# NT140 — R2-v2 cho Thi

**ACCEPTED_WITH_LIMITATIONS** theo Antigravity. [Review độc lập](r2_v2_review.md). Snapshot Week 3 được chấp nhận tại `96fbf8a` đã có cả parser bare-hex và heuristic POST CV cao. Hai điểm cần thu hẹp là pooling qua đích khác nhau và việc coi trường User-Agent vắng là UA rỗng. Bản này dùng lại `query_features()`, `detect()`, chế độ `experimental` và normalization hiện có. R2-v1 vẫn là `baseline`.

- **Bare hex.** `query_features(..., include_bare=True)` nhận token trần đủ 64 ký tự hex, giữ token named, và kiểm bare token trước khi `urlsplit` có thể bỏ ký tự tab/xuống dòng. `detect()` yêu cầu ít nhất 4 requests, 75% có hex và ít nhất 3 giá trị khác nhau trong cùng nhóm origin, destination, port, protocol, Host, path. Bỏ pooling. Review CSV chỉ dùng counts, không chứa query tokens.
- **POST CV cao.** Signal `irregular_post_with_large_successful_responses_and_blank_ua` yêu cầu CV đo được > 0,8, ít nhất 10 POST, tỷ lệ POST ≥80%, ít nhất 3 POST có status 2xx và body ≥131.072 bytes, và ≥80% POST có UA được ghi rõ là rỗng. Các ngưỡng experimental về số lượng/tỷ lệ POST không thể thấp hơn ngưỡng v1 đã chọn. Trường UA/status/length vắng không đóng góp bằng chứng. Điều kiện POST CV thấp hoặc vừa của v1 giữ nguyên.

| Scenario | HTTP transactions | R2-v1 baseline hits | Week 3 experimental `96fbf8a` hits | R2-v2 experimental hits | Thêm / bỏ so với v1 | Bỏ so với experimental cũ | Unique alerted v1 → v2 |
|---|---:|---:|---:|---:|---:|---:|---:|
| S01 | 1.377 | 69 | 100 | 83 | 14 / 0 | 17 | 122 → 122 |
| S13 | 2.586 | 45 | 139 | 57 | 12 / 0 | 82 | 112 → 112 |

**Phiên bản:** `--version baseline` chạy R2-v1 trên cả hai nhánh. `--version experimental` dùng code và config `configs/week3_http_experimental.json` của checkout hiện hành. Nhánh `feature/dquy-week3` tại `96fbf8a055dfdb584082a4b66d1218f32ed6a833` giữ experimental trước đây. Nhánh `feature/dquy-r2-v2` dùng config sửa đổi như một addendum có phiên bản. Chạy lại số liệu 100/139 từ checkout tại checkpoint, với cùng Zeek inputs và một output root mới. Giữ các CLI modes hiện có.

S01 signal long-hex tăng từ 2 nhóm/16 transactions lên 5/30. POST CV thấp hoặc vừa giữ 1/53. S13 signal long-hex tăng từ 4/45 lên 7/57. Các hits mới trên TCP/6667 đều đã có T1571. So với experimental lịch sử (100/139 hits), v2 bỏ 17 hits S01 và 82 hits S13. Trong 82 hits S13 có 32 CB2 và 50 POST `/ajax.php`. Nhóm AJAX có CV 2,600688, cả 50 status là 200, 5 bodies đạt ngưỡng size, và cả 50 Zeek records thiếu trường UA. Nhóm vẫn là ứng viên review thủ công. Signal CV cao chỉ được xác minh bằng synthetic fixtures và không kích hoạt trên hai capture. Số unique system alerts thêm so với v1 là 0 ở cả hai scenario.

Log S01 có UA/status/body length lần lượt ở 1.323/1.351/1.377 rows. S13 có ở 2.536/2.568/2.586 rows. Token ngẫu nhiên, telemetry và các client tự động vẫn có thể trùng các heuristic. Điều kiện UA rỗng có thể bỏ qua lưu lượng khi Zeek không ghi field. Kết quả là in-sample, không gán C2 từ CV và không gán TP/FP/TN/FN. Precision, Recall, F1 và FPR vẫn N/A.

**Xác minh:** 239 tests và 11 subtests passed. Giữ nguyên suite R2-v1 của Lâm. Regression kiểm malformed/short hex, số mẫu và unique values, cô lập Host/endpoint, exact group-to-transaction join, high CV positive, benign controls và thiếu metadata. CSV R2-v1, matrix v1 và alert-long v1 khớp byte với snapshot đã chấp nhận. CSV R1/R3 khớp byte giữa hai phiên bản và snapshot. `git diff --check` qua.

**Cấu hình thực thi.** `irregular_post_min_requests=10`, `irregular_post_min_fraction=0.8`, `irregular_post_min_large_responses=3`, `irregular_post_min_response_bytes=131072`, `irregular_post_min_blank_ua_fraction=0.8`. CLI giữ CV cutoff 0.8 và các mặc định R2-v1.

**Tái lập** từ repo root trên nhánh `feature/dquy-r2-v2` với Zeek inputs đã xác minh:

```bash
R=$(mktemp -d reports/week3/quy/generated/r2-v2.XXXXXX)
.venv/bin/python -m src.analysis.week3_detection --scenario S01 --scenario S13 --out "$R" --version baseline
.venv/bin/python -m src.analysis.week3_detection --scenario S01 --scenario S13 --out "$R" --version experimental
env -u PYTHONPATH .venv/bin/python -m pytest -q > "$R/pytest.log" 2>&1
git diff --check
```

Files sửa gồm `src/detection/http_web_behavior_detector.py`, `configs/week3_http_experimental.json`, `tests/test_week3_detection.py`, `tests/test_week3_review.py` và note này. Runner, normalization, extraction, R1/R3 và ground truth giữ nguyên. Review độc lập được lưu trong `r2_v2_review.md`. Các báo cáo kỹ thuật và bàn giao Week 3 chỉ thêm tham chiếu phiên bản.

So sánh, log và script đối chiếu nằm tại đường dẫn cục bộ `reports/week3/quy/generated/r2-v2.wdJ1l8/`. Tái tạo comparison CSV bằng `.venv/bin/python reports/week3/quy/generated/r2-v2.wdJ1l8/compare.py "$R"`.

Lượt xác minh cuối nằm tại đường dẫn cục bộ `reports/week3/quy/generated/r2-v2-final.hE8egp`.
