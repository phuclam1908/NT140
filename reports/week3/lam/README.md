# Bàn giao tuần 3 — Lâm / Threat Intelligence & Integration

**Cập nhật:** 2026-12-07 · **Kịch bản:** S01 (Neris), S04 (Rbot), S13 – Botnet-54 (malware family chưa xác nhận) · **Nguồn khóa:** `dev@19bef66b31fba72bf0c4dac941a3d9aebba88428`.

Bộ tài liệu này tổng hợp kết quả Tuần 3 của Lâm theo [kế hoạch đồ án](../../../docs/evidence_standards.md) và các bản bàn giao trên `dev` từ Thương, Thi và Quý: chuẩn hóa ID đa kịch bản (`FND-001..014`, `CAND-001..004`, `NOTE-001..004`, `EVD-001..059`), hợp nhất IOC (gồm đối chiếu DNS Tuần 2 và giao thoa S01–S13), ánh xạ MITRE ATT&CK có điều kiện theo từng kịch bản, bảng so sánh hành vi và ma trận đánh giá 3×3 kèm giải trình `N/A`.

## Sản phẩm bàn giao tuần 3

| Nội dung theo vai trò Lâm | Sản phẩm | Tóm tắt kết quả |
|---|---|---|
| Tổng hợp Threat Intel, ID, IOC, ATT&CK, so sánh hành vi | [final_threat_intel.md](final_threat_intel.md) | Hợp nhất `FND-001..014` (`INT-003`), đối chiếu 75 đề xuất IOC S01, thêm S04/S13, ATT&CK & so sánh 3 kịch bản |
| Tổng kết đánh giá 3×3 và detection gaps | [detection_summary.md](detection_summary.md), [ma trận 3×3](artifacts/detection_matrix_3x3.csv) | Baseline `52/69/16` (S01), `NOT_APPLICABLE` (S04), `87/45/20` (S13); tách R2-v2 (`83`/`57`); Precision/Recall/F1/FPR giữ `N/A` |
| Chuẩn hóa Finding / Candidate / Evidence | [finding_registry.csv](finding_registry.csv), [finding_aliases.csv](finding_aliases.csv), [evidence_registry.csv](evidence_registry.csv) | Cấp `FND-010..014` (OBSERVED), tách riêng `CAND-001..004`, `NOTE-001..004`; `EVD-001..059` không trùng catalog S01/S04/S13 |
| Hợp nhất IOC đa kịch bản & log duyệt | [ioc_report_all.csv](ioc_report_all.csv), [ioc_review_log.csv](ioc_review_log.csv) | 89 IOC (`S01` 25, `S01;S13` 33, `S04` 2, `S13` 29); 79 quyết định duyệt; loại victim `147.32.96.69` |
| Đối chiếu hash PE S01 ↔ S13 | [cross_scenario_pe_overlap.csv](artifacts/cross_scenario_pe_overlap.csv) | 19 SHA-256 duy nhất: 5 trùng giữa S01 và S13, 7 chỉ S01, 7 chỉ S13 (`down.360safe.com/inst.exe` chờ adjudication) |
| Kiểm tra tự động & provenance | [review_checks.csv](artifacts/review_checks.csv), [review_summary.json](artifacts/review_summary.json), [source_lock.json](source_lock.json) | **18/18 `PASS_ARTIFACT`**, 0 fail; khóa 22 file nguồn trên `dev@19bef66` |

## Quy ước và giới hạn giữ xuyên suốt

- **Đặt tên S13:** gọi là **S13 – Botnet-54 (malware family chưa xác nhận)** theo [README gốc của capture](../../../analysis/network-forensics/S13/ground_truth_from_readme.md) và [cấu hình chuẩn](../../../configs/scenarios.json); `scenario-13-virut` chỉ là tên thư mục lịch sử để giữ ổn định đường dẫn.
- **Kỷ luật quy kết:** S01 và S13 chia sẻ hạ tầng, giao thức CB2/SOCKS5 và 5 hash body PE quan sát được, nhưng quan hệ họ malware hoặc cùng người vận hành giữ ở mức **UNCONFIRMED** (cả 3 scenario dùng chung VM `147.32.84.165`, MAC `08:00:27:b5:b7:19`, không có binary mẫu để đối chiếu).
- **Kỷ luật đánh giá:** `packet-supported` (S01 `68/137`, S13 `126/152`) chỉ xác minh trường rule trên packet + tín hiệu phụ, **không** phải TP ground truth. Mọi chỉ số Precision/Recall/F1/FPR giữ **`N/A`** cho tới khi đủ Argus S13, tập `From-Normal` HTTP tương thích và adjudication ledger.
- **Lịch sử Tuần 1–2:** [bộ bàn giao Tuần 2](../../week2/lam/README.md) giữ nguyên trạng thái đã nghiệm thu (`source_lock.json` khóa `dev@4c084785`). Các sai sót cũ ở Tuần 1 (`README.md`, `reports/week1/lam/dataset_manifest.csv`, `nomcom.com`) đã được đính chính và cập nhật đồng bộ tại [README gốc](../../../README.md).

Trong IOC hợp nhất, `scenario_id` giữ kịch bản đăng ký ban đầu; `scenarios_observed` ghi các kịch bản đã có bằng chứng. `ports`, `related_finding_id`, `related_evidence_id`, `verification_source` và `source_pcap_sha256` hợp nhất nguồn tương ứng; `first_seen_utc` giữ mốc quan sát sớm nhất. Header `CB2: 1` chỉ giữ S01 vì nguồn S13 đã khóa xác nhận body CB2, chưa xác minh header này. Domain `mewgost.com` được đối chiếu trực tiếp trong matrix S13.

Ma trận đọc số R2-v2 từ bảng trong ghi chú của Quý đã khóa hash; không chạy lại detector hay tự đặt số hits. Audit còn đối chiếu nội dung IOC và snapshot matrix/PE với dữ liệu tái tạo để phát hiện sửa nhầm artifact.

## Tái lập phần tổng hợp Tuần 3

Từ thư mục gốc repo (trên `dev` hoặc truyền `--repo-root` tới bản checkout `dev@19bef66`):

```bash
python scripts/prepare_lam_week3_iocs.py
python scripts/lam_week3_review.py --out reports/week3/lam/artifacts
python -m unittest discover -s tests -p "test_lam_week3_review.py" -v
```

Output mặc định của runner là `reports/week3/lam/generated/` (bị `.gitignore` bỏ qua theo quy ước repo); truyền `--out reports/week3/lam/artifacts` để tái tạo snapshot theo dõi trong Git. [input_manifest.json](artifacts/input_manifest.json) dùng đường dẫn POSIX tương đối và chuẩn hóa LF cho file text của Lâm.
