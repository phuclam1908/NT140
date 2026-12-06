# NT140 Week 3 — Xử lý review Antigravity

**Chấp nhận kỹ thuật:** `ACCEPTED_WITH_LIMITATIONS` theo Antigravity. Đã tích hợp cục bộ và xác minh sau merge. **Chấm điểm malware:** `BLOCKED_BY_DATA`. [Findings](REVIEW_FINDINGS.md) · [Final review](FINAL_REVIEW.md) · [Checklist](final_acceptance_checklist.md)

## Xử lý từng finding

| Finding | Trạng thái | Tái hiện và nguyên nhân | Sửa và bằng chứng sau sửa |
|---|---|---|---|
| AUD-W3-001 HIGH | RESOLVED | `env -u PYTHONPATH .venv/bin/python -m unittest discover -s tests` trước khi cài tạo 2 import errors. README dựa vào dependencies ngoài venv. | Pin pytest và Scapy trong `requirements-dev.txt`. Cài từ file vào venv mới và chạy đủ suite, 191 passed. Log cục bộ `before_unittest.log`, `fresh_env_install.log`, `fresh_env_pytest.log`. |
| AUD-W3-002 HIGH | RESOLVED | CSV `verified/baseline/beaconing_comparison.csv` gộp hai virtual host trên cùng IP/port/path. S13 `/g1.php` có CV gộp 0,282972 trên 173 events. | Khóa HTTP sáu trường gồm `http_host`. CSV sau sửa có `www.lddwj.com` 166 events, CV 0,314962 và `www.zkaoo.com` 7 events, CV 1,185255. Test hai virtual host cùng endpoint, dữ liệu external. |
| AUD-W3-003 HIGH | RESOLVED | `--help` của sáu CLI cũ chỉ có đường dẫn mặc định S01 hoặc input rời rạc. Runner gọi Python APIs nên chưa giải quyết CLI. | Dùng routing chung cho sáu CLI. Aligner nhận IANA timezone theo nguồn, coverage nhận CSV alignment. Test chạy sáu lệnh trên S99, lặp source IP, đích output riêng, direct association ở UTC. Các CLI Week 2 giữ defaults cũ. Regression cuối xác nhận label coverage chấp nhận S99 khi có `--input` và báo lỗi rõ khi thiếu input. |
| AUD-W3-004 HIGH | RESOLVED | Đối chiếu trực tiếp bảy CSV S01 với `reports/week2/quy/generated/` xác nhận trước sửa có 5/7 file khớp byte. Runner truyền `60` thay vì `60.0`, và scope file Argus đổi. | Dùng default Week 2 `60.0`. Sau sửa 6/7 file khớp byte. Alignment khác 1.377 cells `argus_row_number` và 1.336 cells `notes`, các trường khác khớp. Ghi chi tiết ở `s01_week2_parity.csv` và handoff. |
| AUD-W3-005 HIGH | RESOLVED | Fixture cũ đưa body string sai vào nhánh CV cao và tái hiện `ValueError`. Với timestamps trùng, CV không xác định và không có alert. Kiểm tra mã cũ xác nhận `{}` bật parser nhưng không bật experimental tag. | Validate schema, parse độ dài an toàn và kiểm status 2xx. Giữ CV không xác định ngoài heuristic vì thiếu khoảng thời gian dương. Giữ tên token trần thông thường và che hex token. Tests cover positive, UA, body nhỏ/sai, status sai, timestamp trùng, config rỗng, compare deltas và analytics. Alert sets thực tế giữ nguyên. |
| AUD-W3-006 HIGH | RESOLVED | Bản nháp cũ có link vào `generated/` bị Git ignore. Antigravity đã cung cấp báo cáo đủ 14 mục. | Giữ đủ 14 mục và bảng S13 `/sn.php`. Đường dẫn output cục bộ dùng code spans. Các link báo cáo trỏ đến tài liệu và bảng audit đi kèm. |
| AUD-W3-007 HIGH | RESOLVED | Fixture có HTTP và marker hợp lệ nhưng hash sai được runner cũ xử lý thành `SUCCESS_WITH_ALERTS`. Kiểm tra hash trước đây chỉ nằm trong nhánh HTTP rỗng. | Runner đối chiếu mọi hash khai báo trước khi dùng HTTP, test mới cho `EXTRACTION_INCOMPLETE`. Absence proof yêu cầu capture metadata có nội dung. TShark native được mô tả rõ cùng payload audit S04. S01 cache lịch sử không có marker được giữ để tái lập Week 2, hash từng input log vẫn ghi trong manifest. |
| AUD-W3-008 HIGH | RESOLVED | Nhánh review ban đầu sau `origin/dev` 5 commits. | Đã merge `origin/dev@6dd698c` cục bộ tại `4f80c3c2d92bf43160880b0d20f22b2fc2e01d4e`. 226 tests và 11 subtests passed sau merge. Tests và validation scripts của Lâm khớp `origin/dev`. Bốn file legacy giữ untracked. |
| AUD-W3-009 MEDIUM | RESOLVED | Manifest cũ thiếu dirty status và hashes. Ngưỡng detector được viết lại trong manifest và lệnh gọi. | R2 dùng `WEEK2_PARAMETERS` chung với CLI và manifest. Manifest mới có `git_dirty`, porcelain status và SHA-256 của config experimental, analytics và các module nguồn. |
| AUD-W3-010 MEDIUM | RESOLVED | S04 lưu rate 0.0 và delta 0. CLI cũ giới hạn ba ID, lỗi Argus không hiện lý do trong rule matrix. | Runner đọc scenario IDs từ config, báo lỗi Argus trong reason. Traffic có cột `http_status`, chart hiện `N/A (NOT_APPLICABLE)`, delta S04 có status và các ô số trống. Tests cover failure reason, S99 và delta. |
| AUD-W3-011 MEDIUM | RESOLVED | Analytics cũ dùng config mặc định thay cho provenance của run và gọi `relative_to(repo)` trên đường dẫn ngoài repo. Duration 0 gây lỗi tính rate. | Đọc paths và host set từ manifest. Giữ metadata source tuyệt đối khi cần, trạng thái rõ khi thiếu metadata hoặc duration không hợp lệ. Fixtures xác nhận route external, host overrides và duration rỗng/sai. |
| AUD-W3-012 MEDIUM | RESOLVED | S01/S13 đã dùng để phát triển ngưỡng và cũng dùng để đo delta. | Giữ baseline mặc định và experimental unvalidated. README và báo cáo nói rõ in-sample. Generalization còn `BLOCKED_BY_DATA` do thiếu hold-out và benign automated HTTP. |
| AUD-W3-013 LOW | RESOLVED | CSV tổng hợp lịch sử dùng CRLF do mặc định của `DictWriter`. | CSV tổng hợp mới dùng LF; test kiểm EOL của before/after. Giữ CRLF ở CSV cấp transaction/detector để tương thích snapshot Week 2. |
| AUD-W3-014 BLOCKER | BLOCKED | Kiểm tra dataset tree xác nhận thiếu Argus đầy đủ S13 và ICMP PCAP S04. Independent audit xác nhận thiếu HTTP controls và adjudication ledger. Các đầu việc nhóm còn mở. | Giữ cả 9 ô metric là `N/A`. Không dùng prefix Argus để chọn timezone. Owner và phần việc còn mở nằm trong `integration_blockers.csv`. |

## Thực nghiệm và acceptance

Baseline và experimental sau sửa được lưu riêng tại `reports/week3/quy/generated/review-resolution/`. Ma trận transaction và alert-long của cả ba scenario ở cả hai phiên bản khớp byte với `generated/verified/`. Baseline S01/S13 giữ 137/152 hits, experimental giữ 168/246 hits. S01 giữ 1.336 direct và 41 overlap-only associations. S04 giữ 0 HTTP quan sát được và trạng thái `NOT_APPLICABLE`. Lượt chạy sau sửa cho cùng CV ở các nhóm `/sn.php` và `/ajax.php` đã báo cáo.

Suite trên nhánh và venv mới đều **191 passed**. Suite kết hợp với snapshot `origin/dev@6dd698c` có **225 passed và 11 subtests passed**. `git diff --check` qua. Lượt sau merge đạt **226 passed và 11 subtests passed**, tăng một test cho case S99. Replay cục bộ ở `generated/final-integration.tAMf6p/`. Dữ liệu và kết quả cũ được giữ nguyên. Chờ phê duyệt công bố.

## Lệnh tái lập

Chạy từ repo root với các log Zeek đã xác minh. Dữ liệu hoặc log chưa có được chuẩn bị theo README. Dùng output mới để giữ các lần chạy cũ.

```bash
.venv/bin/python -m pip install -r requirements-dev.txt
mkdir -p reports/week3/quy/generated
R=$(mktemp -d reports/week3/quy/generated/review-replay.XXXXXX)
.venv/bin/python -m src.analysis.week3_detection --out "$R" --version baseline
.venv/bin/python -m src.analysis.week3_detection --out "$R" --version experimental
.venv/bin/python -m src.analysis.week3_traffic \
  --run "$R/baseline" --experimental-run "$R/experimental"
env -u PYTHONPATH .venv/bin/python -m pytest -q
git diff --check
```

Tái lập kiểm tra targeted, byte parity và test tích hợp mà không đồng bộ worktree.

```bash
env -u PYTHONPATH .venv/bin/python -m pytest -q tests/test_week3_review.py
cmp reports/week2/quy/generated/web_behavior_alerts.csv "$R/baseline/S01/web_behavior_alerts.csv"
for mode in baseline experimental; do
  for sid in S01 S04 S13; do
    for csv in http_transaction_alert_matrix.csv http_alerts_long.csv; do
      cmp "reports/week3/quy/generated/verified/$mode/$sid/$csv" "$R/$mode/$sid/$csv"
    done
  done
done

I=$(mktemp -d)
P="$PWD/.venv/bin/python"
git archive 6dd698c | tar -x -C "$I"
cp -r src/. "$I/src/"
cp tests/test_week3_{detection,review}.py "$I/tests/"
cp configs/week3_http_experimental.json "$I/configs/"
(cd "$I" && env -u PYTHONPATH "$P" -m pytest -q)
```

[Handoff cho Lâm](handoff_to_lam.md) · [Kiểm kê dữ liệu](dataset_inventory.md) · [Bảng blockers theo owner](independent_audit/integration_blockers.csv)
