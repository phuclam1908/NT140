# Tái lập và human sign-off

Chạy từ root repository chứa bộ bàn giao, với Python 3.12, PowerShell và TShark 4.6.4. Chuẩn bị PCAP `botnet-capture-20110815-rbot-dos.pcap` và archive behavioral-v1.1 bên ngoài cây Git, rồi sửa hai đường dẫn input trong lệnh. Script chỉ đọc input và ghi output vào thư mục tạm. Snapshot PR #20 được checkout riêng để đối chiếu đúng artifact mà Thi đã review. [Nguồn PCAP của CTU](https://mcfp.felk.cvut.cz/publicDatasets/CTU-Malware-Capture-Botnet-45/) · [Nguồn archive và checksum](https://github.com/phuclam1908/NT140/blob/8ee22a341b6ddf738afeff63f2e1214fec887187/reports/section4/quy/handoff_to_lam.md)

```powershell
$pcap = 'D:/inputs/botnet-capture-20110815-rbot-dos.pcap'
$archive = 'D:/inputs/NT140-Section4-Behavioral-v1.1-handoff.tar.zst'
$scratch = Join-Path ([System.IO.Path]::GetTempPath()) ("nt140-s04-review-" + [guid]::NewGuid())
$repo = Join-Path $scratch 'pr20'
$handoff = Join-Path $scratch 'section4-behavioral-v1.1'
$remote = 'https://github.com/phuclam1908/NT140.git'
$sha = '35b5111b00ac9985750bd8d43981634e9c5e25e5'
New-Item -ItemType Directory -Path $scratch | Out-Null
git ls-remote $remote refs/pull/20/head refs/pull/17/head refs/pull/19/head
git clone -c core.autocrlf=false --no-checkout $remote $repo
git -C $repo fetch --no-tags origin refs/pull/20/head
git -C $repo checkout --detach $sha
if ($LASTEXITCODE -ne 0) { throw 'Could not check out the reviewed PR #20 snapshot' }
git -C $repo rev-parse HEAD
git -C $repo diff --check c29d29a...HEAD
git -C $repo diff --name-status c29d29a...HEAD
git -C $repo diff --name-only 48e6254 HEAD
Get-FileHash -Algorithm SHA256 -LiteralPath $pcap, $archive
if ((Get-FileHash -Algorithm SHA256 -LiteralPath $archive).Hash.ToLower() -ne
    'd59f4852ca821f7177dde1b87591bfbe244d53fa4bbfe39595e8b49bc0b7602d') {
    throw 'Section 4 archive SHA-256 mismatch'
}
tar.exe -xf $archive -C $scratch
if ($LASTEXITCODE -ne 0) { throw 'Could not extract the verified Section 4 archive' }

powershell -NoProfile -ExecutionPolicy Bypass -File ./scripts/thi_s04_review/replay.ps1 `
  -Pcap $pcap -Out "$scratch/replay"
python -B -X utf8 scripts/thi_s04_review/audit_handoff.py $repo $handoff

python -B -X utf8 "$repo/scripts/lam_evaluation.py" --repo-root $handoff `
  --config "$handoff/reports/section4/quy/results_v1_1/capture_pr17_config.json" `
  --cohorts "$handoff/evaluation/capture_cohorts.json" `
  --ledger "$handoff/evaluation/capture_ledger.csv" `
  --out "$scratch/evaluator"

python -B -X utf8 "$repo/scripts/lam_adjudication.py" --repo-root $repo `
  --framework-root $repo --handoff-root $handoff `
  --out "$scratch/section5" `
  --workspace "$scratch/section5-workspace"
```

Lệnh cuối tái lập snapshot Section 5 lịch sử trong hai thư mục mới. Trên Windows cần `-X utf8` để script đọc được Markdown forensic tiếng Việt. So SHA-256 của ledger, truth và metrics với các file cùng tên dưới `$repo/reports/validation/lam/adjudication/`. Kết quả historical tái lập Precision có điều kiện của PR #17.

`replay.ps1` xác minh SHA-256 trước khi đọc PCAP. Script trích TSV qua TShark với resolution tắt, IP reassembly bật và chỉ giữ các field cần cho phép đo. Nó ghi frame anchors đã che IRC identities/channels và gọi Python đọc raw PCAP trực tiếp. So `$scratch/replay/anchors.tsv` và `$scratch/replay/measurements.json` với các file kèm báo cáo. Export `flow.tsv` được tạo tại chỗ. Việc thử ngưỡng thời gian fragment chỉ phục vụ sensitivity analysis ở tầng forensic. [Frame anchors](../../../../evidence/thi/validation/s04_independent_review/anchors.tsv) · [Phép đo](../../../../evidence/thi/validation/s04_independent_review/measurements.json)

Đối chiếu thêm phép đếm cũ của Thi:

```powershell
$tshark = 'C:/Program Files/Wireshark/tshark.exe'
& $tshark -n -r $pcap -Y 'frame.time_relative >= 1200 && frame.time_relative < 1201' `
  -T fields -e ip.src -e ip.dst | Group-Object | Sort-Object Count -Descending
```

Trước khi ký:

1. Xác nhận HEAD. Nếu PR đã đổi, chạy lại đối chiếu file review và source mapping trên HEAD mới. Xem `population_manifest.json`, `final_validation.md`, `review_decisions.csv` và ledger.
2. Trong Wireshark dùng UTC Date and Time of Day. Kiểm `frame.number in {448,449,450,451,452,464,152652,256155,256169}`, bật IPv4 reassembly, kiểm `tcp.stream == 1` và `udp.stream == 8`. Đọc trực tiếp tuple, channel acknowledgement và phân biệt hai mốc cuối IPv4/UDP.
3. Đối chiếu SHA-256 đầy đủ cho PCAP, archive và `units.csv`. Kiểm hai dòng v1.1 record 56/57 và crosswalk theo event ID, rule lock, cùng unit ID và đúng window.
4. Kiểm raw Python ra 115.218 datagram có UDP checksum hợp lệ, 0 checksum absent, 0 checksum mismatch, 172.307.588 payload byte và 1.134,477642 s. Raw Python và TShark đều có `reverse_udp_packet_count=0` và `response_packet_ratio=0.0` trong JSON. Kiểm mức 10 ms cho 99,731764/s và 0,1/1/30 s cho 101,560397/s. TShark ra 115.274 datagram. Xem reconciliation theo completion frame trong báo cáo.
5. Nếu đồng ý với hai rationale, điền tên thật và UTC hiện tại từ `(Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')`. Thay hai placeholder trong bản nháp comment hoặc dùng hai dòng CSV với cùng event IDs. Để Lâm xử lý independent truth, attestations và metrics sau khi nhận quyết định.
