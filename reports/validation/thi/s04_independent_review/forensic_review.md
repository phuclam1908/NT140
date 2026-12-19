# Independent forensic review của Thi — NT140 PR #20

**Kết luận đã ký:** `POSITIVE` cho RULE-006 về high originator payload volume và `POSITIVE` cho RULE-007 về sustained packet activity. Hai quyết định cùng dựa trên **một** quan sát S04-UDP8 trong tập development. Thi (`thithikawaii`) đã ký xác nhận cả hai quyết định lúc `2026-12-19T01:07:02Z`. Hai dòng đang chờ nhập vào ledger. Phân xử toàn population và performance độc lập vẫn **BLOCKED_BY_DATA**.

## Phạm vi và phiên bản

Đã xác nhận GitHub HEAD `35b5111b00ac9985750bd8d43981634e9c5e25e5`, base `c29d29acfc220bb2c331b750f1a1ab7f0c3552e5`, đọc bốn mục thảo luận và kiểm phạm vi toàn bộ 17 file thay đổi. PR chỉ thêm bảy artifact/tài liệu review chính và mười file `first_pass_497`. Hai positive S04 ở ngoài 497 dòng, trong đó có 4 positive proposals, 15 negative proposals và 478 UNKNOWN. Theo phân công mới nhất, Thi xử lý hai positive S04. TCP75/156/1 và non-alert coverage do Thương phụ trách. [PR #20](https://github.com/phuclam1908/NT140/pull/20) · [Phân công](https://github.com/phuclam1908/NT140/pull/20#issuecomment-7727288845)

PR #17 ở `d0e2f6d` đã nghiệm thu evaluation framework với Precision 1/1 có điều kiện trên published artifacts cho từng rule. PR #19 ở `8ee22a3` cung cấp handoff behavioral-v1.1. PR #21 bàn giao các cohort khác. Đã đối chiếu báo cáo Week 3 của Thi, attack timeline, cross-scenario findings, I/O Graph, catalog của Thương và nguồn ghi mục tiêu thử nghiệm của CTU. [PR #17](https://github.com/phuclam1908/NT140/pull/17) · [PR #19](https://github.com/phuclam1908/NT140/pull/19) · [PR #21](https://github.com/phuclam1908/NT140/pull/21) · [Báo cáo S04 của Thi](https://github.com/phuclam1908/NT140/blob/560bbe7e62ebf80320153af2e15643a7fd770270/reports/week3/thi/malware_communication_analysis.md) · [CTU Scenario 4](https://mcfp.felk.cvut.cz/publicDatasets/CTU-Malware-Capture-Botnet-45/)

## Chain of custody và evidence

PCAP `botnet-capture-20110815-rbot-dos.pcap` dài **222.379.082 byte**, có **256.712 frame**, SHA-256 `6cdc582e723ef70eff0717d890e3ff62d96e21418cf934b14ad0a9b182781ee8`. Hash khớp EVD-027/028, dataset trong manifest và Section 4. CTU mô tả đây là capture trên interface của VM nhiễm. Originator `147.32.84.165` thuộc CIDR `147.32.0.0/16`. Thử nghiệm của CTU xác nhận intent và đích UDP/161. Tác động tại máy đích vẫn **UNCONFIRMED**. [CTU Scenario 4](https://mcfp.felk.cvut.cz/publicDatasets/CTU-Malware-Capture-Botnet-45/) · [Catalog EVD-027/028](https://github.com/phuclam1908/NT140/blob/35b5111b00ac9985750bd8d43981634e9c5e25e5/analysis/network-forensics/S04/packet_evidence.md)

| Frame | UTC ngày 15/08/2011 | Kết quả từ raw PCAP |
|---|---|---|
| 448 | 10:32:37.250252 | IRC PRIVMSG từ `86.65.39.15:6667` về `147.32.84.165:1037` trên TCP stream 1. Lệnh UDP flood chỉ tới `147.32.96.69:161`. EVD-027/028. |
| 449 | 10:32:37.251918 | IPv4 UDP fragment đầu, bot → target, ID `0x00e1`, offset 0, MF=1. Xuất hiện 1,666 ms sau lệnh. |
| 450–452 | 451 tại 10:32:37.252098 | 450 lặp head của 449. 451 hoàn tất datagram đầu, offset 185 × 8 = 1.480 byte, UDP length 1.500, stream 8, `147.32.84.165:1043 → 147.32.96.69:161`. 452 lặp tail đầu và minh họa khác biệt reassembly bên dưới. |
| 464 | 10:32:37.293160 | Bot gửi IRC acknowledgement ngược về server trên TCP stream 1. Trong capture, UDP8 có 0 UDP response. |
| 256155 | 10:51:31.729740 | Datagram UDP8 cuối cùng ráp được, sau frame 451 đúng 1.134,477642 giây. |
| 256169 | 10:51:32.188977 | IPv4 fragment cuối theo cặp IP, sau fragment đầu 1.134,937059 giây. |
| 256476 | 10:52:52.790691 | Log IRC kết thúc trên TCP stream 82. Dùng timestamp capture cho timeline. |

**Connection-start window** là `[2011-08-15T10:32:00Z, 2011-08-15T10:33:00Z)`. Cả mốc fragment đầu và mốc datagram đầu nằm trong window. Section 4 nhóm theo originator IP, responder IP, responder port và transport. Địa chỉ nguồn và port 1043 giúp đối chiếu 5-tuple ở cấp flow. Volume, packet count và duration dùng toàn lifecycle quan sát được của connection thuộc window.

| Reference tại HEAD | Locator | SHA-256 |
|---|---|---|
| `evidence/thuong/EVD-027_tshark.txt` | TCP stream 1, frame 448 | `1140bd92713b217c438c092669cb421c0aa48189c575596c546405c771ae4086` |
| `evidence/thuong/EVD-028_tshark.txt` | 448, 449, 451, 464, 256169, 256476 | `14106779c7dadac863831d024b2411e06db805b03c8197aabdab8ef4876314f4` |
| `analysis/network-forensics/S04/network_connections.csv` | CSV record 86, `S04-UDP8`, frame 451–256155 | `0be499b0cfb83e6827a2f546bb90822e60f4c574ce055d500c505127ead20b97` |
| `analysis/network-forensics/S04/flood_candidates.csv` | Dòng duy nhất, IPv4 fragments và peak | `33a6e845f6518eac8be47617f905b54c2d061e56e3a22e608f0a3864d2e32f7e` |

## Phép đo độc lập

| Phép đo | Kết quả | Phương pháp |
|---|---:|---|
| IPv4 frames chiều bot → target có protocol UDP | 255.277 | Raw Python và TShark. 139.451 head MF=1 và 115.826 tail offset 185. Không frame bị snaplen cắt trong tập này. |
| UDP datagram TShark, stream 8 | 115.274 | TShark 4.6.4, IP reassembly bật. Một và hai pass cùng số đếm, độ dài và hai mốc đầu/cuối. |
| TShark UDP payload | 172.391.335 byte | Cộng `udp.length − 8` trên toàn bộ stream. Khoảng length 1.499–1.508 byte. Cận số học theo catalog là 171.873.534 byte khi dùng cùng tập datagram. |
| UDP datagram raw Python | **115.218** | Ghép head/tail theo IPv4 ID trong đúng cặp IP/UDP, kiểm offset, length và UDP checksum. Chỉ tổng hợp checksum hợp lệ. Ở trần 1 s có **0 checksum absent**, **0 checksum mismatch** trong các lần kiểm. |
| Raw UDP payload | **172.307.588 byte** | Tổng `udp.length − 8` trên các datagram Python ráp và kiểm checksum hợp lệ. |
| Duration và mean rate của raw Python | **1.134,477642 s; 101,560397 datagram/s** | 115.218 chia cho chênh timestamp datagram đầu/cuối. TShark cho 101,609759 datagram/s. |
| UDP responder packets và ratio | **0; 0,0** | TShark kiểm 5-tuple ngược trong stream 8. Raw PCAP có 0 IPv4 frame protocol UDP từ target về bot, nên số UDP response là 0. Ratio là số reverse UDP packet chia số datagram chiều đi. Frame 464 là IRC acknowledgement. |
| Mẫu lịch sử của Thi tại relative time [1200, 1201) | **239/240 IPv4 frame** | TShark đếm lại. Ảnh I/O Graph minh họa lưu lượng duy trì. Tỷ lệ 99,58% thuộc riêng giây lấy mẫu. |

### Phương pháp ghép fragment và kiểm checksum

Raw Python đọc các byte fragment trên đĩa. Với cặp IP có hướng và protocol đã xác định, phương pháp ghép theo IPv4 ID, giữ head gần nhất, xử lý head lặp và kiểm offset và độ dài UDP trước khi kiểm checksum. Phép kiểm dùng IPv4 pseudo-header và UDP header/payload đã ráp. Checksum field bằng 0 được ghi là `absent`. Cặp có checksum thiếu hoặc sai được đếm riêng. Chỉ cặp có checksum hiện diện và hợp lệ được dùng cho datagram count, payload và completion-frame set.

### Sensitivity của RULE-007

| Trần gap head→tail | Datagram đã kiểm checksum | Duration theo hai mốc hoàn tất | Mean rate |
|---:|---:|---:|---:|
| 10 ms | 109.869 | 1.101,645010 s | 99,731764/s |
| 0,1 s | 115.218 | 1.134,477642 s | 101,560397/s |
| 1 s | 115.218 | 1.134,477642 s | 101,560397/s |
| 30 s | 115.218 | 1.134,477642 s | 101,560397/s |

Mức 10 ms loại 5.349 datagram so với phép đo chính. Ví dụ head 256154 và tail 256155 cách nhau **37,998 ms**, có cùng IPv4 ID, hợp lệ về offset, độ dài và UDP checksum. Ở mức 10 ms, completion cuối bị dời sớm từ 10:51:31.729740Z về 10:50:58.897108Z. Giá trị 99,731764/s vì vậy dựa trên cả số đếm và duration của tập bị cắt, và nằm dưới ngưỡng RULE-007.

Lượt review dùng trần 1 s như một giới hạn ghép forensic. Khoảng head→tail lớn nhất trong tập có checksum hợp lệ là **38,336 ms**. Trần 0,1 s đã giữ toàn bộ số đo đó, và mở đến 30 s vẫn cho cùng kết quả. Trần 1 s có dư địa cho các fragment hợp lệ đến muộn và thấp hơn nhiều liên kết 655,393628 s ghi nhận khi IP ID được dùng lại. Căn cứ chọn nằm ở tính hợp lệ của cặp fragment và độ ổn định của số đo. Đây là kiểm tra sensitivity hồi cứu trên capture development. Ngưỡng detector 100/s chỉ được áp dụng sau phép đo.

### Điều tra chênh lệch 56 datagram

So theo frame hoàn tất, hai phương pháp có **114.974 frame chung**, **300 frame riêng của TShark** và **244 frame riêng của Python**. Chênh lệch ròng là **56 datagram và 83.747 payload byte**. Các chỉ số Python tái tạo chính xác `orig_pkts=115218` và `orig_bytes=172307588` đã được handoff ghi nhận. Python cũng tái tạo số IP byte sau ráp theo `172307588 + 115218 × (8 UDP + 20 IPv4) = 175533692`. Các số Zeek ở đây là mốc đối chiếu provenance.

TShark hai pass xuất 9.258 liên kết `ip.reassembled_in` có khoảng cách trên 1 giây. Ví dụ tail lặp ở frame 452 được trỏ tới 152652 sau 655,393628 giây khi ID `0x00e1` xuất hiện lại. Đây là bằng chứng cụ thể về association khác nhau khi có fragment lặp và IP ID tái sử dụng. Các liên kết hiển thị này cũng có thể đi qua những frame ngoài tập datagram hoàn tất, nên 9.258 là số liên kết dài, không phải số datagram sai. Ngay cả khi chỉ lấy 114.974 completion frame chung và dùng toàn duration, mean rate vẫn khoảng **101,3453/s**. Để quy từng khác biệt cho chính Zeek 9.0.1 cần log gốc và trace reassembly của đúng extraction. Catalog có ghi một `fragment_overlap` ở Zeek. [Catalog S04](https://github.com/phuclam1908/NT140/blob/35b5111b00ac9985750bd8d43981634e9c5e25e5/analysis/network-forensics/S04/packet_evidence.md)

## Frozen lock và hai quyết định

Archive behavioral-v1.1 SHA-256 `d59f4852ca821f7177dde1b87591bfbe244d53fa4bbfe39595e8b49bc0b7602d`, **234/234** checksum bên trong khớp. Adapter `reports/section4/quy/generated/cross-scenario-v1.1/S04/outbound_flow/units.csv` có SHA-256 `adbbb8f870ad84938cf8ed8b358b9abf93db82fcd21e951f9198893fd57f1ec7`. Dùng CSV record tính từ header là số 1. Cả hai record bind cùng đơn vị `U-91f2aaabcf0199960e2a8caee83709ca722a7ba3de123d9d4aa35f386d3c8008`, chung reference `conn.log` vật lý 176, hash nguồn `e6c76e51ab02d1890a81924aafe8df77dd6c3355a64a62dc015a7d94a34c5f8c`. Đã kiểm contract, source hashes và v1.1 alert IDs qua archive/crosswalk. [Handoff v1.1](https://github.com/phuclam1908/NT140/blob/8ee22a341b6ddf738afeff63f2e1214fec887187/reports/section4/quy/handoff_to_lam.md)

| Cohort, event | Source record và frozen lock | Đề xuất và rationale |
|---|---|---|
| `S04:RULE-006` · `E-7d422713c326e47c823105b76f96253801d608f900d525a9d11a2f5eae13de8c` | 56 · `9b8c8bd04f200ec83714cc19dc9d31b9d186222d3e591547d6a15022f31be89b` | **POSITIVE.** 172.307.588 byte UDP payload đã kiểm checksum vượt ngưỡng 10.485.760 byte (10 MiB). Evidence IRC và raw directed flow khớp tuple/window. |
| `S04:RULE-007` · `E-5b2ff065f156d00bc55499219fbe10c4e593e4d27f8a8f8a218ff2cd3d1237f5` | 57 · `6342145fe8f58f550c81d4354507fb56bc24103a05304210da492ba96af4aaf6` | **POSITIVE.** Phép đo chính và mức kiểm 0,1/30 s cho 115.218 ≥ 500, 1.134,477642 s ≥ 1 s, 101,560397/s ≥ 100/s, ratio 0 ≤ 0,05. Mức 10 ms cho 99,731764/s và bỏ cặp fragment hợp lệ. Lệnh, traffic và acknowledgement khớp intent và đích thử nghiệm. |

## Review chất lượng PR tại HEAD

1. **Sửa cách ghi phân bố prediction.** Recount cả ledger lẫn adapter hash-locked cho đúng 28 unit và exact set source record; kết quả **1 ALERT / 21 NO_ALERT / 6 UNKNOWN**. Sáu prediction UNKNOWN ở record 11, 14, 26, 38, 71, 80. Cụm “27 non-alert” dùng được nếu định nghĩa là 27 unit không phát alert, gồm sáu `UNKNOWN`. Ghi rõ ba mức trong `final_validation.md` để tránh suy ra 27 `NO_ALERT`. Truth hiện **28 UNKNOWN** và `independent_truth.csv` chỉ có header.
2. **Manifest hiện là review scope.** Ledger digest `3d505a98734e7ef26e27030df29fd40461b872f020c3ed892038f0289170b018`, toàn bộ ba source digest và mapping 28/28 đều khớp. `complete: true` mô tả census của frozen output. Probe gọi trực tiếp evaluator `population()` với manifest hiện tại bị từ chối đúng như dự kiến với `Independent population certification is incomplete`. Schema là `lam-independent-review-scope-v1`, `independent=false`, reviewer trống và certification pending. Để dùng cho scoring cần manifest riêng theo `lam-evaluation-population-v1`, reviewer và event-level attestations theo coverage contract.
3. **Reproduce từ handoff đạt ở cấp evaluator.** Replay bằng evaluator tại HEAD trên capture package xử lý 15 cohort theo config của handoff, tất cả `BLOCKED_BY_DATA`, 0 eligible confusion matrices. Replay historical Section 5 bằng `lam_adjudication.py` cũng tái lập 26 cohort, 499 event/rule và một attack observation. Ba file historical ledger, truth và metrics khớp byte với snapshot tại HEAD. Trong output review mới của PR #20, 23 cohort `BLOCKED_BY_DATA` và 3 `NOT_APPLICABLE`. Capture detector replay từ raw Zeek logs vẫn là dependency riêng.
4. **Các điểm ở `48e6254` vẫn còn trên HEAD.** Diff hai commit chỉ thêm `first_pass_497/`; final_validation, review_decisions, ledger, population manifest, truth và metric/readiness của lượt review ưu tiên giữ nguyên byte. Cách gộp “27 non-alert”, certification pending và nhu cầu giải thích chênh lệch 56 vẫn còn trong PR. Kết quả forensic ở tài liệu này bổ sung evidence cho điểm cuối. `git diff --check` đạt.

## Blockers và bước Thi xác nhận

| Phạm vi | Tình trạng và evidence cần thêm |
|---|---|
| Hai quyết định S04 | Có đủ evidence cho đề xuất kỹ thuật. Thi kiểm tuple, bốn frame, hash và số đo rồi điền reviewer/UTC thật vào draft hoặc đăng comment bằng tài khoản của Thi. |
| Đối chiếu từng packet với Zeek 9.0.1 | **BLOCKED_BY_DATA** ở cấp trace. Handoff bảo toàn output và hash nhưng không chứa raw `conn.log`/ `weird.log` S04. Cần exact extraction logs và fragment trace nếu muốn gán nguyên nhân ở cấp implementation cho từng frame. |
| Positive/negative universe và full capture | **BLOCKED_BY_DATA**. Cần Thương xử lý 27 unit không phát alert, gồm cả sáu prediction UNKNOWN, và kiểm độ phủ/source starts trước khi chứng nhận. PCAP UDP là phạm vi VM. Kết quả này chưa xét capture ICMP riêng, router capture đầy đủ, benign controls, hold-out và victim telemetry. |
| Đánh giá độc lập | Precision độc lập, Recall, F1 và FPR giữ `N/A` theo trạng thái của PR #20. Hai rule dùng chung một attack observation trong development. Recall/F1/FPR cần các universe liên quan được chứng nhận. |

CSV ghi reviewer và thời điểm ký cho từng quyết định. Trường `ground_truth_label` phản ánh nhãn `UNKNOWN` theo snapshot. [Lệnh tái lập](reproduce.md) · [Phép đo](../../../../evidence/thi/validation/s04_independent_review/measurements.json) · [Frame anchors](../../../../evidence/thi/validation/s04_independent_review/anchors.tsv) · [Handoff audit](../../../../evidence/thi/validation/s04_independent_review/handoff-audit.txt) · [Hai quyết định đã ký](review_decisions.draft.csv) · [Review trên PR #20](https://github.com/phuclam1908/NT140/pull/20#pullrequestreview-6372148797)
