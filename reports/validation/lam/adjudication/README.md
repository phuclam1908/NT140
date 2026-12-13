# Ground-truth adjudication — Mục 5

Lâm · 2026-12-10 · Phân tích và annotation được Codex thực hiện cho role Lâm từ các artifact có nguồn. Human approval **không được tự nhận**. Đây là kết quả để review, với giới hạn xác minh được ghi theo từng case.

Đợt này đã xử lý 499 cặp event/rule: **2 POSITIVE có căn cứ độc lập trong artifact**, **497 đã review nhưng target truth còn UNKNOWN**. Trong đó 54 population units S04 đã được đối chiếu theo directed flow/time-window và purpose context. Hai POSITIVE thuộc cùng **một** flow tấn công, gắn với hai rule/window decisions. Nhãn đề xuất cho CB2 và benign alternatives được tách khỏi nhãn dùng scoring.

## Đối chiếu HTTP alerts với packet evidence trên dev

[Đối chiếu HTTP theo transaction và rule](http_packet_observations.csv) nối đủ 289 alert baseline với CSV forensic của Thương trên dev@2ab5766. Mỗi dòng ghi event ID, số record trong `analysis/network-forensics/detector_validation/alert_packet_validation.csv`, frame/stream, kết quả packet review và nhãn mục tiêu. Source lock chứa SHA-256 của toàn bộ CSV nguồn.

Trong 289 alert, liên kết flow có 136 `direct_unique_start`, 1 `overlap_association_only` và 152 `unknown`. Hàm join kiểm tra khóa duy nhất, timestamp UTC, hai endpoint và port, HTTP method, forensic verdict và rule_field_present từ bảng từng scenario.

Cả 289 dòng nguồn ghi `rule_field_present=yes`. Reviewer forensic xếp 194 alert là `packet-supported` (141 transaction riêng biệt) và 95 là `cannot-verify`. Vì vậy file lưu cả hai trường. 194 gồm 130 T1571, 38 T1071.001 và 26 T1105. Ground truth cho mục đích C2 hoặc malicious ingress cần evidence theo đúng transaction. Tập này chỉ bao phủ alert. Các non-alert và sáu đề xuất âm S04 tiếp tục được xét trong ledger và phiếu review riêng.

## Sản phẩm

| File | Nội dung |
|---|---|
| [adjudication_ledger.csv](adjudication_ledger.csv) | 499 unit bindings, source hashes/records, truth/verdict, evidence/frame/flow, rationale, reviewer và split |
| [unit_decisions.csv](unit_decisions.csv) | Case ID, proposed label và trạng thái annotation cho từng unit |
| [decisions.json](decisions.json) | các nhóm case, nhận định, benign alternatives còn mở, evidence locators và đầu vào cần bổ sung |
| [independent_truth.csv](independent_truth.csv) | Hai nhãn POSITIVE cùng unit/dataset/rule lock và phạm vi published-artifact adjudication |
| [s04_population_review.csv](s04_population_review.csv) | Đối chiếu 54 non-alert units S04 với source CSV records, flow IDs, start/overlap/count mismatch và trường còn thiếu |
| [independent_flood_facts.json](independent_flood_facts.json) | Facts đọc từ command/acknowledgement, connection catalog và số đo độc lập |
| [evaluation metrics](evaluation/evaluation_metrics.csv), [readiness](evaluation/evaluation_readiness.csv) | 26 cohort thực; supported và unsupported metrics có lý do riêng |
| [final validation](evaluation/final_validation.md), [case analysis](evaluation/case_analysis.md) | Kết quả evaluation tái lập; xem quyết định semantic chi tiết trong tài liệu này và decisions.json |
| [source_lock.json](source_lock.json), [evaluation input manifest](evaluation/evaluation_input_manifest.json) | Pin byte/hash của evidence, framework, handoff, truths và populations |
| [summary.json](summary.json), [confusion matrices](evaluation/confusion_matrices.csv) | Tóm tắt annotation; confusion CSV chỉ có header vì chưa đủ nhãn toàn cohort |

Snapshot import HTTP/R2-v2 và [biên bản tiếp nhận behavioral ban đầu](../behavioral/README.md) giữ nguyên. Bộ mới dùng các rule thực RULE-004..008; 9 placeholder lịch sử không được tính thêm như cohort thực. Synthetic không được trộn vào evaluation này.

## Hai nhãn POSITIVE: một flow S04, hai rule/window decisions

| Thành phần | Chứng cứ độc lập với detector |
|---|---|
| Intent và operator | README extract xác nhận bot do nhóm CTU điều khiển; đúng thí nghiệm UDP tới 147.32.96.69:161. Không dùng nhãn Botnet theo IP làm truth cho mọi flow |
| Command | EVD-027/028 frame448: chỉ thị UDP tới đúng đích/cổng, đi từ IRC server tới bot |
| Thực thi quan sát được | Frame449 là IP fragment đầu; frame451 là datagram ráp đầu trên S04-UDP8; bot phản hồi xác nhận ở frame464 |
| Thời gian | Command → first IP fragment: 0,001666 s. UDP datagram đầu: 2011-08-15T10:32:37.252098Z, khớp catalog và start observation trong adapter |
| Directed flow | 147.32.84.165:1043 → 147.32.96.69:161/UDP; một connection S04-UDP8; source JSONL physical line176 theo manifest Quý |
| Số đo | Catalog Thương: 115.274 datagram, 1.134,477642 s; UDP length 1.499–1.508 byte; reverse traffic không quan sát được |

Nguồn: `analysis/network-forensics/S04/{ground_truth_from_readme.md,packet_evidence.md,network_connections.csv,network_overview.md}`, `evidence/thuong/EVD-027_tshark.txt`, `EVD-028_tshark.txt`, `reports/week3/thi/malware_communication_analysis.md`. Byte/hash của từng nguồn nằm trong source_lock.json. Các báo cáo Thi có phần dựa trên Thương; chúng không được đếm như các thí nghiệm độc lập. Tính độc lập ở đây là **nhãn dựa trên intent/command/traffic evidence của nguồn forensic, độc lập với detector predicates/predictions**.

**RULE-006.** Từ datagram count và UDP length, bỏ 8 byte UDP header, cận dưới payload là 115.274 × (1.499 − 8) = **171.873.534 byte**; cận trên **172.911.000 byte**. Cả khoảng vượt ngưỡng volume đã khóa 10 MiB. Kết hợp với intent/command/acknowledgement, window chứa một transfer tấn công volume lớn. Không dùng riêng feature `orig_bytes_sum` để tạo truth.

**RULE-007.** Trung bình toàn flow độc lập là **101,609759 datagram/s** trong hơn 1.134 s, không có chiều trả lời theo catalog. Command và acknowledgement chứng minh hành vi tấn công; số đo độc lập chứng minh đúng target sustained connection-level activity. Giá trị này không phải instantaneous pps của mọi giây.

**Điểm cần đọc đúng đơn vị:** `bytes_src_to_dst=7.385.417` trong stream CSV và số frame byte dưới nhánh UDP của protocol hierarchy không tương đương total reassembled UDP payload; phần IP fragments được thống kê riêng. Annotation volume dùng cận độc lập từ số datagram và UDP length. Zeek ghi 115.218 orig packets, khác catalog 115.274; nguyên nhân 56 packet chưa được raw-replay xác minh. Cả hai mean rates vẫn vượt ngưỡng, nhưng chênh lệch được giữ như giới hạn measurement/provenance.

Unit là **populated connection-start window [10:32:00,10:33:00) UTC**, dùng toàn lifecycle của connection khởi tạo trong window theo contract gốc. Flow kéo dài tới 10:51 không tạo thêm 19 mẫu. Không diễn giải volume toàn connection là volume chỉ trong 60 giây. Đồng hồ VM/README khác packet clock; annotation dùng packet UTC. Victim impact và DoS thành công vẫn UNCONFIRMED.

`independent_verification=CONFIRMED` ở hai dòng nghĩa là chain và label được xác nhận trong **đợt AI-assisted published-artifact adjudication này**. Scope ghi trong independent_truth.csv; không có chữ ký reviewer người thật hoặc tuyên bố raw-PCAP verification. Source files và detector exports gốc không bị sửa.

## Kết quả có thể tính và giới hạn

| Cohort | TP | FP | Precision | Recall / F1 / FPR | Số alert được adjudicate |
|---|---:|---:|---:|---|---:|
| S04:RULE-006 | 1 | 0 | 1/1 | N/A | 1 |
| S04:RULE-007 | 1 | 0 | 1/1 | N/A | 1 |

Đây là **Precision trên output artifact S04 đã nhận, development/in-sample**, phụ thuộc vào annotation nêu trên. Mỗi rule có đúng một emitted alert; kết quả 1/1 không chứng minh detector tổng quát tốt và không được trình bày như hai mẫu tấn công độc lập. FP=0 chỉ nói không có FP trong alert set rất nhỏ đã chấm; không có negative controls hoặc FPR=0 được suy ra từ đó.

Hai [population manifests](populations/S04_RULE-006.json) ([RULE-007](populations/S04_RULE-007.json)) liệt kê đủ **28 populated units/rule** từ frozen artifact và đối chiếu mọi source record trong scope. Các non-alert units vẫn UNKNOWN. Đây là chứng nhận completeness **của artifact population**, không phải chứng nhận raw PCAP đầy đủ hoặc positive/negative universe đầy đủ. Alert universe có một event/rule và đã được adjudicate toàn bộ; engine cho phép Precision riêng theo điều kiện này. Positive/negative universes thiếu nhãn nên Recall/F1/FPR N/A; 0 eligible confusion matrices.

Tổng trạng thái 26 cohort: **2 PARTIALLY_VALIDATED**, **21 BLOCKED_BY_DATA**, **3 NOT_APPLICABLE** (HTTP S04). Các metric còn lại giữ N/A. Các baseline/thresholds và R2-v2 experimental/in-sample được giữ nguyên.

## Những case đã review nhưng chưa chốt truth

| Nhóm | Số cặp event/rule | Quyết định và đầu vào còn thiếu |
|---|---:|---|
| CB2 first exemplars | 4 | Hai transaction S01/S13, mỗi transaction xét R1 và R2. POSITIVE là đề xuất C2 routing từ response/follow-up; ground truth vẫn UNKNOWN vì nguồn còn inference ở cấp request. Hai R2 NO_ALERT chỉ là candidate FN |
| CB2 còn lại | 146 | Aggregate CB2 context không tự xác nhận mọi request. Cần per-transaction semantic evidence |
| AJAX HTTP | 50 | Automation/encoded POST được ghi nhận; C2 function UNCONFIRMED. Không biến missing-UA hoặc NO_ALERT thành FN |
| /sn.php | 74 | Check-in/hex context được ghi nhận; không có semantics để khẳng định malicious C2 hay periodic beaconing |
| /list.php | 27 | Related infrastructure và flow label chưa đủ transaction truth |
| Finalcortex | 53 | Repeated POST/response120 là quan sát; C2 role chưa được xác minh độc lập |
| PE transfers | 34 | MZ/hash/response có provenance, nhưng malicious content/execution chưa được xác nhận |
| down.360safe.com/inst.exe | 2 | NEGATIVE là benign alternative đề xuất; cần signer/hash/application provenance trước khi dùng làm negative controls |
| Google/update | 12 | NEGATIVE là đề xuất context, không phải nhãn benign đã chứng nhận; lưu lượng của infected VM có thể lẫn nhiều mục đích |
| HTTP khác | 24 | Giữ UNKNOWN; source binding không phải target truth |
| Behavioral khác | 17 | 12 cadence candidates, 2 S04 non-alerts khác target, 1 DNS, 1 AJAX window, 1 proxy/exfil window: purpose hoặc target-specific evidence còn thiếu |

54 dòng S04 RULE-006/007 còn lại đã được review theo từng unit trong [s04_population_review.csv](s04_population_review.csv): 6 DNS, 26 NetBIOS, 4 SMB, 2 TCP2869, 2 residual TCP80, 4 IRC, 4 inbound SNMP/UDP và 6 inbound FTP attempts. Tất cả vẫn UNKNOWN; context nền hoặc non-alert không tự thành negative controls. Có 24 aligned-start-set, 22 chỉ overlap, 4 không có directed association và 4 start/count mismatch.

Cụ thể: UDP7 trong catalog đi **147.32.84.171 → 147.32.84.165**, trái chiều hai NetBIOS units của Zeek, tạo 4 unmatched rule/unit pairs; không tự đảo chiều để ghép. Window TCP2869 có 6 Zeek records nhưng 3 forensic streams. FTP window10:40 có 3 Zeek records nhưng 2 forensic starts. Các UDP streams tồn tại lâu có thể overlap nhiều start buckets, nên first-frame của stream không tự thành frame của từng window. Những bất đồng này cần raw-record/time-window reconciliation trước khi tạo truth đúng unit.

Các quyết định theo unit nằm trong unit_decisions.csv, lý do/đầu vào còn thiếu theo nhóm nằm trong decisions.json. Đợt rà bổ sung không thay hai accepted truth records hoặc các metrics; không thêm nhãn cho đủ số lượng.

S04 SYN/ACK commands không có packet attack theo EVD-029 không tự tạo FN: module chỉ định nghĩa units khi có observed connection starts. DNS retry/packet loss không tự là DGA; S13 fast-flux/family và exfiltration vẫn UNCONFIRMED/UNVERIFIED. Benign alternatives được giữ mở ở mọi nhóm chưa đủ chứng cứ.

## Tái lập

Đầu vào là checkout chứa framework PR #17 (`7b48395` hoặc bản merged cùng bytes) và folder handoff behavioral-v1.1 đã được cung cấp. Script xác minh các locked inputs từ repository/framework/handoff và explicit decisions hash trước khi tạo kết quả; original files được đọc, evaluation workspace nhận bản copy.

```sh
adjudication_tmp=$(mktemp -d)
python3 scripts/lam_adjudication.py \
  --repo-root "$PWD" --framework-root "$PWD" \
  --handoff-root /path/to/section4-behavioral-v1.1 \
  --out "$adjudication_tmp/report" \
  --workspace "$adjudication_tmp/workspace"
```

Nếu framework checkout ở thư mục khác, đặt `--framework-root /path/to/PR17-checkout`. `--out` và `--workspace` phải chưa tồn tại để giữ snapshot/adjudication cũ. Source hash thay đổi yêu cầu review và explicit lock revision; script không silently relock, đổi threshold hoặc tự nhận human approval. Decoder/flow/window mismatches được từ chối. Proposed labels không mở scoring; semantic command chain được kiểm trước khi đối chiếu predictions.

**VALIDATED:** reproducible artifact bindings và bounded ground-truth adjudication nêu trên. **PARTIALLY_VALIDATED:** hai precision point estimates trên một attack observation và packet provenance dựa nguồn công bố. **BLOCKED_BY_DATA:** full exact-unit truth, negative controls, Recall/F1/FPR, hold-out và independent generalization. Cần raw replay/measurement reconciliation, xác minh semantic cho các nhóm còn UNKNOWN, và certified positive/negative populations để mở rộng scoring. Không tuyên bố full scientific validation.

## Phiếu review sau tích hợp Section 4

Cây tích hợp GitHub `fbc939b0c94be9c2e125453051aa096653921311` có hai parent `dev@2ab5766` và `PR17@700ed35`. Đã đối chiếu Git blob của đầu vào có dùng, áp dụng thay đổi trình bày báo cáo rồi chạy lại adjudication với handoff v1.1. Có 327 test đạt, 2 skip, 17 subtest đạt. Trong 20 file sinh lại, 18 file khớp bản trước, hai thay đổi là báo cáo cuối và hash script trong summary. SHA-256 của metrics là `e32aca99e322efc6ba7549e5c19c3d0833886b89b165351f5ead99cebc6a8a6b`, của independent truth là `f1dd6a7304818d3f647696c05a15fff9665871855219c625edacdebd576c71be`. Có 26 cohort.

**Hai positive chờ xác nhận.** Reviewer đối chiếu frame 448/449/451/464, chiều S04-UDP8 và window bắt đầu 10:32 UTC ở bảng trên. Với RULE-006 kiểm cận dưới payload, với RULE-007 kiểm số datagram, thời lượng và chiều trả lời. Ghi quyết định riêng cho từng rule.

**Đề xuất âm theo đúng mục tiêu rule.** [24 cặp đã đối chiếu](aligned_negative_candidates.csv) gồm 12 cửa sổ vật lý. Ba stream TCP có trạng thái EST_FIN (75, 156 và 1) tạo sáu đề xuất âm. Ngay cả stream IRC điều khiển bot cũng có thể âm đối với riêng high-volume và sustained flood. Tổng frame bytes chiều đi của từng stream nhỏ hơn 10 MiB và tổng packet cả hai chiều nhỏ hơn 500. Reviewer cần kiểm độ phủ capture và ranh giới từng connection trước khi đưa các đề xuất vào ledger chấm điểm. Các dòng còn lại ghi rõ điểm cần kiểm.

**HTTP.** Với CB2, S01 có response 2297 và handshake 2303/2305/2306. S13 có response 1673 và SYN 1904. Bằng chứng xác nhận kết nối tới endpoint được trả về. Mục đích C2 của từng request còn là giả thuyết. Tra cứu web theo 19 SHA-256 từ 34 response thu được một đối chiếu công khai cho kx4.txt trong [bài phân tích NerisBot](https://inksec.io/blue-team/labs/nerisbot/). Bài dùng log của bài lab, chưa cung cấp kiểm định binary độc lập cho body đó. Hai transfer inst.exe có cùng hash e00411558cfbc33288e7aea05b7c2b49d5bf30cfe358ec7ce10ee9b0fc4d2c26, cần xác minh chữ ký hoặc nguồn phát hành của đúng body.
