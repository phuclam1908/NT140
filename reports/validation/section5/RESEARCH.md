# NT140 — Phân tích giao tiếp mạng của malware và phát hiện hành vi

## 1. Bài toán và mục tiêu

NT140 nghiên cứu cách dùng PCAP và log mạng để tái dựng giao tiếp của máy nghi nhiễm, nối quan sát về từng event và xây dựng detector theo hành vi. Đồ án kiểm tra bốn việc. Một là evidence có tái truy xuất được theo frame, flow và timestamp. Hai là detector có vận hành trên dữ liệu và phiên bản đã khóa. Ba là đánh giá có thể xác định mẫu số và adjudicate độc lập. Bốn là hệ thống có thể đưa một capture khác vào cùng quy trình mà vẫn công khai giới hạn.

## 2. Dataset và phương pháp forensic

| Dữ liệu | Vai trò | Phạm vi |
|---|---|---|
| CTU-13 S01, Neris, Botnet-42 | Nghiên cứu chính / development | HTTP transactions và flow evidence của capture chính. |
| CTU-13 S04, Rbot, Botnet-45 | Nghiên cứu chính / development | Giao tiếp và UDP flood đã phân tích ở capture VM. RULE-006/007 chấm từng frozen scope riêng. |
| CTU-13 S13, Botnet-54 | Nghiên cứu chính / development | HTTP và đối chiếu flow. Họ malware chưa được xác nhận. |
| CTU-IDSEVAL-6 | Tập đối chứng bổ sung / validation candidate | Scope nguồn user traffic, thời gian tương đối giữ nguyên từ PCAP. |
| Lumma | Dataset mở rộng / hold-out candidate | Kiểm khả năng áp dụng adapter và các profile đã khóa trên capture khác. |

Nguồn danh tính dataset là scenario config, dataset manifest và SHA-256 của capture đã được cung cấp. TShark/Wireshark chỉ phân tích PCAP cục bộ. Zeek cung cấp conn, dns, http và files logs theo extraction. Argus hỗ trợ đối chiếu flow khi đủ hướng và thời gian. Forensic analyst kiểm tuple có hướng, transport, UTC, frame/stream, association và phạm vi capture. Sequence retransmission, fragment, DNS duplicate và HTTP quoted trong ICMP cần kiểm theo ngữ cảnh trích xuất. Số dòng log và số packet không thể dùng thay cho số unit.

[Dataset chính](../../../README.md) · [Scenario config](../../../configs/scenarios.json) · [Evidence standards](../../../docs/evidence_standards.md)

## 3. Đặc trưng, evidence và ATT&CK

| Cấp | Đặc trưng | Cách dùng |
|---|---|---|
| Flow / window | Connection starts, duration, inter-arrival time, packet count/rate, offered payload và reply ratio có hướng | Phát hiện cadence, volume cao, hoạt động packet kéo dài và mẫu outbound nhiều lần. Kiểm visibility và cửa sổ trước diễn giải. |
| DNS | Query count, distinct names, kích thước/entropy của label, tỷ lệ NXDOMAIN và response coverage | Tìm DNS bất thường trong resolver scope. Kết luận về DNS C2 cần evidence độc lập. |
| HTTP transaction | Originator, port, host, method, path, response visibility, MIME/FUID, timing và đặc trưng nhóm request | Phân biệt profile nonstandard HTTP, HTTP C2 và tool/payload ingress. Association cấp request yêu cầu crosswalk một-một. |

MITRE ATT&CK được dùng để gắn giả thuyết có evidence. T1571 yêu cầu ngữ cảnh adversary qua HTTP trên port phi chuẩn. T1071.001 yêu cầu evidence giao tiếp điều khiển HTTP, kể cả khi đặc trưng cadence, POST hoặc hex tạo lead. T1105 cần xác minh transfer và bối cảnh công cụ/payload. DNS resolution, TLS, payload lớn và nội dung encoded là các quan sát, chưa tự xác lập intent. Case S04 có chuỗi evidence command/ack và flow hỗ trợ một quan sát flood. Hai rule target trên cùng flow là hai quyết định rule/event. Chi tiết Lumma nằm ở chương riêng.

[Threat intelligence S01/S04/S13](../../week3/lam/final_threat_intel.md) · [Lumma](LUMMA.md)

## 4. Thiết kế detector

| Profile | Unit khóa | Mục tiêu phát hiện |
|---|---|---|
| T1571 baseline | HTTP transaction | HTTP phi chuẩn theo allowlist và scope request originator. |
| T1071.001 baseline | HTTP transaction | HTTP beaconing hoặc group behavior đáp ứng tiêu chí frozen. |
| T1071.001 R2-v2 | Native HTTP transaction | Profile experimental riêng theo pattern nhóm request. Output, config và lock giữ tách với baseline. |
| T1105 baseline | HTTP transaction với evidence response | Candidate tool/payload ingress. Payload type và ngữ cảnh cần xác nhận. |
| RULE-004 | Window 1 giờ | Cadence định kỳ theo iat, độ phân tán và visibility hướng phản hồi. |
| RULE-005 | Window 1 giờ | DNS anomaly theo volume, distinctive names và coverage mã trả lời. |
| RULE-006 | Window 60 giây | Tổng outbound payload của flow starts theo scope. Ngưỡng frozen 10 MiB. |
| RULE-007 | Window 60 giây | Kết nối có sustained high packet activity, gồm packet count, duration, rate và reply ratio. Cận đếm packet cho phép kiểm điều kiện cần trong scope quan sát. |
| RULE-008 | Window 60 giây | Outbound transfer với volume, số lần transfer và fraction chiều đi. |

Detector phát ALERT, NO_ALERT hoặc UNKNOWN. UNKNOWN phản ánh thiếu visibility/feature hoặc abstention theo contract; không biến thành negative truth. Source identity, version, direction và thresholds được khóa. Thử nghiệm detector mới cần version/split mới. Đánh giá không điều chỉnh rule theo kết quả ghi nhận ở Lumma.

[Behavioral report](../../section4/quy/behavioral_detection_report.md) · [Config v1.1](../../../configs/behavioral_v1_1.json) · [Mục 5](README.md)

## 6. Thảo luận, threats to validity và kết luận

- **Construct validity.** Evidence feature chỉ đo thuộc tính traffic. Xác nhận hành vi mục tiêu cần reviewer độc lập và cùng unit. Verified benign là thuộc tính riêng với target-negative.
- **Internal validity.** Duplicate association, chiều originator, extraction khác nhau và vị trí capture có thể thay đổi mẫu số hoặc bằng chứng. Áp dụng hash binding, exact census và tri-state decision để giới hạn sai lệch.
- **External validity.** CTU-13 là development. CTU6 là đối chứng với source scope và feature coverage riêng. Lumma là case mở rộng có capture ngắn ngày 27/01/2026 UTC và encrypted traffic. Thiếu preregistration bất biến để tuyên bố hold-out độc lập. T1571 có 0 ALERT, 8 NO_ALERT và coverage 8/8 trên TCP/80. FPR và selective FPR là N/A cho đến khi đủ đối chứng benign HTTP trên cổng chuẩn và phi chuẩn với cùng mức quan sát.
- **Statistical conclusion validity.** Một alert có dấu ấn forensic cho mẫu số Precision rất nhỏ. Một flow đồng thời thỏa hai target không làm tăng số quan sát mạng độc lập. Universe chưa xác nhận và zero denominator giữ N/A. Selective metrics phải kèm coverage lớp và số abstention.

**Kết luận.** Hệ thống hoàn tất quy trình forensic, rule versioning, ground-truth intake, evaluator và kiểm tra khả năng áp dụng trên dữ liệu mở rộng. Bằng chứng đủ để báo census, observed coverage, abstention và khả năng tái lập trong đúng phạm vi. Hiệu năng cần human sign-off và population/universe phù hợp. Hướng phát triển là mở exact window reconciliation với Zeek gốc, bổ sung benign controls có visibility tương đương và đăng ký một capture độc lập trước khi đánh giá.
