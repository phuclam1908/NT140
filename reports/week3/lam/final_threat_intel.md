# NT140 Tuần 3 — Tổng hợp Threat Intelligence, ID, IOC, ATT&CK & So sánh Hành vi (S01, S04, S13)

**Phụ trách:** Lâm (`plam`) · **Cập nhật:** 2026-12-07 · **Nguồn tích hợp:** `dev@19bef66b31fba72bf0c4dac941a3d9aebba88428`  
**Tài liệu đầu vào:** [Cross-scenario forensics của Thương](../../../analysis/network-forensics/cross_scenario_forensics.md), [Handoff Tuần 3 của Thương](../thuong/handoff.md), [Báo cáo hành vi của Thi](../thi/cross_scenario_behavior_evidence.md), [Timeline Thi](../thi/attack_timeline.csv), [DNS Tuần 2](../../week2/thuong/dns_preresolution.csv), [IOC đề xuất S01](../../week2/thuong/ioc_proposed_s01.csv), [Báo cáo Quý](../quy/cross_scenario_detection.md).

---

## 1. Chuẩn hóa danh mục Scenario và đính chính hồ sơ cũ (`INT-004`, `INT-005`, `INT-006`)

Đối chiếu [configs/scenarios.json](../../../configs/scenarios.json) và [datasets/dataset_manifest.csv](../../../datasets/dataset_manifest.csv), bộ kịch bản chính thức của đồ án là:

| Scenario | Tên chuẩn trong báo cáo | Capture CTU-13 | PCAP SHA-256 | Lưu ý provenance |
|---|---|---|---|---|
| **S01** | S01 – Neris | `CTU-Malware-Capture-Botnet-42` | `b89cd593…76a36` | Primary scenario; tên miền payload là `nocomcom.com` (0 frame chứa `nomcom`) |
| **S04** | S04 – Rbot | `CTU-Malware-Capture-Botnet-45` | `6cdc582e…1ee8` | Capture chính 66 phút; thiếu `rbot-dos-icmp.pcap` |
| **S13** | **S13 – Botnet-54 (malware family chưa xác nhận)** | `CTU-Malware-Capture-Botnet-54` | `b04dfbdc…372a` | [README capture](../../../analysis/network-forensics/S13/ground_truth_from_readme.md) ghi `Probable Name: ?`; giữ slug `scenario-13-virut` cho đường dẫn cũ |

- **Đính chính đồng bộ:** [README gốc của repo](../../../README.md) đã được cập nhật từ bộ cũ (`scenario-05-virut`, `scenarios.yaml`, link chết `docs/contribution_guide.md`) sang bộ chuẩn S01/S04/S13 và `configs/scenarios.json`.
- **Di sản Tuần 1 (giữ lịch sử, không sửa âm thầm):** `reports/week1/lam/dataset_manifest.csv` (ghi Scenario-05 và sai metadata S13) cùng các chữ `nomcom.com` trong `reports/week1/lam/*` được đánh dấu **superseded**; mọi báo cáo từ Tuần 2–3 chỉ dùng [ioc_report.csv](../../week2/lam/ioc_report.csv) và [ioc_report_all.csv](ioc_report_all.csv).

---

## 2. Hợp nhất Finding ID & Evidence ID (`INT-003`)

Toàn bộ danh mục được chuẩn hóa trong [finding_registry.csv](finding_registry.csv), [finding_aliases.csv](finding_aliases.csv) và [evidence_registry.csv](evidence_registry.csv) với **0 trùng lặp** qua catalog [S01](../../../analysis/network-forensics/S01/packet_evidence.md), [S04](../../../analysis/network-forensics/S04/packet_evidence.md) và [S13](../../../analysis/network-forensics/S13/packet_evidence.md):

- **S01 (giữ nguyên từ Tuần 2):** `FND-001..009`, `NOTE-001..002`; evidence `EVD-001..004` (Thi), `EVD-006..025` & `EVD-041..047` (Thương), `EVD-048..055` (Quý/Lâm); mã cũ `005` của Quý (nay là `EVD-052`) giữ nguyên trạng thái đã thu hồi, không cấp lại.
- **Cấp mã chính thức Tuần 3 cho 5 phát hiện mức `OBSERVED` của Thương (`NF-08, 09, 12, 13, 15`):**
  - **FND-010** (`S04`, `NF-08`, `EVD-026;EVD-027`): Đăng ký IRC thật (`NICK`/`USER`/`001`/`JOIN` `#zar...[len=9]`) và chuỗi lệnh điều khiển qua `PRIVMSG` (`.login`, `.netinfo`, `.synflood`, `.tcpflood ack`, `.udpflood`).
  - **FND-011** (`S04`, `NF-09`, `EVD-027;EVD-028;EVD-029;EVD-056`): UDP flood theo lệnh tới `147.32.96.69:161` bắt đầu 1,666 ms sau frame 448 (`255.277` IP packets / `115.274` UDP datagrams ráp được, 0 phản hồi; Thi đo mẫu 1 giây `[1200,1201)` đạt `239/240` packets). Lệnh `.synflood`/`.tcpflood ack` thất bại (`Send error <10004>`, 0 TCP packets tới đích). Tác động dịch vụ đích **UNCONFIRMED**; **không** phân loại là exfiltration.
  - **FND-012** (`S13`, `NF-12`, `EVD-032;EVD-033;EVD-039`): SOCKS5 ngược qua `212.117.171.138:65500` (`674` streams / `650` payload `05 01 00`) chuyển tiếp `140` phiên SMTP 587 (`139` phản hồi `235`, `693 RCPT` / `124` domain, `43×554`, `48×421`; kết quả phát thư **UNCONFIRMED**) và `61` webmail HTTP requests trong tunnel.
  - **FND-013** (`S13`, `NF-13`, `EVD-034;EVD-057;EVD-058`): `44` HTTP POST trên `tcp/6667` tới `25` IP trả về `CB2=212.117.171.138:65500` (frame `1670/1673` → SYN `1904` sau 7,966 s). Chia sẻ giao thức/endpoint với S01 ở mức `OBSERVED`; họ malware và người vận hành giữ **UNCONFIRMED**.
  - **FND-014** (`S13`, `NF-15`, `EVD-036;EVD-057;EVD-058`): Tải `18` HTTP response có MZ (`12` SHA-256, `5` hash trùng S01) gồm file giả đuôi ảnh (`/bd.jpg` MIME `image/jpeg`, `/hn.gif` MIME `image/gif`, `/gggg_r.jpg`, `/w.jpg`); Zeek T1105 ghi `20` giao dịch (gồm 2 lượt `down.360safe.com/inst.exe` chờ adjudication). Thực thi trên endpoint **UNCONFIRMED**.
- **Tách riêng 6 mục mức `INFERRED / UNCONFIRMED` (`NF-10, 11, 14, 16, 17, 18`):** `CAND-001` (S04 Ping timeout + reconnect `82.96.64.4:6667`), `NOTE-003` (S04 host `85.190.0.3` dò proxy), `CAND-002` (S13 `50` POST `/ajax.php` tới `91.220.0.52`), `CAND-003` (S13 `64.118` kết nối REJ/S0 tới `184.173.217.40:443`), `CAND-004` (S13 UA Linux giả + `1.726` ad requests), `NOTE-004` (S13 không xác nhận fast-flux DNS dù tên file `fast-flux-2`, kèm inbound proxy probe `tcp/3389`).
- **Evidence bổ sung Tuần 3:** `EVD-056` (đo Wireshark `[1200,1201)` của Thi), `EVD-057` (output detection Tuần 3 baseline & R2-v2 của Quý), `EVD-058` (packet validation 289 cảnh báo của Thương), `EVD-059` (bảng DNS `dns_findings.csv` và `dns_preresolution.csv` S01).

---

## 3. Hợp nhất IOC đa kịch bản và đối chiếu DNS

File chuẩn: [ioc_report_all.csv](ioc_report_all.csv) (**89 bản ghi**) và nhật ký duyệt: [ioc_review_log.csv](ioc_review_log.csv) (**79 quyết định**).

1. **Đối chiếu 75 đề xuất IOC S01 của Thương ([ioc_proposed_s01.csv](../../week2/thuong/ioc_proposed_s01.csv)):**
   - `47` thực thể trùng khớp chính xác với `IOC-001..058` của Lâm ở Tuần 2; `27` mục `IPv4:Port/TCP` được chuẩn hóa gộp vào bản ghi `IPv4` + cột `ports` để tránh đếm trùng; mẫu `/?<hex> (POST, header CB2)` liên kết vào `IOC-014` (`CB2: 1`).
   - Toàn bộ **8 domain S01 chính** (`w.nucleardiscover.com`, `nocomcom.com`, `finalcortex.com`, `mewgost.com`, `88.perfectexe.com`, `hn.yigeyuming.com`, `ii.ebatmoyhuy.com`, `shabi.coolnuff.com`) đã được bổ sung `dns_preresolution_status` từ [dns_preresolution.csv](../../week2/thuong/dns_preresolution.csv) (TTL `600s`/`3600s`, độ trễ DNS → SYN `0,293 ms` – `1,353 ms`, kèm `EVD-041..043`/`045`/`059`).
2. **Duyệt IOC S04 (2 bản ghi mới):**
   - Chấp nhận `86.65.39.15:6667` (`IOC-059`, `FND-010`) và `82.96.64.4:6667` (`IOC-060`, `CAND-001`) ở mức **`Contextual`** (`public_infrastructure_contextual_only`): đây là server IRC công cộng (freenode), chỉ có giá trị săn tìm khi đi kèm tên kênh `#zar...[len=9]` và chuỗi lệnh `.`, **không** chặn theo IP đơn lẻ.
   - **Loại bỏ `147.32.96.69:161`** (`REJECTED_INTERNAL_VICTIM`) vì đây là máy nạn nhân nội bộ CTU chịu UDP flood, không phải IOC đe dọa.
3. **Duyệt IOC S13 & Giao thoa S01–S13:**
   - Có **33 IOC** xuất hiện ở cả hai kịch bản (`scenarios_observed = S01;S13`), gồm: `212.117.171.138` (SOCKS5 proxy), `60.190.223.75` (PE + `/sn.php`), `w.nucleardiscover.com`, `mewgost.com`, `/sn.php`, `195.88.191.59`, `nocomcom.com`, `88.perfectexe.com`, `hn.yigeyuming.com`, `ii.ebatmoyhuy.com`, `shabi.coolnuff.com`, `61.147.99.179`, `94.63.149.152`, `122.224.6.164`, nhiều peer CB2 `tcp/6667`, và **5/12 SHA-256 body PE** ([cross_scenario_pe_overlap.csv](artifacts/cross_scenario_pe_overlap.csv)).
   - Mỗi IOC dùng chung được bổ sung hash PCAP, bằng chứng và nguồn xác minh S13; cổng `2011` của `60.190.223.75` được giữ cùng `88/888/2012`. Header `CB2: 1` chưa được nguồn S13 khóa xác minh nên giữ ở S01, không suy ra header từ body `CB2=...`.
   - Bổ sung **29 IOC chỉ có ở S13**: các peer CB2 `tcp/6667` mới, cụm `/ajax.php` (`91.220.0.52`, `897234kjdsf4523234.com`, `/ajax.php` — `CAND-002`), `184.173.217.40:443` (`CAND-003`), host/IP/hash PE riêng của S13 (`ru.coolnuff.com`, `duo-tonspur.de`, URL `/hn.gif`, `7` SHA-256 mới).
   - **Xử lý thận trọng `down.360safe.com/inst.exe`:** 4 bản ghi liên quan (`down.360safe.com`, `122.228.199.134`, `115.239.230.39`, SHA-256 `e0041155…c2c26`) được gán `confidence=Contextual` và `maliciousness_status=adjudication_pending_possible_benign_installer` để không quy chụp nhầm trình cài đặt phần mềm hợp pháp.

---

## 4. Ánh xạ MITRE ATT&CK theo từng kịch bản

Ánh xạ giữ nguyên mức `OBSERVED` / `INFERRED` / `UNCONFIRMED`; không gán kỹ thuật chỉ từ số port hoặc tên file capture.

| Scenario | Kỹ thuật MITRE ATT&CK | Finding / Evidence | Mức độ & giới hạn kết luận |
|---|---|---|---|
| **S01** | [T1071.001 — Web Protocols](https://attack.mitre.org/techniques/T1071/001/) | `FND-001`, `FND-004` (`EVD-001/006/011/024`) | **Candidate/Inferred** cho chuỗi CB2 và `finalcortex.com`; `FND-002` `/sn.php` giữ `provisional` |
| **S01** | [T1571 — Non-Standard Port](https://attack.mitre.org/techniques/T1571/) | `FND-001/002/003` (`EVD-021/024/025`) | **Observed** HTTP trên `6667/888/88/2012`; không gán `65500` là T1571 vì là SOCKS5 |
| **S01** | [T1090 — Proxy](https://attack.mitre.org/techniques/T1090/), [T1095 — Non-App Layer](https://attack.mitre.org/techniques/T1095/) | `FND-001` (`EVD-002/007/044`) | **Inferred** bot chuyển tiếp SMTP qua SOCKS5 `65500`; giữ cả hai giả thuyết theo vai trò proxy & giao thức ngoài HTTP |
| **S01** | [T1105 — Ingress Tool Transfer](https://attack.mitre.org/techniques/T1105/), [T1036.008 — Masquerade File Type](https://attack.mitre.org/techniques/T1036/008/) | `FND-003` (`EVD-004/009/010/025/045/053`) | **Observed** truyền body có MZ (gồm `/bd.jpg` MIME `image/jpeg`); thực thi và độc hại của file vẫn **UNCONFIRMED** |
| **S04** | [T1071 — Application Layer Protocol (IRC)](https://attack.mitre.org/techniques/T1071/) | `FND-010`, `CAND-001` (`EVD-026/027/030`) | **Observed** IRC thật (`NICK`/`JOIN`/`PRIVMSG` lệnh `.`) tới freenode; tách hẳn với HTTP-over-6667 của S01/S13 |
| **S04** | [T1498 — Network Denial of Service](https://attack.mitre.org/techniques/T1498/) | `FND-011` (`EVD-027/028/029/056`) | **Observed** `255.277` IP packets UDP flood sau `.udpflood`; `.synflood`/`.tcpflood` thất bại; tác động lên đích **UNCONFIRMED**; **loại bỏ** `T1041` exfiltration |
| **S13** | [T1071.001 — Web Protocols](https://attack.mitre.org/techniques/T1071/001/), [T1571 — Non-Standard Port](https://attack.mitre.org/techniques/T1571/) | `FND-013`, `CAND-002` (`EVD-034/035/057/058`) | **Inferred** cho CB2 `6667` (`44` POST); `/ajax.php` (`50` POST) giữ ứng viên manual-review, vai trò C2 **UNCONFIRMED** |
| **S13** | [T1090 — Proxy](https://attack.mitre.org/techniques/T1090/), [T1095 — Non-App Layer](https://attack.mitre.org/techniques/T1095/) | `FND-012` (`EVD-032/033/039`) | **Observed** SOCKS5 `05 01 00` trên `65500` chuyển tiếp `140` phiên SMTP 587 (`139×235`) và `61` webmail; kết quả giao thư **UNCONFIRMED** |
| **S13** | [T1105 — Ingress Tool Transfer](https://attack.mitre.org/techniques/T1105/), [T1036.008 — Masquerade File Type](https://attack.mitre.org/techniques/T1036/008/) | `FND-014` (`EVD-036/057/058`) | **Observed** `18` PE MZ (gồm `/bd.jpg`, `/hn.gif` `image/gif`); thực thi **UNCONFIRMED**; `down.360safe.com/inst.exe` chờ adjudication |
| **S13** | [T1568.001 — Fast Flux DNS](https://attack.mitre.org/techniques/T1568/001/) | `NOTE-004` (`EVD-040`) | **NOT MAPPED / UNCONFIRMED**: không quan sát thấy thay đổi A nhiều lượt với TTL thấp như tên file `fast-flux-2` |

---

## 5. So sánh hành vi mạng: S01 vs S04 vs S13

| Trục hành vi | S01 – Neris (`4h48m`) | S04 – Rbot (`1h06m`) | S13 – Botnet-54 (`16h18m`, family chưa xác nhận) | Ghi chú đối chiếu |
|---|---|---|---|---|
| **Kênh điều khiển (C2)** | HTTP `6667` (`CB2: 1`, 31 stream), `finalcortex.com` (54 tx), `/sn.php` (16 tx) | **IRC thật** `86.65.39.15:6667` (`90` packet, lệnh `.`); reconnect `82.96.64.4` | HTTP `6667` (body `CB2=212.117.171.138:65500`, 44 stream), ứng viên `/ajax.php` (`50` POST), `64.070` REJ + `48` S0 tới `:443` | S04 hoàn toàn khác về giao thức; không thấy `/sn.php` hay `finalcortex` thay đổi bức tranh IRC của S04 |
| **Proxy / SOCKS5** | `212.117.171.138:65500` (`321` stream / `296` payload `05 01 00`); `10` HTTP ngược | Không có SOCKS5; chỉ thấy host ngoài `85.190.0.3` dò port proxy bị REJ | Cùng endpoint `212.117.171.138:65500` (`674` stream / `650` payload); `61` webmail ngược; probe vào `:3389` | Trùng endpoint/giao thức proxy giữa S01 và S13 ở mức `OBSERVED` |
| **DoS / Flood** | Không có DoS thật (2 nhóm DNS flood là FP heuristic) | **UDP flood thật** (`255.277` IP pkt tới `147.32.96.69:161`); `.synflood`/`.tcpflood` lỗi `Send error <10004>` | Không có DoS thật (1 nhóm DNS resolver là FP heuristic) | Cần tách rule DoS riêng có xét chiều, phân mảnh và tỷ lệ phản hồi = 0 |
| **SMTP / Spam** | `64` stream `587` (`53×235`) + `8.489` stream trực tiếp MX `:25` | Không ghi nhận | `140` stream `587` (`139×235`, `693` RCPT / `43×554`) + `6.619` stream `:25` toàn `S0` | Chuỗi SOCKS5 → SMTP 587 lặp lại ổn định ở cả S01 và S13; kết quả giao thư cuối vẫn `UNCONFIRMED` |
| **Tải PE / Giả đuôi** | `16` response MZ / `12` SHA-256 (gồm `/bd.jpg`, `/hn.gif`, `nocomcom.com`) | `0` HTTP, `0` PE | `18` forensic MZ / `12` SHA-256 (**5 hash trùng S01**; `20` Zeek T1105 gồm 2 `/inst.exe`) | Trùng 5 payload hash không chứng minh cùng họ malware; chưa có bằng chứng thực thi |
| **Click-fraud / Khác** | Ứng viên lưu lượng quảng cáo (`CTU_HTTP_AD` 918 tx) | Thiếu `rbot-dos-icmp.pcap`; kênh IRC mất do timeout khi flood | UA `X11; Linux x86_64` trên Windows XP + `1.726` ad requests (`CAND-004`) | Cả 3 chạy trên cùng VM (`147.32.84.165`, MAC `08:00:27:b5:b7:19`) nên IP/MAC nội bộ không phân biệt kịch bản |
