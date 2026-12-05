# Phân tích DNS — S01 Neris (W2-3.1) · Thương

**PCAP:** `botnet-capture-20110810-neris.pcap` · SHA-256 `b89cd5931f62d87ceff266568c97c6e36e56dd0330813cacadbc14a6c5576a36` · TShark 4.6.9 (chạy lại bằng 4.6.10 ngày 2026-11-30: mọi CSV/PNG/SVG giống hệt, chỉ trường `tshark` trong `deliverables_summary.json` đổi)
**Máy nhiễm:** 147.32.84.165 · **Resolver nội bộ:** 147.32.80.9 · **Thời gian capture:** `2011-08-10T09:01:40.475792Z` → `13:49:29.289628Z`
**Sinh bởi:** `scripts/network_deliverables.py --scenario S01 --out reports/week2/thuong` (lệnh đầy đủ ở §9).

> Mọi số trong file này được sinh từ lệnh và đối chiếu lại bằng TShark (§8). Mức nhận định: OBSERVED / INFERRED / UNCONFIRMED; confidence Cao / Trung bình / Thấp theo `docs/evidence_standards.md`.

## 1. Định dạng CSV

### 1.1 `dns_findings.csv` (24 801 dòng) và `dns_findings_full.csv.gz` (51 503 dòng)

- **Một dòng = một cặp (DNS response, answer record).** Response có 3 bản ghi A thì có 3 dòng.
- Query **không có phản hồi** = 1 dòng, `rcode=no-response`. NXDOMAIN/SERVFAIL/REFUSED, hoặc NOERROR không có answer, cũng là 1 dòng; các dòng này để `response_ip` trống.
- Bản sao capture (cùng `dns.id`/5-tuple trong < 1 ms) được khử. Frame bản sao ghi ở cột `dup_frames`.
- **`dns_findings.csv` = bản đầy đủ trừ 26 702 dòng `qtype=MX` gửi thẳng resolver ngoài.** Đó là tra MX hàng loạt của spam (NF-03, EVD-018), bỏ ra để file nhỏ hơn 5 MB.
- `dns_findings_full.csv.gz` chứa **mọi** dòng, cùng cột và cùng thứ tự.

| # | Cột | Kiểu | Đơn vị / giá trị | Ví dụ (dòng `nocomcom.com`) |
|---|---|---|---|---|
| 1 | `timestamp` | ISO 8601 UTC, µs, `Z` | giờ **response** nếu có, nếu không thì giờ query | `2011-08-10T09:06:40.238344Z` |
| 2 | `query_name` | chuỗi, chữ thường | tên trong question | `nocomcom.com` |
| 3 | `response_ip` | IPv4 | chỉ với answer loại A; trống nếu không có A | `195.88.191.59` |
| 4 | `ttl` | số nguyên | giây, `dns.resp.ttl` của **chính** answer đó (chỉ answer section) | `600` |
| 5 | `related_finding` | danh sách `;` | FND-00x (Thi/Lâm), `FND-00x(Quý)`, NF-xx; `none` | `FND-003` |
| 6 | `rel_time` | số thực | giây từ frame 1, ứng với `timestamp` | `299.762552` |
| 7 | `query_frame` | số nguyên | frame query gốc (`none` với response mồ côi) | `195` |
| 8 | `response_frame` | số nguyên | trống nếu không có phản hồi | `213` |
| 9 | `qtype` | A / MX / PTR … | | `A` |
| 10 | `rcode` | NOERROR / NXDOMAIN / SERVFAIL / REFUSED / `no-response` | | `NOERROR` |
| 11 | `resolver_ip` | IPv4 | đích của query | `147.32.80.9` |
| 12 | `resolver_type` | `internal` / `external_direct` | internal = 147.32.80.9 | `internal` |
| 13 | `cname_chain` | `a>b>c` hoặc `none` | chuỗi CNAME trong answer | `none` |
| 14 | `dup_frames` | danh sách `;` hoặc `none` | frame bản sao capture của query | `196` |
| 15 | `first_conn_frame` | số nguyên | frame đầu của TCP/UDP stream đầu tiên máy nhiễm mở tới `response_ip` **sau** response (không tính DNS) | `214` |
| 16 | `first_conn_delay_s` | số thực | giây từ response tới `first_conn_frame` | `0.000298` |
| 17 | `evidence_id` | danh sách `;` | EVD liên quan | `EVD-041;EVD-009;EVD-010` |
| 18 | `answer_type` | A / CNAME / MX / `none` | loại của answer cuối (sau CNAME) | `A` |
| 19 | `answer_value` | chuỗi | IP / tên MX / đích CNAME | `195.88.191.59` |
| 20 | `notes` | danh sách `;` | `retransmission-of=<frame>`, `response-capture-dups=N`, `no-answer-record`, `orphan-response…` | `none` |

5 cột đầu đúng thứ tự kế hoạch W2-3.1. Cột 6–20 là phần mở rộng. Nếu một tool chỉ đọc 5 cột đầu thì cũng không bị ảnh hưởng.

### 1.2 `dns_preresolution.csv` (81 dòng)

- **Một dòng = một HTTP Host** (tên miền hoặc IP literal) mà máy nhiễm gửi request.
- Mỗi dòng ghi request HTTP đầu tiên, SYN quan sát được của stream đó, và response DNS gần nhất **trước SYN** có chứa Host. Chỉ `pre-resolved` khi DNS < SYN ≤ HTTP và IP đích nằm trong answer; không áp dụng ngưỡng TTL cho nhãn này.

| Cột | Nghĩa |
|---|---|
| `host`, `first_http_ts`, `first_http_rel`, `first_http_frame`, `tcp_stream`, `dst_ip`, `dst_port`, `method`, `uri` | request HTTP đầu tiên tới Host (URI đã che hex sau 4 ký tự) |
| `syn_frame`, `syn_ts` | frame đầu (SYN) của `tcp_stream` |
| `dns_query_frame`, `dns_response_frame`, `dns_response_ts`, `dns_answer_ips`, `dns_ttl`, `resolver_ip` | response DNS gần nhất **trước SYN** có chứa Host |
| `dst_ip_in_answer` | `yes` nếu IP đích nằm trong answer |
| `delay_dns_to_syn_s`, `delay_syn_to_http_s`, `delay_dns_to_http_s` | giây |
| `status` | `pre-resolved` / `resolved-different-ip` / `no-dns-before-http` / `ip-literal-no-dns`; `dns-after-syn` = chỉ thấy DNS giữa SYN và HTTP; `syn-not-observed` = thiếu SYN; `invalid-syn-http-order` = SYN sau HTTP |
| `resolutions_total`, `distinct_ips`, `requery_before_ttl_expiry`, `requery_after_ttl_expiry` | trong toàn capture. "Hỏi lại trước khi TTL hết" = response sau cách response trước < TTL của response trước |
| `http_requests_total`, `pe_frames` | số request tới Host; các cặp `request/response` có body `4D 5A` |
| `related_finding`, `evidence_id` | như trên; `n/a` = không áp dụng |

## 2. Tổng quan DNS của 147.32.84.165

| Chỉ số | Giá trị | Ghi chú |
|---|---:|---|
| Gói DNS query (thô, máy nhiễm gửi) | 58 428 | gồm bản sao capture |
| Gói DNS response (thô, máy nhiễm nhận) | 26 146 | |
| Query bản sao capture (bị khử) | 15 759 | ≈ 27 % số gói query (EVD-023) |
| **Query sau khử trùng** | **42 669** | 13 469 trong số đó là gửi lại (cùng id/5-tuple, cách > 1 ms) |
| Query có phản hồi / không phản hồi | 26 142 / 16 527 | 4 response mồ côi (không ghép được query) |
| Tên miền khác nhau | 7 212 | 2 071 hỏi qua 147.32.80.9, 7 043 hỏi thẳng resolver ngoài |
| NXDOMAIN (theo query) | 330 | 326 từ resolver ngoài, 4 từ nội bộ |
| SERVFAIL / REFUSED | 4 457 / 133 | SERVFAIL nội bộ = 3 898 |
| Query qua 147.32.80.9 | 9 273 | A 3 530 · MX 5 741 · PTR 2 |
| **Query gửi thẳng resolver ngoài** | **33 396** (78.3 %) | MX 21 367 · A 12 025 · PTR 4; tới **2 189 IP** resolver/authoritative; lần đầu lúc `09:26:55.420131Z` |
| **MX lookup** | **27 108** query, 5 265 tên | toàn bộ là tra MX của domain người nhận (NF-03, EVD-018) |
| Answer A (dòng) | 4 582 | |

- Resolver ngoài được hỏi nhiều nhất: 194.85.105.17 (1 995 query), 193.232.128.6 (1 959), 194.85.252.62 `ns9.ripn.net` (1 890), 193.232.142.17 `e.dns.ripn.net` (1 884), 193.232.156.17 `f.dns.ripn.net` (1 719), 192.93.0.4 (1 700). Đây là máy chủ tên của vùng `.ru`.
- (INFERRED) Máy nhiễm tự đi phân giải từ máy chủ tên của TLD xuống, không qua resolver nội bộ.

## 3. Pre-resolution: DNS → SYN → HTTP

**Tổng quan 81 HTTP Host:**
- **58 `pre-resolved`**: IP đích nằm trong answer của response DNS gần nhất. Độ trễ DNS → SYN: min 0.293 ms, trung vị 86.2 ms, max 257.9 s.
- **21 `ip-literal-no-dns`**: Host là IP.
- **2 `no-dns-before-http`**: `mail.aol.com`, `my.screenname.aol.com`. Hai IP này là đích được C2 chỉ định qua SOCKS5 CONNECT (EVD-044), nên không cần DNS.

### 3.1 Ba domain trong kế hoạch W2-3.1

| Domain | DNS query → response (frame) | Answer · TTL | SYN (frame, độ trễ) | HTTP đầu (frame, stream, URI) | Phân giải trong capture | EVD |
|---|---|---|---|---|---|---|
| **`nocomcom.com`** (không phải `nomcom.com`) | 195 → **213**, `09:06:40.238344Z` | 195.88.191.59 · **600** | **214**, +0.298 ms | 282, tcp 4, `/kx4.txt` (+3.520 s) | 3 lần, 1 IP; 1 lần hỏi lại trước hạn TTL, 1 lần sau | EVD-041 |
| **`w.nucleardiscover.com`** | 259 → **261**, `09:06:42.508590Z` | 60.190.223.75 · **600** | **262**, +1.353 ms | 267, tcp 5, `/list.php?c=B4AC...[len=116]` (+316.3 ms) | 4 lần, 1 IP; TTL 600 → 590 → 585 → 191; **3/3 hỏi lại trước hạn TTL** | EVD-042 |
| **`finalcortex.com`** | 1837 → **1866**, `09:08:46.276283Z` | 31.192.109.167 · **600** | **1867**, +0.815 ms | 1872, tcp 65, `/snapbn/ip.php` (+76.6 ms) | 14 lần, 1 IP; 1 lần trước hạn, **12 lần sau khi TTL hết** | EVD-043 |

### 3.2 So với các mốc tải PE (frame 718/899, 1744/1918, 2024/2241, 3820/3895 và toàn bộ 16 response PE)

| Request/Response | Stream | Host | DNS gần nhất trước GET (frame · giờ · TTL) | DNS → SYN | DNS còn hạn TTL? |
|---|---|---|---|---|---|
| 123/153 | 2 | ii.ebatmoyhuy.com | 117 · 09:06:36.077706Z · 600 | 0.548 ms | có |
| 171/251 | 3 | shabi.coolnuff.com:2012 | 165 · 09:06:38.391102Z · 600 | 0.293 ms | có |
| 282/617 | 4 | nocomcom.com | 213 · 09:06:40.238344Z · 600 | 0.298 ms | có |
| 290/447 | 6 | hn.yigeyuming.com:82 | 284 · 09:06:44.035484Z · 3600 | 1.192 ms | có |
| 649/732 | 11 | 61.147.99.179:81 | — (IP literal) | — | — |
| **718/899** | 13 | nocomcom.com | **691 · 09:06:55.226510Z · 585** | **0.528 ms** | có (GET sau DNS 0.584 s) |
| 784/840 | 15 | ii.ebatmoyhuy.com | 117 (cũ 21.6 s) | — | có |
| 960/1644 | 23 | nocomcom.com | 691 (cũ 21.6 s) | — | có |
| **1744/1918** | 63 | nocomcom.com | **691 (cũ 101.4 s)**, không hỏi lại | — | có (585 s) |
| **2024/2241** | 81 | nocomcom.com | **691 (cũ 124.8 s)**, không hỏi lại | — | có |
| **3820/3895** | 196 | 88.perfectexe.com:88 | **3814 · 09:13:17.690569Z · 3600** | 1.173 ms | có |
| 3925/4087 | 198 | hn.yigeyuming.com:82 | 3919 · 09:13:23.005170Z · 3201 | 0.757 ms | có |
| 4159/4477 | 206 | 61.147.99.179:81 | — (IP literal) | — | — |
| 60613/60643 | 3253 | ii.ebatmoyhuy.com | 117 (cũ **3 798.1 s**) | — | **không — TTL đã hết, không phân giải lại** (EVD-047) |
| 60845/60954 | 3265 | shabi.coolnuff.com:2012 | 60770 · 10:10:03.875169Z · 600 | 4.472 s | có |
| 61037/61407 | 3271 | nocomcom.com | 61016 · 10:10:16.175960Z · 600 | 382.3 ms | có |

**Kết luận:**
- (OBSERVED) 14/16 response PE có DNS phân giải Host trước đó, và IP trong answer trùng IP tải. 13 trong 14 lần còn trong hạn TTL. Lần còn lại (60613, EVD-047) dùng IP đã hết TTL mà không hỏi lại. 2/16 dùng IP literal.
- **Định nghĩa A (không xét TTL):** response DNS trước HTTP, Host đúng và answer chứa IP đích → **14/16**; thiếu 2 IP literal (649/732, 4159/4477).
- **Định nghĩa B (còn TTL tại HTTP):** A và `0 <= HTTP_time - DNS_response_time < TTL` của answer A tương ứng → **13/16**; loại thêm 60613/60643 do TTL hết. Không dùng từ "ngay trước" vì chưa đặt cửa sổ thời gian tối đa.
- Đây là tỷ lệ bao phủ trên 16 response PE quan sát được, **không phải recall theo ground truth**. Bảng này xét từng lần tải PE; `dns_preresolution.csv` xét HTTP đầu tiên mỗi Host và xác minh riêng thứ tự **DNS < SYN ≤ HTTP**.

## 4. Dòng thời gian DNS của các domain gắn finding

| Thời gian UTC | rel (s) | Frame | Domain → IP (TTL) | Sự kiện tiếp theo | Finding / EVD |
|---|---:|---|---|---|---|
| 09:04:24.406378Z | 163.930586 | 22 → 24 | `wpad` → NXDOMAIN | — | NF-06 / EVD-019 |
| 09:06:36.077706Z | 295.601914 | 115 → 117 | ii.ebatmoyhuy.com → 94.63.149.152 (600) | SYN 118, GET `/rus.php` 123 → PE 153 | FND-003 |
| 09:06:38.391102Z | 297.915310 | 161 → 165 | shabi.coolnuff.com → 60.190.223.75 (600) | SYN 166, GET `/p/out/kp.exe` 171 → PE 251 | FND-003 / EVD-045 |
| 09:06:40.238344Z | 299.762552 | 195 → 213 | **nocomcom.com** → 195.88.191.59 (600) | SYN 214, GET `/kx4.txt` 282 → PE 617 | FND-003 / EVD-041 |
| 09:06:42.508590Z | 302.032798 | 259 → 261 | **w.nucleardiscover.com** → 60.190.223.75 (600) | SYN 262, GET `/list.php` 267 | FND-002 / EVD-042 |
| 09:06:44.035484Z | 303.559692 | 277 → 284 | hn.yigeyuming.com → 122.224.6.164 (3600) | SYN 285, GET `/hn.gif` 290 → PE 447 | FND-003 |
| 09:06:54.134313Z | 313.658521 | 637 → 643 | mewgost.com → 94.63.150.20 (600) | SYN 644 | FND-002 / EVD-042 |
| 09:06:55.226510Z | 314.750718 | 689 → 691 | nocomcom.com → 195.88.191.59 (585) | SYN 692, GET `/temp/3425.exe` 718 → PE 899 | FND-003 / EVD-041 |
| 09:08:46.276283Z | 425.800491 | 1837 → 1866 | **finalcortex.com** → 31.192.109.167 (600) | SYN 1867, GET `/snapbn/ip.php` 1872 | FND-001(Quý) / EVD-043 |
| 09:13:17.690569Z | 697.214777 | 3808 → 3814 | 88.perfectexe.com → 60.190.223.75 (3600) | SYN 3815, GET `/bd.jpg` 3820 → PE 3895 | FND-003 / EVD-025 |
| 09:13:30.621679Z | 710.145887 | 4114 → 4116 | w.nucleardiscover.com → 60.190.223.75 (191) | SYN 4117 | FND-002 / EVD-042 |
| 10:10:03.875169Z | 4103.399377 | 60763 → 60770 | shabi.coolnuff.com → 60.190.223.75 (600) | SYN 60835, GET 60845 → PE 60954 | FND-003 / EVD-045 |
| 10:10:16.175960Z | 4115.700168 | 61011 → 61016 | nocomcom.com → 195.88.191.59 (600) | SYN 61023, GET 61037 → PE 61407 | FND-003 / EVD-041 |
| 11:23:01.058045Z | 8480.582253 | 149112 → 149123 | finalcortex.com → 31.192.109.167 (600) — lần phân giải cuối | — | FND-001(Quý) / EVD-043 |

Không có query DNS nào cho 212.117.171.138 (kênh SOCKS5) hoặc cho 17 IP CB2 trên 6667: các endpoint này được dùng trực tiếp bằng IP (EVD-006/024/044).

## 5. TTL

- **Theo domain gắn finding:**
  - Mọi domain finding đều có TTL ban đầu **600 s**, trừ `hn.yigeyuming.com` và `88.perfectexe.com` (3600 s).
  - Mỗi domain chỉ trả **1 IP** trong suốt capture. **Không có dấu hiệu fast-flux** (nhiều A thay đổi + TTL thấp).
  - TTL nhỏ hơn 600 (585, 590, 191, 236…) đều khớp với thời gian đã trôi qua kể từ lần trả trước. Đó là bản cache của 147.32.80.9 (OBSERVED), không phải bất thường.
- **TTL thấp (≤ 60 s) qua resolver nội bộ:**
  - 80 cặp (tên, TTL), toàn tên miền quảng cáo/CDN như `ib.adnxs.com` (30 s), `ad.yieldmanager.com` (60 s), `ads.pro-market.net` (20 s).
  - Có thêm `smtp.aol.com` (30 s), cũng là đích SOCKS5 CONNECT.
  - Tên có nhiều IP nhất: `pixel.quantserve.com` (46 IP), `mail.maik.ru` (17), `ib.adnxs.com` (17). Đây là CDN hoặc MX nhiều bản ghi, không gắn finding.
- **Hành vi hỏi lại khác nhau giữa các domain** (INFERRED, UNCONFIRMED về nguyên nhân):
  - `finalcortex.com` chỉ hỏi lại sau khi TTL hết (12/13).
  - `w.nucleardiscover.com` hỏi lại trước khi hết hạn (3/3).
  - `ii.ebatmoyhuy.com` không hỏi lại dù TTL đã hết 63 phút (EVD-047).

## 6. WPAD và các domain lành tính

- `wpad`: 2 query qua 147.32.80.9 (frame 22, …), đều NXDOMAIN. Đây là hành vi mặc định của Windows (EVD-019, NF-06), không phải hành vi bot.
- Google Update (`tools.google.com`, `cr-tools.clients.google.com`, EVD-016) và các tên miền quảng cáo/CDN đều phân giải qua resolver nội bộ. Chúng không gắn finding (`related_finding=none`).
- 4 PTR query (2 nội bộ, 2 ngoài) là bối cảnh, không gắn finding.

## 7. IOC domain đề xuất (cho Lâm — chưa cấp IOC-NNN)

Nguồn: `ioc_proposed_s01.csv` (`ioc_type=Domain`). first/last seen = mốc sớm/muộn nhất trên query DNS, response DNS và HTTP Host.

| Domain | IP | first_seen_utc | last_seen_utc | Nhóm | Finding | Confidence | EVD |
|---|---|---|---|---|---|---|---|
| nocomcom.com | 195.88.191.59 | 2011-08-10T09:06:39.924935Z | 2011-08-10T10:10:17.149228Z | Payload Delivery | FND-003 | Cao | EVD-041; EVD-009; EVD-010 |
| shabi.coolnuff.com | 60.190.223.75 (port 2012) | 2011-08-10T09:06:37.018968Z | 2011-08-10T10:10:08.674689Z | Payload Delivery | FND-003 | Cao | EVD-045; EVD-010 |
| 88.perfectexe.com | 60.190.223.75 (port 88) | 2011-08-10T09:13:15.606019Z | 2011-08-10T09:13:18.019578Z | Payload Delivery | FND-003 | Cao | EVD-025; EVD-010 |
| hn.yigeyuming.com | 122.224.6.164 (port 82) | 2011-08-10T09:06:43.475821Z | 2011-08-10T09:13:23.324076Z | Payload Delivery | FND-003 | Cao | EVD-010 |
| ii.ebatmoyhuy.com | 94.63.149.152 | 2011-08-10T09:06:35.618108Z | 2011-08-10T10:09:54.161957Z | Payload Delivery | FND-003 | Cao | EVD-010; EVD-047 |
| w.nucleardiscover.com | 60.190.223.75 (port 888) | 2011-08-10T09:06:41.961241Z | 2011-08-10T09:13:37.726494Z | C2 (`/sn.php`) | FND-002 | Trung bình | EVD-042; EVD-008 |
| mewgost.com | 94.63.150.20 | 2011-08-10T09:06:53.711997Z | 2011-08-10T12:10:41.593539Z | C2 (`/sn.php`) | FND-002 | Trung bình | EVD-042; EVD-008 |
| finalcortex.com | 31.192.109.167 | 2011-08-10T09:08:45.828469Z | 2011-08-10T11:23:01.058045Z | C2 (`gate.php`) | FND-001(Quý) | Trung bình | EVD-043; EVD-011 |

- **Đính chính cho Lâm và Thi:** `nomcom.com` (IOC-009 → IOC-012, `validation_report.md` §"Giao việc cho Thương") phải sửa thành **`nocomcom.com`** (EVD-041: 0 frame chứa `nomcom`).
- Confidence "Trung bình" cho domain C2: có nội dung HTTP bất thường (`/sn.php?c=<hex>`, `gate.php`), nhưng chưa giải mã được nội dung lệnh.
- Domain không phải bằng chứng hạ tầng chung: nhiều domain trỏ cùng 60.190.223.75 trên các port khác nhau.

## 8. Đối chiếu độc lập bằng TShark

| Chỉ số | Script | TShark độc lập | Khớp |
|---|---:|---:|---|
| Gói query từ .165 (`dns && !icmp && dns.flags.response==0 && ip.src==147.32.84.165`) | 58 428 | 58 428 | ✔ |
| Gói response tới .165 | 26 146 | 26 146 | ✔ |
| Gói NXDOMAIN tới .165 | 330 | 330 | ✔ (330 query NXDOMAIN, không có bản sao) |
| Tên miền khác nhau (`-e dns.qry.name \| sort -u`) | 7 212 | 7 212 | ✔ |
| Không có `nomcom` (`frame contains "nomcom"`) | — | 0 frame | ✔ |
| 7 dòng ngẫu nhiên `dns_findings.csv` (seed 20261129; frame, giờ, resolver, tên, IP, TTL) | 7 | 7 OK | ✔ |
| 5 dòng ngẫu nhiên `dns_preresolution.csv` (IP trong answer, SYN cùng stream, Host, độ trễ ±1 µs) | 5 | 5 OK | ✔ |

- **Chênh lệch đã giải thích.** 42 669 query sau khử trùng = 58 428 gói − 15 759 bản sao capture.
- Script kiểm ngẫu nhiên nằm ngoài repo (scratchpad của Thương). Lệnh TShark dùng cho từng dòng chính là các lệnh trong §9 và trong `packet_evidence.md`.

## 9. Giới hạn

- Chỉ thấy DNS trên dây. Không biết cache DNS trên host, cũng không biết file `hosts`.
- Kết luận "ứng dụng tự nhớ IP" (EVD-047) là INFERRED.
- 16 527 query không có phản hồi (39 %), phần lớn là truy vấn thẳng tới resolver ngoài. Không phân biệt được gói mất do capture hay resolver không trả lời.
- ≈ 27 % gói DNS là bản sao capture (EVD-023). Mọi số "query" ở đây đã khử trùng; số "gói" thì chưa.
- `dns_findings.csv` không chứa tra MX gửi thẳng resolver ngoài. Phải dùng bản `.csv.gz` khi cần đủ 100 %.
- TTL là giá trị resolver trả về tại thời điểm đó, không phải TTL gốc trên authoritative server.

## 10. Lệnh tái lập

```bash
# Git Bash, tại gốc repo; TShark 4.6.9 hoặc 4.6.10 (cùng kết quả); Python 3.12 (.venv, requirements.txt)
export MSYS_NO_PATHCONV=1
P=datasets/scenario-01-neris/pcap/botnet-capture-20110810-neris.pcap
T="/c/Program Files/Wireshark/tshark.exe"
# 1) output tuần 1 (đầu vào): analysis/network-forensics/S01/*  (REPRODUCE.md §1–§9)
.venv/Scripts/python scripts/forensics_extract.py --scenario S01
# 2) deliverable tuần 2 (≈ 35 s)
.venv/Scripts/python scripts/network_deliverables.py --scenario S01 --out reports/week2/thuong
# 3) đối chiếu
"$T" -r $P -n -Y "dns && !icmp && dns.flags.response==0 && ip.src==147.32.84.165" | wc -l     # 58428
"$T" -r $P -n -Y "dns && !icmp && dns.flags.response==1 && ip.dst==147.32.84.165" | wc -l     # 26146
"$T" -r $P -n -Y "dns && !icmp && dns.flags.rcode==3 && ip.dst==147.32.84.165" | wc -l        # 330
"$T" -r $P -n -Y "dns && !icmp && ip.addr==147.32.84.165" -T fields -e dns.qry.name | tr A-Z a-z | sort -u | wc -l   # 7212
"$T" -r $P -n -Y 'frame contains "nomcom"' | wc -l                                             # 0
```

Chạy lại 2 lần cho ra các file giống hệt từng byte (SHA-256, gồm cả PNG/SVG/`.csv.gz`).
