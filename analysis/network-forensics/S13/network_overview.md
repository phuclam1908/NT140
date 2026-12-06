# Network Overview — S13 (CTU-13 Scenario 13 / capture Botnet-54, "fast-flux-2")

**Người phụ trách:** Thương — Network Forensics · **Cập nhật:** 2026-11-24 · **Nguồn số liệu:** output của `scripts/forensics_extract.py --scenario S13` (TShark 4.6.9) trong thư mục này. Đối chiếu độc lập ở [`data_consistency_check.md`](data_consistency_check.md), tái lập ở [`REPRODUCE.md`](REPRODUCE.md), ground truth ở [`ground_truth_from_readme.md`](ground_truth_from_readme.md).

> **Đơn vị** (không thay thế nhau):
> - **packet** (có bản sao do capture)
> - **TCP/UDP stream** (TShark)
> - **Zeek conn**
> - **HTTP transaction** (1 request, ghép response nếu có)
> - **DNS query** (sau khử trùng)
> - **phiên SMTP** (= 1 TCP stream tới 587)
>
> Thời gian UTC; *rel* = giây tính từ packet đầu `15:17:05.350965Z`. Tên malware: README ghi *"Probable Name: ?"*. Báo cáo không gán họ malware, chỉ dùng "bot".

## 1. Metadata capture

| Mục | Giá trị |
|---|---|
| File | `botnet-capture-20110815-fast-flux-2.pcap` — 114 572 014 byte, pcap/Ethernet, snaplen 65 535 |
| SHA-256 / SHA-1 | `b04dfbdcb5735e64f64ea28ba801912c55395efca1c69ab0ac5c2672ebfd372a` / `66e32f7867851ca26d3b46b5798d818b6770c1fe` |
| Packet đầu / cuối | `2011-08-15T15:17:05.350965Z` / `2011-08-16T07:35:10.798352Z` |
| Thời lượng | 58 685.447387 s (16 h 18 m 5 s) |
| Số packet | 440 625; `Strict time order: False` |
| Nghi bản sao do capture | 138 676 packet TCP+UDP (<1 ms, cùng `ip.id`), cùng hiện tượng như S01 |

## 2. Các host

| Vai trò | IP | Định danh | Căn cứ |
|---|---|---|---|
| **Máy nhiễm** | 147.32.84.165 | MAC `08:00:27:b5:b7:19` (VirtualBox), cùng VM với S01/S04 | 437 549/440 625 packet có IP này |
| Gateway | 147.32.84.1 | MAC `00:1e:49:db:19:c3` | 311 728 packet từ máy nhiễm qua MAC này |
| Resolver nội bộ | 147.32.80.9 | — | 22 726 packet |
| Server nội bộ | 147.32.84.171 | `CAMNEP-SERVER` | 28 stream SMB tcp/139 (nền) |
| **Endpoint SOCKS5 / C2** | 212.117.171.138:65500 | — | được chỉ định qua 42 response `CB2=212.117.171.138:65500` trên tcp/6667 |
| Host nội bộ khác | 147.32.96.45 (FTP vào, 218 REJ), 147.32.84.79 (SNMP), 147.32.84.99/.54 (NTP) | — | nền, giống S01/S04 |

## 3. Protocol distribution (`protocol_hierarchy.txt`, đơn vị packet)

| Giao thức | Packet | Byte | Ghi chú |
|---|---:|---:|---|
| TCP | 413 941 | 103 872 203 | |
| └ TCP `data` | 12 236 | 4 287 531 | phần lớn là SOCKS5/65500, TLS qua proxy, kênh nhị phân |
| └ HTTP | 5 425 | 4 406 467 | |
| └ "IRC" (theo port 6667) | 126 | 31 871 | **không phải IRC**, xem §5 |
| └ NBSS/SMB | 448 | 78 596 | |
| UDP | 23 286 | 3 433 879 | DNS 22 714, NBNS 246, browser 212, SNMP 64, NTP 23, SSDP 10, SIP 1 |

## 4. Kết nối của máy nhiễm (đơn vị: TCP/UDP stream)

- **TCP:** 75 871 stream, trong đó 75 519 do máy nhiễm khởi tạo và 352 hướng vào.
- **Trạng thái:** REJ 64 794, S0 7 543, EST_FIN 2 256, EST_RST 1 219, PARTIAL 50, EST_OPEN 6, SYN_ACK_NO_ACK 3.
- **UDP:** 2 782 stream.

Nhóm theo vai trò (`communication_graph_edges.csv`, cùng đơn vị):

| Nhóm | Stream | IP đích | Thời gian (UTC) | Trạng thái chính |
|---|---:|---:|---|---|
| 184.173.217.40:443 | 64 118 | 1 | 15:27:03 → 07:34:54 | REJ 64 070, S0 48 |
| tcp/25 (MX) | 6 619 | 1 034 | 15:22:01 → 07:33:43 | S0 6 619 (không có SYN/ACK nào) |
| DNS UDP/53 | 2 740 | 7 | 15:18:56 → 07:32:10 | — |
| HTTP tcp/80 | 2 112 | 116 | 15:18:56 → 07:32:27 | EST_RST 1 070, EST_FIN 978 |
| tcp/6667 không payload | 1 285 | 463 | 15:21:55 → 19:11:44 | S0 786, REJ 469 |
| SOCKS5 tcp/65500 | 674 | 1 | 15:22:52 → 19:13:29 | EST_FIN 637, EST_RST 37 |
| tcp/443 khác (TLS) | 378 | 51 | 15:23:13 → 07:16:42 | EST_FIN 370 |
| 147.32.96.45 → .165 tcp/21 | 218 | 1 | 16:20:37 → 07:17:19 | REJ 218 (nền) |
| SMTP tcp/587 | 140 | 7 | 15:24:11 → 19:11:21 | EST_FIN 137 |
| 209.173.182.133 → .165 tcp/3389 | 72 | 3 | 19:11:46 → 01:43:56 | EST_RST 71 |
| POST `/ajax.php` (91.220.0.52:80) | 50 | 1 | 15:21:31 → 19:11:40 | EST_FIN 50 |
| HTTP CB2 trên tcp/6667 | 44 | 25 | 15:22:44 → 19:07:12 | EST_FIN 42 |
| tcp/888 | 32 | 1 | 15:29:09 → 05:16:44 | EST_RST 19, EST_FIN 11 |
| tcp/3128 | 31 | 30 | 15:20:44 → 15:21:40 | S0 31 |

**Hai pha hoạt động** (đếm stream do máy nhiễm khởi tạo theo giờ):
- **Pha 1, 15:18 → ≈ 19:14Z.** Có đủ mọi kênh: SMTP 587, CB2/6667, SOCKS5, `/ajax.php`, tải PE. Stream SOCKS5 cuối lúc 19:13:29Z; SMTP 587 cuối lúc 19:11:21Z.
- **Pha 2, ≈ 19:14Z → hết capture.** Chỉ còn:
  - retry 184.173.217.40:443, khoảng 4 650 stream/giờ
  - tcp/25 khoảng 80 stream/giờ, chủ yếu tới 5 MX lặp lại
  - HTTP quảng cáo khoảng 110–190 stream/giờ
  - RDP **vào** từ 209.173.182.133

## 5. Giao thức theo payload (`protocol_by_payload.csv`)

Có 3 473 TCP stream mang payload. Phân loại theo payload: HTTP 2 186, SOCKS5 650, TLS 370, SMTP 140, binary 94, SMB 28, text-other 5. Có **752 stream** bị Wireshark gắn nhãn theo port sai so với payload:

| Port | Wireshark | Payload | Stream | Ghi chú |
|---|---|---|---:|---|
| 65500 | TCP | SOCKS5 | 650 | 1 IP (212.117.171.138) |
| 80 | TCP | HTTP | 52 | 13 IP; dissector bỏ qua segment đầu |
| 6667 | IRC | **HTTP** | 44 | 25 IP — kênh CB2, giống S01 |
| 88 | KRB5 | **HTTP** | 6 | 1 IP — tải `/bd.jpg` (PE) |

**Kết luận về IRC: không có IRC.**
- `irc_keyword_packets` = 0: không packet nào chứa `NICK `/`USER `/`JOIN #`/`PRIVMSG`.
- 126 packet TShark gắn nhãn "IRC" gồm 2 loại:
  - 44 stream HTTP
  - 4 stream tới 189.196.142.123:6667 chỉ gửi đúng **1 byte `P`** rồi truyền lại 5 lần theo backoff 3/6/12/24/48 s, không có phản hồi dữ liệu (frame 4180, stream 207)
- Auto decode-as chọn port 88 và 6667 cho HTTP, đúng như S01.

## 6. DNS và câu hỏi "fast-flux"

**DNS** (đơn vị query sau khử trùng):
- 15 192 query thô, gồm 7 545 bản sao capture và 123 lần gửi lại
- 7 647 query duy nhất, 7 524 có trả lời, 123 không có trả lời
- NXDOMAIN 128; SERVFAIL 12
- 1 673 tên khác nhau
- loại query: A 5 611, **MX 2 030**, NS 6 (đếm theo dòng `dns_queries_full`)
- 7 query gửi thẳng tới DNS server ngoài; còn lại qua 147.32.80.9

**Fast-flux: UNCONFIRMED** (không đủ ≥ 2 đặc trưng ở domain của bot). Xét mọi host HTTP mà bot dùng (bảng đầy đủ trong `packet_evidence.md` EVD-040):

| Nhóm | Ví dụ | IP khác nhau | Số lần tập A thay đổi | Số /16 | TTL A (min/trung vị, s) | Nhận định |
|---|---|---:|---:|---:|---|---|
| Domain nghi của bot | `897234kjdsf4523234.com` | 1 | 1 | 1 | 100/100 | IP cố định, không flux |
| | `www.lddwj.com` | 1 | 1 | 1 | 187/1800 | không flux |
| | `nocomcom.com`, `mewgost.com`, `w.nucleardiscover.com`, `ii.ebatmoyhuy.com`, `ru.coolnuff.com` | 1 mỗi tên | 1 | 1 | 495–3600 | không flux |
| | `kto.gind.at`, `jot.tasb.ru`, `rcf.tanz.pl` | 3 (chung nhau) | 1 | 3 | 2083–3600 | **3 tên khác TLD dùng chung 1 bộ 3 IP** (83.133.119.196, 94.63.149.150, 60.190.222.139), nhưng TTL cao và tập A không đổi → UNCONFIRMED |
| CDN/quảng cáo | `r1-ads.ace.advertising.com`, `ib.adnxs.com`, `bannerfarm.ace.advertising.com` | 15–19 | 28–67 | 2–3 | 1–30 | IP xoay vòng, TTL thấp, nhưng là CDN/load-balancer đã biết → lành tính |

Chỉ một đặc trưng (nhiều tên chung một bộ IP) xuất hiện ở bộ `kto.gind.at`/`jot.tasb.ru`/`rcf.tanz.pl`. Không domain nào của bot vừa có TTL thấp, vừa đổi tập A, vừa trải nhiều mạng. Nhãn "fast-flux" trong tên file/README **không được dữ liệu DNS trong PCAP này xác nhận**.

## 7. Hành vi chính

### 7.1 Spam

**SMTP qua proxy SOCKS5 (OBSERVED, ≥ 3 đặc trưng độc lập):**

1. 140 phiên tcp/587 tới 7 IP (AOL `205.188.186.137/.167`, `64.12.168.40`, `64.12.175.136`; Yahoo `98.138.84.55`, `98.136.185.95`, `98.139.212.139`).
2. Trong các phiên đó: 139 EHLO, 139 `AUTH LOGIN`, 139 phản hồi 235 (xác thực thành công), 236 `MAIL FROM`, 693 `RCPT TO` tới 124 domain người nhận, 236 `DATA` → 236 phản hồi 354.
3. Có 43 phản hồi 554, trong đó 17 là *"AOL will not accept delivery of this message"* và 20 là *"Transaction failed : Cannot send message due to po…"*. Thêm 48 phản hồi 421.
4. **Mỗi phiên 587 được mở theo lệnh SOCKS5 CONNECT** từ 212.117.171.138:65500. Trong 626 lệnh CONNECT, 118 tới `smtp.aol.com:587` và 22 tới `smtp.mail.yahoo.com:587`, tổng 140 = đúng số phiên 587. Như vậy bot là **proxy**; người điều khiển phía 212.117.171.138 lái phiên SMTP.
5. `MAIL FROM` dùng 34 địa chỉ khác nhau (che local-part), domain `aol.com` 214 lần và `yahoo.com` 22 lần. Credential AUTH **không** được giải mã hay ghi.

**SMTP trực tiếp tới MX (ứng viên, bị chặn):**
- 6 619 stream tcp/25 tới 1 034 IP, tất cả S0: chỉ có SYN, không SYN/ACK.
- Đi kèm 2 030 query MX.
- Hai đặc trưng (MX lookup + SYN tới hàng nghìn MX) có đủ, nhưng không có nội dung SMTP. Mức: **ứng viên spam trực tiếp, INFERRED** (rất có thể bị chặn egress port 25).

### 7.2 Kênh điều khiển

| Kênh | Bằng chứng | Mức |
|---|---|---|
| HTTP CB2 trên tcp/6667 | 44 POST tới 25 IP; 42 response body đúng `CB2=212.117.171.138:65500\n`. Detector T1571 của Quý cảnh báo, T1071.001 thì không | Ứng viên C2, INFERRED (≥ 2 đặc trưng: port phi chuẩn + endpoint trong response + bot kết nối 65500 ngay sau đó) |
| SOCKS5 tcp/65500 | 674 stream do **bot mở ra** tới 212.117.171.138. Phía server gửi 626 lệnh CONNECT: port 443 ×369 (dải IP Microsoft Live), 587 ×140, 80 ×61, 25 ×56 | Ứng viên proxy ngược, INFERRED. Kênh SOCKS5 thì OBSERVED |
| POST `/ajax.php` tới `897234kjdsf4523234.com` (91.220.0.52) | 50 POST, User-Agent rỗng. Body dạng `<khóa hex>=<base64>` (che). 45 response đúng 25 byte base64; 3 response ≈ 209–249 KB base64. Khoảng cách giữa các POST: trung bình 281.8 s, CV 2.6 | Ứng viên C2, INFERRED (domain ngẫu nhiên + UA rỗng + body mã hóa + payload lớn định kỳ). **0 cảnh báo** từ detector |
| `w.nucleardiscover.com:888` | 30 GET `/sn.php`, `/list.php` (query hex dài) | Ứng viên C2 (giống S01 FND-002) |
| 184.173.217.40:443 | 64 118 stream REJ. Retry cùng source port sau ≈ 0.6 s và 1.1 s (42 247 và 18 916 khoảng cách) suốt 16 h | Ứng viên C2 chết (endpoint từ chối), INFERRED |

### 7.3 Tải payload (T1105)

18 response HTTP có body bắt đầu `4D 5A` (12 SHA-256 khác nhau), xem `http_pe_responses.csv`:
- Host: `nocomcom.com` (`/temp/3425.exe`, `/temp/int.exe`, `/bl/client.exe`, `/kx4.txt`), `ii.ebatmoyhuy.com/rus.php`, `88.perfectexe.com:88/bd.jpg`, `61.147.99.179:81/gggg_r.jpg`, `ru.coolnuff.com:2011/w.jpg`, `shabi.coolnuff.com:2012/p/out/kp.exe`, `hn.yigeyuming.com:82/hn.gif`, `down.360safe.com/inst.exe`, `duo-tonspur.de/new.exe`.
- Có 11 response giả đuôi ảnh/text/script (`.jpg`/`.gif`/`.txt`/`.php`) nhưng body là PE.
- 5 SHA-256 trùng với S01.

### 7.4 Ứng viên click-fraud / quảng cáo

Hoạt động này kéo dài suốt pha 2.
- **Khối lượng:** 1 726 HTTP request tới các mạng quảng cáo (`*.advertising.com`, `yieldmanager`, `adnxs`, `doubleclick`, `admeld`, `rubiconproject`…) từ 17:49:02Z tới 07:31:26Z, cộng 578 request tới các trang trung gian `www.lddwj.com/r.php`, `/g1.php`, `www.generalamuse.com/gen.php`, `www.zkaoo.com`…
- **User-Agent giả:** 2 596 request của máy nhiễm dùng 38 User-Agent khác nhau. 390 request dùng UA **không phải Windows** (`X11; Linux x86_64` Firefox, `Opera/9.70 (Linux ppc64…)`), trong khi máy nhiễm là Windows XP.
- Mức: **ứng viên click-fraud, INFERRED**. Hai đặc trưng độc lập: UA giả mạo OS và khối lượng quảng cáo liên tục cả đêm khi không có người dùng. Chưa có ground truth.

### 7.5 Quét

| Loại | Nguồn | Đích | Mức |
|---|---|---|---|
| tcp/3128 | máy nhiễm | 30 IP trong 47.6 s (37.8 đích/phút), 31 S0 | ứng viên quét proxy, INFERRED (2 đặc trưng: tốc độ + toàn S0; 1 port proxy) |
| tcp/25, tcp/6667 | máy nhiễm | 1 034 và 484 IP | thuật toán đánh dấu "horizontal", nhưng giải thích tốt hơn là spam (MX) và danh sách C2 CB2. **Không** gọi là port scan |

### 7.6 Kết nối vào

- RDP tcp/3389 từ 209.173.182.133: 70 stream payload nhị phân (Zeek `service=rdp`), bắt đầu 19:11:46Z, đúng lúc pha 1 kết thúc. Mức UNCONFIRMED (có thể là người làm thí nghiệm hoặc bên thứ ba).
- FTP từ 147.32.96.45 và SNMP từ 147.32.84.79 là nền, giống S01/S04.

## 8. Ứng viên bàn giao (Thi / Quý)

| # | Đối tượng | Mức | EVD |
|---|---|---|---|
| 1 | Spam qua SOCKS5 → SMTP AUTH 587 (AOL/Yahoo) | OBSERVED | EVD-032, EVD-033 |
| 2 | CB2 trên tcp/6667 → `212.117.171.138:65500` | OBSERVED kênh / INFERRED vai trò | EVD-034 |
| 3 | POST `/ajax.php` (detector bỏ sót) | INFERRED | EVD-035 |
| 4 | Tải PE giả đuôi qua port phi chuẩn | OBSERVED | EVD-036 |
| 5 | 184.173.217.40:443 retry 64 118 lần | INFERRED | EVD-037 |
| 6 | Click-fraud (UA giả, quảng cáo cả đêm) | INFERRED | EVD-038 |
| 7 | HTTP webmail đi ngược trong SOCKS5 | OBSERVED | EVD-039 |
| 8 | Fast-flux không xác nhận | UNCONFIRMED | EVD-040 |

## 9. Giới hạn quan sát

1. README không mô tả hành vi, nên mọi nhận định ở đây là quan sát và không có ground truth để đối chiếu.
2. Nội dung email (DATA) và credential AUTH không được đọc.
3. Body `/ajax.php` và query hex không được giải mã.
4. Không có traffic sau proxy egress, nên không biết spam port 25 có ra ngoài được hay không.
5. 7 545 bản sao query DNS do capture. Mọi con số DNS ở đây đã khử trùng.
