# Packet Evidence — S13 (CTU-13 Scenario 13 / capture Botnet-54)

| Mục | Giá trị |
|---|---|
| PCAP | `botnet-capture-20110815-fast-flux-2.pcap` |
| SHA-256 | `b04dfbdcb5735e64f64ea28ba801912c55395efca1c69ab0ac5c2672ebfd372a` (tính lại 2026-11-24, khớp manifest + config) |
| Công cụ | TShark/Wireshark 4.6.9; Zeek 9.0.1; tái lập: [`REPRODUCE.md`](REPRODUCE.md) |
| Người phụ trách | Thương — Network Forensics |
| Thời gian | UTC + relative (giây từ frame 1 = `2011-08-15T15:17:05.350965Z`) |
| Biến | `T=tshark`, `P=datasets/scenario-13-virut/pcap/botnet-capture-20110815-fast-flux-2.pcap`; với port 6667/88 thêm `-d tcp.port==6667,http -d tcp.port==88,http` |

**Quy ước.**
- Mức nhận định, confidence, trạng thái: như S04.
- EVD-032..040; finding tạm NF-12..NF-18.
- Email che local-part. Credential SMTP AUTH **không** giải mã/ghi. Query hex, body base64 và khóa POST che sau 4 ký tự.
- Body PE chỉ xét 2 byte đầu + SHA-256 tính trong bộ nhớ.

## Bảng tóm tắt

| EVD | Finding | Frame chính | Stream | ts UTC | Src → Dst | Proto (payload) | Observation | Mức | Conf. | Trạng thái |
|---|---|---|---|---|---|---|---|---|---|---|
| EVD-032 | NF-12 | 2600 → 2607 | tcp 145 → 155 | 15:24:10.929615Z | 212.117.171.138:65500 → .165; .165 → 205.188.186.137:587 | SOCKS5 → SMTP | CONNECT `smtp.aol.com:587` → bot mở 587 sau 0.554 s; 140/140 phiên 587 đều có CONNECT tương ứng | OBSERVED | Cao | Provisional |
| EVD-033 | NF-12 | 2635, 2655, 2660, 2668, 2702; 22772 | tcp 155; 1543 | 15:24:12.445749Z | .165 → AOL :587 | SMTP | AUTH LOGIN → 235; MAIL/RCPT/DATA; 693 RCPT tới 124 domain; 43 phản hồi 554 | OBSERVED | Cao | Provisional |
| EVD-034 | NF-13 | 1670 → 1673 → 1904 | tcp 88 → 91 | 15:22:44.542560Z | .165 → 217.34.4.225:6667; .165 → 212.117.171.138:65500 | HTTP trên port 6667 (Wireshark nhận nhầm là IRC) | 42 response `CB2=212.117.171.138:65500` (giống S01) | OBSERVED / INFERRED | Cao / Trung bình | Provisional |
| EVD-035 | NF-14 | 709; 946 → 1331; 42205; 58078 | tcp 33, 46, 2743, 4434 | 15:21:31.771134Z | .165 → 91.220.0.52:80 | HTTP | 50 POST `/ajax.php`, UA rỗng, body mã hóa; 3 response ≈ 209–249 KB; **0 cảnh báo detector** | OBSERVED / INFERRED | Trung bình | Under investigation |
| EVD-036 | NF-15 | 5972 → 7468; 205936 → 206163; 316866 → 317168 | tcp 271, 16536, 44725 | 15:26:42.249094Z (5972) | .165 → 60.190.223.75:88 … | HTTP (port 88 Wireshark nhận nhầm là KRB5) | body `4D 5A` với đuôi `.jpg`/`.gif`; 18 PE / 12 SHA-256 | OBSERVED | Cao | Provisional |
| EVD-037 | NF-16 | 6515 … 440623 | tcp 293 … 75870 | 15:27:03.349143Z | .165 → 184.173.217.40:443 | TCP | 64 118 stream REJ, retry 0.6/1.1 s suốt 16 h | OBSERVED / INFERRED | Trung bình | Under investigation |
| EVD-038 | NF-17 | 140911 | tcp 10819 | 17:59:01.443634Z | .165 → www.generalamuse.com:80 | HTTP | UA `X11; Linux x86_64` từ máy Windows XP; 1 726 request quảng cáo cả đêm | OBSERVED / INFERRED | Trung bình | Under investigation |
| EVD-039 | NF-12 | 5551; 205371 | tcp 246; 16510 | 15:26:23.115501Z | 212.117.171.138:65500 → .165 (trong SOCKS5) | HTTP | 61 request webmail đi ngược trong SOCKS5; 1 `GET http://www.yahoo.com/` từ 90.177.113.3 vào tcp/3389 | OBSERVED | Cao | Provisional |
| EVD-040 | NF-18 | 8/9 → 10 | udp 1 | 15:18:56.012878Z | .165 → 147.32.80.9:53 | DNS | `kto.gind.at` → 3 IP dùng chung với 2 tên khác; TTL 2 083–3 600; **không thấy fast-flux** | OBSERVED / UNCONFIRMED | Trung bình | Under investigation |

---

## EVD-032 — SOCKS5 CONNECT từ 212.117.171.138 điều khiển phiên SMTP 587

**Bằng chứng TShark đã che:** [ảnh EVD-032](../../../evidence/thuong/EVD-032_tshark.png) · [bản chữ](../../../evidence/thuong/EVD-032_tshark.txt). Đây là bản trích từ PCAP, chưa thay thế ảnh GUI Wireshark yêu cầu trong review.

| Trường | Giá trị |
|---|---|
| Finding | NF-12 — spam qua proxy SOCKS5 trên máy nhiễm (đề xuất FND mới; cùng cơ chế với EVD-007/NF-01 của S01) |
| Frame(s) | **2600** (server → bot: `05 01 00 03 … "smtp.aol.com" 02 4B`), **2607** (SYN .165 → 205.188.186.137:587), 2618 (bot trả SOCKS reply 10 byte) |
| Stream | `tcp.stream 145` (.165 ↔ 212.117.171.138:65500) → `tcp.stream 155` (.165 → 205.188.186.137:587) |
| Thời gian | 2600: `2011-08-15T15:24:10.929615Z` / 425.578650 · 2607: `15:24:11.483583Z` / 426.132618 · Δ = 0.553968 s |
| Display filter | `tcp.stream in {145, 155}` |
| Lệnh tái lập | `$T -r $P -n -Y "tcp.srcport==65500 && tcp.len>0 && !icmp" -T fields -e tcp.stream -e tcp.payload` rồi đọc 3 segment đầu mỗi stream: byte `05 01 00`, ATYP 03 = tên miền (REPRODUCE §5) |

**Observation.**
- Có 674 stream tới 65500, tất cả do bot mở ra. Phía server gửi 626 lệnh CONNECT: port 443 ×369, 587 ×140, 80 ×61, 25 ×56.
- Cụ thể port 587: `smtp.aol.com:587` ×118 và `smtp.mail.yahoo.com:587` ×22. Tổng 140 = đúng 140 phiên SMTP 587 (§7.1 của overview).

**Interpretation.**
- Phiên SMTP không do bot tự khởi tạo. Endpoint 212.117.171.138 đưa lệnh CONNECT, rồi bot chuyển tiếp: bot là proxy ngược.
- Kênh SOCKS5 là OBSERVED; vai trò "proxy spam" là INFERRED.

**Ảnh cần chụp:** `evidence/thuong/EVD-032_socks5_connect_smtp_aol.png` — Packet Bytes của frame 2600, cùng danh sách frame 2600–2610.

## EVD-033 — SMTP AUTH thành công, gửi thư hàng loạt, bị AOL từ chối

**Bằng chứng TShark đã che:** [ảnh EVD-033](../../../evidence/thuong/EVD-033_tshark.png) · [bản chữ](../../../evidence/thuong/EVD-033_tshark.txt). Đây là bản trích từ PCAP, chưa thay thế ảnh GUI Wireshark yêu cầu trong review.

| Trường | Giá trị |
|---|---|
| Finding | NF-12 |
| Frame(s) | 2635 (`AUTH LOGIN`), 2655 (`235 … Authentication successful`), 2660 (`MAIL FROM: <j***@aol.com>`), 2668 (`RCPT TO: <b***@arcor.de>`), 2702 (`DATA`); 22772 (`554 … AOL will not accept delivery of this message`) |
| Stream | `tcp.stream 155`; 554 ở `tcp.stream 1543` |
| Thời gian | 2635: `15:24:12.445749Z` / 427.094784 · 2702: `15:24:14.085912Z` / 428.734947 · 22772: `15:44:44.687927Z` / 1659.336962 |
| Display filter | `smtp.req.command in {"AUTH", "MAIL", "RCPT", "DATA"} \|\| smtp.response.code in {235, 554}` |
| Lệnh tái lập | `$T -r $P -n -Y "smtp.response.code==235" \| wc -l` (139) · `$T -r $P -n -Y "smtp.req.command==\"RCPT\"" -T fields -e smtp.req.parameter` (chỉ đếm, không in) |

**Observation.**
- 140 phiên, 139 EHLO, 139 `AUTH LOGIN`, 139 phản hồi 235.
- 236 MAIL, 693 RCPT (124 domain nhận), 236 DATA → 236 phản hồi 354.
- 43 phản hồi 554 và 48 phản hồi 421.
- `MAIL FROM` dùng 34 địa chỉ khác nhau (aol.com ×214, yahoo.com ×22).
- Thời gian: 15:24:11Z → 19:11:21Z.

**Interpretation.**
- Spam có ≥ 3 đặc trưng độc lập: tài khoản mail đăng nhập qua proxy, nhiều người nhận, và server từ chối với lý do chính sách.
- Nội dung thư không đọc.

**Ảnh cần chụp:** `evidence/thuong/EVD-033_smtp_auth_rcpt_stream155.png` — Follow TCP Stream 155. **Che dòng base64 sau `AUTH LOGIN` trước khi lưu ảnh.**

## EVD-034 — HTTP trên port 6667 trả endpoint CB2 (cùng endpoint với S01)

**Bằng chứng TShark đã che:** [ảnh EVD-034](../../../evidence/thuong/EVD-034_tshark.png) · [bản chữ](../../../evidence/thuong/EVD-034_tshark.txt). Đây là bản trích từ PCAP, chưa thay thế ảnh GUI Wireshark yêu cầu trong review.

| Trường | Giá trị |
|---|---|
| Finding | NF-13 (cùng cơ chế với FND-001(Thi/Lâm) của S01) |
| Frame(s) | **1670** (`POST /?<hex…>` tới 217.34.4.225:6667), **1673** (`HTTP/1.1 200 OK`, body `CB2=212.117.171.138:65500\n`, `http.request_in`=1670), **1904** (SYN đầu tiên tới 212.117.171.138:65500) |
| Stream | `tcp.stream 88` → `tcp.stream 91` |
| Thời gian | 1670: `15:22:44.542560Z` / 339.191595 · 1673: `15:22:44.903961Z` / 339.552996 · 1904: `15:22:52.870376Z` / 347.519411 (Δ 7.966 s; ở S01 là 45.851 ms) |
| Protocol | HTTP trên port 6667 (Wireshark nhận nhầm là IRC theo port) |
| Display filter | `tcp.stream in {88, 91}` (Decode As: TCP 6667 → HTTP) |
| Lệnh tái lập | `$T -r $P -n -d tcp.port==6667,http -Y "tcp.srcport==6667 && http.response" -T fields -e http.file_data` → 42 dòng, cùng một giá trị |

**Observation.**
- 44 POST tới 25 IP trên port 6667; 42 response cùng body `CB2=212.117.171.138:65500`.
- Zeek gán `service=http` cho cả 44 stream (Zeek đúng). Detector T1571 cảnh báo, T1071.001 thì **không**.
- Endpoint trùng S01 (EVD-006) và trùng 65500 của EVD-032.

**Interpretation.** Cơ chế chỉ định endpoint C2 giống hệt S01 → cùng hạ tầng (INFERRED, xem `../cross_scenario_forensics.md`).

**Ảnh cần chụp:** `evidence/thuong/EVD-034_cb2_6667_response.png` — frame 1673 sau Decode As, panel HTTP body.

## EVD-035 — POST `/ajax.php` tới domain trông ngẫu nhiên, detector không cảnh báo

**Bằng chứng TShark đã che:** [ảnh EVD-035](../../../evidence/thuong/EVD-035_tshark.png) · [bản chữ](../../../evidence/thuong/EVD-035_tshark.txt). Đây là bản trích từ PCAP, chưa thay thế ảnh GUI Wireshark yêu cầu trong review.

| Trường | Giá trị |
|---|---|
| Finding | NF-14 |
| Frame(s) | **709** (POST đầu), **946 → 1331** (response 249 254 byte), 41874 → 42205 (209 051 byte), 57750 → 58078 (208 752 byte) |
| Stream | tcp 33; 46; 2743; 4434 |
| Thời gian | 709: `15:21:31.771134Z` / 266.420169 · 1331: `15:22:00.428339Z` / 295.077374 · POST cuối `19:11:40.541760Z` |
| Src → Dst | 147.32.84.165 → 91.220.0.52:80, Host `897234kjdsf4523234.com` |
| Display filter | `ip.addr==91.220.0.52 && http` |
| Lệnh tái lập | `$T -r $P -n -Y "http.response && ip.src==91.220.0.52 && !icmp" -T fields -e frame.number -e http.content_length -e http.request_in` |

**Observation.**
- 50 POST, User-Agent rỗng.
- Body dạng `<khóa hex>=<giá trị base64 URL-encoded>`, ví dụ khóa `96e2…`.
- 45 response `text/html` dài đúng 25 byte (chuỗi base64 16 byte, 44 lần **giống hệt** nhau).
- 3 response ≈ 209–249 KB cũng là base64 (bắt đầu `GLSg…`).
- Khoảng cách giữa các POST: trung bình 281.8 s, CV 2.6.

**Interpretation (INFERRED, ứng viên C2).** Có 4 đặc trưng:
1. domain trông ngẫu nhiên
2. UA rỗng
3. body mã hóa
4. heartbeat cố định xen giữa các payload lớn

Detector T1071.001 không bắt vì CV khoảng cách (2.6) vượt ngưỡng `--max-post-cv 0.8`.

**Ảnh cần chụp:** `evidence/thuong/EVD-035_ajax_post_and_large_reply.png` — frame 946 và 1331. Thanh trạng thái phải thấy Content-Length 249254.

## EVD-036 — Tải PE giả đuôi qua port phi chuẩn

**Bằng chứng TShark đã che:** [ảnh EVD-036](../../../evidence/thuong/EVD-036_tshark.png) · [bản chữ](../../../evidence/thuong/EVD-036_tshark.txt). Đây là bản trích từ PCAP, chưa thay thế ảnh GUI Wireshark yêu cầu trong review.

| Trường | Giá trị |
|---|---|
| Finding | NF-15 (cùng cơ chế với FND-003(Thi/Lâm) / EVD-025 của S01) |
| Frame(s) | **5972** (`GET /bd.jpg?t=…`, Host `88.perfectexe.com:88`) → **7468** (segment TCP thô: `HTTP/1.1 200 OK`, `Content-Type: image/jpeg`, `MZ` ở offset 277). TShark không dựng được HTTP response vì client đã FIN trước khi dữ liệu về · **205936 → 206163** (`/hn.gif` tcp/82, `image/gif`, body `4d5a9000…`, 128 512 B) · **316866 → 317168** (`duo-tonspur.de/new.exe`, `4d5a9000…`, 212 992 B) |
| Stream | tcp 271; tcp 16536; tcp 44725 (.165 → 81.169.145.148:80) |
| Thời gian | 5972: `15:26:42.249094Z` / 576.898129 · 205936: `19:14:18.974691Z` (response) · 317168: `2011-08-16T01:15:04.225160Z` |
| Display filter | `tcp.stream eq 271` (Decode As TCP 88 → HTTP); `frame.number in {205936, 206163}` |
| Lệnh tái lập | `$T -r $P -n -Y "frame.number==7468" -T fields -e tcp.payload` (tìm `4d5a` sau `0d0a0d0a`) · `$T -r $P -n -Y "frame.number==316866" -T fields -e tcp.stream` |

**Observation.**
- 18 response có body `MZ`, 12 SHA-256 khác nhau. 11 response có đuôi `.jpg`/`.gif`/`.txt`/`.php`.
- 5 SHA-256 trùng với S01.

**Interpretation.** Tải payload (T1105) có giả dạng định dạng: ≥ 2 đặc trưng (MZ + đuôi giả + port phi chuẩn).

**Giới hạn.** `duo-tonspur.de/new.exe` chỉ có 1 đặc trưng (MZ, đuôi `.exe` đúng, port 80). Validator để `cannot-verify`.

**Ảnh cần chụp:** `evidence/thuong/EVD-036_bd_jpg_raw_mz.png` — Packet Bytes frame 7468, vùng offset 0x115.

## EVD-037 — 64 118 lần thử 184.173.217.40:443 bị từ chối

**Bằng chứng TShark đã che:** [ảnh EVD-037](../../../evidence/thuong/EVD-037_tshark.png) · [bản chữ](../../../evidence/thuong/EVD-037_tshark.txt). Đây là bản trích từ PCAP, chưa thay thế ảnh GUI Wireshark yêu cầu trong review.

| Trường | Giá trị |
|---|---|
| Finding | NF-16 |
| Frame(s) | 6515/6516 (SYN, bản sao) → 6527 (RST/ACK) · cuối: 440623 |
| Stream | tcp 293 … tcp 75870 |
| Thời gian | `15:27:03.349143Z` / 597.998178 → `2011-08-16T07:34:53.878266Z` / 58668.527301 |
| Display filter | `ip.addr==184.173.217.40` |
| Lệnh tái lập | `$T -r $P -n -q -z conv,ip -Y "ip.addr==184.173.217.40"` (192 496 frame) |

**Observation.**
- 64 118 stream: REJ 64 070, S0 48. Không có một byte payload nào.
- Khoảng cách giữa các stream: 0.6 s (42 247 lần) và 1.1 s (18 916 lần).
- TShark mở stream mới mỗi lần SYN lại trên **cùng** source port sau RST. Zeek cũng tách mỗi lần thành 1 conn.

**Interpretation (INFERRED).** Endpoint mã hóa cứng mà bot cố liên lạc suốt 16 h, nhưng phía kia đóng port. Có thể là C2 đã chết. Không có payload nên không xác định được giao thức.

**Ảnh cần chụp:** `evidence/thuong/EVD-037_184.173.217.40_rej_loop.png` — Conversations → TCP, lọc IP này.

## EVD-038 — User-Agent giả và traffic quảng cáo liên tục (ứng viên click-fraud)

**Bằng chứng TShark đã che:** [ảnh EVD-038](../../../evidence/thuong/EVD-038_tshark.png) · [bản chữ](../../../evidence/thuong/EVD-038_tshark.txt). Đây là bản trích từ PCAP, chưa thay thế ảnh GUI Wireshark yêu cầu trong review.

| Trường | Giá trị |
|---|---|
| Finding | NF-17 |
| Frame(s) | **140911** (GET `www.generalamuse.com`, UA `Mozilla/5.0 (X11; U; Linux x86_64; en-US; rv:1.9.0.14) Gecko…`) |
| Stream | tcp 10819 |
| Thời gian | `17:59:01.443634Z` / 9716.092669 |
| Display filter | `http.user_agent contains "Linux" && ip.src==147.32.84.165` |
| Lệnh tái lập | `$T -r $P -n -Y "http.request && ip.src==147.32.84.165" -T fields -e http.user_agent \| sort \| uniq -c` (38 UA) |

**Observation.**
- 2 596 request của máy nhiễm dùng 38 UA. 390 request dùng UA Linux/ppc64, trong khi máy nhiễm là Windows XP (README + NetBIOS).
- 1 726 request tới mạng quảng cáo từ 17:49:02Z tới 07:31:26Z, cộng 578 request tới các trang trung gian (`lddwj.com/r.php`, `/g1.php`, `generalamuse.com/gen.php`).

**Interpretation (INFERRED).**
- UA giả OS và khối lượng quảng cáo đều đặn cả đêm là hai đặc trưng độc lập của click-fraud.
- Không có ground truth. Không xét được click/impression thật.

**Ảnh cần chụp:** `evidence/thuong/EVD-038_spoofed_linux_ua.png` — frame 140911, panel HTTP header.

## EVD-039 — HTTP webmail đi ngược trong SOCKS5; request proxy vào tcp/3389

**Bằng chứng TShark đã che:** [ảnh EVD-039](../../../evidence/thuong/EVD-039_tshark.png) · [bản chữ](../../../evidence/thuong/EVD-039_tshark.txt). Đây là bản trích từ PCAP, chưa thay thế ảnh GUI Wireshark yêu cầu trong review.

| Trường | Giá trị |
|---|---|
| Finding | NF-12 (đường đi ngược của proxy) |
| Frame(s) | **5551** (`GET /default.aspx`, Host `mail.live.com`, đi từ 212.117.171.138:65500 vào .165 trong stream SOCKS5) · **205371** (90.177.113.3:3010 → .165:3389 `GET http://www.yahoo.com/`) |
| Stream | tcp 246; tcp 16510 |
| Thời gian | 5551: `15:26:23.115501Z` / 557.764536 · 205371: `19:11:46.944567Z` |
| Display filter | `tcp.srcport==65500 && http.request`; `frame.number==205371` |
| Lệnh tái lập | `$T -r $P -n -Y "tcp.srcport==65500 && http.request" -T fields -e frame.number -e http.host -e http.request.uri` (61 dòng) |

**Observation.**
- 61 request HTTP (login.live.com, mail.live.com, `bl154w.blu154.mail.live.com/mail/SendMessageLight.aspx`…) đi **trong** kênh SOCKS5 từ phía 212.117.171.138.
- Zeek không ghi các request này vào `http.log`.
- Request 205371 có trong `http.log` nhưng bị matrix của Quý loại, vì matrix chỉ lấy orig = máy nhiễm.

**Interpretation.**
- Người điều khiển dùng máy nhiễm làm proxy để truy cập webmail (gửi thư qua giao diện web), bên cạnh SMTP.
- `GET http://…` với URL tuyệt đối tới port 3389 là kiểu dò open-proxy (INFERRED).

**Ảnh cần chụp:** `evidence/thuong/EVD-039_webmail_inside_socks.png` — frame 5551.

## EVD-040 — DNS: không thấy fast-flux ở domain của bot

**Bằng chứng TShark đã che:** [ảnh EVD-040](../../../evidence/thuong/EVD-040_tshark.png) · [bản chữ](../../../evidence/thuong/EVD-040_tshark.txt). Đây là bản trích từ PCAP, chưa thay thế ảnh GUI Wireshark yêu cầu trong review.

| Trường | Giá trị |
|---|---|
| Finding | NF-18 (kiểm tra giả thuyết của README) |
| Frame(s) | 8 (query `kto.gind.at` A; frame 9 là bản sao) → 10 (response: 83.133.119.196, 94.63.149.150, 60.190.222.139) |
| Stream | udp 1 |
| Thời gian | `15:18:56.012878Z` / 110.661913 |
| Display filter | `dns.qry.name in {"kto.gind.at", "jot.tasb.ru", "rcf.tanz.pl"}` |
| Lệnh tái lập | `$T -r $P -n -Y "dns.flags.response==1 && dns.qry.type==1 && !icmp" -T fields -E occurrence=a -E aggregator="\|" -e frame.number -e frame.time_epoch -e dns.qry.name -e dns.resp.type -e dns.resp.ttl -e dns.a` (5 527 response) → gom theo tên |

**Observation.**

| Tên (host HTTP của bot) | Response | IP khác nhau | Số lần tập A đổi | Số /16 | TTL A min / trung vị (s) |
|---|---:|---:|---:|---:|---|
| `897234kjdsf4523234.com` | 21 | 1 | 1 | 1 | 100 / 100 |
| `www.lddwj.com` | 37 | 1 | 1 | 1 | 187 / 1800 |
| `w.nucleardiscover.com` | 12 | 1 | 1 | 1 | 495 / 600 |
| `mewgost.com` | 9 | 1 | 1 | 1 | 589 / 600 |
| `nocomcom.com` | 3 | 1 | 1 | 1 | 597 / 600 |
| `ii.ebatmoyhuy.com` | 2 | 1 | 1 | 1 | 600 / 600 |
| `kto.gind.at` | 2 | 3 | 1 | 3 | 2083 / 3600 |
| `r1-ads.ace.advertising.com` (đối chứng CDN) | 160 | 19 | 67 | 3 | 12 / 20 |

**Interpretation.**
- Không domain nào của bot có đủ đặc trưng fast-flux: nhiều IP thuộc nhiều mạng, TTL thấp, tập A thay đổi.
- Chỉ bộ `kto.gind.at`/`jot.tasb.ru`/`rcf.tanz.pl` có một đặc trưng (3 tên khác TLD dùng chung 1 bộ IP).
- Nhãn "fast-flux" là **UNCONFIRMED** trên PCAP này.
- Tên CDN quảng cáo có TTL thấp và IP xoay vòng. Detector fast-flux chỉ dựa trên TTL/số IP sẽ báo nhầm các tên này.

**Ảnh cần chụp:** `evidence/thuong/EVD-040_dns_kto_gind_at.png` — frame 10, panel Answers (thấy TTL).

---

## Đề xuất finding mới (chờ Lâm cấp số)

| Tạm | Nội dung | EVD | Mức |
|---|---|---|---|
| NF-12 | Bot làm proxy SOCKS5 cho 212.117.171.138: SMTP AUTH 587 (spam) + webmail HTTP + TLS 443 tới Microsoft | 032, 033, 039 | OBSERVED |
| NF-13 | CB2 trên tcp/6667 trỏ tới `212.117.171.138:65500` (trùng S01) | 034 | OBSERVED / INFERRED |
| NF-14 | POST `/ajax.php` tới `897234kjdsf4523234.com` — ứng viên C2 mà detector bỏ sót | 035 | INFERRED |
| NF-15 | Tải PE giả đuôi ảnh qua port 81/82/88/2011/2012 | 036 | OBSERVED |
| NF-16 | 64 118 lần thử 184.173.217.40:443 (ứng viên C2 chết) | 037 | INFERRED |
| NF-17 | Ứng viên click-fraud: UA giả OS + quảng cáo cả đêm | 038 | INFERRED |
| NF-18 | Fast-flux không xác nhận trên DNS của PCAP | 040 | UNCONFIRMED |
