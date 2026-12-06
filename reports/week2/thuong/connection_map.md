# External connections và connection map — S01 Neris (W2-3.2) · Thương

**PCAP:** `botnet-capture-20110810-neris.pcap` (SHA-256 `b89cd593…6a36`) · **Máy nhiễm:** 147.32.84.165 · **Mạng nội bộ:** 147.32.0.0/16
**File:** `network_connections.csv` (4 384 dòng) · `connection_endpoints.csv` (4 235 dòng) · `connection_map.png` / `.svg` · `connection_map_edges.csv` (25 dòng) · `ioc_proposed_s01.csv` (75 dòng) · nguồn hình `scripts/network_deliverables.py` (`draw_map`)

![connection map](connection_map.png)

## 1. Đơn vị đếm

| Thuật ngữ | Nghĩa trong file này | **Không** phải |
|---|---|---|
| packet | 1 frame trong PCAP (gồm cả bản sao capture) | — |
| bytes | tổng `frame.len` (khung Ethernet gồm header) | payload TCP, Zeek `orig_bytes` |
| `*_dedup` | bytes sau khi bỏ gói trùng do capture (cùng ip.id/5-tuple/seq/len, cách < 1 ms) | — |
| stream | TCP stream hoặc UDP stream của TShark (`tcp.stream` / `udp.stream`) | Zeek connection (1 stream có thể = 2 Zeek conn do SYN lặp, EVD-013/014), Argus labeled flow, HTTP transaction |
| endpoint (dòng `network_connections.csv`) | (IP ngoài, **service port**, L4). Service port = port phía bên **nhận** kết nối đầu tiên của stream | — |

## 2. Định dạng cột

### 2.1 `network_connections.csv` — mỗi dòng = (dst_ip, dst_port, protocol_l4)

| Cột | Kiểu | Nghĩa | Ví dụ (dòng 1) |
|---|---|---|---|
| `dst_ip` | IPv4 | IP ngoài 147.32.0.0/16 | `212.117.171.138` |
| `dst_port` | số / `n/a` | service port; `n/a` với ICMP | `65500` |
| `protocol_l4` | TCP / UDP / ICMP | | `TCP` |
| `protocol_payload` | `nhãn:số stream;…` | giao thức xác định **theo payload** (`stream_payload_labels.csv.gz`); UDP: `DNS:<n>pkt` nếu TShark giải mã được DNS, nếu không `udp-other`; ICMP: `ICMP-type:<type>:<n>`; `no-payload` đưa xuống cuối | `SOCKS5:296;binary:13;text-other:4;no-payload:8` |
| `wireshark_label` | `nhãn:số stream` | cột Protocol mặc định của Wireshark (theo port); `n/a` nếu không có payload | `TCP:313` |
| `domains` | `;` (tối đa 5, `+K`) | HTTP Host dùng trên **chính endpoint này**; nếu không có thì các tên DNS phân giải ra IP; `none` | `none` |
| `streams` | số nguyên | số TCP/UDP stream | `321` |
| `packets_out`, `packets_in` | số nguyên | packet máy nhiễm gửi / nhận | `17138`, `7431` |
| `bytes_out`, `bytes_in` | byte | `frame.len` theo chiều | `11474534`, `2762450` |
| `bytes_out_dedup`, `bytes_in_dedup` | byte | như trên, bỏ bản sao capture | `10905358`, `2762450` |
| `first_seen_utc`, `last_seen_utc` | ISO 8601 UTC µs | packet đầu / cuối | `2011-08-10T09:09:23.086554Z` |
| `tcp_states` | `trạng thái:số` | trạng thái stream của tuần 1 (`S0`, `REJ`, `EST_FIN`, `EST_RST`, `EST_OPEN`, `PARTIAL`, `SYN_ACK_NO_ACK`); `n/a` với UDP/ICMP | `EST_FIN:197;EST_RST:122;EST_OPEN:2` |
| `category` | C2 / Payload Delivery / DNS / Unknown | §3 | `C2` |
| `subcategory` | chuỗi | §3 | `SOCKS5-proxy-channel` |
| `category_basis` | `đặc trưng:số;…` | mọi đặc trưng khớp, kể cả của nhóm không được chọn | `socks5-payload:296` |
| `related_finding`, `evidence_id` | `;` | từ `configs/evidence_map.json` | `FND-001`, `EVD-007;EVD-044` |
| `confidence` | High / Medium / Low | độ tin cậy **của việc gán nhóm** (§3) | `High` |
| `example_frame` | số | frame đầu tiên | `2303` |
| `wireshark_filter` | display filter | dán thẳng vào Wireshark | `ip.addr==147.32.84.165 && ip.addr==212.117.171.138 && tcp.port==65500` |
| `direction` | `out:n;in:n` | số packet theo chiều **khởi tạo** stream (`out` = máy nhiễm mở) | `out:24569` |

### 2.2 `connection_endpoints.csv` — mỗi dòng = 1 IP ngoài

`dst_ip, ports (TCP/80;UDP/53…), protocols, category (nhóm ưu tiên cao nhất trong các dòng của IP), categories_all (C2:1;Payload Delivery:2…), domains, streams, packets_out, packets_in, bytes_out, bytes_in, bytes_out_dedup, bytes_in_dedup, first_seen_utc, last_seen_utc, related_finding, evidence_id, confidence, example_frame, wireshark_filter`. Ý nghĩa giống bảng 2.1, đã cộng dồn theo IP.

### 2.3 `connection_map_edges.csv`

Số liệu của từng cạnh trên hình: `category, endpoint, label, bytes, streams, style (solid/dashed/dotted), confidence`.

## 3. Quy tắc phân nhóm (theo thứ tự ưu tiên, minh bạch, sửa được)

| Thứ tự | Nhóm | Điều kiện (đặc trưng nội dung, **không theo port**) | Đặc trưng trong `category_basis` |
|---|---|---|---|
| 1 | **Payload Delivery** | ≥ 1 HTTP response trên endpoint có body bắt đầu `4D 5A` (`http_pe_responses.csv`, `is_mz=True`). `subcategory` có hậu tố `-masqueraded` nếu ≥ 1 response mang Content-Type không phải executable | `http-response-MZ:<n>` |
| 2 | **C2** | có nội dung điều khiển: POST `/?<hex ≥16>` (CB2, EVD-006/024); payload SOCKS5 (kênh 65500, EVD-007); `GET /sn.php?c=<hex>` (EVD-008); POST `…gate.php` (EVD-011) | `cb2-post(/?<hex>)`, `socks5-payload`, `sn.php?c=<hex>`, `gate.php-POST` |
| 3 | **DNS** | service port 53 **và** TShark giải mã được DNS trong gói | `port53+dns-payload:<n>pkt` |
| 4 | **Unknown** | còn lại. `subcategory` mô tả, không kết luận | `no-C2/PE/DNS-feature;sub=…` |

**`subcategory` của Unknown** (lấy theo điều kiện khớp đầu tiên):
1. `Proxied-via-SOCKS5`: đích (IP hoặc tên đã phân giải, port) của lệnh SOCKS5 CONNECT do C2 gửi (EVD-044).
2. `SMTP-session`: có payload SMTP.
3. `SMTP-attempt-failed`: port 25/587/465, mọi stream S0/REJ.
4. `Benign-update`: HTTP Host Google/Microsoft.
5. `Scan/Failed`: mọi stream S0/REJ.
6. Các loại khác: `TLS`, `HTTP-other`, `Binary-nonstandard-port`, `ICMP`, `UDP-other`, `TCP-other`.

**Confidence của việc gán nhóm:**
- **High:** Payload Delivery (body PE quan sát trực tiếp), C2 CB2/SOCKS5 (finding đã được Lâm duyệt, IOC-001/002 Confirmed).
- **Medium:** C2 `/sn.php` và `gate.php` (nội dung bất thường nhưng chưa giải mã được lệnh).
- **Low:** DNS và Unknown.

**Cấp IP** (`connection_endpoints.csv`, hình): mỗi IP được xếp vào nhóm ưu tiên cao nhất trong các dòng của nó, theo thứ tự **C2 > Payload Delivery > DNS > Unknown**. Ví dụ 60.190.223.75 có `C2` (888, `/sn.php`) và `Payload Delivery` (88, 2012) nên xếp **C2**, và `categories_all` = `C2:1;Payload Delivery:2`.

**Mapping finding/evidence:** ghi trong `configs/evidence_map.json`. Một rule khớp khi mọi khoá có mặt (ip, port, category, subcategory, basis_contains, domain_suffix) đều khớp; kết quả là hợp của mọi rule khớp.

## 4. Tổng theo nhóm và đối chiếu với tổng traffic của máy nhiễm

| Nhóm | Dòng (IP, port, L4) | IP (cấp IP) | Stream | Packet | Bytes | Bytes dedup | % bytes external |
|---|---:|---:|---:|---:|---:|---:|---:|
| C2 | 21 | 21 | 437 | 26 245 | 14 442 892 | 13 808 585 | 28.5 % |
| Payload Delivery | 6 | 4 | 16 | 2 063 | 1 252 270 | 1 209 650 | 2.5 % |
| DNS | 2 189 | 2 189 | 2 732 | 62 279 | 6 955 223 | 6 211 297 | 13.7 % |
| Unknown | 2 168 | 2 021 | 12 192 | 208 057 | 28 113 189 | 22 484 396 | 55.4 % |
| **Tổng external** | **4 384** | **4 235** | **15 377** | **298 644** | **50 763 574** | **43 713 928** | 100 % |
| Nội bộ 147.32.0.0/16 (147.32.80.9 DNS, 147.32.84.171 SMB…) | — | — | — | 23 604 | 2 278 084 | — | — |
| **Mọi packet có IP 147.32.84.165** | | | | **322 248** | **53 041 658** | | |

**Giải thích chênh lệch:**
1. **External + nội bộ = tổng.** 298 644 + 23 604 = 322 248 packet; 50 763 574 + 2 278 084 = 53 041 658 byte. Cả hai khớp TShark độc lập (§6).
2. **PCAP có 323 154 packet; 906 packet không chứa IP máy nhiễm và đều là ARP.**
3. **Số stream:** tổng là 15 377 ở cả cấp dòng lẫn cấp IP, nhưng phân bổ khác nhau. Hình dùng cấp IP:
   - C2 440 / Payload Delivery 13 / DNS 3 128 / Unknown 11 796.
   - Ví dụ: 60.190.223.75 được tính vào C2 kèm 3 stream PE; 104 IP resolver còn có dòng ICMP/TCP, được tính hết vào DNS.

   Tuần 1 đếm 15 617 stream (TCP 12 859 + UDP 2 758). Chênh **240 = đúng số stream nội bộ** (cả hai đầu thuộc 147.32.0.0/16).
4. **Bản sao capture:** bytes_dedup ít hơn bytes 13.9 % (7 049 646 byte). Trên **packet** tỉ lệ cao hơn: 97 746/322 248 = 30.3 %, vì bản sao thường là gói nhỏ (EVD-023).

## 5. Endpoint nổi bật mỗi nhóm (top 5 theo bytes; đầy đủ trong CSV)

**C2** — 17 endpoint CB2 trên tcp/6667 (khớp 17 IP của EVD-024), 2 `/sn.php`, 1 `gate.php`, 1 SOCKS5.

| Endpoint | Domain | Payload | Stream | Bytes ra / vào | Thời gian (UTC) | Subcategory | Finding | EVD | Conf. |
|---|---|---|---:|---|---|---|---|---|---|
| 212.117.171.138:65500/TCP | — | SOCKS5:296; binary:13 | 321 | 11 474 534 / 2 762 450 | 09:09:23.086554Z → 13:49:29.289628Z | SOCKS5-proxy-channel | FND-001 | EVD-007; EVD-044 | High |
| 31.192.109.167:80/TCP | finalcortex.com | HTTP:54 | 54 | 56 544 / 26 470 | 09:08:46.277098Z → 11:16:00.799111Z | HTTP-gate.php | FND-001(Quý) | EVD-011; EVD-043 | Medium |
| 94.63.150.20:80/TCP | mewgost.com | HTTP:10 | 10 | 15 584 / 23 104 | 09:06:54.135565Z → 12:10:42.325079Z | HTTP-checkin-sn.php | FND-002 | EVD-008; EVD-042 | Medium |
| 60.190.223.75:888/TCP | w.nucleardiscover.com | HTTP:10 | 10 | 15 860 / 7 744 | 09:06:42.509943Z → 09:13:38.365883Z | HTTP-checkin-sn.php | FND-002 | EVD-008; EVD-042 | Medium |
| 61.167.116.133:6667/TCP | — | HTTP:5 (Wireshark: IRC) | 5 | 6 050 / 2 790 | 09:37:56.182910Z → 10:34:04.231587Z | HTTP-CB2-port6667 | FND-001 | EVD-006; EVD-024 | High |

**Payload Delivery**

| Endpoint | Domain | Stream | Bytes ra / vào | Thời gian (UTC) | Subcategory | EVD |
|---|---|---:|---|---|---|---|
| 195.88.191.59:80/TCP | nocomcom.com | 6 | 45 808 / 560 291 | 09:06:40.238642Z → 10:10:38.682561Z | HTTP-PE-masqueraded (`/kx4.txt` text/plain) | EVD-009; EVD-010; EVD-041 |
| 122.224.6.164:82/TCP | hn.yigeyuming.com | 2 | 14 884 / 263 704 | 09:06:44.036676Z → 09:13:30.658929Z | HTTP-PE-masqueraded (`image/gif`) | EVD-010 |
| 60.190.223.75:2012/TCP | shabi.coolnuff.com | 2 | 7 708 / 115 358 | 09:06:38.391395Z → 10:10:10.974941Z | HTTP-PE | EVD-010; EVD-045 |
| 94.63.149.152:80/TCP | ii.ebatmoyhuy.com | 3 | 7 354 / 98 610 | 09:06:36.078254Z → 10:09:54.344228Z | HTTP-PE | EVD-010; EVD-047 |
| 61.147.99.179:81/TCP | — (IP literal) | 2 | 5 764 / 71 212 | 09:06:53.910439Z → 09:13:36.260583Z | HTTP-PE-masqueraded (`image/jpeg`) | EVD-010 |
| 60.190.223.75:88/TCP | 88.perfectexe.com | 1 | 3 962 / 57 615 | 09:13:17Z | HTTP-PE-masqueraded (`image/jpeg`) | EVD-025 |

**DNS** — 2 189 resolver/authoritative ngoài, toàn bộ do máy nhiễm hỏi thẳng (NF-03, EVD-018). Top bytes là máy chủ tên `.ru`: 193.232.128.6, 194.85.105.17, 194.85.252.62 (`ns9.ripn.net`), 193.232.142.17 (`e.dns.ripn.net`), 192.93.0.4. Mỗi IP ≈ 3 000–3 400 packet DNS, 280–330 kB. Resolver nội bộ 147.32.80.9 không nằm trong CSV vì không phải endpoint ngoài.

**Unknown**

| Endpoint | Stream | Bytes ra / vào | Subcategory | Ghi chú |
|---|---:|---|---|---|
| 65.55.196.251:443/TCP | 26 | 279 836 / 3 396 650 | Proxied-via-SOCKS5 | đích CONNECT ×29 (EVD-044); TLS, không đọc được nội dung |
| 213.246.53.125:5296/TCP | 5 | 2 101 100 / 1 108 687 | Binary-nonstandard-port | `fgjikcfd.com`; NF-05 (EVD-021) |
| 184.154.132.106:9541/TCP | 3 | 1 865 412 / 1 003 562 | Binary-nonstandard-port | `fgiiawee.com`; NF-05 |
| 78.129.163.119:6251/TCP | 2 | 960 952 / 1 630 178 | Binary-nonstandard-port | NF-05 |
| 78.129.227.128:5231/TCP | 2 | 770 188 / 1 489 463 | Binary-nonstandard-port | NF-05 |

Phân bố `subcategory` trong Unknown (dòng):

| Subcategory | Dòng |
|---|---:|
| SMTP-attempt-failed (tcp/25 chỉ có SYN) | 1 469 |
| Scan/Failed | 487 |
| ICMP | 75 |
| HTTP-other | 72 |
| Proxied-via-SOCKS5 (137 stream, 6.51 MB) | 27 |
| TCP-other | 22 |
| UDP-other | 8 |
| Binary-nonstandard-port | 6 |

(INFERRED) Kênh nhị phân NF-05 dùng port phi chuẩn, sống suốt capture và có domain dạng ngẫu nhiên (`fgjikcfd.com`, `fgiiawee.com`). Đây là ứng viên C2, nhưng mới có **1 đặc trưng** (port + dạng tên), chưa đủ 2 đặc trưng độc lập. Vì vậy nhóm vẫn để **Unknown**.

## 6. Đối chiếu độc lập (TShark, không dùng code của script)

| Kiểm tra | Script | TShark | Khớp |
|---|---:|---:|---|
| Packet có IP 147.32.84.165 (`-Y ip.addr==147.32.84.165`, đếm) | 322 248 | 322 248 | ✔ |
| Bytes của các packet đó | 53 041 658 | 53 041 658 | ✔ |
| IP ngoài 147.32.0.0/16 (IP đầu trong `ip.src`/`ip.dst`) | 4 235 | 4 235 | ✔ |
| Packet / bytes external | 298 644 / 50 763 574 | 298 644 / 50 763 574 | ✔ |
| Packet / bytes nội bộ | 23 604 / 2 278 084 | 23 604 / 2 278 084 | ✔ |
| Tổng 4 nhóm = external | 298 644 | — | ✔ |
| C2 CB2 trên 6667 = số IP của EVD-024 | 17 | 17 | ✔ |
| Lệnh SOCKS5 CONNECT từ C2 (parse byte độc lập) | 201 | 201 | ✔ |
| 5 dòng ngẫu nhiên `network_connections.csv` (packet/bytes theo chiều với filter `ip.addr && <l4>.port && !icmp`) | 5 | 5 OK | ✔ |
| 5 dòng ngẫu nhiên `connection_endpoints.csv` (packet + bytes theo IP) | 5 | 5 OK | ✔ |
| 5 IOC ngẫu nhiên (first/last seen của IP; first DNS của domain) | 5 | 5 OK | ✔ |

## 7. Giới hạn

- **≈ 30 % packet là bản sao capture (EVD-023).** Dùng cột `*_dedup` khi so bytes với Zeek/Argus. Riêng `packets_*` thì chưa khử trùng.
- **Gói ICMP error** gán cho IP nguồn ngoài của chính gói ICMP (router/host trả lỗi), không gán cho đích bên trong gói trích.
- **Phân mảnh IP không mang header UDP/TCP** được gán về stream của mảnh đầu (khoá `src, dst, ip.id`). S01 có **0** phân mảnh (`ip.flags.mf==1 || ip.frag_offset>0`); quy tắc này dành cho S04 (UDP flood phân mảnh).
- **Nhóm "Unknown" không có nghĩa là lành tính.** Kênh NF-05 và các phiên proxy qua SOCKS5 là traffic do bot tạo ra.
- **Phân nhóm dựa trên đặc trưng đã biết của Neris.** Áp dụng cho S04/S13 (tuần 3) phải thêm đặc trưng, ví dụ lệnh IRC thật hoặc `/ajax.php`.
- **Hình chỉ vẽ top-6 IP mỗi nhóm.** Các IP còn lại gộp thành 1 nút "+K endpoint" (nét chấm). Số liệu đầy đủ nằm trong CSV.

## 8. Lệnh tái lập

```bash
export MSYS_NO_PATHCONV=1
P=datasets/scenario-01-neris/pcap/botnet-capture-20110810-neris.pcap; T="/c/Program Files/Wireshark/tshark.exe"
.venv/Scripts/python scripts/forensics_extract.py --scenario S01                       # đầu vào tuần 1
.venv/Scripts/python scripts/network_deliverables.py --scenario S01 --out reports/week2/thuong
# đối chiếu tổng
"$T" -r $P -n -Y "ip.addr==147.32.84.165" -T fields -E occurrence=f -e ip.src -e ip.dst -e frame.len |
  awk -v I=147.32.84.165 '{n++; b+=$3; r=($1==I)?$2:$1; if (r !~ /^147\.32\./) {e[r]=1; eb+=$3; ep++}}
       END{c=0; for(k in e)c++; print n, b, c, ep, eb}'          # 322248 53041658 4235 298644 50763574
"$T" -r $P -n -Y '!(ip.addr==147.32.84.165)' -T fields -e frame.protocols | sort | uniq -c   # 906 eth:ethertype:arp
```
