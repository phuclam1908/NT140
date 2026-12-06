# Handoff tuần 2 — Thương (Network Forensics) · S01 Neris

**Ngày:** 2026-11-29 · **Nhánh:** `thuong/week2` → `dev` · **PCAP SHA-256:** `b89cd5931f62d87ceff266568c97c6e36e56dd0330813cacadbc14a6c5576a36`

PR: [thuong/week2 #10](https://github.com/phuclam1908/NT140/pull/10)

**Tài liệu chính:**
- [`dns_analysis.md`](dns_analysis.md)
- [`connection_map.md`](connection_map.md)
- [`packet_evidence.md`](../../../analysis/network-forensics/S01/packet_evidence.md) (EVD-041 → EVD-047)
- [`REPRODUCE.md`](../../../analysis/network-forensics/S01/REPRODUCE.md) §9–§10

> Thương **không sửa** file của thành viên khác. Sai lệch được liệt kê ở §5 để chủ file tự cập nhật. Thương **không gán TP/FP** và **không tự cấp IOC-NNN/FND-NNN**.

## 0. Notify Lâm — CSV mới (đọc tên cột trước khi ghép)

Mọi CSV: UTF-8 không BOM, phân cách `,`, xuống dòng LF, thời gian ISO 8601 UTC µs `Z`. Ô nhiều giá trị nối bằng `;`. `none` = không có giá trị, `n/a` = không áp dụng. Riêng `response_ip`/`ttl` trong `dns_findings` để trống khi không có answer A.

| File | Dòng | Đơn vị 1 dòng | Cột |
|---|---:|---|---|
| `reports/week2/thuong/dns_findings.csv` | 24 801 | 1 cặp (DNS response, answer record); query không phản hồi = 1 dòng. **Không gồm** MX gửi thẳng resolver ngoài | `timestamp, query_name, response_ip, ttl, related_finding, rel_time, query_frame, response_frame, qtype, rcode, resolver_ip, resolver_type, cname_chain, dup_frames, first_conn_frame, first_conn_delay_s, evidence_id, answer_type, answer_value, notes` |
| `reports/week2/thuong/dns_findings_full.csv.gz` | 51 503 | như trên, **đủ 100 %** (gồm 26 702 dòng MX gửi thẳng resolver ngoài) | như trên |
| `reports/week2/thuong/dns_preresolution.csv` | 81 | 1 HTTP Host của máy nhiễm | `host, first_http_ts, first_http_rel, first_http_frame, tcp_stream, dst_ip, dst_port, method, uri, syn_frame, syn_ts, dns_query_frame, dns_response_frame, dns_response_ts, dns_answer_ips, dns_ttl, resolver_ip, dst_ip_in_answer, delay_dns_to_syn_s, delay_syn_to_http_s, delay_dns_to_http_s, status, resolutions_total, distinct_ips, requery_before_ttl_expiry, requery_after_ttl_expiry, http_requests_total, pe_frames, related_finding, evidence_id` |
| `reports/week2/thuong/network_connections.csv` | 4 384 | 1 (IP ngoài, service port, L4) | `dst_ip, dst_port, protocol_l4, protocol_payload, wireshark_label, domains, streams, packets_out, packets_in, bytes_out, bytes_in, bytes_out_dedup, bytes_in_dedup, first_seen_utc, last_seen_utc, tcp_states, category, subcategory, category_basis, related_finding, evidence_id, confidence, example_frame, wireshark_filter, direction` |
| `reports/week2/thuong/connection_endpoints.csv` | 4 235 | 1 IP ngoài | `dst_ip, ports, protocols, category, categories_all, domains, streams, packets_out, packets_in, bytes_out, bytes_in, bytes_out_dedup, bytes_in_dedup, first_seen_utc, last_seen_utc, related_finding, evidence_id, confidence, example_frame, wireshark_filter` |
| `reports/week2/thuong/ioc_proposed_s01.csv` | 75 | 1 IOC đề xuất | `ioc_value, ioc_type, first_seen_utc, last_seen_utc, category, related_finding, evidence_id, confidence, notes` |
| `reports/week2/thuong/connection_map_edges.csv` | 25 | 1 cạnh trên hình | `category, endpoint, label, bytes, streams, style, confidence` |
| `analysis/network-forensics/S01/protocol_by_payload.csv` | 23 | (port, nhãn Wireshark, nhãn payload) | `dst_port, wireshark_label, payload_label, streams, distinct_dst_ips, label_mismatch, example_frames, wireshark_filter` |
| `analysis/network-forensics/S01/stream_payload_labels.csv.gz` | 1 701 | 1 TCP stream có payload | `stream, src_ip, src_port, dst_ip, dst_port, tcp_state, payload_packets, client_first_frame, client_payload_label, client_label_frame, server_first_frame, server_payload_label, server_label_frame, payload_label, wireshark_label, wireshark_label_frame` |
| `analysis/network-forensics/S01/flood_candidates.csv` | 31 | 1 (đích, loại) | `dst_ip, kind, packets, bytes, distinct_src_ips, top_src_ip, top_src_share, from_infected_packets, distinct_src_ports, distinct_dst_ports, ts_utc, rel_time, last_seen_utc, last_rel_time, duration_s, active_seconds, mean_pps_active, peak_pps, peak_bytes_per_s, peak_second_utc, seconds_ge_min_pps, hot_first_utc, hot_last_utc, flood_candidate, wireshark_filter` |
| `analysis/network-forensics/S01/scan_candidates.csv` | 5 | 1 (nguồn, kiểu quét, khoá) | `scan_type, src_ip, protocol, key_field, key_value, distinct_targets, internal_targets, external_targets, streams, no_response, rej, no_response_ratio, failed_ratio, ts_utc, rel_time, last_seen_utc, last_rel_time, duration_s, targets_per_min, sample_targets, wireshark_filter` |
| `analysis/network-forensics/S01/wireshark_zeek_crosscheck.csv` | 15 617 | 1 TCP/UDP stream TShark | `conn_id, protocol, stream, ts_start_utc, src_ip, src_port, dst_ip, dst_port, tcp_state, zeek_start_match_uid, zeek_conns_in_stream_span, zeek_conn_states, zeek_histories, zeek_services, zeek_orientation, match_type` |
| `analysis/network-forensics/S01/zeek_service_vs_payload.csv` | 52 | (port, nhãn, Zeek service) | `dst_port, wireshark_label, payload_label, zeek_service, streams, verdict, example_streams` |
| `analysis/network-forensics/S01/zeek_http_compare.csv` | 95 | 1 HTTP request chỉ có ở một phía (TShark hoặc Zeek) | `side, ts_utc, frame, tcp_stream, zeek_uid, src_ip, src_port, dst_ip, dst_port, method, uri_path, detail` |
| `analysis/network-forensics/S01/communication_graph_edges.csv` | 12 | 1 nhóm vai trò trên đồ thị | `scenario, group_id, label, role, confidence, direction, connections, remote_ips, packets, first_utc, last_utc, tcp_states, unit` |

**Ghép bảng:**
- `network_connections.dst_ip/dst_port` ↔ Zeek `conn.log` `id.resp_h/id.resp_p` (chiều ra).
- `dns_findings.query_frame/response_frame` ↔ frame trong Wireshark.
- `wireshark_zeek_crosscheck.zeek_start_match_uid` ↔ Zeek `uid`.
- **Đơn vị khác nhau:** 1 TCP stream TShark có thể là 2 Zeek conn (SYN lặp, EVD-013/014); `packets_*` gồm ≈ 30 % bản sao capture (EVD-023).

## 1. Thi (Malware Communication)

| # | Việc | Frame | Stream | Display filter | Evidence | Mức xác minh |
|---|---|---|---|---|---|---|
| 1 | **Trả lời §2.4 `behavior_evidence.md` (FND-001).** Có **321 kết nối** tới 212.117.171.138:65500, **cả 321 do máy nhiễm mở**, lặp suốt 09:09:23.086554Z → 13:49:29.289628Z. Thời lượng min 0.189 s / trung vị 31.787 s / max 334.028 s. Tối đa 6 stream đồng thời. Bytes: bot → C2 11 474 534, C2 → bot 2 762 450 | 2303 (đầu), 322948 (stream cuối) | 89 … 12847 | `ip.addr == 212.117.171.138 && tcp.port == 65500` | EVD-044 | OBSERVED (đếm) · Cao |
| 2 | **Lệnh từ C2:** 201 SOCKS5 CONNECT tới 45 đích (443 ×74, 587 ×72, 25 ×32, 80 ×23; `smtp.aol.com` ×68). Bot trả **63 reply lỗi** `05 01` | 3216 (CONNECT đầu), 322129 (cuối) | 89, … | `ip.addr == 212.117.171.138 && tcp.payload[0:3] == 05:01:00` | EVD-044, EVD-007 | OBSERVED · Cao |
| 3 | **Stream 89 và 141:** stream 89 kéo dài 87.400518 s, 46 packet (31 sau khử trùng), 3 214 / 1 020 byte, 9 retransmission, `EST_FIN`. Stream 141 (bot → 64.12.175.136:587) kéo dài 1.669538 s, 24 packet (16 sau khử trùng), 1 054 / 1 183 byte; SYN 3222 sau CONNECT 3216 248.4 ms | 2303–3288; 3222–3291 | 89; 141 | `tcp.stream in {89, 141}` | EVD-044, EVD-007 | OBSERVED · Cao |
| 4 | **Vai trò proxy:** 27 endpoint (26 IP, 137 stream, 6.51 MB) khớp đích CONNECT (`subcategory=Proxied-via-SOCKS5`). Đề nghị đưa vào timeline dưới dạng "bot chuyển tiếp theo lệnh C2", **không** gọi là C2 | ví dụ 3222 | 141 | `network_connections.csv` cột `wireshark_filter` | EVD-044 | INFERRED · Trung bình |
| 5 | **DNS trước các mốc tải PE — 2 tiêu chí riêng** (đồng bộ §3.2 `dns_analysis.md` và Quý mục 4, không dùng cụm "ngay trước" vì chưa định nghĩa cửa sổ thời gian): **(A)** có DNS phân giải Host **trước** HTTP, answer trùng IP đích, **không xét TTL** → **14/16** (thiếu 2 IP literal); **(B)** thêm điều kiện DNS **còn hạn TTL** tại thời điểm HTTP → **13/16** (loại thêm 60613 `ii.ebatmoyhuy.com`: dùng IP đã hết TTL, không hỏi lại, EVD-047). Đây là đối chiếu packet, không phải recall ground truth. Có thể thêm các dòng DNS 213, 691, 1866, 3814 vào `malware_timeline.csv` | 213→214, 691→692→718, 1866→1867, 3814→3815, 60606 | udp 1; tcp 4, 13, 65, 196, 3253 | `dns.qry.name in {"nocomcom.com", "finalcortex.com", "88.perfectexe.com"}` | EVD-041, EVD-043, EVD-047 | OBSERVED · Cao |
| 6 | **Đính chính tên miền:** `nomcom.com` → **`nocomcom.com`** trong mọi bảng của Thi (0 frame chứa `nomcom`) | 195, 213, 718 | udp 1; tcp 13 | `frame contains "nomcom"` → 0 dòng | EVD-041 | OBSERVED · Cao |

## 2. Lâm (Validation / Threat Intel)

| # | Việc | Frame | Stream | Display filter | Evidence | Mức xác minh |
|---|---|---|---|---|---|---|
| 1 | **Sửa IOC-009 → IOC-012** (`ioc_report.csv` dòng 10–13): `nomcom.com` → `nocomcom.com`, kể cả trong URL. `validation_report.md` §"Giao việc cho Thương" cũng ghi `nomcom.com` | 195→213 (DNS), 718 (Host) | udp 1; tcp 13 | `dns.qry.name == "nocomcom.com"` | EVD-041 | OBSERVED · Cao |
| 2 | **Yêu cầu tuần 1** "đối chiếu DNS phân giải `nomcom.com` và `w.nucleardiscover.com`": đã có trong `dns_findings.csv` (lọc `query_name`) và `dns_preresolution.csv`. TTL 600; SYN sau DNS 0.298 ms / 1.353 ms | 213→214; 261→262 | udp 1; tcp 4, 5 | `dns.qry.name in {"nocomcom.com", "w.nucleardiscover.com"}` | EVD-041, EVD-042 | OBSERVED · Cao |
| 3 | **Duyệt IOC đề xuất** `ioc_proposed_s01.csv` (75 dòng: 27 IP:port, 25 IP, 8 domain, 12 SHA-256 body PE, 3 URI path). Chưa có số IOC-NNN; IOC-001…015 hiện có không bị đụng tới. Đặc biệt: 16 IP CB2 port 6667 ngoài 200.171.4.222 (IOC-001); 4 domain PE mới (`shabi.coolnuff.com`, `hn.yigeyuming.com`, `ii.ebatmoyhuy.com`, `88.perfectexe.com`) | xem `example_frame` | — | cột `wireshark_filter` | EVD-010, EVD-024, EVD-044 | OBSERVED · Cao (PE, CB2) / Trung bình (`sn.php`, `gate.php`) |
| 4 | **Cấp số chính thức** cho NF-01 (SOCKS5 proxy), NF-02 (spam SMTP), NF-03 (tra MX trực tiếp), NF-05 (kênh nhị phân port phi chuẩn) — bảng ánh xạ ở `reports/week1/thuong/handoff.md` §2, vẫn chờ duyệt | — | — | — | EVD-044, EVD-017, EVD-018, EVD-021 | — |
| 5 | **Đối chiếu ground truth:** 60.190.223.75:2012 đủ tiêu chí "packet-validated" theo `t1105_evidence_review.md`: body 55 808 = Content-Length, `4D 5A`, 0 lost segment, Zeek `missing_bytes=0`. Việc ghép với Argus/CTU và gán TP/FP là của Lâm | 251, 60954 | 3, 3265 | `tcp.stream in {3, 3265} && http` (Decode As 2012 → HTTP) | EVD-045 | OBSERVED · Cao |
| 6 | **Duyệt dải EVD:** EVD-041 → EVD-047 (tuần 2, S01). **EVD-026 → EVD-040 đã dùng cho S04/S13**, sẽ vào PR tuần 3 | — | — | — | — | — |

## 3. Quý (Traffic Analytics)

| # | Việc | Frame | Stream | Display filter | Evidence | Mức xác minh |
|---|---|---|---|---|---|---|
| 1 | **Kết quả "Review tiếp theo" (`t1105_evidence_review.md` §Review 1–4) cho 60.190.223.75:2012:** IP/port đúng giả định. Response 200, Content-Length 55 808, body quan sát 55 808 byte bắt đầu `4D 5A`. TCP: stream 3 có 3 retransmission, 0 `lost_segment`, 0 `ack_lost_segment`; stream 3265 cũng 3 / 0 / 0. `files.log`: FUID `FcEd4y1UfNvlHok7h9` / `FvQfdj2TWQsMk212d4`, `seen_bytes=total_bytes=55808`, `missing_bytes=0`. SHA-256 giống nhau ⇒ cùng một file tải 2 lần | 171→251; 60845→60954 | 3; 3265 | `ip.addr == 147.32.84.165 && ip.addr == 60.190.223.75 && tcp.port == 2012` | EVD-045 | OBSERVED · Cao |
| 2 | **Tập endpoint để kiểm rule:** dùng cột `category` của `network_connections.csv` (C2 21 / Payload Delivery 6 / DNS 2 189 / Unknown 2 168) làm tập dương và âm theo nhóm. Mọi dòng có `category_basis` để biết vì sao được xếp nhóm | xem CSV | — | cột `wireshark_filter` | EVD-046 | OBSERVED (đếm) |
| 3 | **Nhịp DNS của `finalcortex.com` ≈ 10 phút là do TTL 600 s, không phải beacon.** 12/13 lần hỏi lại xảy ra sau khi TTL hết. Chu kỳ POST `gate.php` (≈ 120 s) mới là nhịp beacon | 1866, 4880, 7287 … 149123 | udp 1 | `dns.qry.name == "finalcortex.com" && dns.flags.response == 1` | EVD-043 | OBSERVED + INFERRED · Cao |
| 4 | **Hai tiêu chí riêng:** có DNS trước HTTP, answer trùng IP đích, không xét TTL: **14/16** (thiếu 2 IP literal). Thêm điều kiện DNS còn hạn TTL tại HTTP: **13/16** (loại thêm 60613, EVD-047). Không đặt tên "ngay trước" nếu chưa định nghĩa cửa sổ thời gian; đây là đối chiếu packet, không phải recall ground truth. Rule theo port bỏ sót HTTP trên 6667/88/2012 | 649, 4159, 60613 | 11, 206, 3253 | `http.request && ip.dst in {61.147.99.179, 94.63.149.152}` | EVD-047, EVD-010 | OBSERVED · Cao |
| 5 | **Kênh SOCKS5 65500 là luồng lớn nhất trong nhóm C2** (11.47 MB ra), nhưng không phải HTTP, nên rule T1071.001 không thấy. Detector cần đặc trưng payload `05 01 00` từ phía server | 3216 | 89 | `tcp.port == 65500 && tcp.payload[0:3] == 05:01:00` | EVD-044 | OBSERVED · Cao |

## 4. Ảnh Wireshark Thương phải chụp (W2)

**Cập nhật review 2026-12-05:** đã thêm [ảnh và bản chữ TShark EVD-041–047](../../../evidence/thuong/README.md), đã che dữ liệu và kiểm PCAP SHA-256/frame/stream. Mỗi EVD có link trực tiếp trong `packet_evidence.md`. Đây là bản trích TShark được render, **chưa phải ảnh GUI Wireshark**; danh sách dưới vẫn là kế hoạch chụp GUI, không phải file đã có.

**Cài đặt chung:**
- View → Time Display Format → **UTC Date and Time of Day** (Ctrl+Alt+7).
- Thêm cột `tcp.stream`, `dns.resp.ttl`.
- Decode As khi cần: TCP 6667 / 88 / 2012 → HTTP.
- **Không** dùng Export Objects.
- Che hex sau 4 ký tự, che email/credential.
- Lưu vào `evidence/thuong/`.

| File | Display filter | Frame chọn | Trường cần mở / cần thấy |
|---|---|---|---|
| `EVD-041_dns_nocomcom_ttl_syn.png` | `frame.number in {195, 213, 214, 689, 691, 692}` | 213 | Answers `nocomcom.com: type A … 195.88.191.59`, **Time to live: 600**; cột Time của 213 và 214 |
| `EVD-041_no_nomcom_string.png` | `frame contains "nomcom"` | — | thanh trạng thái `Displayed: 0` |
| `EVD-042_dns_nucleardiscover_ttl.png` | `dns.qry.name == "w.nucleardiscover.com" && dns.flags.response == 1` | 4116 | cột `dns.resp.ttl` 600/590/585/191, cột `dns.a` |
| `EVD-043_dns_finalcortex_requery.png` | `dns.qry.name == "finalcortex.com" && dns.flags.response == 1` | 1866 | 14 dòng response, cột TTL |
| `EVD-044_socks5_conversations_65500.png` | `ip.addr == 212.117.171.138 && tcp.port == 65500` | 2303 | Statistics → Conversations → TCP (Limit to display filter): 321 dòng, Bytes A→B/B→A, Duration |
| `EVD-044_socks5_connect_and_fail_reply.png` | `ip.addr == 212.117.171.138 && tcp.payload[0:3] == 05:01:00` | 3216 | Packet Bytes `05 01 00 03 0c 73 6d 74 70…`; một dòng bot → C2 `05 01 00 01` |
| `EVD-045_port2012_mz_contentlength.png` | `tcp.stream == 3 && http` (Decode As 2012 → HTTP) | 251 | `Content-Length: 55808`, `[Reassembled TCP length: 56093]`, File Data `4d 5a` |
| `EVD-045_port2012_tcp_analysis.png` | `tcp.stream == 3 && (tcp.analysis.retransmission \|\| tcp.analysis.lost_segment \|\| tcp.analysis.ack_lost_segment)` | — | 3 dòng retransmission, 0 lost |
| `EVD-046_endpoints_ipv4.png` | `ip.addr == 147.32.84.165` | — | Statistics → Endpoints → IPv4 (Limit to display filter), sắp theo Bytes |
| `EVD-047_ebatmoyhuy_no_requery.png` | `dns.qry.name == "ii.ebatmoyhuy.com" \|\| (ip.addr == 94.63.149.152 && tcp.flags.syn == 1 && tcp.flags.ack == 0)` | 60606 | 3 dòng DNS lúc 09:06:36Z, SYN 60606 lúc 10:09:54Z |

**Còn tồn từ tuần 1:** ảnh GUI của EVD-006 → EVD-025 (danh sách ở cuối `packet_evidence.md`). Không dùng bản trích EVD khác để thay ảnh các ID này.

## 5. Sai lệch trong file của thành viên khác (chủ file tự sửa)

| File | Dòng / mục | Hiện ghi | Đúng | Bằng chứng |
|---|---|---|---|---|
| `reports/week1/lam/ioc_report.csv` | IOC-009 → IOC-012 (dòng 10–13) | `nomcom.com` | `nocomcom.com` | EVD-041 |
| `reports/week1/lam/validation_report.md` | §"Giao việc cho Thương" (dòng 162) | `nomcom.com` | `nocomcom.com` | EVD-041 |
| `README.md` | dòng 42 | `scenario-05-virut/` | bộ scenario chính thức là **1 – 4 – 13**: S04 = Botnet-45 rbot-dos, S13 = Botnet-54 | `configs/scenarios.json`, `datasets/dataset_manifest.csv` |
| `reports/week1/lam/dataset_manifest.csv` | dòng 3 | `Scenario-05, Virut, CTU-Malware-Capture-Botnet-46` | không thuộc bộ 1 – 4 – 13; Botnet-44 là Scenario 3, cũng không dùng | như trên |
| `reports/week1/thi/behavior_evidence.md` | §2.4 | "Kiểm tra số lượng và thời lượng kết nối đến 212.117.171.138:65500" (đang mở) | đã trả lời ở §1 mục 1–3 | EVD-044 |

## 6. Việc chưa làm / giới hạn

- **Ảnh Wireshark GUI** (§4) chưa chụp; đã có bản trích TShark thật, có nhãn nguồn rõ ràng. Cần chụp GUI hoặc reviewer chấp nhận bản trích trước khi đóng mục review này.
- **Nội dung TLS** của các phiên proxy qua SOCKS5 không đọc được. Vai trò của chúng ở mức INFERRED.
- **NF-05** (kênh nhị phân 5296/9541/6251/5231) mới có 1 đặc trưng, nên vẫn để Unknown, chưa gọi C2.
- **S04/S13** (đã có output trên máy) thuộc PR tuần 3, nhánh `thuong/week3`.
