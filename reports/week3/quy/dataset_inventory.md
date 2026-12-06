# Kiểm kê đầu vào Week 3

Phạm vi do `configs/scenarios.json` và `datasets/dataset_manifest.csv` xác định. Ba capture là PCAP công bố của interface máy ảo nhiễm, không phải PCAP tổng của router trường. README đi kèm capture và IP metadata xác định máy nhiễm `147.32.84.165` cho cả ba. S03/S05 không thuộc đợt chạy.

| Scenario | Capture / file | SHA-256 xác minh tại máy | Khung thời gian UTC từ capinfos | Packets |
|---|---|---|---|---:|
| S01 | Botnet-42 · `botnet-capture-20110810-neris.pcap` | `b89cd5931f62d87ceff266568c97c6e36e56dd0330813cacadbc14a6c5576a36` | 2011-08-10 09:01:40.475792 → 13:49:29.289628 | 323.154 |
| S04 | Botnet-45 · `botnet-capture-20110815-rbot-dos.pcap` | `6cdc582e723ef70eff0717d890e3ff62d96e21418cf934b14ad0a9b182781ee8` | 2011-08-15 10:13:59.936948 → 11:20:10.945482 | 256.712 |
| S13 | Botnet-54 · `botnet-capture-20110815-fast-flux-2.pcap` | `b04dfbdcb5735e64f64ea28ba801912c55395efca1c69ab0ac5c2672ebfd372a` | 2011-08-15 15:17:05.350965 → 2011-08-16 07:35:10.798352 | 440.625 |

S01 đã có trong workspace. S04/S13 tải từ chỉ mục MCFP và lưu trong `data/raw/<slug>/pcap/` sau khi đối chiếu với SHA-256 đã khóa. Các tệp PCAP đều bị Git ignore. [MCFP Botnet-42](https://mcfp.felk.cvut.cz/publicDatasets/CTU-Malware-Capture-Botnet-42/) · [MCFP Botnet-45](https://mcfp.felk.cvut.cz/publicDatasets/CTU-Malware-Capture-Botnet-45/) · [MCFP Botnet-54](https://mcfp.felk.cvut.cz/publicDatasets/CTU-Malware-Capture-Botnet-54/)

S13 giữ slug `scenario-13-virut`. README gốc trong repo ghi `Probable Name: ?`, còn trang MCFP cập nhật gọi Virut là tên *probable*. Family attribution giữ ở mức **chưa xác nhận**. Không suy luận fast-flux từ tên PCAP hoặc quy kết family từ hạ tầng trùng S01. [README gốc](../../../datasets/scenario-13-virut/pcap/README) · [MCFP Botnet-54](https://mcfp.felk.cvut.cz/publicDatasets/CTU-Malware-Capture-Botnet-54/)

| Scenario | Zeek conn / HTTP / DNS / files / IRC | Provenance |
|---|---|---|
| S01 | 31.735 / 1.377 / 59.413 / 1.104 / không có log | Zeek JSON-lines lưu từ Week 1. Báo cáo gốc ghi Zeek 9.0.1. Giữ nguyên để bảo toàn UID của MZ ledger. Các log khác gồm SMTP, SSL, SIP, NTLM, SMB, SNMP, PE, x509, weird và packet_filter. |
| S04 | 191 / không tạo log / 297 / không có log / 12 | Zeek 9.0.1 offline. TShark 4.6.4 có 0 frame `http.request`, Zeek không có service HTTP, và Thương đã kiểm tra ứng dụng theo payload. Các log khác gồm NTLM, SMB, SNMP, weird và packet_filter. |
| S13 | 88.048 / 2.587 / 15.447 / 2.365 / không có log | Zeek 9.0.1 offline. Có 2.586 HTTP origin từ IP đã chọn. Có SMTP, SSL, NTP, NTLM, SMB, SNMP, PE, x509, weird và packet_filter. |

Zeek dùng image ID `sha256:524cb0ce29f26a6a954fb9c357a8f92b95812476d8240f0ece26617ace249dd0`, input mount read-only, Docker không mạng. Trình phân tích nhận Zeek JSON-lines, không nhận trực tiếp Zeek TSV. TShark/capinfos 4.6.4, Python 3.14.4, matplotlib 3.11.2, pandas 3.1.0, NumPy 2.5.4. Dấu vết từng file log và thông số rule nằm trong `generated/verified/<version>/run_manifest.json`.

S01 dùng `capture20110810.binetflow` có SHA-256 `be09f7f6a06beef0134152dc88bff85f0027db4affe07b3fbe956bbb49be5430`. Đây là nguồn labeled flows của capture tổng, với khác biệt phạm vi quan sát. S04 có nhãn flow được liệt kê tại CTU nhưng cohort HTTP rỗng. Ledger MZ của Quý có hai hàng dành cho đúng bản trích S01. S13 không có ledger MZ theo UID của lần trích này, còn bằng chứng packet của Thương nằm trong catalog riêng.

S13 có nguồn Argus capture20110815-3.binetflow (262.668.288 bytes) của capture tổng. Lượt kiểm tra HTTP Range của nguồn CTU nhận 631.924 trong 1.048.576 bytes sau 35 s rồi timeout. Probe trên prefix 3.645.419 bytes đã cắt ở dòng hoàn chỉnh tìm được 0 row có directed 5-tuple phù hợp, trong cả giả thuyết UTC và Europe/Prague. Prefix không đủ để chọn timezone hoặc đo association coverage. File tải dở để ngoài input tree. [Chỉ mục Argus Botnet-54](https://mcfp.felk.cvut.cz/publicDatasets/CTU-Malware-Capture-Botnet-54/detailed-bidirectional-flow-labels/) · Probe cục bộ `generated/s13_partial_argus_timezone_probe.json`
