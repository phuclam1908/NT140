# Reviewer checklist · Lumma hold-out

## Thi xác nhận trước khi mở PR

- [ ] Xác nhận PR chỉ công bố kết quả replay và draft review. Giữ ground truth chưa ký và metric N/A.
- [ ] Kiểm tra staged file list. Dùng bản mô tả PR và bản tóm tắt audit làm nội dung public. Kiểm quyền phân phối mọi artefact bổ sung. Giữ packet tables, logs, payload, packet index, sink/source associations chi tiết và bộ PCAP trong kênh review nội bộ.
- [ ] Xác nhận tám T1571 là target-negative theo allowlist đang khóa. Giữ benign control và negative-universe certification riêng.
- [ ] Xác nhận hai favicon T1105 sử dụng body, Referer, framing và completeness của chính transaction. Giữ C2 của chúng UNKNOWN trên cả hai profile.
- [ ] Xác nhận hai chuỗi GET/POST là fingerprinting đã quan sát. Giữ liên hệ C2 ở mức giả thuyết cấp ca.
- [ ] Xác nhận giới hạn pre-registration, ba source record chưa có exact frame match, capture ngắn, TLS/QUIC, quyền truy cập log lịch sử trong PR.
- [ ] Kiểm checksum cuối và yêu cầu Lâm hoặc reviewer độc lập chọn phạm vi chứng nhận. Reviewer phải khác rule author.

## Reviewer độc lập khi adjudicate

- [ ] Kiểm dataset SHA-256, cohort, event ID lịch sử, lock ID, đúng unit và direct association.
- [ ] Dùng nguồn truth riêng với hash/record, rationale, reviewer và UTC. Giữ UNKNOWN khi chứng cứ chưa đủ.
- [ ] Chứng nhận population theo schema của evaluator và xác nhận từng universe riêng. Công bố metric khi mẫu số, điều kiện completeness và loại control đều hợp lệ.
