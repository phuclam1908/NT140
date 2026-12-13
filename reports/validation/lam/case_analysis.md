# False-positive / false-negative case analysis

Một case chỉ mang TP/FP/TN/FN khi có nguồn ground truth độc lập đúng đơn vị và liên kết trực tiếp. UNKNOWN và NOT_APPLICABLE không được biến thành ô confusion matrix.

## Các nhóm cần adjudication (số cặp event/rule, có thể chồng lấp)

| Nhóm candidate | Số dòng ledger |
|---|---:|
| /ajax.php: C2 chưa được xác nhận, missing UA khác blank UA | 50 |
| CB2 không có R2-v1 alert: candidate missed event, chưa là FN | 75 |
| Executable-like transfers: MIME/MZ không chứng minh maliciousness hoặc execution | 40 |
| Google/update candidates trên infected VM: chưa phải benign controls | 12 |
| down.360safe.com/inst.exe: cần review benign installer/signature | 2 |

## FP: 0 case trong ledger

Chưa có case được adjudicate ở lớp này; đây không phải bằng chứng tỉ lệ lỗi bằng 0.


## FN: 0 case trong ledger

Chưa có case được adjudicate ở lớp này; đây không phải bằng chứng tỉ lệ lỗi bằng 0.


## UNKNOWN: 426 case trong ledger

- `S01:T1071.001:baseline:development` / `S01:HTTP-L000001`: Non-alerted review candidate; absence of an alert is not TN/FN truth. Google/update context on an infected VM is not an independently confirmed benign control. Evidence `EVD-058`, ``; review `PENDING`.
- `S01:T1071.001:baseline:development` / `S01:HTTP-L000006`: Alert metadata and packet check do not independently establish the rule's malicious target. Evidence `EVD-008;EVD-055`, `request=541;response=559`; review `PENDING`.
- `S01:T1071.001:baseline:development` / `S01:HTTP-L000008`: Alert metadata and packet check do not independently establish the rule's malicious target. Evidence `EVD-008;EVD-055`, `request=625;response=630`; review `PENDING`.
- `S01:T1071.001:baseline:development` / `S01:HTTP-L000011`: Alert metadata and packet check do not independently establish the rule's malicious target. Evidence `EVD-008;EVD-055`, `request=758;response=772`; review `PENDING`.
- `S01:T1071.001:baseline:development` / `S01:HTTP-L000013`: Alert metadata and packet check do not independently establish the rule's malicious target. Evidence `EVD-008;EVD-055`, `request=857;response=862`; review `PENDING`.
- `S01:T1071.001:baseline:development` / `S01:HTTP-L000015`: Alert metadata and packet check do not independently establish the rule's malicious target. Evidence `EVD-008;EVD-055`, `request=914;response=917`; review `PENDING`.

Danh sách đầy đủ, gồm AJAX, CB2 không alert, MZ/installer và Google/update candidates: [adjudication_ledger.csv](adjudication_ledger.csv), [case_review.csv](case_review.csv). HTTP trong reverse tunnel, IRC, UDP và DNS ngoài phạm vi HTTP được nêu riêng trong [evaluation_protocol.md](evaluation_protocol.md); không tạo FN trên đơn vị không tương thích.
