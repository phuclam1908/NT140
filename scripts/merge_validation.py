#!/usr/bin/env python3
"""Gộp kết quả validate_alerts.py của nhiều scenario thành 1 file ở thư mục cha.

    python scripts/merge_validation.py analysis/network-forensics/detector_validation S01 S13

Đọc <dir>/<SID>/alert_packet_validation.csv và detector_fn_candidates.csv, ghi <dir>/<tên file> (UTF-8, LF,
không BOM). Các file con đã có cột `scenario`, nên gộp chỉ là nối dòng theo thứ tự scenario truyền vào.
"""
import csv
import os
import sys

FILES = ("alert_packet_validation.csv", "detector_fn_candidates.csv")


def main(argv):
    try:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    except (AttributeError, ValueError):
        pass
    if len(argv) < 3:
        sys.exit(__doc__)
    base, sids = argv[1], argv[2:]
    for name in FILES:
        header, rows = None, []
        for sid in sids:
            with open(os.path.join(base, sid, name), encoding="utf-8", newline="") as f:
                r = csv.DictReader(f)
                if header and r.fieldnames != header:
                    sys.exit(f"Header khác nhau giữa các scenario trong {name}")
                header = r.fieldnames
                rows.extend(r)
        with open(os.path.join(base, name), "w", encoding="utf-8", newline="") as f:
            w = csv.DictWriter(f, header, lineterminator="\n")
            w.writeheader()
            w.writerows(rows)
        print(f"{name}: {len(rows)} dòng từ {', '.join(sids)}")


if __name__ == "__main__":
    main(sys.argv)
