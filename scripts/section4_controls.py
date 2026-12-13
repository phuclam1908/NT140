"""Write deterministic synthetic Zeek-style metadata controls for Section 4."""
import argparse
from hashlib import sha256
import json
from pathlib import Path

START = 1_700_002_800  # UTC hour aligned.
ORIGIN = "192.0.2.10"
PERIODIC = "198.51.100.10"
FAST_HTTP = "198.51.100.11"
FAST_DNS = "192.0.2.53"
FLOOD = "198.51.100.12"
UPLOAD = "198.51.100.13"
DOWNLOAD = "198.51.100.14"
UPDATE = "198.51.100.15"
DNS_SIGNAL = "192.0.2.54"
CDN = "192.0.2.55"


def connection(uid, offset, destination=PERIODIC, port=80, proto="tcp", **fields):
    return {
        "ts": START + offset, "uid": uid,
        "id.orig_h": ORIGIN, "id.orig_p": 50000,
        "id.resp_h": destination, "id.resp_p": port, "proto": proto,
        "duration": 0.5, "orig_bytes": 128, "resp_bytes": 512,
        "orig_ip_bytes": 248, "resp_ip_bytes": 632,
        "orig_pkts": 3, "resp_pkts": 3, **fields,
    }


def transaction(uid, offset, destination, query, **fields):
    row = connection(uid, offset, destination, 53, "udp")
    return {key: value for key, value in row.items() if key in {"ts", "uid", "proto"} or key.startswith("id.")} | {
        "trans_id": offset % 65536, "query": query, "qtype_name": "A", **fields,
    }


def controls():
    conn = [connection(f"periodic-{i}", i * 30) for i in range(12)]
    for i in range(66):
        conn.extend((connection(f"http-{i}", i * 2, FAST_HTTP, 443),
                     connection(f"dns-{i}", i * 2, FAST_DNS, 53, "udp")))
    conn.append(connection("flood-review", 3, FLOOD, 123, "udp", duration=20, orig_pkts=4000,
                           resp_pkts=0, orig_bytes=160_000, orig_ip_bytes=272_000,
                           resp_bytes=0, resp_ip_bytes=0))
    conn.extend(connection(f"upload-{i}", 5 + i, UPLOAD, 443, orig_bytes=400_000, resp_bytes=4096,
                           orig_ip_bytes=414_000, resp_ip_bytes=8200, orig_pkts=300, resp_pkts=100)
                for i in range(3))
    conn.append(connection("download", 8, DOWNLOAD, 443, duration=40, orig_bytes=1800,
                           orig_pkts=1500, resp_bytes=50 * 2**20, resp_pkts=36_000,
                           orig_ip_bytes=62_000, resp_ip_bytes=54_000_000))
    conn.extend(connection(f"update-{i}", 10 + i, UPDATE, 443, duration=10, orig_bytes=1200,
                           orig_pkts=800, resp_bytes=8 * 2**20, resp_pkts=5800,
                           orig_ip_bytes=34_000, resp_ip_bytes=8_650_000)
                for i in range(3))
    dns = []
    for i in range(24):
        label = sha256(str(i).encode()).hexdigest()[:32]
        dns.extend((transaction(f"lexical-{i}", i, DNS_SIGNAL, f"{label}.test", rcode=3),
                    transaction(f"cdn-{i}", i, CDN, f"{label}.cdn.test", rcode=0,
                                answers=[f"203.0.113.{i + 1}", "2001:db8::10"], TTLs=[60, 60]),
                    transaction(f"resolver-{i}", i * 2, FAST_DNS, "status.internal.test", rcode=0,
                                answers=["192.0.2.80"], TTLs=[300])))
    return conn, dns


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    args.out.mkdir(parents=True)
    for filename, rows in zip(("conn.log", "dns.log"), controls()):
        with (args.out / filename).open("w", encoding="utf-8") as stream:
            for row in rows:
                stream.write(json.dumps(row, sort_keys=True, allow_nan=False) + "\n")


if __name__ == "__main__":
    main()
