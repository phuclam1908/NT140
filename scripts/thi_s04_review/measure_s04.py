"""Measure the captured S04 flood from TShark field exports and raw classic PCAP."""

import argparse
import csv
import hashlib
import json
import struct
from collections import Counter
from datetime import datetime, timezone
from decimal import Decimal
from pathlib import Path
from socket import inet_ntoa


SRC = bytes((147, 32, 84, 165))
DST = bytes((147, 32, 96, 69))
EXPECTED = "6cdc582e723ef70eff0717d890e3ff62d96e21418cf934b14ad0a9b182781ee8"


def utc(epoch):
    seconds, subsecond = str(epoch).split(".")
    return datetime.fromtimestamp(int(seconds), timezone.utc).isoformat()[:19] + "." + subsecond + "Z"


def udp_checksum_status(head, tail):
    udp_length, checksum = struct.unpack("!HH", head[4:8])
    if checksum == 0:
        return "udp_checksum_absent"
    pseudo_header = SRC + DST + b"\x00\x11" + struct.pack("!H", udp_length)
    checksum_input = pseudo_header + head + tail
    if len(checksum_input) % 2:
        checksum_input += b"\x00"
    total = sum(word[0] for word in struct.iter_unpack("!H", checksum_input))
    total = (total & 0xFFFF) + (total >> 16)
    total = (total & 0xFFFF) + (total >> 16)
    return "udp_checksum_valid" if total == 0xFFFF else "udp_checksum_mismatch"


def measure_pcap(path, max_gap=Decimal("1")):
    counts = Counter(udp_checksum_valid=0, udp_checksum_absent=0, udp_checksum_mismatch=0)
    completed = []
    heads = {}
    last_tails = {}
    with path.open("rb") as capture:
        assert capture.read(4) == bytes.fromhex("d4c3b2a1"), "Expected little-endian microsecond PCAP"
        assert struct.unpack("<HHIIII", capture.read(20))[-1] == 1, "Expected Ethernet"
        frame = 0
        while header := capture.read(16):
            seconds, micros, captured, original = struct.unpack("<IIII", header)
            data = capture.read(captured)
            frame += 1
            assert len(data) == captured
            if data[12:14] != b"\x08\x00" or len(data) < 34:
                continue
            ip = data[14:]
            pair = (ip[12:16], ip[16:20])
            if pair == (DST, SRC):
                counts[f"reverse_ipv4_protocol_{ip[9]}"] += 1
            if pair != (SRC, DST) or ip[9] != 17:
                continue
            counts["forward_ip_frames"] += 1
            assert captured == original
            length, ident, fragmentation = struct.unpack("!HHH", ip[2:8])
            offset = (fragmentation & 0x1FFF) * 8
            more = bool(fragmentation & 0x2000)
            payload = ip[(ip[0] & 15) * 4:length]
            epoch = Decimal(seconds) + Decimal(micros).scaleb(-6)
            head = heads.get(ident)
            if offset == 0 and more:
                if head and payload == head[0] and epoch - head[2] <= max_gap:
                    counts["identical_heads_before_completion"] += 1
                    continue
                if head:
                    counts["same_id_heads_replaced_before_completion"] += 1
                heads[ident] = (payload, frame, epoch)
            elif offset == 1480 and not more:
                if not head or epoch - head[2] > max_gap:
                    previous = last_tails.get(ident)
                    repeated = previous and payload == previous[0] and epoch - previous[1] <= max_gap
                    counts["identical_repeat_tails" if repeated else "unmatched_tails"] += 1
                    continue
                sport, dport, udp_length = struct.unpack("!HHH", head[0][:6])
                assert (sport, dport) == (1043, 161)
                assert len(head[0]) == offset
                if offset + len(payload) != udp_length:
                    counts["udp_length_mismatch"] += 1
                    continue
                status = udp_checksum_status(head[0], payload)
                counts[status] += 1
                if status == "udp_checksum_mismatch":
                    continue
                if status == "udp_checksum_valid":
                    completed.append((head[1], frame, epoch, udp_length, epoch - head[2]))
                last_tails[ident] = (payload, epoch)
                del heads[ident]
            else:
                raise ValueError(f"Unexpected fragment geometry in frame {frame}")
    counts["total_capture_frames"] = frame
    counts["pending_head_at_end"] = len(heads)
    reverse_udp_ipv4_frames = counts["reverse_ipv4_protocol_17"]
    # A reverse UDP IPv4 frame count of zero proves zero reverse UDP packets.
    # Any nonzero count requires reverse reassembly before computing a ratio.
    reverse_udp_packet_count = 0 if reverse_udp_ipv4_frames == 0 else None
    fragment_gaps = [row[4] for row in completed]
    duration = completed[-1][2] - completed[0][2]
    return (
        {
            "maximum_fragment_gap_seconds": str(max_gap),
            "frame_accounting": dict(counts),
            "strict_datagrams": len(completed),
            "strict_payload_bytes": sum(row[3] - 8 for row in completed),
            "maximum_validated_fragment_gap_seconds": str(max(fragment_gaps)),
            "validated_datagrams_with_gap_over_10ms": sum(gap > Decimal("0.010") for gap in fragment_gaps),
            "reverse_udp_ipv4_frames": reverse_udp_ipv4_frames,
            "reverse_udp_packet_count": reverse_udp_packet_count,
            "response_packet_ratio": 0.0 if reverse_udp_packet_count == 0 else None,
            "first": [*completed[0][:2], utc(completed[0][2])],
            "last": [*completed[-1][:2], utc(completed[-1][2])],
            "duration_seconds": str(duration),
            "rate_per_second": str(Decimal(len(completed)) / duration),
        },
        {row[1] for row in completed},
    )


def measure_tshark(path, strict_frames):
    with path.open(encoding="utf-8-sig", newline="") as source:
        frames = list(csv.DictReader(source, delimiter="\t"))
    stream = [row for row in frames if row["udp.stream"] == "8"]
    forward = (inet_ntoa(SRC), inet_ntoa(DST), "1043", "161")
    reverse = (inet_ntoa(DST), inet_ntoa(SRC), "161", "1043")
    datagrams = []
    reverse_udp_packet_count = 0
    for row in stream:
        endpoints = (row["ip.src"], row["ip.dst"], row["udp.srcport"], row["udp.dstport"])
        if endpoints == forward:
            datagrams.append(row)
        elif endpoints == reverse:
            reverse_udp_packet_count += 1
        else:
            raise ValueError("Unexpected directed tuple in UDP stream 8")
    lengths = Counter(int(row["udp.length"]) for row in datagrams)
    first, last = datagrams[0], datagrams[-1]
    duration = Decimal(last["frame.time_epoch"]) - Decimal(first["frame.time_epoch"])
    datagram_frames = {int(row["frame.number"]) for row in datagrams}
    observations = {row["frame.number"]: Decimal(row["frame.time_epoch"]) for row in frames}
    gaps = [
        observations[row["ip.reassembled_in"]] - Decimal(row["frame.time_epoch"])
        for row in frames if row["ip.reassembled_in"] in observations
    ]
    return {
        "selected_ip_frames": len(frames),
        "directions": dict(Counter(f'{row["ip.src"]} > {row["ip.dst"]} (IP {row["ip.proto"]})' for row in frames)),
        "reassembled_datagrams": len(datagrams),
        "reverse_udp_packet_count": reverse_udp_packet_count,
        "response_packet_ratio": reverse_udp_packet_count / len(datagrams),
        "udp_lengths": dict(sorted(lengths.items())),
        "udp_payload_bytes": sum((length - 8) * count for length, count in lengths.items()),
        "payload_lower_bound_bytes": (min(lengths) - 8) * len(datagrams),
        "first_datagram_utc": utc(first["frame.time_epoch"]),
        "last_datagram_utc": utc(last["frame.time_epoch"]),
        "last_ip_fragment": [int(frames[-1]["frame.number"]), utc(frames[-1]["frame.time_epoch"])],
        "duration_seconds": str(duration),
        "rate_per_second": str(len(datagrams) / duration),
        "fragment_counts_by_reassembled_datagram": dict(Counter(row["ip.fragment.count"] for row in datagrams)),
        "reassembly_reference_gaps_over_one_second": sum(abs(gap) > 1 for gap in gaps),
        "maximum_positive_reassembly_reference_gap_seconds": str(max(gaps)),
        "strict_only": len(strict_frames - datagram_frames),
        "tshark_only": len(datagram_frames - strict_frames),
        "tshark_only_examples": sorted(datagram_frames - strict_frames)[:12],
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("pcap", type=Path)
    parser.add_argument("tshark_tsv", type=Path)
    args = parser.parse_args()
    with args.pcap.open("rb") as capture:
        sha256 = hashlib.file_digest(capture, "sha256").hexdigest()
    if sha256 != EXPECTED:
        raise SystemExit(f"S04 PCAP SHA-256 mismatch: {sha256}")
    raw, strict_frames = measure_pcap(args.pcap)
    sensitivity = [measure_pcap(args.pcap, Decimal(gap))[0] for gap in ("0.010", "0.100", "30")]
    print(json.dumps({"pcap_sha256": sha256, "raw_python": raw,
                      "raw_python_sensitivity": sensitivity,
                      "tshark": measure_tshark(args.tshark_tsv, strict_frames)}, indent=2))


if __name__ == "__main__":
    main()
