#!/usr/bin/env bash
# Offline extraction into a fresh directory. No file extraction policy is loaded.
set -euo pipefail
pcap=$(realpath "$1")
out=$(realpath -m "$2")
image=zeek/zeek@sha256:524cb0ce29f26a6a954fb9c357a8f92b95812476d8240f0ece26617ace249dd0
mkdir -p "$(dirname "$out")"
mkdir "$out"
sha256sum "$pcap" > "$out/pcap.sha256"
TZ=UTC capinfos -M "$pcap" > "$out/capture_info.txt"
docker run --pull=never --rm --network none "$image" zeek --version > "$out/zeek_version.txt"
docker run --pull=never --rm --network none --user "$(id -u):$(id -g)" \
    -v "$pcap:/input.pcap:ro" -v "$out:/logs" -w /logs "$image" \
    zeek -C -r /input.pcap 'LogAscii::use_json=T' > "$out/zeek_stdout.txt" 2> "$out/zeek_stderr.txt"
# Some host Wireshark installations restrict opening files under the repository.
tshark_pcap=$(mktemp /tmp/nt140-tshark.XXXXXX.pcap)
trap 'rm -f -- "$tshark_pcap"' EXIT
cp "$pcap" "$tshark_pcap"
tshark --version | sed -n '1p' > "$out/tshark_version.txt"
# Native HTTP dissection. See the scenario payload audit for non-standard ports.
tshark -n -r "$tshark_pcap" -Y http.request -T fields -e frame.number > "$out/tshark_http_frames.txt"
printf '%s\n' "$image" > "$out/extraction_complete.txt"
