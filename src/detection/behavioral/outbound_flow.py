"""Directional volume and packet-count review over connection-start windows."""
from math import isfinite
from statistics import median

from src.detection.behavioral.common import Decision, count, evaluate, measure, number, proportion, validate_parameters

NAME = "outbound_flow"
LOG = "conn"
RULES = {
    "RULE-006": "High originator payload volume",
    "RULE-007": "Sustained high originator packet count with few responder packets",
    "RULE-008": "Repeated asymmetric originator payload transfer",
}
REQUIRED_FEATURES = {"connection_count": "integer", "threshold_transfer_count": "integer"}
VOLUME_FIELDS = ("orig_bytes", "resp_bytes", "orig_ip_bytes", "resp_ip_bytes", "orig_pkts", "resp_pkts")


def validate(params):
    validate_parameters(params, integers=("window_seconds", "min_high_volume_payload_bytes",
                                          "min_flood_originator_packets", "min_exfil_payload_bytes",
                                          "min_exfil_transfer_payload_bytes", "min_exfil_transfers"),
                        numbers=("min_flood_duration_seconds", "min_flood_packets_per_second"),
                        fractions=("max_flood_response_packet_ratio", "min_exfil_outbound_fraction"))


def analyze(group, params):
    records = group.records
    features = {"connection_count": len(records)}
    for field in VOLUME_FIELDS:
        values, missing, invalid = measure(records, field, count)
        features[f"{field}_sum"] = sum(values) if values else None
        features[f"{field}_missing_rows"] = missing
        features[f"{field}_invalid_rows"] = invalid
    durations, missing, invalid = measure(records, "duration", number)
    orig = features["orig_bytes_sum"]
    resp = features["resp_bytes_sum"]
    complete_out = features["orig_bytes_missing_rows"] + features["orig_bytes_invalid_rows"] == 0
    complete_in = features["resp_bytes_missing_rows"] + features["resp_bytes_invalid_rows"] == 0
    outbound_fraction = proportion(orig, orig + resp) if complete_out and complete_in else None
    transfer_count = sum((value := count(row.data.get("orig_bytes"))) is not None
                         and value >= params["min_exfil_transfer_payload_bytes"] for row in records)

    flood_lines = []
    rates = []
    unknown_flood = 0
    for row in records:
        packets = count(row.data.get("orig_pkts"))
        replies = count(row.data.get("resp_pkts"))
        duration = number(row.data.get("duration"))
        if packets is not None and duration:
            rate = packets / duration
            if isfinite(rate):
                rates.append(rate)
        if ((packets is not None and packets < params["min_flood_originator_packets"])
                or (duration is not None and duration < params["min_flood_duration_seconds"])):
            continue
        if packets is None or duration is None or replies is None:
            unknown_flood += 1
        elif (packets / duration >= params["min_flood_packets_per_second"]
              and replies / packets <= params["max_flood_response_packet_ratio"]):
            flood_lines.append(row.line)

    features.update(
        duration_missing_rows=missing, duration_invalid_rows=invalid,
        duration_sum_seconds=sum(durations) if durations else None,
        median_duration_seconds=median(durations) if durations else None,
        max_duration_seconds=max(durations, default=None),
        outbound_payload_fraction=outbound_fraction, threshold_transfer_count=transfer_count,
        max_connection_mean_orig_packets_per_second=max(rates, default=None),
        flood_qualification_unknown_rows=unknown_flood, flood_review_lines=sorted(flood_lines),
    )
    if orig is not None and orig >= params["min_high_volume_payload_bytes"]:
        volume = Decision("ALERT", "Originator payload total meets the high-volume threshold")
    elif complete_out:
        volume = Decision("NO_ALERT", "Originator payload total below the high-volume threshold")
    else:
        volume = Decision("UNKNOWN", "Incomplete originator payload counts")

    if flood_lines:
        flood = Decision("ALERT", "Connection-level mean packet rate, packet count and low reply ratio warrant flood review")
    elif unknown_flood:
        flood = Decision("UNKNOWN", "Packet or duration fields unavailable for potentially qualifying connections")
    else:
        flood = Decision("NO_ALERT", "No connection meets the sustained packet and response criteria")

    if complete_out and (orig < params["min_exfil_payload_bytes"] or transfer_count < params["min_exfil_transfers"]):
        exfil = Decision("NO_ALERT", "Originator volume or repeated transfer count below minimum")
    elif not (complete_out and complete_in):
        exfil = Decision("UNKNOWN", "Paired directional payload coverage unavailable")
    else:
        exfil = evaluate(outbound_fraction is not None and outbound_fraction >= params["min_exfil_outbound_fraction"],
                         "Repeated outbound-heavy payload transfers warrant possible exfiltration review",
                         "Outbound payload fraction below threshold")
    return features, {"RULE-006": volume, "RULE-007": flood, "RULE-008": exfil}
