"""Connection-start periodicity for a directed endpoint over one UTC window."""
from collections import Counter

from src.analysis.week3_traffic import STAT_NAMES, stats
from src.detection.behavioral.common import Decision, MICROS, count, measure, proportion, validate_parameters

NAME = "beaconing"
LOG = "conn"
RULES = {"RULE-004": "Periodic connection-start review candidate"}
REQUIRED_FEATURES = {"connection_count": "integer", "timing_observation": "string"}


def validate(params):
    validate_parameters(params, integers=("window_seconds", "min_connections", "min_positive_intervals"),
                        numbers=("min_observation_seconds", "min_median_iat_seconds",
                                 "max_median_iat_seconds", "burst_gap_seconds"),
                        fractions=("max_iat_cv", "max_duplicate_timestamp_fraction", "min_burst_gap_fraction",
                                   "min_known_response_fraction", "min_response_fraction"))
    if params["min_median_iat_seconds"] > params["max_median_iat_seconds"]:
        raise ValueError("Inverted median IAT bounds")


def analyze(group, params):
    stamps = sorted(row.ts for row in group.records)
    intervals = [b - a for a, b in zip(stamps, stamps[1:])]
    positive = [gap / MICROS for gap in intervals if gap]
    duplicate_count = len(intervals) - len(positive)
    duplicates = duplicate_count / len(stamps)
    duration = (stamps[-1] - stamps[0]) / MICROS
    iat = stats(positive, "iat")
    burst_fraction = proportion(sum(gap <= params["burst_gap_seconds"] for gap in positive), len(positive))
    replies, missing, invalid = measure(group.records, "resp_pkts", count)
    response_fraction = proportion(sum(n > 0 for n in replies), len(replies))
    states = Counter(row.data.get("conn_state") for row in group.records
                     if isinstance(row.data.get("conn_state"), str) and row.data["conn_state"])
    uids = Counter(row.data["uid"] for row in group.records
                   if isinstance(row.data.get("uid"), str) and row.data["uid"])

    if len(stamps) < params["min_connections"]:
        status, reason = "INSUFFICIENT_OBSERVATIONS", "Too few connection starts"
    elif duplicates > params["max_duplicate_timestamp_fraction"] or any(n > 1 for n in uids.values()):
        status, reason = "UNCERTAIN_RETRANSMISSION", "Coincident starts or reused UIDs need packet or extraction review"
    elif burst_fraction is not None and burst_fraction >= params["min_burst_gap_fraction"]:
        status, reason = "BURST", "Short positive gaps dominate the observed timing"
    elif len(positive) < params["min_positive_intervals"] or duration < params["min_observation_seconds"]:
        status, reason = "INSUFFICIENT_OBSERVATIONS", "Too few positive gaps or observation span too short"
    elif iat["iat_cv"] > params["max_iat_cv"]:
        status, reason = "IRREGULAR", "IAT dispersion exceeds the periodicity threshold"
    else:
        status, reason = "PERIODIC", "Stable cadence observed outside the review interval bounds"

    decision = "NO_ALERT"
    if status == "UNCERTAIN_RETRANSMISSION":
        decision = "UNKNOWN"
    elif status == "PERIODIC" and params["min_median_iat_seconds"] <= iat["iat_median"] <= params["max_median_iat_seconds"]:
        if not replies or len(replies) / len(stamps) < params["min_known_response_fraction"]:
            decision, reason = "UNKNOWN", "Stable cadence observed with insufficient packet response coverage"
        elif response_fraction >= params["min_response_fraction"]:
            decision, reason = "ALERT", "Stable cadence and response coverage meet the timing review thresholds"
        else:
            reason = "Stable cadence observed with too few responding connections"

    features = {
        "connection_count": len(stamps),
        "observation_seconds": duration,
        "positive_intervals": len(positive),
        "min_positive_iat_seconds": min(positive, default=None),
        "max_positive_iat_seconds": max(positive, default=None),
        "duplicate_timestamps": duplicate_count,
        "duplicate_timestamp_fraction": duplicates,
        "short_gap_fraction": burst_fraction,
        "known_response_rows": len(replies),
        "missing_response_packet_rows": missing,
        "invalid_response_packet_rows": invalid,
        "response_fraction": response_fraction,
        "connection_states": dict(states),
        "missing_uid_rows": len(stamps) - sum(uids.values()),
        "reused_uid_count": sum(n > 1 for n in uids.values()),
        "timing_observation": status,
        **{f"iat_{name}": iat.get(f"iat_{name}") for name in STAT_NAMES},
    }
    return features, {"RULE-004": Decision(decision, reason)}
