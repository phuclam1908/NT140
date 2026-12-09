"""DNS transaction features and a multi-signal lexical/failure review rule."""
from collections import defaultdict
from ipaddress import ip_address
from statistics import mean, median

from scripts.forensics_extract import entropy
from src.detection.behavioral.common import Decision, count, evaluate, number, proportion, validate_parameters

NAME = "dns_anomaly"
LOG = "dns"
RULES = {"RULE-005": "Diverse long/high-entropy DNS labels with frequent NXDOMAIN"}
REQUIRED_FEATURES = {"query_count": "integer", "distinct_query_names": "integer"}
FEATURE_VERSION = "section4-dns-v1.1"
PAIR_GAP = "duplicate_pair_max_gap_microseconds"
REPLY_VALUES = {"rcode", "rcode_name", "rtt", "answers", "TTLs"}
REPLY_FLAGS = {"AA", "TC", "RA", "rejected"}
RCODES = {"NOERROR": 0, "FORMERR": 1, "SERVFAIL": 2, "NXDOMAIN": 3, "NOTIMP": 4,
          "REFUSED": 5, "YXDOMAIN": 6, "YXRRSET": 7, "NXRRSET": 8, "NOTAUTH": 9, "NOTZONE": 10,
          "BADVERS": 16}


def validate(params):
    integers = ("window_seconds", "min_queries", "min_distinct_names", "min_label_length")
    if isinstance(params, dict) and PAIR_GAP in params:
        integers += (PAIR_GAP,)
    validate_parameters(params, integers=integers,
                        numbers=("min_label_entropy_bits",),
                        fractions=("min_rcode_coverage", "min_nxdomain_rate", "min_suspicious_label_fraction"),
                        ports="resolver_ports")
    if params.get(PAIR_GAP, 0) > 20:
        raise ValueError(f"{PAIR_GAP} must be at most 20 for log-only duplicate association")


def query_name(record):
    value = record.get("query")
    if isinstance(value, str) and value.strip():
        return value.strip().removesuffix(".").lower() or "."
    return None


def response_code(record, *, strict=False):
    code = count(record.get("rcode"))
    name = record.get("rcode_name")
    named_nx = name.upper() == "NXDOMAIN" if isinstance(name, str) and name.strip() else None
    if code is not None and code <= 4095:
        if strict and isinstance(name, str) and name.upper() in RCODES and RCODES[name.upper()] != code:
            return None
        # Conflicting fields are unclassified. Numeric codes can be unknown by name.
        return code == 3 if named_nx is None or named_nx == (code == 3) else None
    if record.get("rcode") is not None:
        return None
    if isinstance(name, str) and name.upper() in {"NOERROR", "FORMERR", "SERVFAIL", "NXDOMAIN",
                                                  "NOTIMP", "REFUSED", "NOTAUTH", "NOTZONE", "BADVERS"}:
        return named_nx
    return None


def array(record, key):
    value = record.get(key)
    return value if isinstance(value, list) else []


def pair_identity(row):
    """The window already binds both IPs, responder port and transport."""
    uid, txid = row.get("uid"), count(row.get("trans_id"))
    if isinstance(uid, str) and uid.strip() and txid is not None and txid <= 65535:
        return uid, txid, row["query"]
    return None


def complete_request(row):
    values = [count(row.get(field)) for field in ("id.orig_p", "qtype", "qclass")]
    return all(value is not None and 0 < value <= 65535 for value in values)


def close_clusters(observations, max_gap):
    cluster = []
    for observation in sorted(observations, key=lambda item: (item.ts, item.line)):
        if cluster and observation.ts - cluster[-1].ts > max_gap:
            yield cluster
            cluster = []
        cluster.append(observation)
    if cluster:
        yield cluster


def pair_ambiguity(cluster):
    if len(cluster) != 2:
        return "MULTIPLE_NEARBY_RECORDS"
    first, second = cluster
    if first.ts == second.ts:
        return "EQUAL_TIMESTAMPS"
    if not all(complete_request(item.data) for item in cluster):
        return "INCOMPLETE_REQUEST_IDENTITY"
    # The log lacks DNS packet fingerprints. Require identical request fields,
    # including the original query spelling, and an isolated rich-first pair.
    excluded = REPLY_VALUES | REPLY_FLAGS | {"ts"}
    if ({k: v for k, v in first.data.items() if k not in excluded}
            != {k: v for k, v in second.data.items() if k not in excluded}):
        return "REQUEST_FIELDS_DIFFER"
    if (response_code(first.data, strict=True) is None
            or any(second.data.get(key) is not None for key in REPLY_VALUES)
            or any(second.data.get(key) is not None and second.data[key] is not False for key in REPLY_FLAGS)):
        return "RESPONSE_PATTERN_UNCERTAIN"
    return None


def normalize_queries(observations, max_gap, evidence):
    by_identity = defaultdict(list)
    incomplete = []
    for item in observations:
        if item.data["proto"] != "udp":
            continue
        key = pair_identity(item.data)
        if key is None or not complete_request(item.data):
            incomplete.append(item.line)
        if key is not None:
            by_identity[key].append(item)
    pairs, ambiguous = [], []
    dropped = set()
    for members in by_identity.values():
        for cluster in close_clusters(members, max_gap):
            if len(cluster) == 1:
                continue
            if reason := pair_ambiguity(cluster):
                ambiguous.append({"record_lines": [item.line for item in cluster], "reason": reason})
            else:
                primary, shadow = cluster
                dropped.add(shadow.line)
                pairs.append([primary.line, shadow.line])
    evidence.update(
        duplicate_like_pairs=sorted(pairs),
        ambiguous_duplicate_like_clusters=sorted(ambiguous, key=lambda item: min(item["record_lines"])),
        incomplete_duplicate_identity_lines=sorted(incomplete),
    )
    return [item for item in observations if item.line not in dropped], {
        "query_source_records": len(observations),
        "duplicate_like_pairs_collapsed": len(pairs),
        "ambiguous_duplicate_like_clusters": len(ambiguous),
        "ambiguous_duplicate_like_query_rows": sum(len(item["record_lines"]) for item in ambiguous),
        "incomplete_duplicate_identity_query_rows": len(incomplete),
    }


def analyze(group, params, *, evidence=None):
    standard = [item for item in group.records if item.data.get("opcode") in (None, 0)
                and item.data.get("opcode_name") in (None, "query")]
    source_queries = [item for item in standard if query_name(item.data) is not None]
    normalization = PAIR_GAP in params
    quality = {}
    observations = source_queries
    if normalization:
        observations, quality = normalize_queries(source_queries, params[PAIR_GAP],
                                                  evidence if evidence is not None else {})
    queries = [(item.data, query_name(item.data)) for item in observations]
    names = [name for _, name in queries]
    distinct = sorted(set(names))
    codes = [response_code(row, strict=normalization) for row, _ in queries]
    known_rcodes = sum(code is not None for code in codes)
    nxdomain = codes.count(True)
    known_replies = sum(code is not None or number(row.get("rtt")) is not None or bool(array(row, "answers"))
                        for (row, _), code in zip(queries, codes))
    # Transaction IDs are scoped to a Zeek UID. Reoccurrence can also be ID reuse.
    tokens = [(row["uid"], row["trans_id"], row.get("qtype_name") or str(row.get("qtype")), name)
              for row, name in queries if isinstance(row.get("uid"), str) and row["uid"]
              and count(row.get("trans_id")) is not None
              and not isinstance(row.get("qtype_name"), (list, dict))]
    lengths = [len(name) for name in names]
    entropies = [entropy(name) for name in names]
    distinctive = sum(any(len(label) >= params["min_label_length"]
                          and entropy(label) >= params["min_label_entropy_bits"]
                          for label in name.split(".")) for name in distinct)
    answers = [answer for row, _ in queries for answer in array(row, "answers")]
    ips = set()
    for answer in answers:
        if isinstance(answer, str):
            try:
                ips.add(ip_address(answer))
            except ValueError:
                pass
    ttls = [ttl for row, _ in queries for ttl in array(row, "TTLs") if number(ttl) is not None]
    features = {
        **quality,
        "dns_log_records": len(group.records),
        "nonstandard_opcode_records": len(group.records) - len(standard),
        "query_count": len(queries),
        "queryless_records": len(standard) - len(source_queries),
        "missing_query_field_records": sum(item.data.get("query") is None for item in standard),
        "queryless_with_rcode": sum(query_name(item.data) is None
                                    and response_code(item.data, strict=normalization) is not None for item in standard),
        "queries_per_minute": len(queries) * 60 / params["window_seconds"],
        "known_rcode_queries": known_rcodes,
        "unknown_rcode_queries": len(queries) - known_rcodes,
        "queries_with_reply_metadata": known_replies,
        "queries_without_reply_metadata": len(queries) - known_replies,
        "rcode_coverage": proportion(known_rcodes, len(queries)),
        "nxdomain_count": nxdomain,
        "nxdomain_rate": proportion(nxdomain, known_rcodes),
        "distinct_query_names": len(distinct),
        "distinct_name_fraction": proportion(len(distinct), len(queries)),
        "mean_name_length_chars": mean(lengths) if lengths else None,
        "max_name_length_chars": max(lengths, default=None),
        "mean_name_entropy_bits": mean(entropies) if entropies else None,
        "max_name_entropy_bits": max(entropies, default=None),
        "distinct_names_with_long_high_entropy_label": distinctive,
        "long_high_entropy_name_fraction": proportion(distinctive, len(distinct)),
        "answer_values": len(answers),
        "distinct_answer_ips": len(ips),
        "missing_answers_field_queries": sum(row.get("answers") is None for row, _ in queries),
        "invalid_answers_field_queries": sum(row.get("answers") is not None and not isinstance(row["answers"], list)
                                             for row, _ in queries),
        "ttl_values": len(ttls),
        "median_ttl_seconds": median(ttls) if ttls else None,
        "missing_ttls_field_queries": sum(row.get("TTLs") is None for row, _ in queries),
        "invalid_ttls_field_queries": sum(row.get("TTLs") is not None and not isinstance(row["TTLs"], list)
                                          for row, _ in queries),
        "queries_with_transaction_key": len(tokens),
        "repeated_transaction_key_observations": len(tokens) - len(set(tokens)),
    }
    if not queries:
        decision = Decision("UNKNOWN", "No usable query names in this group")
    elif len(queries) < params["min_queries"] or len(distinct) < params["min_distinct_names"]:
        decision = Decision("NO_ALERT", "Query sample or observed name diversity below minimum")
    elif features["long_high_entropy_name_fraction"] < params["min_suspicious_label_fraction"]:
        decision = Decision("NO_ALERT", "Long/high-entropy labels below threshold")
    elif not known_rcodes or features["rcode_coverage"] < params["min_rcode_coverage"]:
        decision = Decision("UNKNOWN", "Long/high-entropy labels observed with insufficient response-code coverage")
    else:
        decision = evaluate(features["nxdomain_rate"] >= params["min_nxdomain_rate"],
                            "Diverse long/high-entropy labels and a high NXDOMAIN rate warrant review",
                            "NXDOMAIN rate below threshold")
    return features, {"RULE-005": decision}
