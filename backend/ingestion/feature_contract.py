from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
from typing import List


class SupportLevel(str, Enum):
    EASY = "easy"
    MEDIUM = "medium"
    HARD = "hard"
    NEEDS_APPROXIMATION = "needs_approximation"


@dataclass(frozen=True)
class FeatureSpec:
    name: str
    description: str
    level: SupportLevel
    source_hint: str


MODEL_FEATURES: List[FeatureSpec] = [
    FeatureSpec("L4_SRC_PORT", "Source transport port", SupportLevel.EASY, "flow/packet"),
    FeatureSpec("L4_DST_PORT", "Destination transport port", SupportLevel.EASY, "flow/packet"),
    FeatureSpec("PROTOCOL", "IP protocol number", SupportLevel.EASY, "packet"),
    FeatureSpec("L7_PROTO", "Application-layer protocol identifier", SupportLevel.HARD, "deep parsing / protocol mapping"),

    FeatureSpec("IN_BYTES", "Bytes from client/source to destination", SupportLevel.EASY, "flow aggregation"),
    FeatureSpec("IN_PKTS", "Packets from client/source to destination", SupportLevel.EASY, "flow aggregation"),
    FeatureSpec("OUT_BYTES", "Bytes from destination back to source", SupportLevel.EASY, "flow aggregation"),
    FeatureSpec("OUT_PKTS", "Packets from destination back to source", SupportLevel.EASY, "flow aggregation"),

    FeatureSpec("TCP_FLAGS", "Union/summary of TCP flags in flow", SupportLevel.MEDIUM, "packet TCP flags"),
    FeatureSpec("CLIENT_TCP_FLAGS", "TCP flags seen from client/source direction", SupportLevel.MEDIUM, "directional TCP parsing"),
    FeatureSpec("SERVER_TCP_FLAGS", "TCP flags seen from server/destination direction", SupportLevel.MEDIUM, "directional TCP parsing"),

    FeatureSpec("FLOW_DURATION_MILLISECONDS", "Total flow duration in ms", SupportLevel.EASY, "timestamps"),
    FeatureSpec("DURATION_IN", "Duration of source->destination direction", SupportLevel.MEDIUM, "directional timestamps"),
    FeatureSpec("DURATION_OUT", "Duration of destination->source direction", SupportLevel.MEDIUM, "directional timestamps"),

    FeatureSpec("MIN_TTL", "Minimum TTL seen in flow", SupportLevel.EASY, "IP header"),
    FeatureSpec("MAX_TTL", "Maximum TTL seen in flow", SupportLevel.EASY, "IP header"),

    FeatureSpec("LONGEST_FLOW_PKT", "Largest packet length in flow", SupportLevel.EASY, "packet sizes"),
    FeatureSpec("SHORTEST_FLOW_PKT", "Smallest packet length in flow", SupportLevel.EASY, "packet sizes"),
    FeatureSpec("MIN_IP_PKT_LEN", "Minimum IP packet length", SupportLevel.EASY, "IP header length"),
    FeatureSpec("MAX_IP_PKT_LEN", "Maximum IP packet length", SupportLevel.EASY, "IP header length"),

    FeatureSpec("SRC_TO_DST_SECOND_BYTES", "Byte rate from source to destination", SupportLevel.MEDIUM, "directional aggregation"),
    FeatureSpec("DST_TO_SRC_SECOND_BYTES", "Byte rate from destination to source", SupportLevel.MEDIUM, "directional aggregation"),

    FeatureSpec("RETRANSMITTED_IN_BYTES", "Retransmitted bytes source->destination", SupportLevel.HARD, "TCP retransmission analysis"),
    FeatureSpec("RETRANSMITTED_IN_PKTS", "Retransmitted packets source->destination", SupportLevel.HARD, "TCP retransmission analysis"),
    FeatureSpec("RETRANSMITTED_OUT_BYTES", "Retransmitted bytes destination->source", SupportLevel.HARD, "TCP retransmission analysis"),
    FeatureSpec("RETRANSMITTED_OUT_PKTS", "Retransmitted packets destination->source", SupportLevel.HARD, "TCP retransmission analysis"),

    FeatureSpec("SRC_TO_DST_AVG_THROUGHPUT", "Average throughput source->destination", SupportLevel.MEDIUM, "directional aggregation"),
    FeatureSpec("DST_TO_SRC_AVG_THROUGHPUT", "Average throughput destination->source", SupportLevel.MEDIUM, "directional aggregation"),

    FeatureSpec("NUM_PKTS_UP_TO_128_BYTES", "Packet count sized <=128 bytes", SupportLevel.EASY, "packet size bins"),
    FeatureSpec("NUM_PKTS_128_TO_256_BYTES", "Packet count sized 128-256 bytes", SupportLevel.EASY, "packet size bins"),
    FeatureSpec("NUM_PKTS_256_TO_512_BYTES", "Packet count sized 256-512 bytes", SupportLevel.EASY, "packet size bins"),
    FeatureSpec("NUM_PKTS_512_TO_1024_BYTES", "Packet count sized 512-1024 bytes", SupportLevel.EASY, "packet size bins"),
    FeatureSpec("NUM_PKTS_1024_TO_1514_BYTES", "Packet count sized 1024-1514 bytes", SupportLevel.EASY, "packet size bins"),

    FeatureSpec("TCP_WIN_MAX_IN", "Maximum TCP window size source->destination", SupportLevel.MEDIUM, "TCP window field"),
    FeatureSpec("TCP_WIN_MAX_OUT", "Maximum TCP window size destination->source", SupportLevel.MEDIUM, "TCP window field"),

    FeatureSpec("ICMP_TYPE", "ICMP type", SupportLevel.EASY, "ICMP header"),
    FeatureSpec("ICMP_IPV4_TYPE", "ICMPv4 type", SupportLevel.EASY, "ICMP header"),

    FeatureSpec("DNS_QUERY_ID", "DNS query identifier", SupportLevel.HARD, "DNS parsing"),
    FeatureSpec("DNS_QUERY_TYPE", "DNS query type", SupportLevel.HARD, "DNS parsing"),
    FeatureSpec("DNS_TTL_ANSWER", "DNS answer TTL", SupportLevel.HARD, "DNS parsing"),
    FeatureSpec("FTP_COMMAND_RET_CODE", "FTP command return code", SupportLevel.HARD, "FTP parsing"),
]

CONTEXT_FIELDS = [
    "IPV4_SRC_ADDR",
    "IPV4_DST_ADDR",
]

REMOVED_OR_NOT_AVAILABLE_RUNTIME_FIELDS = [
    "Label",
    "Attack",
    "Dataset",
]


def model_feature_names() -> List[str]:
    return [f.name for f in MODEL_FEATURES]


def context_field_names() -> List[str]:
    return list(CONTEXT_FIELDS)


def hard_features() -> List[str]:
    return [f.name for f in MODEL_FEATURES if f.level == SupportLevel.HARD]


def medium_features() -> List[str]:
    return [f.name for f in MODEL_FEATURES if f.level == SupportLevel.MEDIUM]


def easy_features() -> List[str]:
    return [f.name for f in MODEL_FEATURES if f.level == SupportLevel.EASY]


if __name__ == "__main__":
    names = model_feature_names()
    print(f"Model feature count: {len(names)}")
    for idx, name in enumerate(names, start=1):
        print(f"{idx:02d}. {name}")