from __future__ import annotations

from dataclasses import dataclass
from typing import Optional


@dataclass(frozen=True)
class L7MappingResult:
    l7_proto_value: Optional[int]
    model_ready: bool
    confidence: str
    reason: str


def map_l7_proto_compat(
    inferred_label: str,
    transport_proto: int,
    src_port: int,
    dst_port: int,
) -> L7MappingResult:
    ports = {int(src_port), int(dst_port)}
    label = (inferred_label or "unknown").strip().lower()

    # DNS -> stable anchor: L7_PROTO 5
    if label == "dns" and 53 in ports and transport_proto in (6, 17):
        return L7MappingResult(
            l7_proto_value=5,
            model_ready=True,
            confidence="high",
            reason="Mapped dns + port 53 to L7_PROTO=5",
        )

    # HTTP over TCP/80 -> stable anchor: L7_PROTO 7
    if label == "http" and 80 in ports and transport_proto == 6:
        return L7MappingResult(
            l7_proto_value=7,
            model_ready=True,
            confidence="high",
            reason="Mapped http + TCP/80 to L7_PROTO=7",
        )

    # TLS/HTTPS over TCP/443 -> stable anchor: L7_PROTO 91
    if label == "tls" and 443 in ports and transport_proto == 6:
        return L7MappingResult(
            l7_proto_value=91,
            model_ready=True,
            confidence="high",
            reason="Mapped tls + TCP/443 to L7_PROTO=91",
        )

    # FTP over TCP/21 -> stable anchor: L7_PROTO 1
    if label == "ftp" and 21 in ports and transport_proto == 6:
        return L7MappingResult(
            l7_proto_value=1,
            model_ready=True,
            confidence="high",
            reason="Mapped ftp + TCP/21 to L7_PROTO=1",
        )

    # SSH over TCP/22 -> stable anchor: L7_PROTO 92
    if label == "ssh" and 22 in ports and transport_proto == 6:
        return L7MappingResult(
            l7_proto_value=92,
            model_ready=True,
            confidence="high",
            reason="Mapped ssh + TCP/22 to L7_PROTO=92",
        )

    return L7MappingResult(
        l7_proto_value=None,
        model_ready=False,
        confidence="low",
        reason="No validated L7_PROTO compatibility mapping for this flow",
    )