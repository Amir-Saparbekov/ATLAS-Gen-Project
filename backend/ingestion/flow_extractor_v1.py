from __future__ import annotations

import argparse
import csv
import io
import json
import subprocess
from collections import defaultdict
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from .l7_compat_map import map_l7_proto_compat
from .tshark_env import get_tshark_info


TSHARK_PACKET_FIELDS: List[str] = [
    "frame.number",
    "frame.time_epoch",
    "frame.len",
    "frame.protocols",
    "ip.src",
    "ip.dst",
    "ip.proto",
    "ip.ttl",
    "ip.len",
    "tcp.srcport",
    "tcp.dstport",
    "tcp.flags",
    "tcp.window_size_value",
    "tcp.analysis.retransmission",
    "udp.srcport",
    "udp.dstport",
    "icmp.type",
    "dns.id",
    "dns.qry.type",
    "dns.resp.ttl",
    "ftp.response.code",
]


def _to_int(value: str | None) -> Optional[int]:
    if value is None:
        return None
    value = value.strip()
    if not value:
        return None
    try:
        return int(value, 0)
    except ValueError:
        return None


def _to_float(value: str | None) -> Optional[float]:
    if value is None:
        return None
    value = value.strip()
    if not value:
        return None
    try:
        return float(value)
    except ValueError:
        return None


def _run_tshark_packet_table(pcap_path: Path) -> List[Dict[str, str]]:
    info = get_tshark_info()

    cmd = [
        info.path,
        "-r",
        str(pcap_path),
        "-T",
        "fields",
        "-E",
        "header=y",
        "-E",
        "separator=\t",
        "-E",
        "quote=n",
        "-E",
        "occurrence=f",
    ]

    for field_name in TSHARK_PACKET_FIELDS:
        cmd.extend(["-e", field_name])

    result = subprocess.run(
        cmd,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=False,
    )

    if result.returncode != 0:
        raise RuntimeError(
            "tshark не смог извлечь таблицу пакетов.\n"
            f"stderr:\n{result.stderr}"
        )

    if not result.stdout.strip():
        return []

    reader = csv.DictReader(io.StringIO(result.stdout), delimiter="\t")
    return [dict(row) for row in reader]


def _packet_size_bin(ip_len: int) -> str:
    if ip_len <= 128:
        return "NUM_PKTS_UP_TO_128_BYTES"
    if ip_len <= 256:
        return "NUM_PKTS_128_TO_256_BYTES"
    if ip_len <= 512:
        return "NUM_PKTS_256_TO_512_BYTES"
    if ip_len <= 1024:
        return "NUM_PKTS_512_TO_1024_BYTES"
    return "NUM_PKTS_1024_TO_1514_BYTES"


def _stack_contains(stack: str, token: str) -> bool:
    parts = stack.split(":") if stack else []
    return token in parts


def _infer_l7_label(row: Dict[str, str], src_port: int, dst_port: int, proto: int) -> str:
    """
    ВАЖНО:
    - не назначаем http/tls/ssh только по номеру порта;
    - exact app-layer label даем только при наличии реального следа в frame.protocols
      или в явных tshark-полях;
    - для dns/ftp/icmp допускаем более прямые признаки.
    """
    stack = (row.get("frame.protocols") or "").lower()

    if (row.get("dns.id") or "").strip() or (row.get("dns.qry.type") or "").strip():
        return "dns"
    if (row.get("ftp.response.code") or "").strip():
        return "ftp"
    if proto == 1:
        return "icmp"

    if _stack_contains(stack, "ssh"):
        return "ssh"
    if _stack_contains(stack, "tls") or _stack_contains(stack, "ssl"):
        return "tls"
    if _stack_contains(stack, "http"):
        return "http"
    if _stack_contains(stack, "quic"):
        return "quic"

    # Для DNS оставляем портовую эвристику, потому что tshark не всегда
    # вытаскивает DNS-поля на каждом пакете потока.
    if src_port == 53 or dst_port == 53:
        return "dns"

    # Для остальных app-layer сервисов не делаем "уверенный" вывод только по порту.
    return "unknown"


@dataclass
class FlowAgg:
    src_ip: str
    dst_ip: str
    src_port: int
    dst_port: int
    protocol: int

    first_ts: float
    last_ts: float

    first_ts_in: Optional[float] = None
    last_ts_in: Optional[float] = None
    first_ts_out: Optional[float] = None
    last_ts_out: Optional[float] = None

    in_bytes: int = 0
    in_pkts: int = 0
    out_bytes: int = 0
    out_pkts: int = 0

    min_ttl: Optional[int] = None
    max_ttl: Optional[int] = None

    longest_flow_pkt: Optional[int] = None
    shortest_flow_pkt: Optional[int] = None
    min_ip_pkt_len: Optional[int] = None
    max_ip_pkt_len: Optional[int] = None

    tcp_flags_union: int = 0
    client_tcp_flags_union: int = 0
    server_tcp_flags_union: int = 0

    tcp_win_max_in: int = 0
    tcp_win_max_out: int = 0

    retransmitted_in_bytes: int = 0
    retransmitted_in_pkts: int = 0
    retransmitted_out_bytes: int = 0
    retransmitted_out_pkts: int = 0

    dns_query_id: int = 0
    dns_query_type: int = 0
    dns_ttl_answer: int = 0
    ftp_command_ret_code: int = 0
    icmp_type: int = 0
    icmp_ipv4_type: int = 0

    l7_label_counter: Dict[str, int] = field(default_factory=lambda: defaultdict(int))
    pkt_bins: Dict[str, int] = field(
        default_factory=lambda: {
            "NUM_PKTS_UP_TO_128_BYTES": 0,
            "NUM_PKTS_128_TO_256_BYTES": 0,
            "NUM_PKTS_256_TO_512_BYTES": 0,
            "NUM_PKTS_512_TO_1024_BYTES": 0,
            "NUM_PKTS_1024_TO_1514_BYTES": 0,
        }
    )

    def update(self, row: Dict[str, str], direction: str) -> None:
        ts = _to_float(row.get("frame.time_epoch"))
        frame_len = _to_int(row.get("frame.len")) or 0
        ip_len = _to_int(row.get("ip.len")) or frame_len
        ttl = _to_int(row.get("ip.ttl"))
        tcp_flags = _to_int(row.get("tcp.flags")) or 0
        tcp_win = _to_int(row.get("tcp.window_size_value")) or 0
        retransmission_mark = (row.get("tcp.analysis.retransmission") or "").strip()

        if ts is not None:
            self.last_ts = max(self.last_ts, ts)

        if ttl is not None:
            self.min_ttl = ttl if self.min_ttl is None else min(self.min_ttl, ttl)
            self.max_ttl = ttl if self.max_ttl is None else max(self.max_ttl, ttl)

        self.longest_flow_pkt = ip_len if self.longest_flow_pkt is None else max(self.longest_flow_pkt, ip_len)
        self.shortest_flow_pkt = ip_len if self.shortest_flow_pkt is None else min(self.shortest_flow_pkt, ip_len)
        self.min_ip_pkt_len = ip_len if self.min_ip_pkt_len is None else min(self.min_ip_pkt_len, ip_len)
        self.max_ip_pkt_len = ip_len if self.max_ip_pkt_len is None else max(self.max_ip_pkt_len, ip_len)

        self.tcp_flags_union |= tcp_flags
        self.pkt_bins[_packet_size_bin(ip_len)] += 1

        if direction == "in":
            if ts is not None:
                self.first_ts_in = ts if self.first_ts_in is None else min(self.first_ts_in, ts)
                self.last_ts_in = ts if self.last_ts_in is None else max(self.last_ts_in, ts)
            self.in_bytes += ip_len
            self.in_pkts += 1
            self.client_tcp_flags_union |= tcp_flags
            self.tcp_win_max_in = max(self.tcp_win_max_in, tcp_win)

            if retransmission_mark:
                self.retransmitted_in_bytes += ip_len
                self.retransmitted_in_pkts += 1
        else:
            if ts is not None:
                self.first_ts_out = ts if self.first_ts_out is None else min(self.first_ts_out, ts)
                self.last_ts_out = ts if self.last_ts_out is None else max(self.last_ts_out, ts)
            self.out_bytes += ip_len
            self.out_pkts += 1
            self.server_tcp_flags_union |= tcp_flags
            self.tcp_win_max_out = max(self.tcp_win_max_out, tcp_win)

            if retransmission_mark:
                self.retransmitted_out_bytes += ip_len
                self.retransmitted_out_pkts += 1

        dns_id = _to_int(row.get("dns.id"))
        dns_qtype = _to_int(row.get("dns.qry.type"))
        dns_ttl = _to_int(row.get("dns.resp.ttl"))
        ftp_code = _to_int(row.get("ftp.response.code"))
        icmp_type = _to_int(row.get("icmp.type"))

        if dns_id is not None:
            self.dns_query_id = dns_id
        if dns_qtype is not None:
            self.dns_query_type = dns_qtype
        if dns_ttl is not None:
            self.dns_ttl_answer = dns_ttl
        if ftp_code is not None:
            self.ftp_command_ret_code = ftp_code
        if icmp_type is not None:
            self.icmp_type = icmp_type
            self.icmp_ipv4_type = icmp_type

        l7_label = _infer_l7_label(row, self.src_port, self.dst_port, self.protocol)
        self.l7_label_counter[l7_label] += 1

    def _duration_sec(self, first: Optional[float], last: Optional[float]) -> float:
        if first is None or last is None:
            return 0.0
        return max(0.0, last - first)

    def _dominant_l7_label(self) -> str:
        if not self.l7_label_counter:
            return "unknown"
        return max(self.l7_label_counter.items(), key=lambda x: x[1])[0]

    def _looks_like_microflow_flood_candidate(self) -> bool:
        total_pkts = self.in_pkts + self.out_pkts
        total_bytes = self.in_bytes + self.out_bytes
        max_len = self.max_ip_pkt_len or 0
        duration_ms = self._duration_sec(self.first_ts, self.last_ts) * 1000.0

        return (
            2 <= total_pkts <= 5
            and total_bytes <= 256
            and max_len <= 128
            and duration_ms <= 5000
        )

    def _resolve_mapping(self, dominant_l7_label: str) -> Dict[str, Any]:
        """
        Serving-time mapping:
        1) берем базовый dataset-compatible mapping,
        2) но НЕ позволяем порту 80/443 автоматически делать exact/high,
        3) вводим compat flood-like режим для коротких microflow.
        """
        base = map_l7_proto_compat(
            inferred_label=dominant_l7_label,
            transport_proto=self.protocol,
            src_port=self.src_port,
            dst_port=self.dst_port,
        )

        l7_proto_value = base.l7_proto_value if base.l7_proto_value is not None else 0
        mapping_strategy = "exact" if base.model_ready else "fallback"
        l7_confidence = "high" if base.model_ready else "low"
        reason = base.reason
        serving_label = dominant_l7_label
        warnings: List[str] = []

        microflow_flood_candidate = self._looks_like_microflow_flood_candidate()

        # Если app-context не подтвержден, exact/high быть не должен.
        if dominant_l7_label == "unknown" and base.model_ready:
            mapping_strategy = "compat"
            l7_confidence = "medium"
            reason = f"compat_from_{base.reason}"
            warnings.append("Exact mapping downgraded: app-layer context is not confirmed.")

        # TCP flood-like microflow: типичный случай SYN flood на 80/443 без реального HTTP/TLS.
        if (
            self.protocol == 6
            and self.dst_port in {80, 443}
            and microflow_flood_candidate
        ):
            serving_label = "flood_like_tcp"
            mapping_strategy = "compat"
            l7_confidence = "medium"
            reason = "compat_flood_like_tcp_microflow"
            l7_proto_value = 0
            warnings.append("Compat flood-like TCP microflow mapping applied.")

        # UDP flood-like microflow.
        if (
            self.protocol == 17
            and microflow_flood_candidate
        ):
            serving_label = "flood_like_udp"
            mapping_strategy = "compat"
            l7_confidence = "medium"
            reason = "compat_flood_like_udp_microflow"
            l7_proto_value = 0
            warnings.append("Compat flood-like UDP microflow mapping applied.")

        return {
            "serving_label": serving_label,
            "l7_proto_value": int(l7_proto_value),
            "mapping_strategy": mapping_strategy,
            "l7_confidence": l7_confidence,
            "reason": reason,
            "warnings": warnings,
        }

    def as_record(self) -> Dict[str, Any]:
        flow_duration_sec = self._duration_sec(self.first_ts, self.last_ts)
        duration_in_sec = self._duration_sec(self.first_ts_in, self.last_ts_in)
        duration_out_sec = self._duration_sec(self.first_ts_out, self.last_ts_out)

        src_to_dst_second_bytes = self.in_bytes / flow_duration_sec if flow_duration_sec > 0 else 0.0
        dst_to_src_second_bytes = self.out_bytes / flow_duration_sec if flow_duration_sec > 0 else 0.0

        src_to_dst_avg_throughput = (self.in_bytes * 8) / flow_duration_sec if flow_duration_sec > 0 else 0.0
        dst_to_src_avg_throughput = (self.out_bytes * 8) / flow_duration_sec if flow_duration_sec > 0 else 0.0

        dominant_l7_label = self._dominant_l7_label()
        serving_mapping = self._resolve_mapping(dominant_l7_label)

        feature_dict = {
            "L4_SRC_PORT": self.src_port,
            "L4_DST_PORT": self.dst_port,
            "PROTOCOL": self.protocol,
            "L7_PROTO": serving_mapping["l7_proto_value"],
            "IN_BYTES": self.in_bytes,
            "IN_PKTS": self.in_pkts,
            "OUT_BYTES": self.out_bytes,
            "OUT_PKTS": self.out_pkts,
            "TCP_FLAGS": self.tcp_flags_union,
            "CLIENT_TCP_FLAGS": self.client_tcp_flags_union,
            "SERVER_TCP_FLAGS": self.server_tcp_flags_union,
            "FLOW_DURATION_MILLISECONDS": round(flow_duration_sec * 1000.0, 3),
            "DURATION_IN": round(duration_in_sec, 6),
            "DURATION_OUT": round(duration_out_sec, 6),
            "MIN_TTL": self.min_ttl or 0,
            "MAX_TTL": self.max_ttl or 0,
            "LONGEST_FLOW_PKT": self.longest_flow_pkt or 0,
            "SHORTEST_FLOW_PKT": self.shortest_flow_pkt or 0,
            "MIN_IP_PKT_LEN": self.min_ip_pkt_len or 0,
            "MAX_IP_PKT_LEN": self.max_ip_pkt_len or 0,
            "SRC_TO_DST_SECOND_BYTES": round(src_to_dst_second_bytes, 6),
            "DST_TO_SRC_SECOND_BYTES": round(dst_to_src_second_bytes, 6),
            "RETRANSMITTED_IN_BYTES": self.retransmitted_in_bytes,
            "RETRANSMITTED_IN_PKTS": self.retransmitted_in_pkts,
            "RETRANSMITTED_OUT_BYTES": self.retransmitted_out_bytes,
            "RETRANSMITTED_OUT_PKTS": self.retransmitted_out_pkts,
            "SRC_TO_DST_AVG_THROUGHPUT": round(src_to_dst_avg_throughput, 6),
            "DST_TO_SRC_AVG_THROUGHPUT": round(dst_to_src_avg_throughput, 6),
            "NUM_PKTS_UP_TO_128_BYTES": self.pkt_bins["NUM_PKTS_UP_TO_128_BYTES"],
            "NUM_PKTS_128_TO_256_BYTES": self.pkt_bins["NUM_PKTS_128_TO_256_BYTES"],
            "NUM_PKTS_256_TO_512_BYTES": self.pkt_bins["NUM_PKTS_256_TO_512_BYTES"],
            "NUM_PKTS_512_TO_1024_BYTES": self.pkt_bins["NUM_PKTS_512_TO_1024_BYTES"],
            "NUM_PKTS_1024_TO_1514_BYTES": self.pkt_bins["NUM_PKTS_1024_TO_1514_BYTES"],
            "TCP_WIN_MAX_IN": self.tcp_win_max_in,
            "TCP_WIN_MAX_OUT": self.tcp_win_max_out,
            "ICMP_TYPE": self.icmp_type,
            "ICMP_IPV4_TYPE": self.icmp_ipv4_type,
            "DNS_QUERY_ID": self.dns_query_id,
            "DNS_QUERY_TYPE": self.dns_query_type,
            "DNS_TTL_ANSWER": self.dns_ttl_answer,
            "FTP_COMMAND_RET_CODE": self.ftp_command_ret_code,
        }

        warnings = ["IPv4-only V1 extractor."]
        warnings.extend(serving_mapping["warnings"])

        return {
            "context": {
                "IPV4_SRC_ADDR": self.src_ip,
                "IPV4_DST_ADDR": self.dst_ip,
            },
            "feature_dict": feature_dict,
            "l7_label_inferred": serving_mapping["serving_label"],
            "l7_mapping_reason": serving_mapping["reason"],
            "l7_mapping_confidence": serving_mapping["l7_confidence"],
            "mapping_strategy": serving_mapping["mapping_strategy"],
            "l7_confidence": serving_mapping["l7_confidence"],
            "model_ready": True,
            "warnings": warnings,
        }


def _normalized_flow_key(src_ip: str, dst_ip: str, src_port: int, dst_port: int, proto: int) -> Tuple[Any, ...]:
    a = (src_ip, src_port)
    b = (dst_ip, dst_port)
    return (proto, a, b) if a <= b else (proto, b, a)


def extract_ipv4_flows_v1(pcap_path: Path) -> List[Dict[str, Any]]:
    rows = _run_tshark_packet_table(pcap_path)
    flows: Dict[Tuple[Any, ...], FlowAgg] = {}

    for row in rows:
        src_ip = (row.get("ip.src") or "").strip()
        dst_ip = (row.get("ip.dst") or "").strip()
        if not src_ip or not dst_ip:
            continue

        proto = _to_int(row.get("ip.proto"))
        if proto is None:
            continue

        tcp_src = _to_int(row.get("tcp.srcport"))
        tcp_dst = _to_int(row.get("tcp.dstport"))
        udp_src = _to_int(row.get("udp.srcport"))
        udp_dst = _to_int(row.get("udp.dstport"))

        if proto == 6:
            src_port = tcp_src or 0
            dst_port = tcp_dst or 0
        elif proto == 17:
            src_port = udp_src or 0
            dst_port = udp_dst or 0
        elif proto == 1:
            src_port = 0
            dst_port = 0
        else:
            continue

        ts = _to_float(row.get("frame.time_epoch"))
        if ts is None:
            continue

        flow_key = _normalized_flow_key(src_ip, dst_ip, src_port, dst_port, proto)

        if flow_key not in flows:
            flows[flow_key] = FlowAgg(
                src_ip=src_ip,
                dst_ip=dst_ip,
                src_port=src_port,
                dst_port=dst_port,
                protocol=proto,
                first_ts=ts,
                last_ts=ts,
            )

        flow = flows[flow_key]

        if (
            src_ip == flow.src_ip
            and dst_ip == flow.dst_ip
            and src_port == flow.src_port
            and dst_port == flow.dst_port
        ):
            direction = "in"
        else:
            direction = "out"

        flow.update(row, direction)

    return [flow.as_record() for flow in flows.values()]


def main() -> None:
    parser = argparse.ArgumentParser(description="Extract bidirectional IPv4 flows from PCAP (V1)")
    parser.add_argument("pcap", type=str, help="Path to .pcap or .pcapng")
    parser.add_argument(
        "--save-json",
        type=str,
        default="",
        help="Optional path to save extracted flows as JSON",
    )
    args = parser.parse_args()

    pcap_path = Path(args.pcap).expanduser().resolve()
    if not pcap_path.exists():
        raise FileNotFoundError(f"PCAP не найден: {pcap_path}")

    records = extract_ipv4_flows_v1(pcap_path)

    payload = {
        "pcap_path": str(pcap_path),
        "flow_count": len(records),
        "records_preview": records[:5],
    }

    print(json.dumps(payload, indent=2, ensure_ascii=False))

    if args.save_json:
        out_path = Path(args.save_json).expanduser().resolve()
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(
            json.dumps(records, indent=2, ensure_ascii=False),
            encoding="utf-8",
        )
        print(f"\nFlow records saved to: {out_path}")


if __name__ == "__main__":
    main()