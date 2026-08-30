from __future__ import annotations

from collections import Counter, defaultdict
from typing import Any, Dict, List, Tuple
import ipaddress


def build_feature_dict(item: Dict[str, Any]) -> Dict[str, float]:
    raw_response = item.get("raw_response", {}) or {}
    observed_context = raw_response.get("observed_context", {}) or {}
    return {
        "src_port": float(observed_context.get("src_port", 0) or 0),
        "dst_port": float(observed_context.get("dst_port", 0) or 0),
        "protocol": float(observed_context.get("protocol", 0) or 0),
        "l7_proto_mapped": float(observed_context.get("l7_proto_mapped", 0) or 0),
    }


def _get_observed_context(item: Dict[str, Any]) -> Dict[str, Any]:
    raw_response = item.get("raw_response", {}) or {}
    return raw_response.get("observed_context", {}) or {}


def _safe_int(v: Any, default: int = 0) -> int:
    try:
        return int(float(v))
    except Exception:
        return default


def _safe_float(v: Any, default: float = 0.0) -> float:
    try:
        return float(v)
    except Exception:
        return default


def _class_counter(items: List[Dict[str, Any]], field_name: str) -> Dict[str, int]:
    c = Counter()
    for item in items:
        c[str(item.get(field_name, "Unknown"))] += 1
    return dict(c)


def _extract_flow_shape(item: Dict[str, Any]) -> Dict[str, Any]:
    raw_response = item.get("raw_response", {}) or {}
    observed_context = raw_response.get("observed_context", {}) or {}
    features = item.get("payload_context", {}) or {}

    return {
        "src_ip": observed_context.get("src_ip") or item.get("src_ip"),
        "dst_ip": observed_context.get("dst_ip") or item.get("dst_ip"),
        "src_port": _safe_int(observed_context.get("src_port", 0)),
        "dst_port": _safe_int(observed_context.get("dst_port", 0)),
        "protocol": _safe_int(observed_context.get("protocol", 0)),
        "l7_label_inferred": observed_context.get("l7_label_inferred"),
        "l7_proto_mapped": _safe_int(observed_context.get("l7_proto_mapped", 0)),
        "in_pkts": _safe_int(features.get("IN_PKTS", 0)),
        "out_pkts": _safe_int(features.get("OUT_PKTS", 0)),
        "in_bytes": _safe_int(features.get("IN_BYTES", 0)),
        "out_bytes": _safe_int(features.get("OUT_BYTES", 0)),
        "flow_duration_ms": _safe_float(features.get("FLOW_DURATION_MILLISECONDS", 0.0)),
        "max_ip_pkt_len": _safe_int(features.get("MAX_IP_PKT_LEN", 0)),
        "tcp_flags": _safe_int(features.get("TCP_FLAGS", 0)),
    }


def _total_pkts(shape: Dict[str, Any]) -> int:
    return shape["in_pkts"] + shape["out_pkts"]


def _total_bytes(shape: Dict[str, Any]) -> int:
    return shape["in_bytes"] + shape["out_bytes"]


def _is_microflow(shape: Dict[str, Any]) -> bool:
    total_pkts = _total_pkts(shape)
    total_bytes = _total_bytes(shape)
    return (
        2 <= total_pkts <= 5
        and total_bytes <= 256
        and shape["max_ip_pkt_len"] <= 128
        and shape["flow_duration_ms"] <= 5000
    )


def _is_single_packet(shape: Dict[str, Any]) -> bool:
    return (
        _total_pkts(shape) == 1
        and _total_bytes(shape) <= 80
        and shape["flow_duration_ms"] <= 1
    )


def _is_single_packet_syn(shape: Dict[str, Any]) -> bool:
    return (
        shape["protocol"] == 6
        and _total_pkts(shape) == 1
        and shape["out_pkts"] == 0
        and shape["tcp_flags"] == 2
        and shape["max_ip_pkt_len"] <= 60
    )


def _is_single_packet_udp(shape: Dict[str, Any]) -> bool:
    return (
        shape["protocol"] == 17
        and _total_pkts(shape) == 1
        and shape["out_pkts"] == 0
        and shape["max_ip_pkt_len"] <= 80
    )


def _is_probe_like_tcp(shape: Dict[str, Any]) -> bool:
    return (
        shape["protocol"] == 6
        and _total_pkts(shape) <= 2
        and _total_bytes(shape) <= 128
        and shape["flow_duration_ms"] <= 100
        and shape["max_ip_pkt_len"] <= 64
    )


def _is_slowloris_like_flow(shape: Dict[str, Any]) -> bool:
    total_pkts = _total_pkts(shape)
    total_bytes = _total_bytes(shape)
    return (
        shape["protocol"] == 6
        and shape["dst_port"] in {80, 443}
        and shape["flow_duration_ms"] >= 10000
        and total_pkts >= 8
        and shape["in_pkts"] >= 4
        and shape["out_pkts"] >= 4
        and total_bytes <= 20000
    )


def _aggregate_target_signals(items: List[Dict[str, Any]]) -> Dict[str, Any]:
    by_target: Dict[Tuple[str, int, int], List[Dict[str, Any]]] = defaultdict(list)

    for item in items:
        shape = _extract_flow_shape(item)
        key = (str(shape["dst_ip"]), shape["dst_port"], shape["protocol"])
        by_target[key].append(shape)

    total_flow_count = len(items)
    target_summaries: List[Dict[str, Any]] = []

    for (dst_ip, dst_port, protocol), flows in by_target.items():
        microflows = [f for f in flows if _is_microflow(f)]
        single_packets = [f for f in flows if _is_single_packet(f)]
        single_syn = [f for f in flows if _is_single_packet_syn(f)]
        single_udp = [f for f in flows if _is_single_packet_udp(f)]
        slowloris_flows = [f for f in flows if _is_slowloris_like_flow(f)]

        src_ports = {f["src_port"] for f in flows}
        src_ips = {f["src_ip"] for f in flows if f["src_ip"]}

        l7_zero_count = sum(1 for f in flows if f["l7_proto_mapped"] == 0)
        unknown_l7_count = sum(
            1
            for f in flows
            if str(f["l7_label_inferred"]) in {"unknown", "flood_like_tcp", "flood_like_udp"}
        )

        avg_total_pkts = sum(_total_pkts(f) for f in flows) / max(len(flows), 1)
        avg_total_bytes = sum(_total_bytes(f) for f in flows) / max(len(flows), 1)
        avg_duration_ms = sum(f["flow_duration_ms"] for f in flows) / max(len(flows), 1)
        target_share = len(flows) / max(total_flow_count, 1)

        target_summaries.append(
            {
                "dst_ip": dst_ip,
                "dst_port": dst_port,
                "protocol": protocol,
                "flow_count": len(flows),
                "target_share": round(target_share, 6),
                "microflow_count": len(microflows),
                "microflow_ratio": len(microflows) / max(len(flows), 1),
                "single_packet_count": len(single_packets),
                "single_packet_ratio": len(single_packets) / max(len(flows), 1),
                "single_syn_count": len(single_syn),
                "single_syn_ratio": len(single_syn) / max(len(flows), 1),
                "single_udp_count": len(single_udp),
                "single_udp_ratio": len(single_udp) / max(len(flows), 1),
                "slowloris_count": len(slowloris_flows),
                "slowloris_ratio": len(slowloris_flows) / max(len(flows), 1),
                "unique_src_ips": len(src_ips),
                "unique_src_ports": len(src_ports),
                "l7_zero_count": l7_zero_count,
                "unknown_l7_count": unknown_l7_count,
                "avg_total_pkts": round(avg_total_pkts, 3),
                "avg_total_bytes": round(avg_total_bytes, 3),
                "avg_duration_ms": round(avg_duration_ms, 3),
            }
        )

    target_summaries.sort(key=lambda x: x["flow_count"], reverse=True)

    return {
        "total_flow_count": total_flow_count,
        "dominant_target": target_summaries[0] if target_summaries else None,
        "all_targets_preview": target_summaries[:10],
    }


def _aggregate_scan_signals(items: List[Dict[str, Any]]) -> Dict[str, Any]:
    by_pair: Dict[Tuple[str, str, int], List[Dict[str, Any]]] = defaultdict(list)

    for item in items:
        shape = _extract_flow_shape(item)
        key = (str(shape["src_ip"]), str(shape["dst_ip"]), shape["protocol"])
        by_pair[key].append(shape)

    total_flow_count = len(items)
    pair_summaries: List[Dict[str, Any]] = []

    for (src_ip, dst_ip, protocol), flows in by_pair.items():
        dst_ports = {f["dst_port"] for f in flows}
        probe_like = [f for f in flows if _is_probe_like_tcp(f)]
        avg_total_pkts = sum(_total_pkts(f) for f in flows) / max(len(flows), 1)
        avg_total_bytes = sum(_total_bytes(f) for f in flows) / max(len(flows), 1)
        pair_share = len(flows) / max(total_flow_count, 1)

        pair_summaries.append(
            {
                "src_ip": src_ip,
                "dst_ip": dst_ip,
                "protocol": protocol,
                "flow_count": len(flows),
                "pair_share": round(pair_share, 6),
                "unique_dst_ports": len(dst_ports),
                "probe_like_count": len(probe_like),
                "probe_like_ratio": len(probe_like) / max(len(flows), 1),
                "avg_total_pkts": round(avg_total_pkts, 3),
                "avg_total_bytes": round(avg_total_bytes, 3),
                "sample_dst_ports": sorted(list(dst_ports))[:20],
            }
        )

    pair_summaries.sort(key=lambda x: x["flow_count"], reverse=True)

    result = {
        "dominant_pair": pair_summaries[0] if pair_summaries else None,
        "all_pairs_preview": pair_summaries[:10],
        "scan_like_verdict": None,
        "scan_like_reason": None,
    }

    if not pair_summaries:
        return result

    # Выбираем лучшую scan-like пару
    for pair in pair_summaries:
        if (
            pair["protocol"] == 6
            and pair["flow_count"] >= 100
            and pair["pair_share"] >= 0.50
            and pair["unique_dst_ports"] >= 20
            and pair["probe_like_ratio"] >= 0.70
        ):
            result["dominant_pair"] = pair
            result["scan_like_verdict"] = "scanning"
            result["scan_like_reason"] = (
                f"Multiport scan-like activity detected: {pair['flow_count']} flows from "
                f"{pair['src_ip']} to {pair['dst_ip']}, unique_dst_ports={pair['unique_dst_ports']}, "
                f"probe_like_ratio={pair['probe_like_ratio']:.3f}"
            )
            return result

    return result


def _detect_flood_like(target_info: Dict[str, Any]) -> Dict[str, Any]:
    dominant = target_info.get("dominant_target")
    result = {
        "flood_like_verdict": None,
        "flood_like_reason": None,
        "dominant_target": dominant,
        "all_targets_preview": target_info.get("all_targets_preview", []),
    }

    if not dominant:
        return result

    flow_count = dominant["flow_count"]
    target_share = dominant["target_share"]
    micro_ratio = dominant["microflow_ratio"]
    unique_src_ports = dominant["unique_src_ports"]
    unique_src_ips = dominant["unique_src_ips"]
    protocol = dominant["protocol"]
    dst_port = dominant["dst_port"]
    single_syn_ratio = dominant["single_syn_ratio"]
    single_udp_ratio = dominant["single_udp_ratio"]
    slowloris_ratio = dominant["slowloris_ratio"]

    # UDP microflow / single-packet flood
    if (
        protocol == 17
        and flow_count >= 200
        and target_share >= 0.90
        and unique_src_ports >= 100
        and (micro_ratio >= 0.45 or single_udp_ratio >= 0.80)
    ):
        verdict = "DoS" if unique_src_ips == 1 else "DDoS"
        reason = (
            f"UDP flood-like concentration detected: {flow_count} flows to "
            f"{dominant['dst_ip']}:{dst_port}, target_share={target_share:.3f}, "
            f"microflow_ratio={micro_ratio:.3f}, single_udp_ratio={single_udp_ratio:.3f}, "
            f"unique_src_ips={unique_src_ips}, unique_src_ports={unique_src_ports}"
        )
        result["flood_like_verdict"] = verdict
        result["flood_like_reason"] = reason
        return result

    # TCP microflow / single-packet SYN flood
    if (
        protocol == 6
        and dst_port in {80, 443}
        and flow_count >= 500
        and target_share >= 0.90
        and unique_src_ports >= 100
        and (micro_ratio >= 0.55 or single_syn_ratio >= 0.80)
    ):
        verdict = "DoS" if unique_src_ips == 1 else "DDoS"
        reason = (
            f"TCP flood-like concentration detected: {flow_count} flows to "
            f"{dominant['dst_ip']}:{dst_port}, target_share={target_share:.3f}, "
            f"microflow_ratio={micro_ratio:.3f}, single_syn_ratio={single_syn_ratio:.3f}, "
            f"unique_src_ips={unique_src_ips}, unique_src_ports={unique_src_ports}"
        )
        result["flood_like_verdict"] = verdict
        result["flood_like_reason"] = reason
        return result

    # slowloris / low-and-slow DoS
    if (
        protocol == 6
        and dst_port in {80, 443}
        and flow_count >= 50
        and target_share >= 0.80
        and slowloris_ratio >= 0.60
        and dominant["avg_duration_ms"] >= 10000
        and unique_src_ports >= 20
    ):
        result["flood_like_verdict"] = "DoS" if unique_src_ips == 1 else "DDoS"
        result["flood_like_reason"] = (
            f"Slowloris-like low-and-slow HTTP DoS detected: {flow_count} flows to "
            f"{dominant['dst_ip']}:{dst_port}, target_share={target_share:.3f}, "
            f"slowloris_ratio={slowloris_ratio:.3f}, avg_duration_ms={dominant['avg_duration_ms']:.3f}, "
            f"unique_src_ips={unique_src_ips}, unique_src_ports={unique_src_ports}"
        )
        return result

    return result


AUTH_RELATED_PORTS = {
    21, 22, 23, 25, 110, 143, 389, 445, 465, 587, 993, 995,
    1433, 1521, 3306, 3389, 5432, 5900,
}

COMMON_BENIGN_SERVICE_PORTS = {
    53, 67, 68, 80, 123, 137, 138, 139, 443, 853, 1900, 5353,
}

BENIGNISH_L7_LABELS = {
    "dns",
    "tls",
    "quic",
    "icmp",
    "unknown",
    "flood_like_tcp",
    "flood_like_udp",
}



def _is_private_or_local_ip(ip_value: str) -> bool:
    try:
        return ipaddress.ip_address(str(ip_value)).is_private
    except Exception:
        return False


def _is_probable_local_dns_target(target: Dict[str, Any]) -> bool:
    dst_ip = str(target.get("dst_ip") or "")
    dst_port = int(target.get("dst_port") or 0)
    protocol = int(target.get("protocol") or 0)

    return (
        dst_port == 53
        and protocol in {6, 17}
        and _is_private_or_local_ip(dst_ip)
    )


def _is_probable_local_dns_pair(pair: Dict[str, Any]) -> bool:
    dst_ip = str(pair.get("dst_ip") or "")
    sample_ports = pair.get("sample_dst_ports") or []
    protocol = int(pair.get("protocol") or 0)

    first_port = int(sample_ports[0]) if sample_ports else 0

    return (
        first_port == 53
        and protocol in {6, 17}
        and _is_private_or_local_ip(dst_ip)
    )


def _is_probable_ssdp_pair(pair: Dict[str, Any]) -> bool:
    dst_ip = str(pair.get("dst_ip") or "")
    sample_ports = pair.get("sample_dst_ports") or []
    protocol = int(pair.get("protocol") or 0)

    first_port = int(sample_ports[0]) if sample_ports else 0

    return (
        dst_ip == "239.255.255.250"
        and first_port == 1900
        and protocol == 17
    )


def _is_probable_tls_web_flow(shape: Dict[str, Any]) -> bool:
    dst_port = int(shape.get("dst_port", 0) or 0)
    protocol = int(shape.get("protocol", 0) or 0)
    l7 = str(shape.get("l7_label_inferred") or "")

    return (
        dst_port == 443
        and protocol in {6, 17}
        and l7 in {"tls", "quic", "unknown", "flood_like_tcp"}
    )


def _is_probable_dns_flow(shape: Dict[str, Any]) -> bool:
    dst_port = int(shape.get("dst_port", 0) or 0)
    protocol = int(shape.get("protocol", 0) or 0)
    l7 = str(shape.get("l7_label_inferred") or "")

    return (
        dst_port == 53
        and protocol in {6, 17}
        and l7 in {"dns", "unknown", "flood_like_udp"}
    )


def _detect_benign_dominant(
    processed: List[Dict[str, Any]],
    flood_info: Dict[str, Any],
    scan_info: Dict[str, Any],
) -> Dict[str, Any]:
    result = {
        "benign_dominant_applied": False,
        "benign_dominant_reason": None,
        "benign_ratio": 0.0,
        "suspicious_ratio": 0.0,
        "strong_attack_rows": 0,
        "dominant_target_share": 0.0,
        "dominant_pair_share": 0.0,
    }

    total = len(processed)
    if total <= 0:
        return result

    # Если whole-file attack уже доказан, benign suppression не включаем.
    if flood_info.get("flood_like_verdict") is not None:
        return result

    if scan_info.get("scan_like_verdict") is not None:
        return result

    class_counts = Counter(str(item.get("final_predicted_class") or "Unknown") for item in processed)

    benign_count = int(class_counts.get("Benign", 0))
    suspicious_count = total - benign_count

    benign_ratio = benign_count / total
    suspicious_ratio = suspicious_count / total

    result["benign_ratio"] = benign_ratio
    result["suspicious_ratio"] = suspicious_ratio

    # Сильные классы нельзя бездумно подавлять.
    # Но единичный слабый DoS/Brute Force в benign-dominant файле не должен ломать весь benign-layer.
    strong_classes = {"DDoS", "DoS", "Brute Force", "Bot"}
    strong_attack_rows = sum(int(class_counts.get(cls, 0)) for cls in strong_classes)
    result["strong_attack_rows"] = strong_attack_rows

    strong_attack_ratio = strong_attack_rows / total if total else 0.0

    if strong_attack_rows > 2 and strong_attack_ratio >= 0.01:
        return result

    flood_targets = flood_info.get("flood_targets_preview") or []
    scan_pairs = scan_info.get("scan_pairs_preview") or []

    dominant_target_share = 0.0
    dominant_pair_share = 0.0

    if flood_targets and isinstance(flood_targets[0], dict):
        dominant_target_share = float(flood_targets[0].get("target_share") or 0.0)

    if scan_pairs and isinstance(scan_pairs[0], dict):
        dominant_pair_share = float(scan_pairs[0].get("pair_share") or 0.0)

    result["dominant_target_share"] = dominant_target_share
    result["dominant_pair_share"] = dominant_pair_share

    # Если есть сильная концентрация, это уже не бытовой шум.
    # Но DNS к локальному роутеру может иметь высокую концентрацию — это отдельно проверяется ниже.
    if dominant_target_share >= 0.70 or dominant_pair_share >= 0.70:
        return result

    # Главная правка против ложных Mixed suspicious на обычном live-трафике.
    # Было слишком жестко примерно 0.84 / 0.16.
    if benign_ratio < 0.75:
        return result

    if suspicious_ratio > 0.30:
        return result

    # Проверяем, что suspicious rows похожи на слабый сетевой шум, а не на явный attack pattern.
    weak_suspicious = 0
    for item in processed:
        pred = str(item.get("final_predicted_class") or "")
        if pred == "Benign":
            continue

        shape = _extract_flow_shape(item)
        if _is_benign_noise_candidate(item, shape, result):
            weak_suspicious += 1

    weak_ratio = weak_suspicious / suspicious_count if suspicious_count else 1.0

    # Если большинство suspicious rows выглядят как DNS/TLS/QUIC/local-router noise,
    # разрешаем benign-dominant режим.
    if suspicious_count > 0 and weak_ratio < 0.60:
        return result

    result["benign_dominant_applied"] = True
    result["benign_dominant_reason"] = (
        f"Benign-dominant traffic: {benign_count}/{total} flows are Benign "
        f"({benign_ratio * 100:.1f}%), and remaining suspicious flows are weak/noise-like."
    )

    return result

def _is_auth_like_service(shape: Dict[str, Any]) -> bool:
    dst_port = int(shape.get("dst_port", 0) or 0)
    return dst_port in AUTH_RELATED_PORTS


def _is_benign_noise_candidate(
    item: Dict[str, Any],
    shape: Dict[str, Any],
    benign_info: Dict[str, Any],
) -> bool:
    pred = str(item.get("final_predicted_class") or "")
    if pred == "Benign":
        return False

    src_ip = str(shape.get("src_ip") or "")
    dst_ip = str(shape.get("dst_ip") or "")
    src_port = _safe_int(shape.get("src_port", 0))
    dst_port = _safe_int(shape.get("dst_port", 0))
    protocol = _safe_int(shape.get("protocol", 0))

    total_pkts = _total_pkts(shape)
    total_bytes = _total_bytes(shape)

    raw_response = item.get("raw_response", {}) or {}
    observed_context = raw_response.get("observed_context", {}) or {}

    l7_label = str(
        observed_context.get("l7_label_inferred")
        or observed_context.get("l7_label")
        or ""
    ).lower()

    mapping_strategy = str(observed_context.get("mapping_strategy") or "").lower()
    l7_confidence = str(observed_context.get("l7_confidence") or "").lower()

    # 1. Локальный DNS к роутеру/резолверу — типичный false positive в live.
    if dst_port == 53 and protocol in {6, 17}:
        if dst_ip.startswith("192.168.") or dst_ip.startswith("10.") or dst_ip.startswith("172."):
            return True
        if total_pkts <= 12 and total_bytes <= 4096:
            return True

    # 2. Multicast / service discovery: mDNS, SSDP.
    if dst_port in {1900, 5353} and protocol == 17:
        return True

    if dst_ip.startswith("224.") or dst_ip.startswith("239."):
        return True

    # 3. Обычный web/TLS/QUIC шум на 443.
    if dst_port == 443 and protocol in {6, 17}:
        if l7_label in {"tls", "quic", "unknown", "flood_like_tcp", "flood_like_udp"}:
            if total_pkts <= 40 and total_bytes <= 100_000:
                return True

    # 4. Короткие fallback/compat строки часто дают FP на дереве.
    if mapping_strategy in {"fallback", "compat"}:
        if l7_label in BENIGNISH_L7_LABELS:
            if total_pkts <= 30 and total_bytes <= 50_000:
                return True

    # 5. Единичные слабые scanning/recon/password в benign-dominant файле.
    if pred in {"scanning", "Reconnaissance", "password"}:
        if dst_port in COMMON_BENIGN_SERVICE_PORTS:
            if total_pkts <= 30 and total_bytes <= 50_000:
                return True

    # 6. Единичный слабый DoS/Brute Force можно подавить только в benign-dominant режиме
    # и только если он не похож на реальный auth/service attack.
    if pred in {"DoS", "Brute Force"}:
        if dst_port not in AUTH_RELATED_PORTS:
            if total_pkts <= 12 and total_bytes <= 20_000:
                return True

    return False


def _build_final_file_verdict(
    processed: List[Dict[str, Any]],
    flood_info: Dict[str, Any],
    scan_info: Dict[str, Any],
    benign_info: Dict[str, Any],
) -> Dict[str, Any]:
    total_items = len(processed)
    class_counts = Counter(str(item.get("final_predicted_class") or "Unknown") for item in processed)

    benign_count = int(class_counts.get("Benign", 0))
    suspicious_count = total_items - benign_count

    benign_ratio = benign_count / total_items if total_items else 0.0
    suspicious_ratio = suspicious_count / total_items if total_items else 0.0

    if total_items <= 0:
        return {
            "final_file_verdict": None,
            "final_file_reason": None,
        }

    if flood_info.get("flood_like_verdict"):
        return {
            "final_file_verdict": flood_info.get("flood_like_verdict"),
            "final_file_reason": flood_info.get("flood_like_reason"),
        }

    if scan_info.get("scan_like_verdict"):
        return {
            "final_file_verdict": scan_info.get("scan_like_verdict"),
            "final_file_reason": scan_info.get("scan_like_reason"),
        }

    if suspicious_count == 0:
        return {
            "final_file_verdict": "Benign",
            "final_file_reason": f"All {total_items}/{total_items} flows are classified as Benign.",
        }

    if benign_info.get("benign_dominant_applied"):
        return {
            "final_file_verdict": "Benign-dominant with minor suspicious noise",
            "final_file_reason": (
                f"Most flows are Benign ({benign_count}/{total_items}, "
                f"{benign_ratio * 100:.1f}%). "
                f"Remaining {suspicious_count}/{total_items} suspicious flows look weak/noise-like, "
                f"and no whole-file flood/scan pattern was detected."
            ),
        }

    # Дополнительная страховка: если benign очень доминирует, но suppression не сработал
    # из-за смешанного состава weak rows, не надо сразу делать medium incident.
    if benign_ratio >= 0.80 and suspicious_ratio <= 0.20:
        return {
            "final_file_verdict": "Benign-dominant with minor suspicious noise",
            "final_file_reason": (
                f"Benign traffic dominates ({benign_count}/{total_items}, "
                f"{benign_ratio * 100:.1f}%). "
                f"{suspicious_count}/{total_items} suspicious flows remain, "
                f"but no whole-file flood/scan pattern was detected."
            ),
        }

    if _is_low_risk_web_microflow_pattern(flood_info, scan_info):
        return {
            "final_file_verdict": "Benign-dominant with minor suspicious noise",
            "final_file_reason": (
                f"Most suspicious activity is concentrated in short HTTPS microflows "
                f"to a single external 443/tcp destination. "
                f"No whole-file flood/scan pattern was detected, so this is treated "
                f"as low-risk web microflow noise. "
                f"{suspicious_count}/{total_items} suspicious flows remain."
            ),
        }

    return {
        "final_file_verdict": "Mixed suspicious traffic",
        "final_file_reason": (
            f"No whole-file flood/scan verdict detected, but "
            f"{suspicious_count}/{total_items} suspicious flows remain."
        ),
    }  
    


def _is_low_risk_web_microflow_pattern(
    flood_info: Dict[str, Any],
    scan_info: Dict[str, Any],
) -> bool:
    if flood_info.get("flood_like_verdict") is not None:
        return False

    if scan_info.get("scan_like_verdict") is not None:
        return False

    flood_targets = flood_info.get("flood_targets_preview") or []
    scan_pairs = scan_info.get("scan_pairs_preview") or []

    top_target = flood_targets[0] if flood_targets and isinstance(flood_targets[0], dict) else {}
    top_pair = scan_pairs[0] if scan_pairs and isinstance(scan_pairs[0], dict) else {}

    dst_port = int(top_target.get("dst_port") or 0)
    protocol = int(top_target.get("protocol") or 0)
    target_share = float(top_target.get("target_share") or 0.0)
    flow_count = int(top_target.get("flow_count") or 0)
    microflow_ratio = float(top_target.get("microflow_ratio") or 0.0)
    unique_src_ips = int(top_target.get("unique_src_ips") or 0)

    unique_dst_ports = int(top_pair.get("unique_dst_ports") or 0)
    probe_like_ratio = float(top_pair.get("probe_like_ratio") or 0.0)

    return (
        dst_port == 443
        and protocol == 6
        and unique_src_ips <= 1
        and unique_dst_ports <= 1
        and 2 <= flow_count <= 12
        and target_share <= 0.30
        and microflow_ratio >= 0.80
        and probe_like_ratio >= 0.80
    )


def apply_guardrails(items: List[Dict[str, Any]]) -> Dict[str, Any]:
    processed: List[Dict[str, Any]] = []

    for item in items:
        new_item = dict(item)
        original_class = item.get("predicted_class")
        new_item["original_predicted_class"] = original_class
        new_item["final_predicted_class"] = original_class
        new_item["suppressed_by_guardrail"] = False
        new_item["suppression_reason"] = None
        processed.append(new_item)

    # 1. Точечное suppress для известного benign DNS-шумa
    for item in processed:
        shape = _extract_flow_shape(item)
        pred = str(item.get("final_predicted_class"))

        if (
            pred == "scanning"
            and shape["protocol"] == 17
            and shape["dst_port"] == 53
            and _total_pkts(shape) <= 4
            and _total_bytes(shape) <= 512
        ):
            item["final_predicted_class"] = "Benign"
            item["suppressed_by_guardrail"] = True
            item["suppression_reason"] = (
                "Suppressed scanning FP: small DNS exchange to UDP/53 in PCAP V1 mode"
            )

    # 2. Whole-file flood / DoS / DDoS / slowloris uplift
    target_info = _aggregate_target_signals(processed)
    flood_info = _detect_flood_like(target_info)

    if flood_info["flood_like_verdict"] in {"DoS", "DDoS"}:
        target = flood_info["dominant_target"]
        target_ip = str(target["dst_ip"])
        target_port = int(target["dst_port"])
        target_protocol = int(target["protocol"])

        for item in processed:
            shape = _extract_flow_shape(item)
            if (
                str(shape["dst_ip"]) == target_ip
                and int(shape["dst_port"]) == target_port
                and int(shape["protocol"]) == target_protocol
            ):
                item["final_predicted_class"] = flood_info["flood_like_verdict"]

    # 3. Whole-file scan uplift
    scan_info = _aggregate_scan_signals(processed)

    if scan_info["scan_like_verdict"] == "scanning":
        pair = scan_info["dominant_pair"]
        pair_src = str(pair["src_ip"])
        pair_dst = str(pair["dst_ip"])
        pair_proto = int(pair["protocol"])

        for item in processed:
            shape = _extract_flow_shape(item)
            if (
                str(shape["src_ip"]) == pair_src
                and str(shape["dst_ip"]) == pair_dst
                and int(shape["protocol"]) == pair_proto
                and _is_probe_like_tcp(shape)
            ):
                item["final_predicted_class"] = "scanning"

    # 4. Benign-dominant suppression
    benign_info = _detect_benign_dominant(
        processed=processed,
        flood_info=flood_info,
        scan_info=scan_info,
    )

    benign_noise_suppressed_count = 0

    if benign_info["benign_dominant_applied"]:
        for item in processed:
            shape = _extract_flow_shape(item)

            if _is_benign_noise_candidate(item, shape, benign_info):
                if item.get("final_predicted_class") != "Benign":
                    item["final_predicted_class"] = "Benign"
                    item["suppressed_by_guardrail"] = True
                    item["suppression_reason"] = (
                        "Benign-dominant suppression: weak suspicious row in benign-looking file"
                    )
                    benign_noise_suppressed_count += 1


    final_verdict = _build_final_file_verdict(
    processed=processed,
    flood_info=flood_info,
    scan_info=scan_info,
    benign_info=benign_info,
    )


    original_counts = _class_counter(processed, "original_predicted_class")
    final_counts = _class_counter(processed, "final_predicted_class")

    original_suspicious_count = len(processed) - original_counts.get("Benign", 0)
    final_suspicious_count = len(processed) - final_counts.get("Benign", 0)

    has_whole_file_attack_verdict = (
        flood_info["flood_like_verdict"] is not None
        or scan_info["scan_like_verdict"] is not None
    )

    if has_whole_file_attack_verdict:
        suspicious_reduction_count = None
        suspicious_reduction_ratio = None
    else:
        suspicious_reduction_count = original_suspicious_count - final_suspicious_count
        suspicious_reduction_ratio = (
            suspicious_reduction_count / original_suspicious_count
            if original_suspicious_count > 0 else 0.0
        )


    summary = {
        "total_items": len(processed),

        "original_class_counts": original_counts,
        "final_class_counts": final_counts,
        "original_suspicious_count": original_suspicious_count,
        "final_suspicious_count": final_suspicious_count,
        "suspicious_reduction_count": suspicious_reduction_count,
        "suspicious_reduction_ratio": (
                round(suspicious_reduction_ratio, 6)
                if suspicious_reduction_ratio is not None else None
            ),

        "suppressed_count": sum(1 for x in processed if x.get("suppressed_by_guardrail")),

        "flood_uplift_applied": flood_info["flood_like_verdict"] is not None,
        "flood_like_verdict": flood_info["flood_like_verdict"],
        "flood_like_reason": flood_info["flood_like_reason"],
        "flood_targets_preview": target_info.get("all_targets_preview", [])[:5],

        "scan_uplift_applied": scan_info["scan_like_verdict"] is not None,
        "scan_like_verdict": scan_info["scan_like_verdict"],
        "scan_like_reason": scan_info["scan_like_reason"],
        "scan_pairs_preview": scan_info.get("all_pairs_preview", [])[:5],

        "benign_dominant_applied": benign_info["benign_dominant_applied"],
        "benign_dominant_reason": benign_info["benign_dominant_reason"],
        "benign_noise_suppressed_count": benign_noise_suppressed_count,

        "benign_ratio_at_benign_check": benign_info.get("benign_ratio", 0.0),
        "suspicious_ratio_at_benign_check": benign_info.get("suspicious_ratio", 0.0),
        "strong_attack_rows_at_benign_check": benign_info.get("strong_attack_rows", 0),
        "effective_dominant_target_share_at_benign_check": benign_info.get("effective_dominant_target_share", 0.0),
        "effective_dominant_pair_share_at_benign_check": benign_info.get("effective_dominant_pair_share", 0.0),

        "final_file_verdict": final_verdict["final_file_verdict"],
        "final_file_reason": final_verdict["final_file_reason"],
}

    return {
    "items": processed,
    "postprocess_summary": summary,
    }

# ============================================================
# ATLAS-GEN ATTACK PATTERN DETECTORS V1
# This wrapper keeps the existing apply_guardrails() logic,
# then adds session/window-level detectors for controlled demos:
# - inbound port scan
# - inbound flood
# - outbound response fan-out caused by spoofed-source flood
# - slowloris-like DoS
# ============================================================

import ipaddress as _ag_ipaddress
from collections import Counter as _ag_Counter, defaultdict as _ag_defaultdict


def _ag_safe_int(value, default=0):
    try:
        return int(float(value or default))
    except Exception:
        return default


def _ag_safe_float(value, default=0.0):
    try:
        return float(value or default)
    except Exception:
        return default


def _ag_is_private_ip(value) -> bool:
    try:
        ip = _ag_ipaddress.ip_address(str(value))
        return bool(ip.is_private or ip.is_loopback or ip.is_link_local)
    except Exception:
        return False


def _ag_shape_list(processed):
    shapes = []

    for idx, item in enumerate(processed or []):
        try:
            shape = _extract_flow_shape(item)
        except Exception:
            continue

        if not isinstance(shape, dict):
            continue

        shape["_item_index"] = idx
        shapes.append(shape)

    return shapes


def _ag_total_pkts(shape):
    try:
        return int(_total_pkts(shape))
    except Exception:
        return (
            _ag_safe_int(shape.get("in_pkts"))
            + _ag_safe_int(shape.get("out_pkts"))
            + _ag_safe_int(shape.get("IN_PKTS"))
            + _ag_safe_int(shape.get("OUT_PKTS"))
        )


def _ag_total_bytes(shape):
    try:
        return int(_total_bytes(shape))
    except Exception:
        return (
            _ag_safe_int(shape.get("in_bytes"))
            + _ag_safe_int(shape.get("out_bytes"))
            + _ag_safe_int(shape.get("IN_BYTES"))
            + _ag_safe_int(shape.get("OUT_BYTES"))
        )


def _ag_duration_ms(shape):
    for key in (
        "flow_duration_ms",
        "duration_ms",
        "FLOW_DURATION_MILLISECONDS",
        "flow_duration_milliseconds",
    ):
        if key in shape:
            return _ag_safe_float(shape.get(key), 0.0)
    return 0.0


def _ag_class_counts(processed, field_name):
    counter = _ag_Counter()

    for item in processed or []:
        counter[str(item.get(field_name) or "Unknown")] += 1

    return dict(counter)


def _ag_update_summary_counts(summary, processed):
    final_counts = _ag_class_counts(processed, "final_predicted_class")
    total_items = len(processed or [])
    benign_count = int(final_counts.get("Benign", 0))
    suspicious_count = max(total_items - benign_count, 0)

    summary["final_class_counts"] = final_counts
    summary["final_suspicious_count"] = suspicious_count
    summary["suppressed_count"] = int(
        sum(1 for item in processed or [] if item.get("suppressed_by_guardrail"))
    )

    return summary


def _ag_mark_items(processed, item_indices, verdict, reason):
    index_set = set(item_indices or [])

    for idx, item in enumerate(processed or []):
        if idx not in index_set:
            continue

        old_class = item.get("final_predicted_class")
        item["final_predicted_class"] = verdict
        item["attack_pattern_override"] = True
        item["attack_pattern_previous_class"] = old_class
        item["attack_pattern_reason"] = reason


def _ag_detect_outbound_response_fanout(processed):
    shapes = _ag_shape_list(processed)
    total = len(shapes)

    result = {
        "applied": False,
        "pattern_type": None,
        "verdict": None,
        "reason": None,
        "details": {},
        "item_indices": [],
        "score": 0.0,
    }

    if total < 300:
        return result

    by_src = _ag_defaultdict(list)

    for shape in shapes:
        src_ip = str(shape.get("src_ip") or "")
        dst_ip = str(shape.get("dst_ip") or "")
        proto = _ag_safe_int(shape.get("protocol"))

        if not src_ip or not dst_ip:
            continue

        # Local/private host talking to a very large number of external IPs.
        if _ag_is_private_ip(src_ip) and not _ag_is_private_ip(dst_ip) and proto in {1, 6, 17}:
            by_src[src_ip].append(shape)

    if not by_src:
        return result

    src_ip, flows = max(by_src.items(), key=lambda kv: len(kv[1]))

    flow_count = len(flows)
    unique_dst_ips = len({str(f.get("dst_ip") or "") for f in flows})
    unique_dst_ports = len({_ag_safe_int(f.get("dst_port")) for f in flows})
    protocols = _ag_Counter(_ag_safe_int(f.get("protocol")) for f in flows)

    src_share = flow_count / total if total else 0.0
    fanout_ratio = unique_dst_ips / flow_count if flow_count else 0.0
    tcp_ratio = protocols.get(6, 0) / flow_count if flow_count else 0.0
    icmp_ratio = protocols.get(1, 0) / flow_count if flow_count else 0.0

    # This catches the pattern seen in Emulation attack.pcap:
    # local Windows host responds to a huge set of spoofed/random external IPs.
    strong_fanout = (
        flow_count >= 500
        and unique_dst_ips >= 150
        and src_share >= 0.30
        and fanout_ratio >= 0.25
        and (tcp_ratio >= 0.50 or icmp_ratio >= 0.20)
    )

    if not strong_fanout:
        return result

    verdict = "DDoS" if flow_count >= 1000 and unique_dst_ips >= 500 else "scanning"

    item_indices = [int(f.get("_item_index")) for f in flows]

    result.update(
        {
            "applied": True,
            "pattern_type": "outbound_response_fanout",
            "verdict": verdict,
            "reason": (
                f"Outbound response fan-out detected: local host {src_ip} produced "
                f"{flow_count}/{total} flows to {unique_dst_ips} unique destination IPs. "
                f"This is consistent with spoofed-source flood/scan emulation or high-volume "
                f"response fan-out, not normal browsing traffic."
            ),
            "details": {
                "src_ip": src_ip,
                "flow_count": flow_count,
                "total_items": total,
                "src_share": round(src_share, 6),
                "unique_dst_ips": unique_dst_ips,
                "unique_dst_ports": unique_dst_ports,
                "fanout_ratio": round(fanout_ratio, 6),
                "tcp_ratio": round(tcp_ratio, 6),
                "icmp_ratio": round(icmp_ratio, 6),
                "protocol_counts": dict(protocols),
            },
            "item_indices": item_indices,
            "score": min(1.0, src_share + fanout_ratio),
        }
    )

    return result


def _ag_detect_inbound_port_scan(processed):
    shapes = _ag_shape_list(processed)
    total = len(shapes)

    result = {
        "applied": False,
        "pattern_type": None,
        "verdict": None,
        "reason": None,
        "details": {},
        "item_indices": [],
        "score": 0.0,
    }

    if total < 20:
        return result

    by_pair = _ag_defaultdict(list)

    for shape in shapes:
        src_ip = str(shape.get("src_ip") or "")
        dst_ip = str(shape.get("dst_ip") or "")
        proto = _ag_safe_int(shape.get("protocol"))

        if proto != 6:
            continue

        if not src_ip or not dst_ip:
            continue

        # Typical Nmap: one attacker host -> one target host -> many destination ports.
        if _ag_is_private_ip(dst_ip):
            by_pair[(src_ip, dst_ip)].append(shape)

    if not by_pair:
        return result

    pair, flows = max(by_pair.items(), key=lambda kv: len(kv[1]))
    src_ip, dst_ip = pair

    flow_count = len(flows)
    unique_dst_ports = len({_ag_safe_int(f.get("dst_port")) for f in flows if _ag_safe_int(f.get("dst_port")) > 0})
    pair_share = flow_count / total if total else 0.0

    probe_like = 0
    for f in flows:
        pkts = _ag_total_pkts(f)
        bytes_ = _ag_total_bytes(f)
        if pkts <= 6 and bytes_ <= 2000:
            probe_like += 1

    probe_like_ratio = probe_like / flow_count if flow_count else 0.0

    strong_scan = (
        flow_count >= 30
        and unique_dst_ports >= 15
        and pair_share >= 0.10
        and probe_like_ratio >= 0.30
    )

    if not strong_scan:
        return result

    # Recon vs Scan separation:
    # - scanning: moderate multi-port sweep / service discovery
    # - Reconnaissance: aggressive high-cardinality probing, e.g. broad Nmap -A/-O/-p- style behavior
    aggressive_recon = (
        unique_dst_ports >= 500
        and flow_count >= 700
        and pair_share >= 0.10
        and probe_like_ratio >= 0.30
    )

    verdict = "Reconnaissance" if aggressive_recon else "scanning"
    pattern_type = "aggressive_reconnaissance" if aggressive_recon else "inbound_port_scan"

    if aggressive_recon:
        reason = (
            f"Aggressive reconnaissance detected: {src_ip} contacted {dst_ip} across "
            f"{unique_dst_ports} destination ports in {flow_count} flows "
            f"(probe_like_ratio={probe_like_ratio:.3f}, pair_share={pair_share:.1%})."
        )
        score = min(1.0, pair_share + (unique_dst_ports / 5000.0))
    else:
        reason = (
            f"Inbound port scan detected: {src_ip} contacted {dst_ip} across "
            f"{unique_dst_ports} destination ports in {flow_count} flows."
        )
        score = min(1.0, pair_share + (unique_dst_ports / 100.0))

    item_indices = [int(f.get("_item_index")) for f in flows]

    result.update(
        {
            "applied": True,
            "pattern_type": pattern_type,
            "verdict": verdict,
            "reason": reason,
            "details": {
                "src_ip": src_ip,
                "dst_ip": dst_ip,
                "protocol": 6,
                "flow_count": flow_count,
                "total_items": total,
                "pair_share": round(pair_share, 6),
                "unique_dst_ports": unique_dst_ports,
                "probe_like_ratio": round(probe_like_ratio, 6),
                "scan_depth": "aggressive_reconnaissance" if aggressive_recon else "basic_port_scan",
                "thresholds": {
                    "recon_unique_dst_ports_min": 500,
                    "recon_flow_count_min": 700,
                    "scan_unique_dst_ports_min": 15,
                    "scan_flow_count_min": 30,
                },
            },
            "item_indices": item_indices,
            "score": score,
        }
    )

    return result


def _ag_detect_inbound_flood(processed):
    shapes = _ag_shape_list(processed)
    total = len(shapes)

    result = {
        "applied": False,
        "pattern_type": None,
        "verdict": None,
        "reason": None,
        "details": {},
        "item_indices": [],
        "score": 0.0,
    }

    if total < 100:
        return result

    by_target = _ag_defaultdict(list)

    for shape in shapes:
        dst_ip = str(shape.get("dst_ip") or "")
        dst_port = _ag_safe_int(shape.get("dst_port"))
        proto = _ag_safe_int(shape.get("protocol"))

        if not dst_ip:
            continue

        if proto not in {6, 17}:
            continue

        if _ag_is_private_ip(dst_ip):
            by_target[(dst_ip, dst_port, proto)].append(shape)

    if not by_target:
        return result

    target, flows = max(by_target.items(), key=lambda kv: len(kv[1]))
    dst_ip, dst_port, proto = target

    flow_count = len(flows)
    unique_src_ips = len({str(f.get("src_ip") or "") for f in flows})
    target_share = flow_count / total if total else 0.0

    single_packet = 0
    microflow = 0

    for f in flows:
        pkts = _ag_total_pkts(f)
        bytes_ = _ag_total_bytes(f)

        if pkts <= 1:
            single_packet += 1
        if pkts <= 3 and bytes_ <= 1500:
            microflow += 1

    single_packet_ratio = single_packet / flow_count if flow_count else 0.0
    microflow_ratio = microflow / flow_count if flow_count else 0.0

    strong_ddos = (
        flow_count >= 300
        and unique_src_ips >= 50
        and target_share >= 0.20
        and (single_packet_ratio >= 0.30 or microflow_ratio >= 0.40)
    )

    strong_dos = (
        flow_count >= 500
        and target_share >= 0.45
        and (single_packet_ratio >= 0.30 or microflow_ratio >= 0.40)
    )

    if not (strong_ddos or strong_dos):
        return result

    verdict = "DDoS" if unique_src_ips >= 50 else "DoS"
    item_indices = [int(f.get("_item_index")) for f in flows]

    result.update(
        {
            "applied": True,
            "pattern_type": "inbound_flood",
            "verdict": verdict,
            "reason": (
                f"Inbound flood detected against {dst_ip}:{dst_port}/proto {proto}: "
                f"{flow_count}/{total} flows, {unique_src_ips} unique source IPs, "
                f"target_share={target_share:.1%}."
            ),
            "details": {
                "dst_ip": dst_ip,
                "dst_port": dst_port,
                "protocol": proto,
                "flow_count": flow_count,
                "total_items": total,
                "unique_src_ips": unique_src_ips,
                "target_share": round(target_share, 6),
                "single_packet_ratio": round(single_packet_ratio, 6),
                "microflow_ratio": round(microflow_ratio, 6),
            },
            "item_indices": item_indices,
            "score": min(1.0, target_share + (unique_src_ips / 1000.0)),
        }
    )

    return result


def _ag_detect_slowloris_like(processed):
    shapes = _ag_shape_list(processed)
    total = len(shapes)

    result = {
        "applied": False,
        "pattern_type": None,
        "verdict": None,
        "reason": None,
        "details": {},
        "item_indices": [],
        "score": 0.0,
    }

    if total < 30:
        return result

    by_target = _ag_defaultdict(list)

    for shape in shapes:
        dst_ip = str(shape.get("dst_ip") or "")
        dst_port = _ag_safe_int(shape.get("dst_port"))
        proto = _ag_safe_int(shape.get("protocol"))

        if proto != 6:
            continue

        if dst_port not in {80, 8080, 8000, 8888}:
            continue

        if _ag_is_private_ip(dst_ip):
            by_target[(dst_ip, dst_port)].append(shape)

    if not by_target:
        return result

    target, flows = max(by_target.items(), key=lambda kv: len(kv[1]))
    dst_ip, dst_port = target

    flow_count = len(flows)
    target_share = flow_count / total if total else 0.0

    slow_like = []
    durations = []

    for f in flows:
        pkts = _ag_total_pkts(f)
        bytes_ = _ag_total_bytes(f)
        duration = _ag_duration_ms(f)

        durations.append(duration)

        # Slowloris-like: long-lived or semi-long TCP sessions with low volume.
        if duration >= 8000 and pkts <= 30 and bytes_ <= 30000:
            slow_like.append(f)

    slow_count = len(slow_like)
    slow_ratio = slow_count / flow_count if flow_count else 0.0
    avg_duration_ms = sum(durations) / len(durations) if durations else 0.0

    strong_slowloris = (
        flow_count >= 50
        and slow_count >= 30
        and slow_ratio >= 0.40
        and avg_duration_ms >= 5000
    )

    if not strong_slowloris:
        return result

    item_indices = [int(f.get("_item_index")) for f in flows]

    result.update(
        {
            "applied": True,
            "pattern_type": "slowloris_like_dos",
            "verdict": "DoS",
            "reason": (
                f"Slowloris-like DoS detected against {dst_ip}:{dst_port}: "
                f"{slow_count}/{flow_count} TCP flows are long-lived and low-volume."
            ),
            "details": {
                "dst_ip": dst_ip,
                "dst_port": dst_port,
                "flow_count": flow_count,
                "total_items": total,
                "target_share": round(target_share, 6),
                "slow_count": slow_count,
                "slow_ratio": round(slow_ratio, 6),
                "avg_duration_ms": round(avg_duration_ms, 3),
            },
            "item_indices": item_indices,
            "score": min(1.0, target_share + slow_ratio),
        }
    )

    return result


def _ag_choose_best_attack_pattern(processed):
    candidates = [
        _ag_detect_inbound_flood(processed),
        _ag_detect_slowloris_like(processed),
        _ag_detect_inbound_port_scan(processed),
        _ag_detect_outbound_response_fanout(processed),
    ]

    applied = [x for x in candidates if x.get("applied")]

    if not applied:
        return {
            "applied": False,
            "pattern_type": None,
            "verdict": None,
            "reason": None,
            "details": {},
            "item_indices": [],
            "score": 0.0,
        }

    # Priority: DDoS/DoS first, scanning after.
    priority = {"DDoS": 4, "DoS": 3, "Reconnaissance": 2, "scanning": 1}

    return sorted(
        applied,
        key=lambda x: (priority.get(str(x.get("verdict")), 0), float(x.get("score") or 0.0)),
        reverse=True,
    )[0]


def _ag_apply_attack_pattern_overlay(result):
    if not isinstance(result, dict):
        return result

    processed = result.get("items") or result.get("processed_items") or []

    if not isinstance(processed, list) or not processed:
        return result

    summary = result.get("summary") or result.get("postprocess_summary")

    if not isinstance(summary, dict):
        # Some older code returns the summary itself.
        summary = result

    pattern = _ag_choose_best_attack_pattern(processed)

    summary["attack_pattern_applied"] = bool(pattern.get("applied"))
    summary["attack_pattern_type"] = pattern.get("pattern_type")
    summary["attack_pattern_details"] = pattern.get("details") or {}

    if not pattern.get("applied"):
        return result

    verdict = str(pattern.get("verdict") or "Mixed suspicious traffic")
    reason = str(pattern.get("reason") or "Attack-like pattern detected at PCAP/window level.")

    _ag_mark_items(
        processed=processed,
        item_indices=pattern.get("item_indices") or [],
        verdict=verdict,
        reason=reason,
    )

    summary["final_file_verdict"] = verdict
    summary["final_file_reason"] = reason
    
    summary["benign_dominant_applied"] = False
    summary["benign_dominant_reason"] = (
        "Benign-dominant suppression was overridden by a stronger attack-pattern detector."
    )

    # Make the existing alerting layer understand this as strong evidence.
    if verdict in {"DDoS", "DoS"}:
        summary["flood_uplift_applied"] = True
        summary["flood_like_verdict"] = verdict
        summary["flood_like_reason"] = reason

    if verdict in {"scanning", "Reconnaissance"}:
        summary["scan_uplift_applied"] = True
        summary["scan_like_verdict"] = verdict
        summary["scan_like_reason"] = reason

    _ag_update_summary_counts(summary, processed)

    return result


_apply_guardrails_before_attack_detectors_v1 = apply_guardrails


def apply_guardrails(items):
    base_result = _apply_guardrails_before_attack_detectors_v1(items)
    return _ag_apply_attack_pattern_overlay(base_result)


# ============================================================
# ATLAS-GEN MULTI ATTACK PATTERN OVERLAY V2
# Adds multi-label attack summary for mixed PCAP sessions.
# V1 chooses the strongest primary pattern; V2 keeps the full list.
# ============================================================

_apply_guardrails_before_multi_attack_overlay_v2 = apply_guardrails


def _ag_collect_attack_patterns_v2(processed):
    candidates = [
        _ag_detect_inbound_flood(processed),
        _ag_detect_slowloris_like(processed),
        _ag_detect_inbound_port_scan(processed),
        _ag_detect_outbound_response_fanout(processed),
    ]

    applied = [x for x in candidates if x.get("applied")]

    priority = {"DDoS": 4, "DoS": 3, "Reconnaissance": 2, "scanning": 1}

    applied = sorted(
        applied,
        key=lambda x: (
            priority.get(str(x.get("verdict")), 0),
            float(x.get("score") or 0.0),
        ),
        reverse=True,
    )

    return applied


def _ag_pattern_public_payload_v2(pattern):
    return {
        "pattern_type": pattern.get("pattern_type"),
        "verdict": pattern.get("verdict"),
        "reason": pattern.get("reason"),
        "score": pattern.get("score"),
        "details": pattern.get("details") or {},
    }


def _ag_apply_multi_attack_overlay_v2(result):
    if not isinstance(result, dict):
        return result

    processed = result.get("items") or result.get("processed_items") or []

    if not isinstance(processed, list) or not processed:
        return result

    summary = result.get("summary") or result.get("postprocess_summary")

    if not isinstance(summary, dict):
        summary = result

    applied = _ag_collect_attack_patterns_v2(processed)

    summary["attack_patterns_detected"] = [
        _ag_pattern_public_payload_v2(pattern) for pattern in applied
    ]

    summary["detected_attack_types"] = sorted(
        list({str(pattern.get("verdict")) for pattern in applied if pattern.get("verdict")})
    )

    if not applied:
        summary["primary_attack_verdict"] = None
        summary["multi_attack_detected"] = False
        return result

    primary = applied[0]
    primary_verdict = str(primary.get("verdict") or "Mixed suspicious traffic")

    summary["primary_attack_verdict"] = primary_verdict
    summary["multi_attack_detected"] = len(applied) > 1

    # Mark items for every detected pattern, not only the primary one.
    for pattern in applied:
        verdict = str(pattern.get("verdict") or "Mixed suspicious traffic")
        reason = str(pattern.get("reason") or "Attack-like pattern detected.")

        _ag_mark_items(
            processed=processed,
            item_indices=pattern.get("item_indices") or [],
            verdict=verdict,
            reason=reason,
        )

    # If several different patterns exist, do not collapse the file into DDoS only.
    if len(applied) > 1:
        attack_types = summary["detected_attack_types"]
        pattern_types = [
            str(pattern.get("pattern_type"))
            for pattern in applied
            if pattern.get("pattern_type")
        ]

        summary["final_file_verdict"] = "Mixed attack-like traffic"
        summary["final_file_reason"] = (
            "Multiple attack-like patterns detected in the same PCAP/window: "
            f"attack_types={attack_types}, patterns={pattern_types}. "
            f"Primary operational verdict is {primary_verdict}."
        )
    else:
        summary["final_file_verdict"] = primary_verdict
        summary["final_file_reason"] = str(
            primary.get("reason") or "Attack-like pattern detected."
        )

    # Strong evidence flags for existing risk/alert logic.
    if any(str(pattern.get("verdict")) in {"DDoS", "DoS"} for pattern in applied):
        summary["flood_uplift_applied"] = True
        summary["flood_like_verdict"] = primary_verdict if primary_verdict in {"DDoS", "DoS"} else "DoS"
        summary["flood_like_reason"] = summary["final_file_reason"]

    scan_or_recon_patterns = [
        pattern for pattern in applied
        if str(pattern.get("verdict")) in {"scanning", "Reconnaissance"}
    ]
    if scan_or_recon_patterns:
        summary["scan_uplift_applied"] = True
        summary["scan_like_verdict"] = (
            "Reconnaissance"
            if any(str(pattern.get("verdict")) == "Reconnaissance" for pattern in scan_or_recon_patterns)
            else "scanning"
        )
        summary["scan_like_reason"] = summary["final_file_reason"]

    # Attack detector overrides benign-dominant interpretation.
    summary["benign_dominant_applied"] = False
    summary["benign_dominant_reason"] = (
        "Benign-dominant suppression was overridden by attack-pattern detector(s)."
    )

    _ag_update_summary_counts(summary, processed)

    return result


def apply_guardrails(items):
    base_result = _apply_guardrails_before_multi_attack_overlay_v2(items)
    return _ag_apply_multi_attack_overlay_v2(base_result)

# ATLAS-GEN LIVE PRODUCT FIX V3
# Adds single-source service-pressure detection after the existing guardrails.
# This catches high-volume TCP connection pressure against web services where
# the ML model can label every individual flow as Benign, but the window-level
# pattern is operationally suspicious.

_apply_guardrails_before_live_product_fix_v3 = apply_guardrails


def _ag_detect_single_source_service_pressure_v3(processed):
    shapes = _ag_shape_list(processed)
    total = len(shapes)

    result = {
        "applied": False,
        "pattern_type": None,
        "verdict": None,
        "reason": None,
        "details": {},
        "item_indices": [],
        "score": 0.0,
    }

    if total < 100:
        return result

    by_target = _ag_defaultdict(list)

    for shape in shapes:
        dst_ip = str(shape.get("dst_ip") or "")
        dst_port = _ag_safe_int(shape.get("dst_port"))
        proto = _ag_safe_int(shape.get("protocol"))

        if proto != 6:
            continue
        if dst_port not in {80, 443, 8000, 8080, 8888}:
            continue
        if not _ag_is_private_ip(dst_ip):
            continue

        by_target[(dst_ip, dst_port, proto)].append(shape)

    if not by_target:
        return result

    target, flows = max(by_target.items(), key=lambda kv: len(kv[1]))
    dst_ip, dst_port, proto = target

    flow_count = len(flows)
    target_share = flow_count / total if total else 0.0
    src_ips = {str(f.get("src_ip") or "") for f in flows if f.get("src_ip")}
    src_ports = {_ag_safe_int(f.get("src_port")) for f in flows}
    durations = [_ag_duration_ms(f) for f in flows]
    avg_duration_ms = sum(durations) / len(durations) if durations else 0.0

    # One or very few sources opening hundreds/thousands of TCP flows to one
    # service is not normal browsing. This is deliberately a window-level rule.
    strong_pressure = (
        flow_count >= 500
        and target_share >= 0.70
        and len(src_ips) <= 3
        and len(src_ports) >= 100
    )

    if not strong_pressure:
        return result

    item_indices = [int(f.get("_item_index")) for f in flows]

    result.update(
        {
            "applied": True,
            "pattern_type": "single_source_service_pressure",
            "verdict": "DoS",
            "reason": (
                f"Single-source service pressure detected against {dst_ip}:{dst_port}/proto {proto}: "
                f"{flow_count}/{total} flows, {len(src_ips)} source IPs, "
                f"{len(src_ports)} source ports, target_share={target_share:.1%}."
            ),
            "details": {
                "dst_ip": dst_ip,
                "dst_port": dst_port,
                "protocol": proto,
                "flow_count": flow_count,
                "total_items": total,
                "unique_src_ips": len(src_ips),
                "unique_src_ports": len(src_ports),
                "target_share": round(target_share, 6),
                "avg_duration_ms": round(avg_duration_ms, 3),
            },
            "item_indices": item_indices,
            "score": min(1.0, target_share + (len(src_ports) / 1000.0)),
        }
    )

    return result


def _ag_apply_live_product_fix_v3(result):
    if not isinstance(result, dict):
        return result

    processed = result.get("items") or result.get("processed_items") or []
    if not isinstance(processed, list) or not processed:
        return result

    summary = result.get("summary") or result.get("postprocess_summary")
    if not isinstance(summary, dict):
        summary = result

    pressure = _ag_detect_single_source_service_pressure_v3(processed)
    if not pressure.get("applied"):
        return result

    existing_patterns = summary.get("attack_patterns_detected") or []
    if not isinstance(existing_patterns, list):
        existing_patterns = []

    existing_types = summary.get("detected_attack_types") or []
    if not isinstance(existing_types, list):
        existing_types = []

    # Do not duplicate if a stronger slowloris-like DoS pattern already exists.
    already_has_dos_service = any(
        isinstance(p, dict)
        and str(p.get("verdict")) == "DoS"
        and str((p.get("details") or {}).get("dst_port")) == str((pressure.get("details") or {}).get("dst_port"))
        for p in existing_patterns
    )

    if not already_has_dos_service:
        existing_patterns.append(_ag_pattern_public_payload_v2(pressure))

    detected_types = sorted(list({str(x) for x in existing_types if x} | {"DoS"}))

    _ag_mark_items(
        processed=processed,
        item_indices=pressure.get("item_indices") or [],
        verdict="DoS",
        reason=str(pressure.get("reason") or "Single-source service pressure detected."),
    )

    summary["attack_patterns_detected"] = existing_patterns
    summary["detected_attack_types"] = detected_types
    summary["multi_attack_detected"] = len(detected_types) > 1 or len(existing_patterns) > 1
    summary["attack_pattern_applied"] = True

    if not summary.get("attack_pattern_type"):
        summary["attack_pattern_type"] = pressure.get("pattern_type")
        summary["attack_pattern_details"] = pressure.get("details") or {}

    # If the window was previously Benign, promote it to DoS. If it already
    # had DDoS/scanning, preserve multi-attack semantics.
    if summary.get("multi_attack_detected"):
        primary = summary.get("primary_attack_verdict") or ("DDoS" if "DDoS" in detected_types else "DoS")
        summary["primary_attack_verdict"] = primary
        pattern_types = [str(p.get("pattern_type")) for p in existing_patterns if isinstance(p, dict)]
        summary["final_file_verdict"] = "Mixed attack-like traffic"
        summary["final_file_reason"] = (
            "Multiple attack-like patterns detected in the same PCAP/window: "
            f"attack_types={detected_types}, patterns={pattern_types}. "
            f"Primary operational verdict is {primary}."
        )
    else:
        summary["primary_attack_verdict"] = "DoS"
        summary["final_file_verdict"] = "DoS"
        summary["final_file_reason"] = str(pressure.get("reason") or "Single-source service pressure detected.")

    summary["flood_uplift_applied"] = True
    summary["flood_like_verdict"] = "DoS"
    summary["flood_like_reason"] = summary.get("final_file_reason")
    summary["benign_dominant_applied"] = False
    summary["benign_dominant_reason"] = "Benign interpretation was overridden by service-pressure detector."

    _ag_update_summary_counts(summary, processed)
    return result


def apply_guardrails(items):
    base_result = _apply_guardrails_before_live_product_fix_v3(items)
    return _ag_apply_live_product_fix_v3(base_result)


# === ATLAS-GEN SSH AUTH DETECTOR PATCH1 START ===
# Window-level SSH credential-attempt detector.
#
# Scope of Patch 1:
# - detect fast SSH Brute Force inside one live/PCAP window;
# - detect compact password-guessing burst inside one live/PCAP window;
# - do NOT override already working DDoS/DoS/Scan/Recon detectors;
# - do NOT implement slow multi-window password rollup yet.

_apply_guardrails_before_ssh_auth_detector_patch1 = apply_guardrails


def _atlas_auth_p1_int(value, default=0):
    try:
        return int(float(value))
    except Exception:
        return default


def _atlas_auth_p1_float(value, default=0.0):
    try:
        return float(value)
    except Exception:
        return default


def _atlas_auth_p1_dict(value):
    return value if isinstance(value, dict) else {}


def _atlas_auth_p1_list(value):
    return value if isinstance(value, list) else []


def _atlas_auth_p1_shape(item):
    # Prefer the project's canonical flow shape extractor if available.
    try:
        if "_extract_flow_shape" in globals() and callable(globals().get("_extract_flow_shape")):
            shape = globals()["_extract_flow_shape"](item)
            if isinstance(shape, dict):
                return shape
    except Exception:
        pass

    raw_response = _atlas_auth_p1_dict(item.get("raw_response"))
    observed = _atlas_auth_p1_dict(raw_response.get("observed_context"))
    payload = _atlas_auth_p1_dict(item.get("payload_context"))

    return {
        "src_ip": observed.get("src_ip") or observed.get("IPV4_SRC_ADDR"),
        "dst_ip": observed.get("dst_ip") or observed.get("IPV4_DST_ADDR"),
        "src_port": observed.get("src_port") or observed.get("L4_SRC_PORT"),
        "dst_port": observed.get("dst_port") or observed.get("L4_DST_PORT"),
        "protocol": observed.get("protocol") or observed.get("PROTOCOL"),
        "FLOW_DURATION_MILLISECONDS": (
            payload.get("FLOW_DURATION_MILLISECONDS")
            or payload.get("flow_duration_ms")
            or payload.get("duration_ms")
        ),
        "IN_PKTS": payload.get("IN_PKTS"),
        "OUT_PKTS": payload.get("OUT_PKTS"),
        "IN_BYTES": payload.get("IN_BYTES"),
        "OUT_BYTES": payload.get("OUT_BYTES"),
        "TCP_FLAGS": payload.get("TCP_FLAGS"),
    }


def _atlas_auth_p1_total_pkts(shape):
    return (
        _atlas_auth_p1_int(shape.get("in_pkts", shape.get("IN_PKTS", 0)))
        + _atlas_auth_p1_int(shape.get("out_pkts", shape.get("OUT_PKTS", 0)))
    )


def _atlas_auth_p1_total_bytes(shape):
    return (
        _atlas_auth_p1_int(shape.get("in_bytes", shape.get("IN_BYTES", 0)))
        + _atlas_auth_p1_int(shape.get("out_bytes", shape.get("OUT_BYTES", 0)))
    )


def _atlas_auth_p1_duration_ms(shape):
    for key in (
        "flow_duration_ms",
        "FLOW_DURATION_MILLISECONDS",
        "duration_ms",
        "flow_duration_milliseconds",
    ):
        if key in shape:
            return _atlas_auth_p1_float(shape.get(key), 0.0)
    return 0.0


def _atlas_auth_p1_has_existing_strong_attack(summary):
    values = set()

    for key in [
        "final_file_verdict",
        "primary_attack_verdict",
        "flood_like_verdict",
        "scan_like_verdict",
    ]:
        value = summary.get(key)
        if value:
            values.add(str(value))

    detected = summary.get("detected_attack_types") or []
    if isinstance(detected, list):
        for value in detected:
            if value:
                values.add(str(value))

    # Do not let SSH auth override already-working attack classes.
    return bool(values.intersection({"DDoS", "DoS", "scanning", "Reconnaissance"}))


def _atlas_auth_p1_is_benign_like_verdict(verdict):
    return str(verdict or "") in {
        "",
        "None",
        "Benign",
        "Benign-dominant",
        "Benign-dominant with minor suspicious noise",
        "Mixed suspicious traffic",
    }


def _atlas_auth_p1_meta_for_verdict(verdict):
    verdict_text = str(verdict or "")

    if verdict_text == "password":
        return {
            "attack_family": "ssh_authentication",
            "auth_attack_subtype": "password_guessing",
            "display_attack_type": "Подбор пароля SSH",
            "current_technique_id": "T1110.001",
            "current_technique_name": "Password Guessing",
            "mitre_tactic": "Credential Access",
        }

    if verdict_text == "Brute Force":
        return {
            "attack_family": "ssh_authentication",
            "auth_attack_subtype": "bruteforce",
            "display_attack_type": "Brute Force SSH",
            "current_technique_id": "T1110",
            "current_technique_name": "Brute Force",
            "mitre_tactic": "Credential Access",
        }

    return {
        "attack_family": "ssh_authentication",
        "auth_attack_subtype": "unknown",
        "display_attack_type": verdict_text,
        "current_technique_id": None,
        "current_technique_name": None,
        "mitre_tactic": "Credential Access",
    }

def _atlas_auth_p1_detect_ssh_auth(processed):
    groups = {}

    for idx, item in enumerate(processed):
        shape = _atlas_auth_p1_shape(item)

        src_ip = str(shape.get("src_ip") or "").strip()
        dst_ip = str(shape.get("dst_ip") or "").strip()
        src_port = _atlas_auth_p1_int(shape.get("src_port"))
        dst_port = _atlas_auth_p1_int(shape.get("dst_port"))
        protocol = _atlas_auth_p1_int(shape.get("protocol"))

        # Patch 1 is intentionally SSH-only.
        if protocol != 6 or dst_port != 22:
            continue

        if not src_ip or not dst_ip:
            continue

        duration_ms = _atlas_auth_p1_duration_ms(shape)
        total_pkts = _atlas_auth_p1_total_pkts(shape)
        total_bytes = _atlas_auth_p1_total_bytes(shape)

        key = (src_ip, dst_ip, dst_port, protocol)
        groups.setdefault(key, []).append({
            "idx": idx,
            "src_port": src_port,
            "duration_ms": duration_ms,
            "total_pkts": total_pkts,
            "total_bytes": total_bytes,
        })

    best = {
        "applied": False,
        "pattern_type": None,
        "verdict": None,
        "reason": None,
        "details": {},
        "item_indices": [],
        "score": 0.0,
    }

    for (src_ip, dst_ip, dst_port, protocol), rows in groups.items():
        flow_count = len(rows)
        unique_src_ports = len({r["src_port"] for r in rows if r.get("src_port")})

        durations = [r["duration_ms"] for r in rows if r.get("duration_ms") is not None]
        pkts = [r["total_pkts"] for r in rows if r.get("total_pkts") is not None]
        bytes_ = [r["total_bytes"] for r in rows if r.get("total_bytes") is not None]

        avg_duration_ms = sum(durations) / len(durations) if durations else 0.0
        avg_total_pkts = sum(pkts) / len(pkts) if pkts else 0.0
        avg_total_bytes = sum(bytes_) / len(bytes_) if bytes_ else 0.0

        # Avoid turning normal long SSH administration sessions into brute force.
        short_auth_like = (
            avg_duration_ms <= 6000.0
            and avg_total_pkts <= 120.0
            and avg_total_bytes <= 150_000.0
        )

        repeated_ports = unique_src_ports >= max(3, min(flow_count, 7))

        verdict = None
        pattern_type = None
        confidence = None

        if short_auth_like and flow_count >= 7 and repeated_ports:
            verdict = "Brute Force"
            pattern_type = "ssh_bruteforce"
            confidence = "high"
            score = min(1.0, 0.75 + min(flow_count, 30) / 120.0)
            reason = (
                f"SSH brute-force pattern detected: source {src_ip} repeatedly connected "
                f"to {dst_ip}:22/TCP in {flow_count} short auth-like flows within one capture window."
            )

        elif short_auth_like and 2 <= flow_count <= 6 and unique_src_ports >= 2:
            verdict = "password"
            pattern_type = "ssh_password_guessing"
            confidence = "medium" if flow_count >= 3 else "low"
            score = min(
                0.74,
                0.40 + flow_count / 18.0 + min(unique_src_ports, flow_count) / 30.0,
            )
            reason = (
                f"SSH password-guessing pattern detected: source {src_ip} made "
                f"{flow_count} repeated short SSH authentication-like connections "
                f"to {dst_ip}:22/TCP within one capture window. "
                f"This is treated as low-intensity password guessing; successful login "
                f"is not confirmed by PCAP alone."
            )

        if not verdict:
            continue

        auth_meta = _atlas_auth_p1_meta_for_verdict(verdict)

        details = {
            "src_ip": src_ip,
            "dst_ip": dst_ip,
            "dst_port": dst_port,
            "protocol": protocol,
            "service": "SSH",
            "flow_count": flow_count,
            "unique_src_ports": unique_src_ports,
            "avg_duration_ms": round(avg_duration_ms, 3),
            "avg_total_pkts": round(avg_total_pkts, 3),
            "avg_total_bytes": round(avg_total_bytes, 3),
            "confidence": confidence,
            "attack_family": auth_meta.get("attack_family"),
            "auth_attack_subtype": auth_meta.get("auth_attack_subtype"),
            "display_attack_type": auth_meta.get("display_attack_type"),
            "current_technique_id": auth_meta.get("current_technique_id"),
            "current_technique_name": auth_meta.get("current_technique_name"),
            "mitre_tactic": auth_meta.get("mitre_tactic"),
            "window_scope": "single_capture_window",
            "thresholds": {
                "bruteforce_min_flows_per_window": 7,
                "password_min_flows_per_window": 2,
                "password_max_flows_per_window": 6,
                "password_min_unique_src_ports": 2,
                "max_avg_duration_ms": 6000,
                "max_avg_total_pkts": 120,
                "max_avg_total_bytes": 150000,
            },
            "low_and_slow_candidate": flow_count < 3,
        }

        candidate = {
            "applied": True,
            "pattern_type": pattern_type,
            "verdict": verdict,
            "reason": reason,
            "details": details,
            "item_indices": [r["idx"] for r in rows],
            "score": score,
        }

        if float(candidate.get("score") or 0.0) > float(best.get("score") or 0.0):
            best = candidate

    return best


def _atlas_auth_p1_public_pattern(pattern):
    try:
        if "_ag_pattern_public_payload_v2" in globals() and callable(globals().get("_ag_pattern_public_payload_v2")):
            return globals()["_ag_pattern_public_payload_v2"](pattern)
    except Exception:
        pass

    return {
        "pattern_type": pattern.get("pattern_type"),
        "verdict": pattern.get("verdict"),
        "reason": pattern.get("reason"),
        "details": pattern.get("details") or {},
        "score": pattern.get("score"),
    }


def _atlas_auth_p1_mark_items(processed, item_indices, verdict, reason):
    try:
        if "_ag_mark_items" in globals() and callable(globals().get("_ag_mark_items")):
            globals()["_ag_mark_items"](
                processed=processed,
                item_indices=item_indices,
                verdict=verdict,
                reason=reason,
            )
            return
    except Exception:
        pass

    for idx in item_indices or []:
        try:
            item = processed[int(idx)]
        except Exception:
            continue

        item["final_predicted_class"] = verdict
        item["attack_pattern_reason"] = reason
        item["suppressed_by_guardrail"] = False
        item["suppression_reason"] = None


def _atlas_auth_p1_update_counts(summary, processed):
    try:
        if "_ag_update_summary_counts" in globals() and callable(globals().get("_ag_update_summary_counts")):
            globals()["_ag_update_summary_counts"](summary, processed)
            return
    except Exception:
        pass

    counts = {}
    for item in processed:
        cls = str(item.get("final_predicted_class") or "Unknown")
        counts[cls] = counts.get(cls, 0) + 1
    summary["final_class_counts"] = counts


def _atlas_auth_p1_apply_overlay(result):
    if not isinstance(result, dict):
        return result

    processed = result.get("items") or result.get("processed_items") or []
    if not isinstance(processed, list) or not processed:
        return result

    summary = result.get("summary") or result.get("postprocess_summary")
    if not isinstance(summary, dict):
        summary = result

    # Preserve the currently working flood/DoS/scan/recon decisions.
    if _atlas_auth_p1_has_existing_strong_attack(summary):
        return result

    pattern = _atlas_auth_p1_detect_ssh_auth(processed)
    if not pattern.get("applied"):
        return result

    verdict = str(pattern.get("verdict") or "")
    reason = str(pattern.get("reason") or "SSH authentication attack-like pattern detected.")
    details = pattern.get("details") or {}

    _atlas_auth_p1_mark_items(
        processed=processed,
        item_indices=pattern.get("item_indices") or [],
        verdict=verdict,
        reason=reason,
    )

    existing_patterns = summary.get("attack_patterns_detected") or []
    if not isinstance(existing_patterns, list):
        existing_patterns = []
    
    
    ssh_auth_pattern_types = {"ssh_password_guessing", "ssh_bruteforce"}
    existing_patterns = [
        p for p in existing_patterns
        if not (
            isinstance(p, dict)
            and str(p.get("pattern_type") or "") in ssh_auth_pattern_types
        )
    ]

    already = any(
        isinstance(p, dict)
        and str(p.get("pattern_type") or "") == str(pattern.get("pattern_type") or "")
        and str((p.get("details") or {}).get("dst_ip")) == str(details.get("dst_ip"))
        and str((p.get("details") or {}).get("dst_port")) == str(details.get("dst_port"))
        for p in existing_patterns
    )

    if not already:
        existing_patterns.append(_atlas_auth_p1_public_pattern(pattern))

    detected_types = summary.get("detected_attack_types") or []
    if not isinstance(detected_types, list):
        detected_types = []

    ssh_auth_classes = {"password", "Brute Force"}
    detected_types = [
        str(x) for x in detected_types
        if str(x) not in ssh_auth_classes
    ]
    detected_types = sorted(list({str(x) for x in detected_types if x} | {verdict}))

    summary["attack_patterns_detected"] = existing_patterns
    summary["detected_attack_types"] = detected_types
    summary["attack_pattern_applied"] = True
    summary["attack_pattern_type"] = pattern.get("pattern_type")
    summary["attack_pattern_details"] = details
    summary["primary_attack_verdict"] = verdict
    summary["multi_attack_detected"] = len(existing_patterns) > 1 or len(detected_types) > 1

    auth_meta = _atlas_auth_p1_meta_for_verdict(verdict)

    summary["auth_attack_verdict"] = verdict
    summary["auth_attack_reason"] = reason
    summary["auth_attack_details"] = details
    summary["auth_attack_subtype"] = auth_meta.get("auth_attack_subtype")
    summary["auth_display_attack_type"] = auth_meta.get("display_attack_type")
    summary["auth_current_technique_id"] = auth_meta.get("current_technique_id")
    summary["auth_current_technique_name"] = auth_meta.get("current_technique_name")

    # Generic MITRE fields for downstream incident/notification layers.
    # Safe here because this SSH overlay exits early for DDoS/DoS/scan/recon.
    if auth_meta.get("current_technique_id"):
        summary["current_technique_id"] = auth_meta.get("current_technique_id")
        summary["technique_id"] = auth_meta.get("current_technique_id")
        summary["mitre_technique_id"] = auth_meta.get("current_technique_id")
        summary["current_technique_name"] = auth_meta.get("current_technique_name")
        summary["technique_name"] = auth_meta.get("current_technique_name")
        summary["mitre_technique_name"] = auth_meta.get("current_technique_name")
        summary["mitre_tactic"] = auth_meta.get("mitre_tactic")

    # Only promote benign/noise/mixed suspicious windows.
    # Do not rewrite stronger existing classes.
    if _atlas_auth_p1_is_benign_like_verdict(summary.get("final_file_verdict")):
        summary["final_file_verdict"] = verdict
        summary["final_file_reason"] = reason

    summary["benign_dominant_applied"] = False
    summary["benign_dominant_reason"] = (
        "Benign interpretation was overridden by SSH authentication-pattern detector."
    )

    _atlas_auth_p1_update_counts(summary, processed)

    return result


def apply_guardrails(items):
    base_result = _apply_guardrails_before_ssh_auth_detector_patch1(items)
    return _atlas_auth_p1_apply_overlay(base_result)
# === ATLAS-GEN SSH AUTH DETECTOR PATCH1 END ===


# === ATLAS-GEN BOT-LIKE CANDIDATE DETECTOR PHASE 1A START ===
# Candidate-only extraction for later cross-window correlation.
# This overlay intentionally does not promote verdicts, alert patterns, incidents, or notifications.

_apply_guardrails_before_bot_candidate_phase1a = apply_guardrails

_ATLAS_BOT_P1A_NOISE_PORTS = {53, 67, 68, 123, 137, 138, 1900, 5353, 5355}
_ATLAS_BOT_P1A_BROADCAST_IPS = {"255.255.255.255"}
_ATLAS_BOT_P1A_RESIDUAL_CLASSES = {"", "None", "Benign"}
_ATLAS_BOT_P1A_CLAIMED_CLASSES = {
    "DDoS",
    "DoS",
    "scanning",
    "Reconnaissance",
    "password",
    "Brute Force",
    "Mixed attack-like traffic",
}


def _atlas_bot_p1a_int(value, default=0):
    try:
        return int(float(value))
    except Exception:
        return default


def _atlas_bot_p1a_float(value, default=0.0):
    try:
        return float(value)
    except Exception:
        return default


def _atlas_bot_p1a_dict(value):
    return value if isinstance(value, dict) else {}


def _atlas_bot_p1a_shape(item):
    try:
        if "_extract_flow_shape" in globals() and callable(globals().get("_extract_flow_shape")):
            shape = globals()["_extract_flow_shape"](item)
            if isinstance(shape, dict):
                return shape
    except Exception:
        pass

    raw_response = _atlas_bot_p1a_dict(item.get("raw_response"))
    observed = _atlas_bot_p1a_dict(raw_response.get("observed_context"))
    payload = _atlas_bot_p1a_dict(item.get("payload_context"))

    return {
        "src_ip": observed.get("src_ip") or observed.get("IPV4_SRC_ADDR") or item.get("src_ip"),
        "dst_ip": observed.get("dst_ip") or observed.get("IPV4_DST_ADDR") or item.get("dst_ip"),
        "src_port": observed.get("src_port") or observed.get("L4_SRC_PORT"),
        "dst_port": observed.get("dst_port") or observed.get("L4_DST_PORT"),
        "protocol": observed.get("protocol") or observed.get("PROTOCOL"),
        "l7_label_inferred": observed.get("l7_label_inferred"),
        "in_pkts": payload.get("IN_PKTS"),
        "out_pkts": payload.get("OUT_PKTS"),
        "in_bytes": payload.get("IN_BYTES"),
        "out_bytes": payload.get("OUT_BYTES"),
        "flow_duration_ms": (
            payload.get("FLOW_DURATION_MILLISECONDS")
            or payload.get("flow_duration_ms")
            or payload.get("duration_ms")
        ),
    }


def _atlas_bot_p1a_ip_is_unicast(value):
    text = str(value or "").strip()
    if not text:
        return False
    if text in _ATLAS_BOT_P1A_BROADCAST_IPS:
        return False
    try:
        ip = ipaddress.ip_address(text)
    except Exception:
        return False
    return not (
        ip.is_multicast
        or ip.is_unspecified
        or ip.is_loopback
        or ip.is_reserved
    )


def _atlas_bot_p1a_is_residual_item(item):
    final_class = str(item.get("final_predicted_class") or item.get("predicted_class") or "")
    if final_class in _ATLAS_BOT_P1A_CLAIMED_CLASSES:
        return False
    return final_class in _ATLAS_BOT_P1A_RESIDUAL_CLASSES


def _atlas_bot_p1a_metric_available(rows, key):
    for row in rows:
        if row.get(key) is None:
            return False
    return True


def _atlas_bot_p1a_auth_claimed_ports(summary):
    details = _atlas_bot_p1a_dict(summary.get("auth_attack_details"))
    if not details:
        return set()

    dst_port = _atlas_bot_p1a_int(details.get("dst_port"))
    protocol = _atlas_bot_p1a_int(details.get("protocol"), 6)
    src_ip = str(details.get("src_ip") or "").strip()
    dst_ip = str(details.get("dst_ip") or "").strip()

    claimed = set()
    if src_ip and dst_ip and dst_port:
        claimed.add((src_ip, dst_ip, protocol, dst_port))
    return claimed


def _atlas_bot_p1a_detect_candidates(processed, summary):
    if not isinstance(processed, list) or not processed:
        return []

    auth_claimed = _atlas_bot_p1a_auth_claimed_ports(summary)
    rows = []

    for item in processed:
        if not isinstance(item, dict):
            continue
        if not _atlas_bot_p1a_is_residual_item(item):
            continue

        shape = _atlas_bot_p1a_shape(item)
        src_ip = str(shape.get("src_ip") or "").strip()
        dst_ip = str(shape.get("dst_ip") or "").strip()
        protocol = _atlas_bot_p1a_int(shape.get("protocol"))
        dst_port = _atlas_bot_p1a_int(shape.get("dst_port"))

        if protocol != 6:
            continue
        if dst_port == 22 or dst_port in _ATLAS_BOT_P1A_NOISE_PORTS:
            continue
        if not _atlas_bot_p1a_ip_is_unicast(src_ip) or not _atlas_bot_p1a_ip_is_unicast(dst_ip):
            continue
        if (src_ip, dst_ip, protocol, dst_port) in auth_claimed:
            continue

        in_pkts = shape.get("in_pkts")
        out_pkts = shape.get("out_pkts")
        in_bytes = shape.get("in_bytes")
        out_bytes = shape.get("out_bytes")
        duration_ms = shape.get("flow_duration_ms")

        total_pkts = None
        if in_pkts is not None and out_pkts is not None:
            total_pkts = _atlas_bot_p1a_int(in_pkts) + _atlas_bot_p1a_int(out_pkts)

        total_bytes = None
        if in_bytes is not None and out_bytes is not None:
            total_bytes = _atlas_bot_p1a_int(in_bytes) + _atlas_bot_p1a_int(out_bytes)

        rows.append(
            {
                "src_ip": src_ip,
                "dst_ip": dst_ip,
                "protocol": protocol,
                "dst_port": dst_port,
                "total_pkts": total_pkts if total_pkts not in (None, 0) else None,
                "total_bytes": total_bytes if total_bytes not in (None, 0) else None,
                "duration_ms": (
                    _atlas_bot_p1a_float(duration_ms)
                    if duration_ms not in (None, "")
                    else None
                ),
            }
        )

    if not rows:
        return []

    dst_ips_by_src_proto = {}
    for row in rows:
        src_proto = (row["src_ip"], row["protocol"])
        dst_ips_by_src_proto.setdefault(src_proto, set()).add(row["dst_ip"])

    groups = {}
    for row in rows:
        if len(dst_ips_by_src_proto.get((row["src_ip"], row["protocol"]), set())) != 1:
            continue
        key = (row["src_ip"], row["dst_ip"], row["protocol"])
        groups.setdefault(key, []).append(row)

    candidates = []
    for (src_ip, dst_ip, protocol), group_rows in sorted(groups.items()):
        flow_count = len(group_rows)
        dst_ports = sorted({int(row["dst_port"]) for row in group_rows if row.get("dst_port")})

        if flow_count < 2 or flow_count > 6:
            continue
        if not (1 <= len(dst_ports) <= 3):
            continue

        packet_counts_available = _atlas_bot_p1a_metric_available(group_rows, "total_pkts")
        byte_counts_available = _atlas_bot_p1a_metric_available(group_rows, "total_bytes")
        durations_available = _atlas_bot_p1a_metric_available(group_rows, "duration_ms")

        total_pkts = sum(int(row["total_pkts"]) for row in group_rows) if packet_counts_available else None
        total_bytes = sum(int(row["total_bytes"]) for row in group_rows) if byte_counts_available else None
        avg_total_pkts = (total_pkts / flow_count) if packet_counts_available and flow_count else None
        avg_total_bytes = (total_bytes / flow_count) if byte_counts_available and flow_count else None
        avg_duration_ms = (
            sum(float(row["duration_ms"]) for row in group_rows) / flow_count
            if durations_available and flow_count
            else None
        )

        reason_parts = [
            "Bot-like / C2-like beacon candidate: low-volume TCP communication "
            "from one source to one destination with a small stable destination-port set."
        ]

        if packet_counts_available:
            if avg_total_pkts is not None and avg_total_pkts > 20:
                continue
        else:
            reason_parts.append("Packet count fields were missing for at least one flow.")

        if byte_counts_available:
            if avg_total_bytes is not None and avg_total_bytes > 2500:
                continue
            if total_bytes is not None and total_bytes > 25000:
                continue
        else:
            reason_parts.append("Byte count fields were missing for at least one flow.")

        candidate = {
            "candidate_id": (
                f"bot_like_candidate:{src_ip}->{dst_ip}:proto{protocol}:"
                f"ports{','.join(str(port) for port in dst_ports)}"
            ),
            "src_ip": src_ip,
            "dst_ip": dst_ip,
            "protocol": protocol,
            "dst_ports": dst_ports,
            "flow_count": flow_count,
            "confidence": "medium",
            "reason": " ".join(reason_parts),
            "detection_stage": "candidate",
        }

        if total_pkts is not None:
            candidate["total_pkts"] = total_pkts
            candidate["avg_total_pkts"] = round(float(avg_total_pkts or 0.0), 3)
        if total_bytes is not None:
            candidate["total_bytes"] = total_bytes
            candidate["avg_total_bytes"] = round(float(avg_total_bytes or 0.0), 3)
        if avg_duration_ms is not None:
            candidate["avg_duration_ms"] = round(float(avg_duration_ms), 3)

        candidates.append(candidate)

    return candidates


def _atlas_bot_p1a_apply_candidate_overlay(result):
    if not isinstance(result, dict):
        return result

    processed = result.get("items") or result.get("processed_items") or []
    summary = result.get("summary") or result.get("postprocess_summary")
    if not isinstance(summary, dict):
        summary = result

    summary["bot_like_candidates"] = _atlas_bot_p1a_detect_candidates(processed, summary)
    return result


def apply_guardrails(items):
    base_result = _apply_guardrails_before_bot_candidate_phase1a(items)
    return _atlas_bot_p1a_apply_candidate_overlay(base_result)
# === ATLAS-GEN BOT-LIKE CANDIDATE DETECTOR PHASE 1A END ===

