from __future__ import annotations

import json
import re
from typing import Any, Dict, List, Optional, Set

import requests


DEFAULT_OLLAMA_MODEL = "t-tech/T-lite-it-2.1:q5_0"

MITRE_ID_RE = re.compile(r"\bT\d{4}(?:\.\d+)?\b", re.IGNORECASE)

OVERCLAIM_PATTERNS = [
    r"\bточно\b",
    r"\bобязательно\b",
    r"\bнеизбежно\b",
    r"\bгарантированно\b",
    r"\bперейд[её]т\b",
    r"\bподтверждена эксплуатация\b",
    r"\bподтверждено использование\b",
]


class BatchLLMService:
    def __init__(self, ollama_url: str = "http://localhost:11434") -> None:
        self.ollama_url = ollama_url.rstrip("/")

    def generate_summary(
        self,
        narrative_payload: Dict[str, Any],
        model_name: str = DEFAULT_OLLAMA_MODEL,
        timeout: int = 240,
    ) -> Dict[str, Any]:
        source = "pcap" if self._is_pcap_payload(narrative_payload) else "batch"

        compact_payload = self._compact_payload(narrative_payload)
        prompt = self._build_prompt(compact_payload)

        body = {
            "model": model_name,
            "messages": [
                {
                    "role": "system",
                    "content": (
                        "Ты — аналитический модуль кибербезопасности ATLAS-Gen. "
                        "Используй только входные данные. "
                        "Ничего не выдумывай. "
                        "Пиши на русском языке. "
                        "Верни строго JSON."
                    ),
                },
                {
                    "role": "user",
                    "content": prompt,
                },
            ],
            "stream": False,
            "temperature": 0.1,
            "top_p": 0.9,
            "repeat_penalty": 1.1,
        }

        response = requests.post(
            f"{self.ollama_url}/api/chat",
            json=body,
            timeout=timeout,
        )
        response.raise_for_status()

        data = response.json()
        raw_text = data.get("message", {}).get("content", "").strip()
        raw_text = self._try_fix_mojibake(raw_text)

        parsed = self._extract_json_object(raw_text)
        if isinstance(parsed, dict):
            parsed = self._repair_strings_recursive(parsed)

        executive_summary = ""
        plain_language = ""
        manual_validation_points: List[str] = []
        recommendation_text = ""

        if isinstance(parsed, dict):
            executive_summary = str(parsed.get("executive_summary_ru", "")).strip()
            plain_language = str(parsed.get("plain_language_interpretation_ru", "")).strip()
            manual_validation_points = self._normalize_points_list(parsed.get("manual_validation_points_ru", []))
            recommendation_text = str(parsed.get("recommendation_text_ru", "")).strip()

        if source == "pcap":
            if not executive_summary or self._has_invalid_mitre(executive_summary, narrative_payload) or self._contains_overclaim(executive_summary):
                executive_summary = self._fallback_executive_summary_pcap(narrative_payload)

            if not plain_language or self._has_invalid_mitre(plain_language, narrative_payload) or self._contains_overclaim(plain_language):
                plain_language = self._fallback_plain_language_pcap(narrative_payload)

            manual_validation_text = " ".join(manual_validation_points)

            if (
                not manual_validation_points
                or self._has_invalid_mitre(manual_validation_text, narrative_payload)
                or self._contains_overclaim(manual_validation_text)
            ):
                manual_validation_points = self._fallback_manual_validation_pcap(narrative_payload)

            if not recommendation_text or self._has_invalid_mitre(recommendation_text, narrative_payload) or self._contains_overclaim(recommendation_text):
                recommendation_text = self._fallback_recommendations_pcap(narrative_payload)

            confirmed_findings = self._fallback_confirmed_findings_pcap(narrative_payload)

        else:
            if not executive_summary or self._has_invalid_mitre(executive_summary, narrative_payload) or self._contains_overclaim(executive_summary):
                executive_summary = self._fallback_executive_summary(narrative_payload)

            if not plain_language or self._has_invalid_mitre(plain_language, narrative_payload) or self._contains_overclaim(plain_language):
                plain_language = self._fallback_plain_language(narrative_payload)

            manual_validation_text = " ".join(manual_validation_points)

            if (
                not manual_validation_points
                or self._has_invalid_mitre(manual_validation_text, narrative_payload)
                or self._contains_overclaim(manual_validation_text)
            ):
                manual_validation_points = self._fallback_manual_validation(narrative_payload)

            if not recommendation_text or self._has_invalid_mitre(recommendation_text, narrative_payload) or self._contains_overclaim(recommendation_text):
                recommendation_text = self._fallback_recommendations(narrative_payload)

            confirmed_findings = self._fallback_confirmed_findings(narrative_payload)

        if source == "pcap" and self._is_benign_like_pcap(narrative_payload):
            executive_summary = self._fallback_executive_summary_pcap(narrative_payload)
            plain_language = self._fallback_plain_language_pcap(narrative_payload)
            recommendation_text = self._fallback_recommendations_pcap(narrative_payload)

        result = {
            "ok": True,
            "executive_summary_ru": self._soften_text(executive_summary),
            "confirmed_findings_ru": confirmed_findings,
            "plain_language_interpretation_ru": self._soften_text(plain_language),
            "detected_classes_explanation_ru": self._fallback_classes_text(narrative_payload),
            "mitre_explanation_ru": self._fallback_mitre_text(narrative_payload),
            "next_steps_explanation_ru": self._fallback_next_steps_text(narrative_payload),
            "manual_validation_points_ru": self._soften_points(manual_validation_points),
            "recommendation_text_ru": self._soften_text(recommendation_text),
            "raw_text": raw_text,
            "parsed_json": parsed if isinstance(parsed, dict) else None,
        }

        if source == "pcap":
            result = self._sanitize_pcap_llm_result(result, narrative_payload)

        result = self._repair_strings_recursive(result)
        return result


    def _safe_list(self, value: Any) -> List[Any]:
        return value if isinstance(value, list) else []

    def _safe_dict(self, value: Any) -> Dict[str, Any]:
        return value if isinstance(value, dict) else {}


    def _is_pcap_payload(self, payload: Dict[str, Any]) -> bool:
        return str(payload.get("source") or "").lower() == "pcap"


    def _looks_like_mojibake(self, text: str) -> bool:
        if not isinstance(text, str):
            return False

        bad_patterns = ["РЎ", "Р°", "Рё", "СЏ", "С‚", "Рџ", "Рќ", "РµР"]
        return sum(1 for p in bad_patterns if p in text) >= 2


    def _try_fix_mojibake(self, text: str) -> str:
        if not isinstance(text, str):
            return text

        if not self._looks_like_mojibake(text):
            return text

        for enc in ("cp1251", "windows-1251"):
            try:
                fixed = text.encode(enc, errors="ignore").decode("utf-8", errors="ignore")
                if fixed and not self._looks_like_mojibake(fixed):
                    return fixed
            except Exception:
                pass

        return text


    def _repair_strings_recursive(self, value: Any) -> Any:
        if isinstance(value, dict):
            return {k: self._repair_strings_recursive(v) for k, v in value.items()}
        if isinstance(value, list):
            return [self._repair_strings_recursive(v) for v in value]
        if isinstance(value, str):
            return self._try_fix_mojibake(value)
        return value


    def _normalize_points_list(self, value: Any) -> List[str]:
        if value is None:
            return []

        if isinstance(value, list):
            return [str(x).strip() for x in value if str(x).strip()]

        text = str(value).strip()
        if not text:
            return []

        # Случай многострочного нумерованного текста:
        numbered_parts = re.split(r"(?:^|\n)\s*\d+\.\s+", text)
        numbered_parts = [part.strip(" -•\t\r\n") for part in numbered_parts if part.strip(" -•\t\r\n")]
        if len(numbered_parts) >= 2:
            return numbered_parts

        # Случай обычных строк по строкам
        lines = [line.strip(" -•\t\r\n") for line in text.splitlines() if line.strip()]
        if len(lines) >= 2:
            return lines

        return [text]


    def _soften_points(self, points: List[str]) -> List[str]:
        return [self._soften_text(str(point).strip()) for point in points if str(point).strip()]


    def _is_benign_like_pcap(self, payload: Dict[str, Any]) -> bool:
        verdict = self._safe_dict(payload.get("pcap_verdict"))
        final_verdict = str(verdict.get("final_file_verdict") or "").strip()
        return final_verdict.startswith("Benign")


    def _compact_payload(self, narrative_payload: Dict[str, Any]) -> Dict[str, Any]:
        if self._is_pcap_payload(narrative_payload):
            return {
                "source": "pcap",
                "pcap_meta": narrative_payload.get("pcap_meta", {}),
                "risk_assessment": narrative_payload.get("risk_assessment", {}),
                "pcap_verdict": narrative_payload.get("pcap_verdict", {}),
                "suppression_effect": narrative_payload.get("suppression_effect", {}),
                "detected_attack_classes": narrative_payload.get("detected_attack_classes", []),
                "network_context_summary": narrative_payload.get("network_context_summary", {}),
                "mitre_coverage": narrative_payload.get("mitre_coverage", []),
                "predicted_next_steps": narrative_payload.get("predicted_next_steps", []),
                "representative_attack_rows": narrative_payload.get("representative_attack_rows", []),
            }

        return {
            "batch_meta": narrative_payload.get("batch_meta", {}),
            "risk_assessment": narrative_payload.get("risk_assessment", {}),
            "detected_attack_classes": narrative_payload.get("detected_attack_classes", []),
            "network_context_summary": narrative_payload.get("network_context_summary", {}),
            "mitre_coverage": narrative_payload.get("mitre_coverage", []),
            "predicted_next_steps": narrative_payload.get("predicted_next_steps", []),
        }

    def _build_prompt(self, compact_payload: Dict[str, Any]) -> str:
        if self._is_pcap_payload(compact_payload):
            return self._build_pcap_prompt(compact_payload)
        return self._build_batch_prompt(compact_payload)


    def _build_batch_prompt(self, compact_payload: Dict[str, Any]) -> str:
        payload_text = json.dumps(compact_payload, ensure_ascii=False, indent=2)

        return f"""
    Ты — аналитический модуль кибербезопасности ATLAS-Gen.

    Ниже дан агрегированный JSON по загруженному CSV с сетевым трафиком.
    Сделай краткий аналитический вывод на русском языке.

    Верни СТРОГО JSON с полями:
    {{
    "executive_summary_ru": "...",
    "plain_language_interpretation_ru": "...",
    "manual_validation_points_ru": ["...", "..."],
    "recommendation_text_ru": "Ситуация: ...\\n\\nОжидаемое развитие: ...\\n\\nРекомендации:\\n1. ...\\n2. ...\\n3. ..."
    }}

    Строгие правила:
    - Используй только данные из JSON.
    - Не выдумывай IP, порты, техники, числа, вероятности и факты.
    - Не добавляй новые MITRE-техники.
    - Не объединяй классы через "/" и не пропускай классы.
    - Не используй формулировки "перейдет", "точно", "обязательно", "подтверждена эксплуатация".
    - Для прогнозов используй только осторожные формулировки: "возможны", "могут последовать", "вероятен сценарий".
    - Если в данных нет уникального доминирующего класса, не пиши, что одна угроза доминирует.
    - Никакого текста вне JSON.

    JSON:
    {payload_text}
    """.strip()


    def _build_pcap_prompt(self, compact_payload: Dict[str, Any]) -> str:
        payload_text = json.dumps(compact_payload, ensure_ascii=False, indent=2)

        return f"""
    Ты — аналитический модуль кибербезопасности ATLAS-Gen для PCAP-анализа.

    Ниже дан file-level JSON после whole-file postprocess.
    Главный источник истины — pcap_verdict.final_file_verdict.

    Верни СТРОГО JSON с полями:
    {{
    "executive_summary_ru": "...",
    "plain_language_interpretation_ru": "...",
    "manual_validation_points_ru": ["...", "..."],
    "recommendation_text_ru": "Ситуация: ...\\n\\nОжидаемое развитие: ...\\n\\nРекомендации:\\n1. ...\\n2. ...\\n3. ..."
    }}

    Строгие правила:
    - Используй только данные из JSON.
    - final_file_verdict — главный вердикт по файлу.
    - Если final_file_verdict benign-like, не описывай файл как атаку.
    - Если scan_like_verdict == null, не называй scanning самостоятельным подтвержденным сценарием.
    - Если flood_like_verdict == null, не называй flood самостоятельным подтвержденным сценарием.
    - Используй только MITRE техники из mitre_coverage и predicted_next_steps.
    - Не выдумывай новые MITRE-техники, IP, порты, числа и стадии атаки.
    - Не путай IP и порт.
    - Не используй формулировки "точно", "обязательно", "неизбежно", "гарантированно", "подтверждена эксплуатация".
    - Для прогнозов используй только осторожные формулировки: "возможен", "могут последовать", "вероятен сценарий".
    - Никакого текста вне JSON.
    - Если final_file_verdict benign-like, не называй конкретные IP-адреса атакующими.
    - Если final_file_verdict benign-like, не рекомендуй блокировки, изоляцию или инцидент-эскалацию как подтвержденную необходимость.
    - Если final_file_verdict benign-like, residual suspicious noise не должен описываться как подтвержденная разведка, brute force или активная атака.

    JSON:
    {payload_text}
    """.strip()


    def _fallback_executive_summary_pcap(self, payload: Dict[str, Any]) -> str:
        meta = self._safe_dict(payload.get("pcap_meta"))
        verdict = self._safe_dict(payload.get("pcap_verdict"))
        risk = self._safe_dict(payload.get("risk_assessment"))
        net = self._safe_dict(payload.get("network_context_summary"))
        suppression = self._safe_dict(payload.get("suppression_effect"))

        filename = str(meta.get("filename", "upload.pcap")).strip()
        flow_count = int(meta.get("model_ready_flow_count") or meta.get("flow_count_extracted") or 0)
        final_verdict = str(verdict.get("final_file_verdict", "Unknown")).strip()
        dominant_attack_class = str(risk.get("dominant_attack_class") or "").strip()
        dominant_attack_count = int(risk.get("dominant_attack_count") or 0)
        final_suspicious_count = int(suppression.get("final_suspicious_count") or 0)

        flood_targets = self._safe_list(net.get("flood_targets_preview"))
        target_text = ""
        if flood_targets and isinstance(flood_targets[0], dict):
            top = flood_targets[0]
            dst_ip = top.get("dst_ip")
            dst_port = top.get("dst_port")
            if dst_ip and dst_port is not None:
                target_text = f" Основная нагрузка направлена на {dst_ip}:{dst_port}."

        if final_verdict.startswith("Benign"):
            return (
                f"Файл {filename} по итогам whole-file анализа интерпретирован как {final_verdict}. "
                f"После подавления шумовых срабатываний остаточный подозрительный шум невелик "
                f"({final_suspicious_count} flow из {flow_count})."
            )

        if dominant_attack_class:
            return (
                f"Файл {filename} по итогам whole-file анализа интерпретирован как {final_verdict}. "
                f"Доминирующий класс — {dominant_attack_class} ({dominant_attack_count} flow)."
                f"{target_text}"
            )

        return (
            f"Файл {filename} по итогам whole-file анализа интерпретирован как {final_verdict}. "
            f"Обработано {flow_count} flow.{target_text}"
        )


    def _fallback_confirmed_findings_pcap(self, payload: Dict[str, Any]) -> str:
        verdict = self._safe_dict(payload.get("pcap_verdict"))
        suppression = self._safe_dict(payload.get("suppression_effect"))

        final_verdict = verdict.get("final_file_verdict", "Unknown")
        final_reason = verdict.get("final_file_reason", "Причина не указана.")
        final_class_counts = suppression.get("final_class_counts", {}) or {}
        classes_text = ", ".join(f"{k} — {v}" for k, v in final_class_counts.items()) or "нет данных"

        mitre_items = self._mitre_items(payload)
        mitre_text = ", ".join(f"{x.get('technique_id', 'N/A')}" for x in mitre_items[:5]) or "не выявлено"

        return (
            f"Итоговый verdict по файлу: {final_verdict}. "
            f"Основание: {final_reason} "
            f"Финальные class counts: {classes_text}. "
            f"MITRE coverage: {mitre_text}."
        )


    def _fallback_plain_language_pcap(self, payload: Dict[str, Any]) -> str:
        verdict = self._safe_dict(payload.get("pcap_verdict"))
        risk = self._safe_dict(payload.get("risk_assessment"))
        final_verdict = str(verdict.get("final_file_verdict", "Unknown")).strip()
        dominant_attack_class = str(risk.get("dominant_attack_class") or "").strip()

        if final_verdict.startswith("Benign"):
            return (
                "Простыми словами: в целом файл похож на обычный сетевой трафик. "
                "Система заметила небольшой остаточный suspicious noise, но он не стал основным сценарием файла."
            )

        if dominant_attack_class:
            return (
                f"Простыми словами: на уровне всего файла преобладает сценарий {dominant_attack_class}. "
                f"Именно его система считает главным итогом анализа, а не отдельные шумовые row-level эпизоды."
            )

        return (
            "Простыми словами: система видит подозрительную активность на уровне всего файла, "
            "и итоговая интерпретация строится по final whole-file verdict."
        )


    def _fallback_manual_validation_pcap(self, payload: Dict[str, Any]) -> List[str]:
        verdict = self._safe_dict(payload.get("pcap_verdict"))
        net = self._safe_dict(payload.get("network_context_summary"))

        final_verdict = str(verdict.get("final_file_verdict", "Unknown")).strip()
        points: List[str] = []

        flood_targets = self._safe_list(net.get("flood_targets_preview"))
        if flood_targets and isinstance(flood_targets[0], dict):
            top = flood_targets[0]
            dst_ip = top.get("dst_ip")
            dst_port = top.get("dst_port")
            if dst_ip and dst_port is not None:
                points.append(f"Проверить состояние сервиса {dst_ip}:{dst_port} на стороне целевого узла.")

        if final_verdict.startswith("Benign"):
            points.append("Проверить, повторяется ли residual suspicious noise в других benign PCAP.")
            points.append("Убедиться, что оставшиеся шумовые flow не связаны с нестандартными, но легитимными сервисами.")
        else:
            points.append("Сопоставить file-level verdict с логами хоста и сетевого оборудования.")
            points.append("Проверить, не являются ли второстепенные preview-сигналы шумом, а не отдельным сценарием атаки.")

        return points


    def _fallback_recommendations_pcap(self, payload: Dict[str, Any]) -> str:
        verdict = self._safe_dict(payload.get("pcap_verdict"))
        net = self._safe_dict(payload.get("network_context_summary"))

        final_verdict = str(verdict.get("final_file_verdict", "Unknown")).strip()

        lines = []

        if final_verdict.startswith("Benign"):
            lines.extend([
                "Ситуация: Файл в целом интерпретирован как benign-like трафик.",
                "",
                "Ожидаемое развитие: подтвержденного атакующего сценария по файлу не выявлено.",
                "",
                "Рекомендации:",
                "1. Продолжить штатный мониторинг без эскалации file-level инцидента.",
                "2. Сохранить остаточные suspicious flow для последующего сравнения с другими benign PCAP.",
                "3. Проверить, не связаны ли единичные атипичные flow с легитимными приложениями или сетевыми особенностями.",
            ])
            return "\n".join(lines).strip()

        lines.extend([
            f"Ситуация: По итогам whole-file анализа файл интерпретирован как {final_verdict}.",
            "",
            "Ожидаемое развитие: возможны дальнейшие шаги только в рамках MITRE current technique и predicted next steps, отраженных в payload.",
            "",
            "Рекомендации:",
        ])

        flood_targets = self._safe_list(net.get("flood_targets_preview"))
        step = 1
        if flood_targets and isinstance(flood_targets[0], dict):
            top = flood_targets[0]
            dst_ip = top.get("dst_ip")
            dst_port = top.get("dst_port")
            if dst_ip and dst_port is not None:
                lines.append(f"{step}. Проверить и защитить целевой сервис {dst_ip}:{dst_port}.")
                step += 1

        lines.append(f"{step}. Сопоставить file-level verdict с журналами целевого узла и сетевой телеметрией.")
        step += 1
        lines.append(f"{step}. Проверять только те следующие шаги, которые уже отражены в predicted_next_steps, без расширительных трактовок.")

        return "\n".join(lines).strip()


    def _sanitize_pcap_text(self, text: str, payload: Dict[str, Any]) -> str:
        if not isinstance(text, str):
            return text

        verdict = self._safe_dict(payload.get("pcap_verdict"))
        final_verdict = str(verdict.get("final_file_verdict") or "").strip()
        scan_like_verdict = verdict.get("scan_like_verdict")

        if final_verdict not in {"scanning", "Reconnaissance"} and scan_like_verdict is None:
            patterns = [
                r"(?i)подозрени[ея]\s+на\s+начальн\w+\s+фаз\w+\s+сканирован\w+[^.]*\.",
                r"(?i)фиксируют\w*\s+признаки\s+сканирован\w+[^.]*\.",
                r"(?i)признаки\s+сканирован\w+\s+и\s+подготовк\w+\s+к\s+дальнейшим\s+действиям\.",
            ]
            for p in patterns:
                text = re.sub(p, "", text)

        replacements = [
            (
                r"(?i)почти полное отсутствие легитимного или сканирующего поведения",
                "без признаков самостоятельного легитимного или scan-driven сценария на file-level",
            ),
            (
                r"(?i)полное отсутствие легитимного или сканирующего поведения",
                "без признаков самостоятельного легитимного или scan-driven сценария на file-level",
            ),
            (
                r"(?i)полное подавление шума",
                "существенное подавление шумовых срабатываний",
            ),
            (
                r"(?i)атака полностью подавила другие классы активности, включая сканирование и обычные соединения",
                "прочие классы активности не стали значимым отдельным сценарием на уровне файла",
            ),
            (
                r"(?i)с полным подавлением легитимной активности и признаками истощения ресурсов",
                "с выраженной деградацией доступности и риском истощения ресурсов",
            ),
            (
                r"(?i)при полном отсутствии других классов угроз",
                "без других значимых атакующих классов на уровне файла",
            ),
            (
                r"(?i)при полном отсутствии других угроз",
                "без других значимых атакующих сценариев на уровне файла",
            ),
        ]

        for pattern, replacement in replacements:
            text = re.sub(pattern, replacement, text)

        text = re.sub(r"\n{3,}", "\n\n", text)
        text = re.sub(r"[ \t]{2,}", " ", text)
        text = re.sub(r"\n +", "\n", text)
        return text.strip()



    def _sanitize_pcap_llm_result(self, result: Dict[str, Any], payload: Dict[str, Any]) -> Dict[str, Any]:
        for key in [
            "executive_summary_ru",
            "plain_language_interpretation_ru",
            "recommendation_text_ru",
        ]:
            if key in result:
                result[key] = self._sanitize_pcap_text(result[key], payload)

        manual_points = result.get("manual_validation_points_ru")
        if isinstance(manual_points, list):
            result["manual_validation_points_ru"] = [
                self._sanitize_pcap_text(str(point), payload)
                for point in manual_points
                if str(point).strip()
            ]
        elif isinstance(manual_points, str):
            result["manual_validation_points_ru"] = self._normalize_points_list(
                self._sanitize_pcap_text(manual_points, payload)
            )

        return result


    def _extract_json_object(self, text: str) -> Optional[Dict[str, Any]]:
        text = text.strip()

        if text.startswith("```"):
            text = text.strip("`")
            if text.startswith("json"):
                text = text[4:].strip()

        try:
            parsed = json.loads(text)
            if isinstance(parsed, dict):
                return parsed
        except Exception:
            pass

        first = text.find("{")
        last = text.rfind("}")
        if first == -1 or last == -1 or last <= first:
            return None

        candidate = text[first:last + 1]
        try:
            parsed = json.loads(candidate)
            if isinstance(parsed, dict):
                return parsed
        except Exception:
            return None

        return None

    def _allowed_mitre_ids(self, payload: Dict[str, Any]) -> Set[str]:
        allowed: Set[str] = set()

        for item in self._safe_list(payload.get("mitre_coverage")):
            if isinstance(item, dict):
                tid = str(item.get("technique_id", "")).strip()
                if tid:
                    allowed.add(tid.upper())

        for item in self._safe_list(payload.get("predicted_next_steps")):
            if isinstance(item, dict):
                sid = str(item.get("step_id", "")).strip()
                if sid:
                    allowed.add(sid.upper())

        return allowed

    def _extract_mitre_ids_from_text(self, text: str) -> Set[str]:
        return {m.upper() for m in MITRE_ID_RE.findall(text or "")}

    def _has_invalid_mitre(self, text: str, payload: Dict[str, Any]) -> bool:
        allowed = self._allowed_mitre_ids(payload)
        found = self._extract_mitre_ids_from_text(text)
        extra = {x for x in found if x not in allowed}
        return len(extra) > 0

    def _contains_overclaim(self, text: str) -> bool:
        lowered = (text or "").lower()
        return any(re.search(pattern, lowered) for pattern in OVERCLAIM_PATTERNS)

    def _soften_text(self, text: str) -> str:
        result = text or ""
        result = result.replace("подтверждены техники MITRE", "выявлены MITRE-сопоставления")
        result = result.replace("подтверждена техника MITRE", "выявлено MITRE-сопоставление")
        result = re.sub(r"\bперейдет к\b", "может перейти к", result, flags=re.IGNORECASE)
        result = re.sub(r"\bпрогнозируется\b", "по текущим данным вероятен сценарий", result, flags=re.IGNORECASE)
        return result.strip()

    def _class_items(self, payload: Dict[str, Any]) -> List[Dict[str, Any]]:
        return [x for x in self._safe_list(payload.get("detected_attack_classes")) if isinstance(x, dict)]

    def _mitre_items(self, payload: Dict[str, Any]) -> List[Dict[str, Any]]:
        return [x for x in self._safe_list(payload.get("mitre_coverage")) if isinstance(x, dict)]

    def _next_step_items(self, payload: Dict[str, Any]) -> List[Dict[str, Any]]:
        return [x for x in self._safe_list(payload.get("predicted_next_steps")) if isinstance(x, dict)]

    def _has_unique_dominant_class(self, payload: Dict[str, Any]) -> bool:
        items = self._class_items(payload)
        counts = [int(x.get("count", 0)) for x in items]
        if not counts:
            return False
        max_count = max(counts)
        return counts.count(max_count) == 1

    def _dominant_class(self, payload: Dict[str, Any]) -> Optional[str]:
        items = self._class_items(payload)
        if not items or not self._has_unique_dominant_class(payload):
            return None

        best = max(items, key=lambda x: int(x.get("count", 0)))
        name = str(best.get("class_name", "")).strip()
        return name or None

    def _fallback_executive_summary(self, payload: Dict[str, Any]) -> str:
        meta = self._safe_dict(payload.get("batch_meta"))
        total_rows = int(meta.get("total_rows", 0))
        attack_rows = int(meta.get("attack_rows", 0))
        attack_ratio = float(meta.get("attack_ratio", 0.0))
        classes = [x.get("class_name", "Unknown") for x in self._class_items(payload)]
        dom = self._dominant_class(payload)

        if dom:
            return (
                f"Анализ {total_rows} строк сетевого трафика показал высокий уровень атакующей активности: "
                f"{attack_rows} строк ({attack_ratio * 100:.1f}%) классифицированы как атакующие. "
                f"Среди наиболее часто встречающихся классов выделяется {dom}, при этом также присутствуют "
                f"{', '.join([c for c in classes if c != dom])}."
            )

        return (
            f"Анализ {total_rows} строк сетевого трафика показал высокий уровень атакующей активности: "
            f"{attack_rows} строк ({attack_ratio * 100:.1f}%) классифицированы как атакующие. "
            f"В текущем CSV одинаково часто встречаются следующие классы: {', '.join(classes) if classes else 'атакующие классы не выявлены'}."
        )

    def _fallback_confirmed_findings(self, payload: Dict[str, Any]) -> str:
        meta = self._safe_dict(payload.get("batch_meta"))
        net = self._safe_dict(payload.get("network_context_summary"))

        total_rows = int(meta.get("total_rows", 0))
        attack_rows = int(meta.get("attack_rows", 0))
        attack_ratio = float(meta.get("attack_ratio", 0.0))

        class_parts = [f"{x.get('class_name', 'Unknown')} — {int(x.get('count', 0))}" for x in self._class_items(payload)]
        mitre_parts = [f"{x.get('technique_id', 'N/A')}" for x in self._mitre_items(payload)[:5]]

        return (
            f"В загруженном CSV обработано {total_rows} строк, из них {attack_rows} "
            f"классифицированы как атакующие ({attack_ratio * 100:.1f}%). "
            f"По классам зафиксированы: {', '.join(class_parts) if class_parts else 'атакующие классы не выявлены'}. "
            f"Среди наиболее часто встречающихся Source IP: {', '.join(list((net.get('top_src_ips') or {}).keys())[:4]) or 'нет данных'}. "
            f"Среди наиболее часто встречающихся Destination IP: {', '.join(list((net.get('top_dst_ips') or {}).keys())[:4]) or 'нет данных'}. "
            f"Среди наиболее часто встречающихся Destination port: {', '.join(list((net.get('top_dst_ports') or {}).keys())[:4]) or 'нет данных'}. "
            f"Наиболее частые MITRE-сопоставления: {', '.join(mitre_parts) if mitre_parts else 'не выявлены'}."
        )

    def _fallback_plain_language(self, payload: Dict[str, Any]) -> str:
        dom = self._dominant_class(payload)
        if dom:
            return (
                f"Простыми словами: в этом наборе трафика часто встречается активность, похожая на {dom}, "
                f"но она сочетается и с другими признаками подготовки или развития атаки. "
                f"Это похоже не на одиночное случайное событие, а на более широкий вредоносный сценарий."
            )

        return (
            "Простыми словами: в трафике одновременно видны признаки нарушения доступности, разведки, сканирования, "
            "активности против аутентификации и бот-активности. Это указывает не на один изолированный тип события, "
            "а на смешанный набор вредоносной активности, который требует ручной проверки."
        )

    def _fallback_classes_text(self, payload: Dict[str, Any]) -> str:
        items = self._class_items(payload)
        if not items:
            return "Атакующие классы в загруженном CSV не были выявлены."

        parts = []
        for item in items:
            class_name = item.get("class_name", "Unknown")
            count = int(item.get("count", 0))
            brief = str(item.get("brief_ru", "")).strip()
            parts.append(f"{class_name} — {count}. {brief}")
        return " ".join(parts)

    def _fallback_mitre_text(self, payload: Dict[str, Any]) -> str:
        items = self._mitre_items(payload)
        if not items:
            return "MITRE coverage по загруженному CSV не выявлено."

        parts = []
        for item in items:
            tid = item.get("technique_id", "N/A")
            name = item.get("technique_name", "Unknown")
            count = int(item.get("count", 0))
            brief = str(item.get("brief_ru", "")).strip()
            parts.append(f"{tid} ({name}) — {count}. {brief}")
        return " ".join(parts)

    def _fallback_next_steps_text(self, payload: Dict[str, Any]) -> str:
        items = self._next_step_items(payload)
        if not items:
            return "Прогнозируемые следующие шаги по текущему CSV не определены."

        parts = []
        for item in items:
            sid = item.get("step_id", "N/A")
            name = item.get("step_name", "Unknown")
            count = int(item.get("count", 0))
            brief = str(item.get("brief_ru", "")).strip()
            parts.append(f"{sid} ({name}) — {count}. {brief}")
        return (
            "Среди наиболее частых прогнозируемых следующих шагов: "
            + " ".join(parts)
            + " Это прогноз, а не подтвержденный факт по текущему CSV."
        )

    def _fallback_manual_validation(self, payload: Dict[str, Any]) -> List[str]:
        net = self._safe_dict(payload.get("network_context_summary"))
        class_names = {x.get("class_name", "") for x in self._class_items(payload)}

        points: List[str] = []

        top_dst = self._safe_dict(net.get("top_dst_ips"))
        top_ports = self._safe_dict(net.get("top_dst_ports"))
        top_src = self._safe_dict(net.get("top_src_ips"))

        if top_dst:
            points.append(
                f"Подтвердить, испытывали ли целевые узлы {', '.join(list(top_dst.keys())[:3])} реальную деградацию доступности."
            )
        if top_ports:
            points.append(
                f"Проверить, действительно ли активность на портах {', '.join(list(top_ports.keys())[:3])} соответствует атаке, а не штатной нагрузке."
            )
        if top_src:
            points.append(
                f"Провести ручную валидацию активности наиболее частых Source IP: {', '.join(list(top_src.keys())[:3])}."
            )
        if "password" in class_names or "Brute Force" in class_names:
            points.append("Проверить логи аутентификации на предмет неудачных и подозрительных попыток входа.")
        if "scanning" in class_names or "Reconnaissance" in class_names:
            points.append("Убедиться, что часть событий scanning / reconnaissance не относится к легитимному техническому трафику.")

        points.append("Убедиться, что прогнозируемые следующие шаги не интерпретируются как уже подтвержденные события.")
        return points

    def _fallback_limitations(self, payload: Dict[str, Any]) -> str:
        return (
            "Вывод сформирован по flow-признакам и агрегированному batch summary, а не по полному содержимому пакетов. "
            "MITRE-сопоставления и predicted next steps являются аналитической интерпретацией и вероятностной оценкой. "
            "Текущий CSV сам по себе не доказывает успешную компрометацию, использование учетных данных или эксплуатацию уязвимости."
        )

    def _fallback_recommendations(self, payload: Dict[str, Any]) -> str:
        net = self._safe_dict(payload.get("network_context_summary"))
        dominant_class = self._dominant_class(payload)

        lines = [
            "Ситуация: В загруженном CSV выявлена смешанная вредоносная активность, требующая ручной проверки и сдерживания.",
            "",
            "Ожидаемое развитие: Возможны дальнейшие попытки развития уже обнаруженной активности, особенно по направлениям, отраженным в MITRE coverage и predicted next steps. Это прогноз, а не подтвержденный факт.",
            "",
            "Рекомендации:",
        ]

        step = 1
        top_src = self._safe_dict(net.get("top_src_ips"))
        top_dst = self._safe_dict(net.get("top_dst_ips"))
        top_ports = self._safe_dict(net.get("top_dst_ports"))

        if top_src:
            lines.append(f"{step}. Проверить активность наиболее частых Source IP: {', '.join(list(top_src.keys())[:3])}.")
            step += 1
        if top_dst:
            lines.append(f"{step}. Оценить состояние наиболее часто затрагиваемых целевых узлов: {', '.join(list(top_dst.keys())[:3])}.")
            step += 1
        if top_ports:
            lines.append(f"{step}. Проверить сервисы, работающие на наиболее часто затрагиваемых портах: {', '.join(list(top_ports.keys())[:3])}.")
            step += 1

        if dominant_class:
            lines.append(f"{step}. Выполнить ручную валидацию строк, относящихся к классу {dominant_class}.")
        else:
            lines.append(f"{step}. Выполнить ручную валидацию строк по всем выявленным атакующим классам, так как явного количественного доминирования одного класса нет.")

        return "\n".join(lines).strip()