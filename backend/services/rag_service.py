import hashlib
import logging
from typing import Any, Dict, Optional

import httpx

from .llm_cache import LLMCache
from .technique_predictor import TechniquePredictor

logger = logging.getLogger(__name__)


class RAGService:
    def __init__(self, neo4j_uri, neo4j_user, neo4j_pass, ollama_url="http://localhost:11434"):
        self.ollama_url = ollama_url
        self.predictor = TechniquePredictor(neo4j_uri, neo4j_user, neo4j_pass)
        self.cache = LLMCache()

    def close(self):
        self.predictor.close()

    def _build_observed_context_block(self, observed_context: Optional[Dict[str, Any]]) -> str:
        lines = ["Наблюдаемый сетевой контекст:"]

        if observed_context:
            if observed_context.get("src_ip"):
                lines.append(f"- Source IP: {observed_context['src_ip']}")
            if observed_context.get("dst_ip"):
                lines.append(f"- Destination IP: {observed_context['dst_ip']}")
            if observed_context.get("src_port") is not None:
                lines.append(f"- Source port: {observed_context['src_port']}")
            if observed_context.get("dst_port") is not None:
                lines.append(f"- Destination port: {observed_context['dst_port']}")
            if observed_context.get("protocol") is not None:
                lines.append(f"- Protocol: {observed_context['protocol']}")
            if observed_context.get("timestamp"):
                lines.append(f"- Timestamp: {observed_context['timestamp']}")
            if observed_context.get("flow_id"):
                lines.append(f"- Flow ID: {observed_context['flow_id']}")
        else:
            lines.append("- Source IP не передан.")
            lines.append("- Destination IP не передан.")
            lines.append("- Source/Destination port не переданы.")
            lines.append("- Не выдумывай IP-адреса, порты, хосты или активы.")

        return "\n".join(lines)

    def _build_context(self, attack_class, probability, predictor_result, observed_context=None):
        """
        Формирует контекст для LLM на основе TechniquePredictor
        и наблюдаемого сетевого контекста.
        """
        mapping_confidence = predictor_result.get("mapping_confidence", "unknown")
        mapping_comment = predictor_result.get("mapping_comment", "")
        current_technique = predictor_result.get("current_technique")
        next_steps = predictor_result.get("predicted_next_steps", [])

        context = (
            f"Определённый класс трафика: {attack_class}\n"
            f"Вероятность модели: {probability:.4f}\n"
            f"Уровень уверенности MITRE-сопоставления: {mapping_confidence}\n"
        )

        if mapping_comment:
            context += f"Комментарий по MITRE-сопоставлению: {mapping_comment}\n"

        context += "\n" + self._build_observed_context_block(observed_context) + "\n"

        if current_technique:
            tactics = current_technique.get("tactics", [])
            tactics_str = ", ".join(tactics) if tactics else "не указаны"

            context += (
                "\nСвязанная техника MITRE ATT&CK:\n"
                f"ID: {current_technique.get('id')}\n"
                f"Название: {current_technique.get('name')}\n"
                f"Тактики: {tactics_str}\n"
            )
        else:
            context += (
                "\nСвязанная техника MITRE ATT&CK:\n"
                "Не назначена.\n"
            )

        if next_steps:
            context += "\nПредполагаемые следующие техники (по убыванию вероятности):\n"
            for step in next_steps:
                step_id = step.get("id")
                step_name = step.get("name")
                step_score = step.get("score", 0.0)
                step_reason = step.get("reason", "unknown")
                step_conf = step.get("confidence", "unknown")
                step_tactics = ", ".join(step.get("tactics", [])) if step.get("tactics") else "не указаны"

                context += (
                    f"- {step_name} "
                    f"(ID: {step_id}, score: {step_score:.2f}, confidence: {step_conf}, "
                    f"тактики: {step_tactics}, причина: {step_reason})\n"
                )
        else:
            context += "\nПредполагаемые следующие техники: не определены.\n"

        return context.strip()

    async def generate_recommendation(self, attack_class, probability, observed_context=None):
        if not attack_class:
            attack_class = "Unknown"

        predictor_result = self.predictor.predict(attack_class, top_n=5)

        context_str = self._build_context(
            attack_class=attack_class,
            probability=probability,
            predictor_result=predictor_result,
            observed_context=observed_context,
        )

        key_hash = hashlib.sha256(context_str.encode()).hexdigest()
        logger.info(f"Context for {attack_class}: {context_str[:400]}...")
        logger.info(f"Cache key hash: {key_hash}")

        cached = self.cache.get(attack_class, context_str)
        if cached:
            logger.info("Cache hit, returning cached response")
            return cached

        system_prompt = """Ты — аналитический модуль кибербезопасности ATLAS-Gen.
Твоя задача — формировать краткие, точные и строго ограниченные рекомендации для SOC-аналитика на основе входных данных.

Единственный источник истины — входные данные (контекст). Не используй внешние знания.

Жёсткие правила:
1. Не выдумывай никаких деталей, которых нет в контексте:
   - порты, протоколы, IP-адреса, временные интервалы
   - конкретные типы атак (если не указаны)
   - техники MITRE, которых нет в контексте
   - имена хостов, пользователей, файлы
2. Не давай инструкции по проведению атаки. Только защитные и аналитические меры.
3. Если техника MITRE не определена, прямо укажи: «точное сопоставление отсутствует».
4. При высокой вероятности используй «вероятность высокая»; при низкой — «требуется дополнительная проверка».
5. Для предсказанных следующих шагов используй только осторожные формулировки: «возможны следующие шаги», «могут последовать».
6. Не утверждай, что шаги обязательно произойдут.
7. Если данных недостаточно (например, низкий confidence, отсутствие техники), прямо укажи это.
8. Различай:
   - подтверждено входными данными (например, класс атаки, техника, observed context)
   - вероятно (например, predicted steps)
   - неизвестно (недостаточно данных)
9. Каждая рекомендация должна быть связана с конкретным входным сигналом.
10. Не давай общих советов без обоснования.
11. Приоритизируй действия:
    - сначала: проверка и валидация
    - затем: сдерживание (ограничение подозрительной активности)
    - затем: ручная проверка специалистом
12. Если класс Benign: укажи, что это нормальный трафик, требуется только наблюдение.
13. Если mapping confidence низкий: укажи, что интерпретация ограничена.
14. Пиши коротко, по делу, без теории. Используй action-oriented язык.
15. Если source/destination IP или порты переданы в observed context, можешь ссылаться на них прямо.
16. Если source/destination IP или порты не переданы, ты не имеешь права придумывать их.

Строгий формат ответа:
Ситуация: ...
Ожидаемое развитие: ...
Рекомендации:
1. ...
2. ...
3. ...
(от 3 до 6 пунктов)
"""

        user_prompt = f"""Контекст:
{context_str}

Сформируй аналитический защитный ответ для специалиста по информационной безопасности.

Дополнительные требования:
- Используй только данные из контекста.
- Не добавляй новые MITRE-техники, если их нет в контексте.
- Не придумывай конкретные средства защиты по названию.
- Если в контексте есть current technique, обязательно укажи её ID и название.
- Если есть predicted_next_steps, кратко опиши их как возможное развитие (используя «возможны»).
- Если current technique отсутствует, прямо так и скажи.
- Если класс Benign, укажи, что это нормальный трафик.
- Если mapping confidence низкий, укажи, что интерпретация ограничена.
- Если вероятность низкая (<0.7) – рекомендуй дополнительную проверку.
- Если source IP / destination IP / порты есть во входе, используй их в рекомендациях осторожно и только как наблюдаемый контекст.
- Если их нет, не выдумывай их.

Ответ строго в формате:

Ситуация: ...
Ожидаемое развитие: ...
Рекомендации:
1. ...
2. ...
3. ...
"""

        try:
            async with httpx.AsyncClient(timeout=None) as client:
                response = await client.post(
                    f"{self.ollama_url}/api/chat",
                    json={
                        "model": "t-tech/T-lite-it-2.1:q5_0",
                        "messages": [
                            {"role": "system", "content": system_prompt},
                            {"role": "user", "content": user_prompt}
                        ],
                        "stream": False,
                        "temperature": 0.3,
                        "top_p": 0.95,
                        "repeat_penalty": 1.1
                    }
                )

            if response.status_code == 200:
                result = response.json()
                recommendation_text = result["message"]["content"].strip()
                if not recommendation_text:
                    recommendation_text = "Нет данных для генерации рекомендации."

                response_data = {
                    "recommendation_text": recommendation_text,
                    "technique_used": predictor_result.get("current_technique"),
                    "predicted_steps": predictor_result.get("predicted_next_steps", []),
                    "mapping_confidence": predictor_result.get("mapping_confidence"),
                    "mapping_comment": predictor_result.get("mapping_comment"),
                }

                self.cache.set(attack_class, context_str, response_data)
                return response_data

            logger.error(f"Ollama error: {response.status_code}")
            return {
                "recommendation_text": (
                    "Ситуация: сервис генерации рекомендаций временно недоступен.\n"
                    "Ожидаемое развитие: текстовая аналитика не была сформирована.\n"
                    "Рекомендации:\n"
                    "1. Проверить доступность Ollama.\n"
                    "2. Повторить запрос позже.\n"
                    "3. Использовать текущую технику MITRE и предсказанные шаги для ручного анализа."
                ),
                "technique_used": predictor_result.get("current_technique"),
                "predicted_steps": predictor_result.get("predicted_next_steps", []),
                "mapping_confidence": predictor_result.get("mapping_confidence"),
                "mapping_comment": predictor_result.get("mapping_comment"),
            }

        except Exception as e:
            logger.exception("Error calling Ollama")
            return {
                "recommendation_text": (
                    "Ситуация: произошла ошибка при обращении к модулю генерации рекомендаций.\n"
                    "Ожидаемое развитие: текстовая рекомендация не сформирована.\n"
                    "Рекомендации:\n"
                    "1. Проверить, запущен ли Ollama.\n"
                    f"2. Проверить доступность {self.ollama_url}.\n"
                    "3. Использовать текущую технику MITRE и предсказанные шаги для ручного анализа.\n"
                    f"\nТехническая ошибка: {str(e)}"
                ),
                "technique_used": predictor_result.get("current_technique"),
                "predicted_steps": predictor_result.get("predicted_next_steps", []),
                "mapping_confidence": predictor_result.get("mapping_confidence"),
                "mapping_comment": predictor_result.get("mapping_comment"),
            }