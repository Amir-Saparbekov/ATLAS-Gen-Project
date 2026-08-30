from __future__ import annotations

from neo4j import GraphDatabase

try:
    from backend.services.neo4j_config import Neo4jConfigError, get_neo4j_config
except ImportError:
    from neo4j_config import Neo4jConfigError, get_neo4j_config


# ATLAS-Gen MITRE next-step seed.
# Важно:
# - Bot/C2 transitions удалены намеренно.
# - NEXT_TECHNIQUE используется только для классов с честным MITRE mapping:
#   scanning, Reconnaissance, password, Brute Force и их дальнейшие техники.
# - DoS/DDoS не моделируются как next step друг друга, а связаны RELATED_TECHNIQUE.


TRANSITIONS = [
    # Reconnaissance / scanning path
    {
        "src": "T1595",
        "dst": "T1046",
        "probability": 0.45,
        "source": "atlas_gen_expert_rule_v1",
        "confidence": "medium",
        "rationale_ru": "После активного внешнего сканирования возможна детализация доступных сетевых сервисов.",
    },
    {
        "src": "T1595",
        "dst": "T1190",
        "probability": 0.35,
        "source": "atlas_gen_expert_rule_v1",
        "confidence": "medium",
        "rationale_ru": "После обнаружения публичной поверхности возможна попытка эксплуатации публичного приложения.",
    },
    {
        "src": "T1595",
        "dst": "T1133",
        "probability": 0.30,
        "source": "atlas_gen_expert_rule_v1",
        "confidence": "medium",
        "rationale_ru": "После разведки внешних сервисов возможна попытка доступа через external remote services.",
    },
    {
        "src": "T1595",
        "dst": "T1110",
        "probability": 0.25,
        "source": "atlas_gen_expert_rule_v1",
        "confidence": "low",
        "rationale_ru": "Если обнаружены сервисы аутентификации, возможен переход к подбору учетных данных.",
    },

    # Network service discovery path
    {
        "src": "T1046",
        "dst": "T1190",
        "probability": 0.45,
        "source": "atlas_gen_expert_rule_v1",
        "confidence": "medium",
        "rationale_ru": "После обнаружения сетевых сервисов возможна эксплуатация доступного публичного сервиса.",
    },
    {
        "src": "T1046",
        "dst": "T1133",
        "probability": 0.35,
        "source": "atlas_gen_expert_rule_v1",
        "confidence": "medium",
        "rationale_ru": "Найденные удаленные сервисы могут стать точкой первичного доступа.",
    },
    {
        "src": "T1046",
        "dst": "T1110",
        "probability": 0.30,
        "source": "atlas_gen_expert_rule_v1",
        "confidence": "medium",
        "rationale_ru": "Найденные SSH/RDP/VPN/FTP-like сервисы могут стать целью brute force.",
    },

    # Credential path
    {
        "src": "T1087",
        "dst": "T1110",
        "probability": 0.35,
        "source": "atlas_gen_expert_rule_v1",
        "confidence": "medium",
        "rationale_ru": "После обнаружения учетных записей возможен подбор пароля.",
    },
    {
        "src": "T1110",
        "dst": "T1078",
        "probability": 0.55,
        "source": "atlas_gen_expert_rule_v1",
        "confidence": "high",
        "rationale_ru": "Успешный brute force может привести к использованию валидной учетной записи.",
    },
    {
        "src": "T1078",
        "dst": "T1133",
        "probability": 0.40,
        "source": "atlas_gen_expert_rule_v1",
        "confidence": "medium",
        "rationale_ru": "Валидные учетные данные могут использоваться для доступа через внешние удаленные сервисы.",
    },
    {
        "src": "T1078",
        "dst": "T1021",
        "probability": 0.35,
        "source": "atlas_gen_expert_rule_v1",
        "confidence": "medium",
        "rationale_ru": "Валидная учетная запись может использоваться для lateral movement через remote services.",
    },
    {
        "src": "T1078",
        "dst": "T1021.004",
        "probability": 0.30,
        "source": "atlas_gen_expert_rule_v1",
        "confidence": "medium",
        "rationale_ru": "Если контекст указывает на SSH, возможен переход к Remote Services: SSH.",
    },
]


RELATED_TECHNIQUES = [
    {
        "src": "T1498",
        "dst": "T1499",
        "relation": "impact_variant",
        "source": "atlas_gen_expert_rule_v1",
        "confidence": "medium",
        "rationale_ru": "Network DoS и Endpoint DoS связаны как варианты воздействия на доступность, но это не строгий next step.",
    },
    {
        "src": "T1499",
        "dst": "T1498",
        "relation": "impact_variant",
        "source": "atlas_gen_expert_rule_v1",
        "confidence": "medium",
        "rationale_ru": "Endpoint DoS и Network DoS связаны как DoS/DDoS-сценарии, но не должны моделироваться как обязательный переход.",
    },
]


class TransitionLoader:
    def __init__(self, neo4j_uri: str, neo4j_user: str, neo4j_password: str):
        self.driver = GraphDatabase.driver(neo4j_uri, auth=(neo4j_user, neo4j_password))

    def close(self) -> None:
        if self.driver:
            self.driver.close()

    def recreate_transitions(self) -> None:
        with self.driver.session() as session:
            session.run("MATCH (:Technique)-[r:NEXT_TECHNIQUE]->(:Technique) DELETE r")
            session.run("MATCH (:Technique)-[r:RELATED_TECHNIQUE]->(:Technique) DELETE r")

            for tr in TRANSITIONS:
                session.run(
                    """
                    MATCH (src:Technique {short_id: $src})
                    MATCH (dst:Technique {short_id: $dst})
                    MERGE (src)-[r:NEXT_TECHNIQUE]->(dst)
                    SET r.probability = $probability,
                        r.source = $source,
                        r.confidence = $confidence,
                        r.rationale_ru = $rationale_ru
                    """,
                    src=tr["src"],
                    dst=tr["dst"],
                    probability=tr["probability"],
                    source=tr["source"],
                    confidence=tr["confidence"],
                    rationale_ru=tr["rationale_ru"],
                )

            for rel in RELATED_TECHNIQUES:
                session.run(
                    """
                    MATCH (src:Technique {short_id: $src})
                    MATCH (dst:Technique {short_id: $dst})
                    MERGE (src)-[r:RELATED_TECHNIQUE]->(dst)
                    SET r.relation = $relation,
                        r.source = $source,
                        r.confidence = $confidence,
                        r.rationale_ru = $rationale_ru
                    """,
                    src=rel["src"],
                    dst=rel["dst"],
                    relation=rel["relation"],
                    source=rel["source"],
                    confidence=rel["confidence"],
                    rationale_ru=rel["rationale_ru"],
                )

    def print_summary(self) -> None:
        with self.driver.session() as session:
            count_next = session.run(
                "MATCH (:Technique)-[r:NEXT_TECHNIQUE]->(:Technique) RETURN count(r) AS c"
            ).single()["c"]

            count_related = session.run(
                "MATCH (:Technique)-[r:RELATED_TECHNIQUE]->(:Technique) RETURN count(r) AS c"
            ).single()["c"]

            print(f"[INFO] NEXT_TECHNIQUE relations loaded: {count_next}")
            print(f"[INFO] RELATED_TECHNIQUE relations loaded: {count_related}")

            sample = session.run(
                """
                MATCH (a:Technique)-[r:NEXT_TECHNIQUE]->(b:Technique)
                RETURN a.short_id AS src,
                       b.short_id AS dst,
                       r.probability AS probability,
                       r.source AS source,
                       r.confidence AS confidence,
                       r.rationale_ru AS rationale_ru
                ORDER BY src, probability DESC
                LIMIT 20
                """
            )

            print("[INFO] Sample NEXT_TECHNIQUE transitions:")
            for rec in sample:
                print(dict(rec))

            related_sample = session.run(
                """
                MATCH (a:Technique)-[r:RELATED_TECHNIQUE]->(b:Technique)
                RETURN a.short_id AS src,
                       b.short_id AS dst,
                       r.relation AS relation,
                       r.confidence AS confidence,
                       r.rationale_ru AS rationale_ru
                ORDER BY src, dst
                """
            )

            print("[INFO] Sample RELATED_TECHNIQUE relations:")
            for rec in related_sample:
                print(dict(rec))


if __name__ == "__main__":
    try:
        neo4j_config = get_neo4j_config(require_password=True)
    except Neo4jConfigError as exc:
        raise SystemExit(str(exc))

    loader = TransitionLoader(
        neo4j_uri=neo4j_config.uri,
        neo4j_user=neo4j_config.user,
        neo4j_password=neo4j_config.password,
    )
    try:
        loader.recreate_transitions()
        loader.print_summary()
    finally:
        loader.close()
