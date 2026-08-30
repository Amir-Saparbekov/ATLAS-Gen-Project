from __future__ import annotations

from dataclasses import dataclass
from typing import Optional, List, Dict, Any

from neo4j import GraphDatabase


@dataclass
class TechniqueMapping:
    attack_class: str
    technique_id: Optional[str]
    confidence: str
    comment: str
    next_steps_from_technique_id: Optional[str] = None


class TechniquePredictor:
    ATTACK_TO_MITRE: Dict[str, TechniqueMapping] = {
        "Benign": TechniqueMapping(
            attack_class="Benign",
            technique_id=None,
            confidence="high",
            comment="Normal traffic; no ATT&CK technique is assigned."
        ),
        "DDoS": TechniqueMapping(
            attack_class="DDoS",
            technique_id="T1498",
            confidence="high",
            comment="Direct mapping to Network Denial of Service."
        ),
        "DoS": TechniqueMapping(
            attack_class="DoS",
            technique_id="T1499",
            confidence="medium",
            comment="Mapped to Endpoint Denial of Service with caution."
        ),
        "scanning": TechniqueMapping(
            attack_class="scanning",
            technique_id="T1046",
            confidence="high",
            comment="Direct mapping to Network Service Discovery."
        ),
        "Reconnaissance": TechniqueMapping(
            attack_class="Reconnaissance",
            technique_id="T1595",
            confidence="high",
            comment="Aggressive reconnaissance is mapped to Active Scanning."
        ),
        "password": TechniqueMapping(
            attack_class="password",
            technique_id="T1110.001",
            confidence="high",
            comment="Password guessing activity is mapped to T1110.001 Password Guessing; predicted next steps are taken from parent T1110 when needed.",
            next_steps_from_technique_id="T1110",
        ),
        "Brute Force": TechniqueMapping(
            attack_class="Brute Force",
            technique_id="T1110",
            confidence="high",
            comment="Direct mapping to Brute Force."
        ),
        "Bot": TechniqueMapping(
            attack_class="Bot",
            technique_id=None,
            confidence="low",
            comment="Bot-like network behavior is too broad for a single fixed ATT&CK technique."
        ),
    }

    def __init__(self, neo4j_uri: str, neo4j_user: str, neo4j_password: str):
        self.driver = GraphDatabase.driver(neo4j_uri, auth=(neo4j_user, neo4j_password))

    def close(self) -> None:
        if self.driver:
            self.driver.close()

    def predict(self, attack_class: str, top_n: int = 5) -> Dict[str, Any]:
        mapping = self.ATTACK_TO_MITRE.get(
            attack_class,
            TechniqueMapping(
                attack_class=attack_class,
                technique_id=None,
                confidence="low",
                comment="Unknown class; no ATT&CK mapping available."
            )
        )

        result: Dict[str, Any] = {
            "attack_class": attack_class,
            "mapping_confidence": mapping.confidence,
            "mapping_comment": mapping.comment,
            "current_technique": None,
            "predicted_next_steps": [],
            "related_techniques": [],
            "next_steps_source_technique_id": None,
        }

        if mapping.technique_id is None:
            return result

        current_technique = self._get_technique_by_id(mapping.technique_id)
        result["current_technique"] = current_technique

        next_steps_source_id = mapping.next_steps_from_technique_id or mapping.technique_id
        result["next_steps_source_technique_id"] = next_steps_source_id

        next_steps = self._get_next_techniques(next_steps_source_id, top_n=top_n)
        result["predicted_next_steps"] = next_steps

        related_techniques = self._get_related_techniques(mapping.technique_id, top_n=top_n)
        result["related_techniques"] = related_techniques

        return result

    def _get_technique_by_id(self, technique_id: str) -> Optional[Dict[str, Any]]:
        query = """
        MATCH (t:Technique {short_id: $technique_id})
        OPTIONAL MATCH (t)-[:IN_TACTIC]->(ta:Tactic)
        RETURN t.short_id AS id,
               t.short_id AS short_id,
               t.technique_id AS technique_id,
               t.name AS name,
               collect(DISTINCT ta.name) AS tactics
        LIMIT 1
        """
        with self.driver.session() as session:
            record = session.run(query, technique_id=technique_id).single()
            if not record:
                return {
                    "id": technique_id,
                    "short_id": technique_id,
                    "technique_id": technique_id,
                    "name": None,
                    "tactics": [],
                }

            short_id = record["short_id"] or record["id"] or technique_id
            technique_id_value = record["technique_id"] or short_id

            return {
                "id": record["id"] or short_id,
                "short_id": short_id,
                "technique_id": technique_id_value,
                "name": record["name"],
                "tactics": [t for t in record["tactics"] if t],
            }

    def _get_next_techniques(self, technique_id: str, top_n: int = 5) -> List[Dict[str, Any]]:
        query = """
        MATCH (t:Technique {short_id: $technique_id})-[r:NEXT_TECHNIQUE]->(n:Technique)
        OPTIONAL MATCH (n)-[:IN_TACTIC]->(ta:Tactic)
        RETURN n.short_id AS id,
               n.short_id AS short_id,
               n.technique_id AS technique_id,
               n.name AS name,
               r.probability AS score,
               r.source AS source,
               r.confidence AS confidence,
               r.rationale_ru AS rationale_ru,
               collect(DISTINCT ta.name) AS tactics
        ORDER BY score DESC
        LIMIT $top_n
        """
        with self.driver.session() as session:
            records = session.run(query, technique_id=technique_id, top_n=top_n)

            results = []
            for rec in records:
                short_id = rec["short_id"] or rec["id"]
                technique_id_value = rec["technique_id"] or short_id
                score = float(rec["score"]) if rec["score"] is not None else 0.0
                results.append({
                    "technique_id": technique_id_value,
                    "short_id": short_id,
                    "id": rec["id"] or short_id,
                    "name": rec["name"],
                    "score": score,
                    "probability": score,
                    "source": rec["source"],
                    "confidence": rec["confidence"],
                    "rationale_ru": rec["rationale_ru"],
                    "tactics": [t for t in rec["tactics"] if t],
                    "reason": "graph_transition",
                })
            return results

    def _get_related_techniques(self, technique_id: str, top_n: int = 5) -> List[Dict[str, Any]]:
        query = """
        MATCH (t:Technique {short_id: $technique_id})-[r:RELATED_TECHNIQUE]->(n:Technique)
        OPTIONAL MATCH (n)-[:IN_TACTIC]->(ta:Tactic)
        RETURN n.short_id AS id,
               n.short_id AS short_id,
               n.technique_id AS technique_id,
               n.name AS name,
               r.relation AS relation,
               r.confidence AS confidence,
               r.rationale_ru AS rationale_ru,
               collect(DISTINCT ta.name) AS tactics
        ORDER BY n.short_id ASC
        LIMIT $top_n
        """
        with self.driver.session() as session:
            records = session.run(query, technique_id=technique_id, top_n=top_n)

            results = []
            for rec in records:
                short_id = rec["short_id"] or rec["id"]
                technique_id_value = rec["technique_id"] or short_id

                results.append({
                    "technique_id": technique_id_value,
                    "short_id": short_id,
                    "id": rec["id"] or short_id,
                    "name": rec["name"],
                    "relation": rec["relation"],
                    "confidence": rec["confidence"],
                    "rationale_ru": rec["rationale_ru"],
                    "tactics": [t for t in rec["tactics"] if t],
                    "relationship_type": "RELATED_TECHNIQUE",
                    "reason": "related_context",
                    "source_technique_id": technique_id,
                })

            return results
