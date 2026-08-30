from __future__ import annotations

from neo4j import GraphDatabase

try:
    from backend.services.neo4j_config import Neo4jConfigError, get_neo4j_config
except ImportError:
    from neo4j_config import Neo4jConfigError, get_neo4j_config


# ATLAS-Gen MITRE ATT&CK seed.
# Важно:
# - Bot и Benign остаются AttackClass, но НЕ получают MAPS_TO.
# - short_id сохраняется как основной совместимый идентификатор для существующего backend.
# - technique_id дублирует short_id для Neo4j Browser/UI/отчетов.
# - Граф является адаптированным MITRE subset под классы:
#   DDoS, DoS, scanning, Reconnaissance, password, Brute Force.


TACTICS = [
    {
        "short_name": "reconnaissance",
        "name": "Reconnaissance",
        "tactic_id": "TA0043",
        "display_name_ru": "Разведка",
    },
    {
        "short_name": "initial-access",
        "name": "Initial Access",
        "tactic_id": "TA0001",
        "display_name_ru": "Первичный доступ",
    },
    {
        "short_name": "persistence",
        "name": "Persistence",
        "tactic_id": "TA0003",
        "display_name_ru": "Закрепление",
    },
    {
        "short_name": "privilege-escalation",
        "name": "Privilege Escalation",
        "tactic_id": "TA0004",
        "display_name_ru": "Повышение привилегий",
    },
    {
        "short_name": "defense-evasion",
        "name": "Defense Evasion",
        "tactic_id": "TA0005",
        "display_name_ru": "Скрытность / обход обнаружения",
    },
    {
        "short_name": "credential-access",
        "name": "Credential Access",
        "tactic_id": "TA0006",
        "display_name_ru": "Доступ к учетным данным",
    },
    {
        "short_name": "discovery",
        "name": "Discovery",
        "tactic_id": "TA0007",
        "display_name_ru": "Обнаружение",
    },
    {
        "short_name": "lateral-movement",
        "name": "Lateral Movement",
        "tactic_id": "TA0008",
        "display_name_ru": "Латеральное перемещение",
    },
    {
        "short_name": "impact",
        "name": "Impact",
        "tactic_id": "TA0040",
        "display_name_ru": "Воздействие",
    },
]


TECHNIQUES = [
    # DDoS / Network DoS
    {
        "short_id": "T1498",
        "name": "Network Denial of Service",
        "description": "Adversaries may perform network denial of service attacks to degrade or block the availability of targeted resources.",
        "tactics": [("impact", "Impact")],
        "technique_type": "technique",
        "parent_short_id": None,
        "display_name_ru": "Сетевой отказ в обслуживании",
    },
    {
        "short_id": "T1498.001",
        "name": "Direct Network Flood",
        "description": "Adversaries may attempt to cause a denial of service by directly sending a high volume of network traffic to a target.",
        "tactics": [("impact", "Impact")],
        "technique_type": "subtechnique",
        "parent_short_id": "T1498",
        "display_name_ru": "Прямой сетевой flood",
    },
    {
        "short_id": "T1498.002",
        "name": "Reflection Amplification",
        "description": "Adversaries may cause denial of service by reflecting or amplifying high-volume traffic through third-party systems.",
        "tactics": [("impact", "Impact")],
        "technique_type": "subtechnique",
        "parent_short_id": "T1498",
        "display_name_ru": "Reflection/amplification DDoS",
    },

    # DoS / Endpoint DoS
    {
        "short_id": "T1499",
        "name": "Endpoint Denial of Service",
        "description": "Adversaries may perform endpoint denial of service to degrade or block the availability of services on a host.",
        "tactics": [("impact", "Impact")],
        "technique_type": "technique",
        "parent_short_id": None,
        "display_name_ru": "Отказ в обслуживании конечного узла или сервиса",
    },
    {
        "short_id": "T1499.001",
        "name": "OS Exhaustion Flood",
        "description": "Adversaries may launch floods that exhaust operating system resources.",
        "tactics": [("impact", "Impact")],
        "technique_type": "subtechnique",
        "parent_short_id": "T1499",
        "display_name_ru": "Истощение ресурсов ОС",
    },
    {
        "short_id": "T1499.002",
        "name": "Service Exhaustion Flood",
        "description": "Adversaries may launch floods that exhaust a target service.",
        "tactics": [("impact", "Impact")],
        "technique_type": "subtechnique",
        "parent_short_id": "T1499",
        "display_name_ru": "Истощение ресурсов сервиса",
    },
    {
        "short_id": "T1499.003",
        "name": "Application Exhaustion Flood",
        "description": "Adversaries may overload an application to degrade or deny service availability.",
        "tactics": [("impact", "Impact")],
        "technique_type": "subtechnique",
        "parent_short_id": "T1499",
        "display_name_ru": "Истощение ресурсов приложения",
    },
    {
        "short_id": "T1499.004",
        "name": "Application or System Exploitation",
        "description": "Adversaries may exploit a software vulnerability or system weakness to cause denial of service.",
        "tactics": [("impact", "Impact")],
        "technique_type": "subtechnique",
        "parent_short_id": "T1499",
        "display_name_ru": "Эксплуатация приложения или системы для DoS",
    },

    # Reconnaissance / scanning
    {
        "short_id": "T1595",
        "name": "Active Scanning",
        "description": "Adversaries may execute active reconnaissance scans to gather information that can be used during targeting.",
        "tactics": [("reconnaissance", "Reconnaissance")],
        "technique_type": "technique",
        "parent_short_id": None,
        "display_name_ru": "Активное сканирование",
    },
    {
        "short_id": "T1595.001",
        "name": "Scanning IP Blocks",
        "description": "Adversaries may scan victim IP blocks to gather information that can be used during targeting.",
        "tactics": [("reconnaissance", "Reconnaissance")],
        "technique_type": "subtechnique",
        "parent_short_id": "T1595",
        "display_name_ru": "Сканирование IP-блоков",
    },
    {
        "short_id": "T1595.002",
        "name": "Vulnerability Scanning",
        "description": "Adversaries may scan victims for vulnerabilities using software/version banners, listening ports, or other network artifacts.",
        "tactics": [("reconnaissance", "Reconnaissance")],
        "technique_type": "subtechnique",
        "parent_short_id": "T1595",
        "display_name_ru": "Сканирование уязвимостей",
    },
    {
        "short_id": "T1595.003",
        "name": "Wordlist Scanning",
        "description": "Adversaries may iteratively probe infrastructure using wordlists to identify content and infrastructure.",
        "tactics": [("reconnaissance", "Reconnaissance")],
        "technique_type": "subtechnique",
        "parent_short_id": "T1595",
        "display_name_ru": "Wordlist-сканирование",
    },
    {
        "short_id": "T1046",
        "name": "Network Service Discovery",
        "description": "Adversaries may attempt to get a listing of services running on remote hosts and network infrastructure devices.",
        "tactics": [("discovery", "Discovery")],
        "technique_type": "technique",
        "parent_short_id": None,
        "display_name_ru": "Обнаружение сетевых сервисов",
    },

    # Credential attacks
    {
        "short_id": "T1110",
        "name": "Brute Force",
        "description": "Adversaries may use brute force techniques to gain access to accounts when passwords are unknown or when password hashes are obtained.",
        "tactics": [("credential-access", "Credential Access")],
        "technique_type": "technique",
        "parent_short_id": None,
        "display_name_ru": "Подбор учетных данных",
    },
    {
        "short_id": "T1110.001",
        "name": "Password Guessing",
        "description": "Adversaries may guess passwords to attempt access to accounts.",
        "tactics": [("credential-access", "Credential Access")],
        "technique_type": "subtechnique",
        "parent_short_id": "T1110",
        "display_name_ru": "Подбор пароля",
    },
    {
        "short_id": "T1110.003",
        "name": "Password Spraying",
        "description": "Adversaries may use a single password or a small list of passwords against many different accounts.",
        "tactics": [("credential-access", "Credential Access")],
        "technique_type": "subtechnique",
        "parent_short_id": "T1110",
        "display_name_ru": "Password spraying",
    },
    {
        "short_id": "T1087",
        "name": "Account Discovery",
        "description": "Adversaries may attempt to get a listing of valid accounts, usernames, email addresses, or other account identifiers.",
        "tactics": [("discovery", "Discovery")],
        "technique_type": "technique",
        "parent_short_id": None,
        "display_name_ru": "Обнаружение учетных записей",
    },
    {
        "short_id": "T1078",
        "name": "Valid Accounts",
        "description": "Adversaries may obtain and abuse credentials of existing accounts as a means of gaining access and persistence.",
        "tactics": [
            ("initial-access", "Initial Access"),
            ("persistence", "Persistence"),
            ("privilege-escalation", "Privilege Escalation"),
            ("defense-evasion", "Defense Evasion"),
        ],
        "technique_type": "technique",
        "parent_short_id": None,
        "display_name_ru": "Использование легитимных учетных записей",
    },

    # Access and movement
    {
        "short_id": "T1133",
        "name": "External Remote Services",
        "description": "Adversaries may leverage external-facing remote services to gain access to internal systems.",
        "tactics": [
            ("initial-access", "Initial Access"),
            ("persistence", "Persistence"),
        ],
        "technique_type": "technique",
        "parent_short_id": None,
        "display_name_ru": "Внешние удаленные сервисы",
    },
    {
        "short_id": "T1021",
        "name": "Remote Services",
        "description": "Adversaries may use valid accounts to log into a service specifically designed to accept remote connections.",
        "tactics": [("lateral-movement", "Lateral Movement")],
        "technique_type": "technique",
        "parent_short_id": None,
        "display_name_ru": "Удаленные сервисы",
    },
    {
        "short_id": "T1021.004",
        "name": "Remote Services: SSH",
        "description": "Adversaries may use SSH with valid accounts to log into remote systems.",
        "tactics": [("lateral-movement", "Lateral Movement")],
        "technique_type": "subtechnique",
        "parent_short_id": "T1021",
        "display_name_ru": "Удаленные сервисы: SSH",
    },
    {
        "short_id": "T1190",
        "name": "Exploit Public-Facing Application",
        "description": "Adversaries may attempt to exploit a weakness in an Internet-facing host or system to gain access.",
        "tactics": [("initial-access", "Initial Access")],
        "technique_type": "technique",
        "parent_short_id": None,
        "display_name_ru": "Эксплуатация публичного приложения",
    },
]


ATTACK_CLASSES = [
    {"class_key": "Benign", "label_ru": "Нормальный трафик", "label_en": "Benign", "strict_mapping": False},
    {"class_key": "DDoS", "label_ru": "DDoS", "label_en": "DDoS", "strict_mapping": True},
    {"class_key": "DoS", "label_ru": "DoS", "label_en": "DoS", "strict_mapping": True},
    {"class_key": "scanning", "label_ru": "Сканирование", "label_en": "Scanning", "strict_mapping": True},
    {"class_key": "Reconnaissance", "label_ru": "Разведка", "label_en": "Reconnaissance", "strict_mapping": True},
    {"class_key": "password", "label_ru": "Подбор пароля", "label_en": "Password attack", "strict_mapping": True},
    {"class_key": "Brute Force", "label_ru": "Brute Force", "label_en": "Brute Force", "strict_mapping": True},
    {"class_key": "Bot", "label_ru": "Bot", "label_en": "Bot", "strict_mapping": False},
]


CLASS_MAPPINGS = [
    # DDoS
    {
        "class_key": "DDoS",
        "short_id": "T1498",
        "role": "primary",
        "confidence": "high",
        "mapping_basis_ru": "DDoS проявляется как сетевой отказ в обслуживании и перегрузка сетевой доступности цели.",
    },
    {
        "class_key": "DDoS",
        "short_id": "T1498.001",
        "role": "secondary",
        "confidence": "medium",
        "mapping_basis_ru": "Direct Network Flood применим, если наблюдается прямой поток большого объема к цели.",
    },
    {
        "class_key": "DDoS",
        "short_id": "T1498.002",
        "role": "conditional",
        "confidence": "low",
        "mapping_basis_ru": "Reflection Amplification использовать только при признаках отражателей или амплификации.",
    },

    # DoS
    {
        "class_key": "DoS",
        "short_id": "T1499",
        "role": "primary",
        "confidence": "medium",
        "mapping_basis_ru": "DoS в flow-based данных допустимо сопоставлять с Endpoint DoS, но с оговоркой: внутреннее состояние сервиса не наблюдается напрямую.",
    },
    {
        "class_key": "DoS",
        "short_id": "T1499.001",
        "role": "secondary",
        "confidence": "medium",
        "mapping_basis_ru": "OS Exhaustion Flood возможен при признаках истощения системных ресурсов через сетевые потоки.",
    },
    {
        "class_key": "DoS",
        "short_id": "T1499.002",
        "role": "secondary",
        "confidence": "medium",
        "mapping_basis_ru": "Service Exhaustion Flood подходит при концентрации трафика на одном сервисе.",
    },
    {
        "class_key": "DoS",
        "short_id": "T1499.003",
        "role": "secondary",
        "confidence": "medium",
        "mapping_basis_ru": "Application Exhaustion Flood подходит при признаках перегрузки приложения.",
    },

    # scanning
    {
        "class_key": "scanning",
        "short_id": "T1046",
        "role": "primary",
        "confidence": "high",
        "mapping_basis_ru": "Scanning в сетевых потоках напрямую соответствует обнаружению сетевых сервисов.",
    },
    {
        "class_key": "scanning",
        "short_id": "T1595",
        "role": "secondary",
        "confidence": "medium",
        "mapping_basis_ru": "Active Scanning используется как внешний/ранний reconnaissance-контекст, если сканирование направлено на инфраструктуру жертвы.",
    },

    # Reconnaissance
    {
        "class_key": "Reconnaissance",
        "short_id": "T1595",
        "role": "primary",
        "confidence": "high",
        "mapping_basis_ru": "Reconnaissance в сетевом контексте ATLAS-Gen трактуется как активное сканирование инфраструктуры.",
    },
    {
        "class_key": "Reconnaissance",
        "short_id": "T1595.001",
        "role": "secondary",
        "confidence": "medium",
        "mapping_basis_ru": "Scanning IP Blocks применимо при сканировании диапазонов IP.",
    },
    {
        "class_key": "Reconnaissance",
        "short_id": "T1595.002",
        "role": "secondary",
        "confidence": "medium",
        "mapping_basis_ru": "Vulnerability Scanning применимо при признаках поиска уязвимых сервисов.",
    },
    {
        "class_key": "Reconnaissance",
        "short_id": "T1595.003",
        "role": "conditional",
        "confidence": "low",
        "mapping_basis_ru": "Wordlist Scanning показывать только при признаках перебора путей, имен или web-ресурсов.",
    },

    # password
    {
        "class_key": "password",
        "short_id": "T1110.001",
        "role": "primary",
        "confidence": "high",
        "mapping_basis_ru": "Класс password трактуется как повторяющиеся попытки подбора пароля.",
    },
    {
        "class_key": "password",
        "short_id": "T1110",
        "role": "parent",
        "confidence": "high",
        "mapping_basis_ru": "T1110 является родительской техникой для password guessing.",
    },

    # Brute Force
    {
        "class_key": "Brute Force",
        "short_id": "T1110",
        "role": "primary",
        "confidence": "high",
        "mapping_basis_ru": "Brute Force напрямую соответствует технике T1110.",
    },
    {
        "class_key": "Brute Force",
        "short_id": "T1110.001",
        "role": "secondary",
        "confidence": "medium",
        "mapping_basis_ru": "Password Guessing является типовым вариантом brute force.",
    },
    {
        "class_key": "Brute Force",
        "short_id": "T1110.003",
        "role": "conditional",
        "confidence": "medium",
        "mapping_basis_ru": "Password Spraying применим, если один или несколько паролей проверяются против множества учетных записей.",
    },
]


class AttackLoader:
    def __init__(self, neo4j_uri: str, neo4j_user: str, neo4j_password: str):
        self.driver = GraphDatabase.driver(neo4j_uri, auth=(neo4j_user, neo4j_password))

    def close(self) -> None:
        if self.driver:
            self.driver.close()

    def recreate_graph(self) -> None:
        with self.driver.session() as session:
            # Пересоздаем только ATLAS-Gen MITRE seed-схему.
            # Technique/Tactic/AttackClass являются частью этой seed-схемы.
            session.run("MATCH (c:AttackClass) DETACH DELETE c")
            session.run("MATCH (t:Technique) DETACH DELETE t")
            session.run("MATCH (ta:Tactic) DETACH DELETE ta")

            session.run(
                "CREATE CONSTRAINT technique_short_id IF NOT EXISTS "
                "FOR (t:Technique) REQUIRE t.short_id IS UNIQUE"
            )
            session.run(
                "CREATE CONSTRAINT technique_id IF NOT EXISTS "
                "FOR (t:Technique) REQUIRE t.technique_id IS UNIQUE"
            )
            session.run(
                "CREATE CONSTRAINT tactic_short_name IF NOT EXISTS "
                "FOR (ta:Tactic) REQUIRE ta.short_name IS UNIQUE"
            )
            session.run(
                "CREATE CONSTRAINT attack_class_key IF NOT EXISTS "
                "FOR (c:AttackClass) REQUIRE c.class_key IS UNIQUE"
            )

            # Tactics
            for tactic in TACTICS:
                session.run(
                    """
                    MERGE (ta:Tactic {short_name: $short_name})
                    SET ta.name = $name,
                        ta.tactic_id = $tactic_id,
                        ta.display_name_ru = $display_name_ru,
                        ta.attack_matrix = "Enterprise"
                    """,
                    short_name=tactic["short_name"],
                    name=tactic["name"],
                    tactic_id=tactic["tactic_id"],
                    display_name_ru=tactic["display_name_ru"],
                )

            # Techniques
            for tech in TECHNIQUES:
                session.run(
                    """
                    MERGE (t:Technique {short_id: $short_id})
                    SET t.technique_id = $short_id,
                        t.name = $name,
                        t.description = $description,
                        t.technique_type = $technique_type,
                        t.parent_short_id = $parent_short_id,
                        t.parent_technique_id = $parent_short_id,
                        t.display_name_ru = $display_name_ru,
                        t.attack_matrix = "Enterprise",
                        t.network_observable = true
                    """,
                    short_id=tech["short_id"],
                    name=tech["name"],
                    description=tech["description"],
                    technique_type=tech["technique_type"],
                    parent_short_id=tech["parent_short_id"],
                    display_name_ru=tech["display_name_ru"],
                )

                for tactic_short, tactic_name in tech["tactics"]:
                    session.run(
                        """
                        MERGE (ta:Tactic {short_name: $tactic_short})
                        SET ta.name = $tactic_name
                        """,
                        tactic_short=tactic_short,
                        tactic_name=tactic_name,
                    )

                    session.run(
                        """
                        MATCH (t:Technique {short_id: $short_id})
                        MATCH (ta:Tactic {short_name: $tactic_short})
                        MERGE (t)-[:IN_TACTIC]->(ta)
                        """,
                        short_id=tech["short_id"],
                        tactic_short=tactic_short,
                    )

            # Sub-technique relationships
            for tech in TECHNIQUES:
                parent_short_id = tech.get("parent_short_id")
                if not parent_short_id:
                    continue

                session.run(
                    """
                    MATCH (child:Technique {short_id: $child_short_id})
                    MATCH (parent:Technique {short_id: $parent_short_id})
                    MERGE (child)-[:SUBTECHNIQUE_OF]->(parent)
                    """,
                    child_short_id=tech["short_id"],
                    parent_short_id=parent_short_id,
                )

            # ATLAS-Gen attack classes
            for attack_class in ATTACK_CLASSES:
                session.run(
                    """
                    MERGE (c:AttackClass {class_key: $class_key})
                    SET c.label_ru = $label_ru,
                        c.label_en = $label_en,
                        c.strict_mapping = $strict_mapping,
                        c.source = "ATLAS-Gen ML class"
                    """,
                    class_key=attack_class["class_key"],
                    label_ru=attack_class["label_ru"],
                    label_en=attack_class["label_en"],
                    strict_mapping=attack_class["strict_mapping"],
                )

            # AttackClass -> Technique mappings.
            # Bot и Benign намеренно не имеют MAPS_TO.
            for mapping in CLASS_MAPPINGS:
                session.run(
                    """
                    MATCH (c:AttackClass {class_key: $class_key})
                    MATCH (t:Technique {short_id: $short_id})
                    MERGE (c)-[r:MAPS_TO]->(t)
                    SET r.role = $role,
                        r.confidence = $confidence,
                        r.mapping_basis_ru = $mapping_basis_ru,
                        r.source = "atlas_gen_mitre_mapping_v1"
                    """,
                    class_key=mapping["class_key"],
                    short_id=mapping["short_id"],
                    role=mapping["role"],
                    confidence=mapping["confidence"],
                    mapping_basis_ru=mapping["mapping_basis_ru"],
                )

    def print_summary(self) -> None:
        with self.driver.session() as session:
            tech_count = session.run("MATCH (t:Technique) RETURN count(t) AS c").single()["c"]
            tactic_count = session.run("MATCH (ta:Tactic) RETURN count(ta) AS c").single()["c"]
            class_count = session.run("MATCH (c:AttackClass) RETURN count(c) AS c").single()["c"]
            in_tactic_count = session.run(
                "MATCH (:Technique)-[r:IN_TACTIC]->(:Tactic) RETURN count(r) AS c"
            ).single()["c"]
            subtech_count = session.run(
                "MATCH (:Technique)-[r:SUBTECHNIQUE_OF]->(:Technique) RETURN count(r) AS c"
            ).single()["c"]
            maps_to_count = session.run(
                "MATCH (:AttackClass)-[r:MAPS_TO]->(:Technique) RETURN count(r) AS c"
            ).single()["c"]

            unmapped_classes = session.run(
                """
                MATCH (c:AttackClass)
                WHERE NOT (c)-[:MAPS_TO]->(:Technique)
                RETURN c.class_key AS class_key
                ORDER BY class_key
                """
            )

            print(f"[INFO] Techniques loaded: {tech_count}")
            print(f"[INFO] Tactics loaded: {tactic_count}")
            print(f"[INFO] Attack classes loaded: {class_count}")
            print(f"[INFO] IN_TACTIC relations: {in_tactic_count}")
            print(f"[INFO] SUBTECHNIQUE_OF relations: {subtech_count}")
            print(f"[INFO] MAPS_TO relations: {maps_to_count}")
            print("[INFO] Attack classes without MITRE MAPS_TO:")
            for rec in unmapped_classes:
                print(dict(rec))

            sample = session.run(
                """
                MATCH (c:AttackClass)-[r:MAPS_TO]->(t:Technique)
                RETURN c.class_key AS class_key,
                       t.short_id AS short_id,
                       t.name AS technique,
                       r.role AS role,
                       r.confidence AS confidence
                ORDER BY c.class_key, r.role, t.short_id
                LIMIT 25
                """
            )

            print("[INFO] Sample class mappings:")
            for rec in sample:
                print(dict(rec))


if __name__ == "__main__":
    try:
        neo4j_config = get_neo4j_config(require_password=True)
    except Neo4jConfigError as exc:
        raise SystemExit(str(exc))

    loader = AttackLoader(
        neo4j_uri=neo4j_config.uri,
        neo4j_user=neo4j_config.user,
        neo4j_password=neo4j_config.password,
    )
    try:
        loader.recreate_graph()
        loader.print_summary()
    finally:
        loader.close()
