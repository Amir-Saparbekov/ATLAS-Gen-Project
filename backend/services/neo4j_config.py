from __future__ import annotations

import os
from dataclasses import dataclass


class Neo4jConfigError(RuntimeError):
    """Raised when Neo4j is requested without safe local configuration."""


@dataclass(frozen=True)
class Neo4jConfig:
    uri: str
    user: str
    password: str


def _load_dotenv_if_available() -> None:
    try:
        from dotenv import load_dotenv
    except Exception:
        return
    load_dotenv()


def get_neo4j_config(*, require_password: bool = True) -> Neo4jConfig:
    _load_dotenv_if_available()

    uri = os.getenv("ATLAS_NEO4J_URI", "bolt://127.0.0.1:7687").strip()
    user = os.getenv("ATLAS_NEO4J_USER", "neo4j").strip()
    password = os.getenv("ATLAS_NEO4J_PASSWORD", "").strip()

    if require_password and not password:
        raise Neo4jConfigError(
            "ATLAS_NEO4J_PASSWORD is not set; Neo4j/RAG features are disabled until local configuration is provided."
        )

    return Neo4jConfig(uri=uri, user=user, password=password)
