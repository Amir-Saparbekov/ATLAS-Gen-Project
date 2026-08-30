from __future__ import annotations

import logging
import sqlite3
import time
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from tempfile import TemporaryDirectory
from typing import Any, Dict, List, Literal, Optional

import joblib
import numpy as np
import requests
from fastapi import BackgroundTasks, FastAPI, File, HTTPException, UploadFile
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field

from .models import (
    FlowPredictionRequest,
    RecommendationResponse,
    MLPrediction,
    TechniqueInfo,
    PredictedStep,
)
from .services.batch_llm_service import BatchLLMService
from .services.exact_match_cache import (
    build_exact_match_signature,
    get_batch_api_cache,
    set_batch_api_cache,
    get_batch_llm_cache,
    set_batch_llm_cache,
)
from .services.logger import QueryLogger
from .services.neo4j_config import Neo4jConfigError, get_neo4j_config
from .services.rag_service import RAGService


from .services.narrative_constants import CLASS_BRIEF_RU, MITRE_BRIEF_RU
from .services.pcap_pipeline import PcapPipelineDeps, run_uploaded_pcap

from .api.live_routes import live_router, configure_live_service
from .services.live_capture_service import LiveCaptureService

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

BASE_DIR = Path(__file__).resolve().parent.parent
MODEL_DIR = BASE_DIR / "ml_models" / "final_decision_tree"
DEFAULT_BATCH_LLM_MODEL = "t-tech/T-lite-it-2.1:q5_0"
RUNTIME_DATA_DIR = BASE_DIR / "runtime_data"
REVIEWS_DB_PATH = RUNTIME_DATA_DIR / "reviews.sqlite3"

app = FastAPI(
    title="ATLAS-Gen API (Final Decision Tree + MITRE + RAG)",
    description="Гибридная система анализа сетевых атак на базе NF-UQ-NIDS-v2",
    version="5.1.0",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

ml_model = None
label_encoder = None
feature_names = None
rag_service = None
batch_llm_service = None
query_logger = QueryLogger()
live_capture_service = LiveCaptureService()




class BatchFlowRowRequest(BaseModel):
    features: List[float]
    context: Optional[Dict[str, Any]] = None


class BatchPredictRequest(BaseModel):
    rows: List[BatchFlowRowRequest] = Field(default_factory=list)
    request_signature: Optional[str] = None
    


class ReviewCreateRequest(BaseModel):
    review_source: Literal["app_single", "csv_batch"]
    page_name: Optional[str] = None
    sample_id: Optional[str] = None
    batch_signature: Optional[str] = None
    row_index: Optional[int] = None
    flow_id: Optional[str] = None
    predicted_class: Optional[str] = None
    probability: Optional[float] = None
    technique_id: Optional[str] = None
    src_ip: Optional[str] = None
    dst_ip: Optional[str] = None
    verdict: Literal["confirmed_attack", "false_positive", "needs_review"]
    analyst_comment: Optional[str] = None
    saved_at: Optional[str] = None


def _get_reviews_conn() -> sqlite3.Connection:
    RUNTIME_DATA_DIR.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(REVIEWS_DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def _init_reviews_db() -> None:
    conn = _get_reviews_conn()
    try:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS reviews (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                saved_at TEXT NOT NULL,
                review_source TEXT NOT NULL,
                page_name TEXT,
                sample_id TEXT,
                batch_signature TEXT,
                row_index INTEGER,
                flow_id TEXT,
                predicted_class TEXT,
                probability REAL,
                technique_id TEXT,
                src_ip TEXT,
                dst_ip TEXT,
                verdict TEXT NOT NULL,
                analyst_comment TEXT
            )
            """
        )

        conn.execute("CREATE INDEX IF NOT EXISTS idx_reviews_saved_at ON reviews(saved_at DESC)")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_reviews_source ON reviews(review_source)")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_reviews_verdict ON reviews(verdict)")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_reviews_class ON reviews(predicted_class)")
        conn.commit()
    finally:
        conn.close()


def _row_to_review_dict(row: sqlite3.Row) -> Dict[str, Any]:
    return {
        "id": row["id"],
        "saved_at": row["saved_at"],
        "review_source": row["review_source"],
        "page_name": row["page_name"],
        "sample_id": row["sample_id"],
        "batch_signature": row["batch_signature"],
        "row_index": row["row_index"],
        "flow_id": row["flow_id"],
        "predicted_class": row["predicted_class"],
        "probability": row["probability"],
        "technique_id": row["technique_id"],
        "src_ip": row["src_ip"],
        "dst_ip": row["dst_ip"],
        "verdict": row["verdict"],
        "analyst_comment": row["analyst_comment"],
    }


class BatchLLMSummaryRequest(BaseModel):
    narrative_payload: Dict[str, Any]
    model_name: Optional[str] = DEFAULT_BATCH_LLM_MODEL
    timeout: int = 240
    request_signature: Optional[str] = None


class PcapLLMSummaryRequest(BaseModel):
    narrative_payload: Dict[str, Any]
    model_name: Optional[str] = DEFAULT_BATCH_LLM_MODEL
    timeout: int = 240
    request_signature: Optional[str] = None



# === ATLAS-GEN PCAP CLEANUP WORKER START ===
_ATLAS_PCAP_CLEANUP_THREAD = None
_ATLAS_PCAP_CLEANUP_STOP_EVENT = None


def _atlas_env_bool(name, default=True):
    import os

    value = os.getenv(name)

    if value is None:
        return bool(default)

    return str(value).strip().lower() in {"1", "true", "yes", "on", "enabled"}


def _atlas_env_int(name, default, minimum=None):
    import os

    try:
        value = int(os.getenv(name, str(default)))
    except Exception:
        value = int(default)

    if minimum is not None:
        value = max(int(minimum), value)

    return value


def _atlas_pcap_cleanup_status_path():
    from pathlib import Path

    runtime_dir = globals().get("RUNTIME_DATA_DIR")

    if runtime_dir is None:
        runtime_dir = Path(__file__).resolve().parents[1] / "runtime_data"

    runtime_dir = Path(runtime_dir)
    runtime_dir.mkdir(parents=True, exist_ok=True)

    return runtime_dir / "pcap_cleanup_worker_status.json"


def _atlas_write_pcap_cleanup_status(payload):
    import json
    from datetime import datetime, timezone

    data = dict(payload or {})
    data["written_at"] = datetime.now(timezone.utc).isoformat()

    path = _atlas_pcap_cleanup_status_path()
    path.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")


def _atlas_pcap_cleanup_worker_loop(stop_event):
    import logging
    import threading
    import time
    from datetime import datetime, timezone

    logger = logging.getLogger("atlas.pcap_cleanup_worker")

    interval_seconds = _atlas_env_int("ATLAS_PCAP_CLEANUP_INTERVAL_SECONDS", 60, minimum=10)
    cleanup_limit = _atlas_env_int("ATLAS_PCAP_CLEANUP_LIMIT", 200, minimum=1)
    initial_delay_seconds = _atlas_env_int("ATLAS_PCAP_CLEANUP_INITIAL_DELAY_SECONDS", 10, minimum=0)

    _atlas_write_pcap_cleanup_status({
        "status": "started",
        "enabled": True,
        "thread_name": threading.current_thread().name,
        "interval_seconds": interval_seconds,
        "cleanup_limit": cleanup_limit,
        "initial_delay_seconds": initial_delay_seconds,
        "last_run": None,
    })

    logger.info(
        "ATLAS PCAP cleanup worker started: interval=%s sec, limit=%s, initial_delay=%s sec",
        interval_seconds,
        cleanup_limit,
        initial_delay_seconds,
    )

    if stop_event.wait(initial_delay_seconds):
        return

    while not stop_event.is_set():
        started_at = datetime.now(timezone.utc).isoformat()

        try:
            from backend.api.live_routes import get_live_service

            service = get_live_service()

            if not hasattr(service, "execute_pcap_chunks_cleanup"):
                result = {
                    "status": "skipped",
                    "reason": "live service has no execute_pcap_chunks_cleanup method",
                }
            else:
                result = service.execute_pcap_chunks_cleanup(limit=cleanup_limit)

            _atlas_write_pcap_cleanup_status({
                "status": "ok",
                "enabled": True,
                "interval_seconds": interval_seconds,
                "cleanup_limit": cleanup_limit,
                "last_run": {
                    "started_at": started_at,
                    "finished_at": datetime.now(timezone.utc).isoformat(),
                    "result": result,
                },
            })

            logger.info(
                "ATLAS PCAP cleanup worker run finished: status=%s deleted=%s missing=%s failed=%s",
                result.get("status") if isinstance(result, dict) else type(result).__name__,
                result.get("deleted_files") if isinstance(result, dict) else None,
                result.get("missing_files") if isinstance(result, dict) else None,
                result.get("failed_files") if isinstance(result, dict) else None,
            )

        except Exception as exc:
            logger.exception("ATLAS PCAP cleanup worker failed")

            _atlas_write_pcap_cleanup_status({
                "status": "error",
                "enabled": True,
                "interval_seconds": interval_seconds,
                "cleanup_limit": cleanup_limit,
                "last_run": {
                    "started_at": started_at,
                    "finished_at": datetime.now(timezone.utc).isoformat(),
                    "error": str(exc),
                },
            })

        stop_event.wait(interval_seconds)


def _atlas_start_pcap_cleanup_worker():
    global _ATLAS_PCAP_CLEANUP_THREAD
    global _ATLAS_PCAP_CLEANUP_STOP_EVENT

    import logging
    import threading

    logger = logging.getLogger("atlas.pcap_cleanup_worker")

    if not _atlas_env_bool("ATLAS_PCAP_CLEANUP_WORKER_ENABLED", True):
        _atlas_write_pcap_cleanup_status({
            "status": "disabled",
            "enabled": False,
            "reason": "ATLAS_PCAP_CLEANUP_WORKER_ENABLED is false",
        })
        logger.info("ATLAS PCAP cleanup worker disabled by configuration")
        return

    if _ATLAS_PCAP_CLEANUP_THREAD is not None and _ATLAS_PCAP_CLEANUP_THREAD.is_alive():
        logger.info("ATLAS PCAP cleanup worker already running")
        return

    _ATLAS_PCAP_CLEANUP_STOP_EVENT = threading.Event()
    _ATLAS_PCAP_CLEANUP_THREAD = threading.Thread(
        target=_atlas_pcap_cleanup_worker_loop,
        args=(_ATLAS_PCAP_CLEANUP_STOP_EVENT,),
        name="atlas-pcap-cleanup-worker",
        daemon=True,
    )
    _ATLAS_PCAP_CLEANUP_THREAD.start()


def _atlas_stop_pcap_cleanup_worker():
    global _ATLAS_PCAP_CLEANUP_THREAD
    global _ATLAS_PCAP_CLEANUP_STOP_EVENT

    import logging

    logger = logging.getLogger("atlas.pcap_cleanup_worker")

    if _ATLAS_PCAP_CLEANUP_STOP_EVENT is not None:
        _ATLAS_PCAP_CLEANUP_STOP_EVENT.set()

    if _ATLAS_PCAP_CLEANUP_THREAD is not None and _ATLAS_PCAP_CLEANUP_THREAD.is_alive():
        _ATLAS_PCAP_CLEANUP_THREAD.join(timeout=5)

    _atlas_write_pcap_cleanup_status({
        "status": "stopped",
        "enabled": _atlas_env_bool("ATLAS_PCAP_CLEANUP_WORKER_ENABLED", True),
    })

    logger.info("ATLAS PCAP cleanup worker stopped")


# === ATLAS-GEN PCAP CLEANUP WORKER END ===


@app.on_event("startup")
async def startup_event():
    global ml_model, label_encoder, feature_names, rag_service, batch_llm_service

    try:
        _init_reviews_db()
        logger.info("SQLite reviews storage инициализирован")
    except Exception:
        logger.exception("Ошибка инициализации SQLite reviews storage")

    logger.info("Загрузка финальной ML-модели...")
    try:
        ml_model = joblib.load(MODEL_DIR / "final_decision_tree.joblib")
        label_encoder = joblib.load(MODEL_DIR / "attack_encoder.joblib")
        feature_names = joblib.load(MODEL_DIR / "feature_names.joblib")

        logger.info("ML-модель загружена. Число признаков: %s", len(feature_names))
        logger.info("Классы модели: %s", list(label_encoder.classes_))
    except Exception:
        logger.exception("Ошибка загрузки финальной ML-модели")
        ml_model = None
        label_encoder = None
        feature_names = None

    logger.info("Инициализация RAG-сервиса...")
    try:
        neo4j_config = get_neo4j_config(require_password=True)
        rag_service = RAGService(
            neo4j_uri=neo4j_config.uri,
            neo4j_user=neo4j_config.user,
            neo4j_pass=neo4j_config.password,
            ollama_url="http://localhost:11434",
        )
        logger.info("RAG-сервис инициализирован")
    except Neo4jConfigError as exc:
        logger.warning("RAG service disabled: %s", exc)
        rag_service = None
    except Exception:
        logger.exception("Ошибка инициализации RAG-сервиса")
        rag_service = None

    logger.info("Инициализация Batch LLM service...")
    try:
        batch_llm_service = BatchLLMService(ollama_url="http://localhost:11434")
        logger.info("Batch LLM service инициализирован")
    except Exception:
        logger.exception("Ошибка инициализации Batch LLM service")
        batch_llm_service = None
        

    try:
        live_capture_service.set_pcap_deps(_pcap_pipeline_deps())
        configure_live_service(live_capture_service)
        logger.info("Live capture service инициализирован")
    except Exception:
        logger.exception("Ошибка инициализации Live capture service")

    _atlas_start_pcap_cleanup_worker()

@app.on_event("shutdown")
async def shutdown_event():
    global rag_service
    if rag_service:
        rag_service.close()

    _atlas_stop_pcap_cleanup_worker()

app.include_router(live_router)

def _pcap_pipeline_deps() -> PcapPipelineDeps:
    return PcapPipelineDeps(
        ml_model=ml_model,
        label_encoder=label_encoder,
        feature_names=feature_names,
        rag_service=rag_service,
    )

@app.get("/")
async def root():
    return {
        "message": "ATLAS-Gen API (Final Decision Tree + MITRE + RAG)",
        "status": "operational",
        "services": {
            "ml_model": ml_model is not None,
            "rag_service": rag_service is not None,
            "batch_llm_service": batch_llm_service is not None,
            "neo4j": rag_service is not None,
        },
    }


@app.get("/health")
async def health():
    neo4j_status = False
    ollama_status = False

    if rag_service:
        try:
            with rag_service.predictor.driver.session() as session:
                session.run("RETURN 1")
            neo4j_status = True
        except Exception:
            neo4j_status = False

        try:
            r = requests.get(f"{rag_service.ollama_url}/api/tags", timeout=5)
            ollama_status = r.status_code == 200
        except Exception:
            ollama_status = False
    else:
        try:
            r = requests.get("http://localhost:11434/api/tags", timeout=5)
            ollama_status = r.status_code == 200
        except Exception:
            ollama_status = False

    return {
        "status": "ok",
        "ml_model_loaded": ml_model is not None,
        "neo4j_connected": neo4j_status,
        "ollama_connected": ollama_status,
        "batch_llm_service_ready": batch_llm_service is not None,
        "live_service_ready": live_capture_service is not None,
        "timestamp": datetime.now().isoformat(),
    }


def _normalize_observed_context(observed_context: Optional[Any]) -> Dict[str, Any]:
    if not observed_context:
        return {}

    if hasattr(observed_context, "model_dump"):
        observed_context = observed_context.model_dump(exclude_none=True)
    elif hasattr(observed_context, "dict"):
        observed_context = observed_context.dict(exclude_none=True)
    elif not isinstance(observed_context, dict):
        try:
            observed_context = dict(observed_context)
        except Exception:
            return {}

    normalized: Dict[str, Any] = {}

    src_ip = observed_context.get("src_ip") or observed_context.get("IPV4_SRC_ADDR")
    dst_ip = observed_context.get("dst_ip") or observed_context.get("IPV4_DST_ADDR")

    if src_ip not in (None, ""):
        normalized["src_ip"] = str(src_ip)
    if dst_ip not in (None, ""):
        normalized["dst_ip"] = str(dst_ip)

    for key in ["timestamp", "flow_id"]:
        value = observed_context.get(key)
        if value not in (None, ""):
            normalized[key] = str(value)

    for key in ["src_port", "dst_port", "protocol"]:
        value = observed_context.get(key)
        if value is not None:
            try:
                normalized[key] = int(value)
            except Exception:
                normalized[key] = value

    for key in ["l7_label_inferred", "l7_proto_mapped"]:
        value = observed_context.get(key)
        if value not in (None, ""):
            normalized[key] = value

    return normalized


def _safe_attack_class(response_dict: Dict[str, Any]) -> str:
    ml_prediction = response_dict.get("ml_prediction", {}) or {}
    if not ml_prediction.get("is_attack", False):
        return "Benign"
    return ml_prediction.get("attack_class") or "UNKNOWN"


def _safe_probability(response_dict: Dict[str, Any]) -> Optional[float]:
    ml_prediction = response_dict.get("ml_prediction", {}) or {}
    value = ml_prediction.get("probability")
    return float(value) if isinstance(value, (int, float)) else None


def _extract_top_level_technique_fields(result: Dict[str, Any]) -> Dict[str, Optional[str]]:
    technique_info_obj = result.get("technique_info")

    if hasattr(technique_info_obj, "model_dump"):
        technique_info_obj = technique_info_obj.model_dump()
    elif hasattr(technique_info_obj, "dict"):
        technique_info_obj = technique_info_obj.dict()

    if not isinstance(technique_info_obj, dict):
        technique_info_obj = {}

    technique_id = technique_info_obj.get("short_id") or technique_info_obj.get("id")
    technique_name = technique_info_obj.get("name")

    return {
        "technique_id": str(technique_id) if technique_id else None,
        "technique_name": str(technique_name) if technique_name else None,
    }
    

async def _predict_flow_core(features: List[float], observed_context: Optional[Dict[str, Any]] = None, enable_rag: bool = True) -> Dict[str, Any]:
    start_time = time.time()

    if ml_model is None or label_encoder is None or feature_names is None:
        raise HTTPException(status_code=500, detail="ML-модель не загружена")

    if len(features) != len(feature_names):
        raise HTTPException(
            status_code=400,
            detail=f"Ожидается {len(feature_names)} признаков, получено {len(features)}",
        )

    normalized_context = _normalize_observed_context(observed_context)

    X = np.array(features, dtype=float).reshape(1, -1)
    X = np.nan_to_num(X, nan=0.0, posinf=1e6, neginf=-1e6)

    pred = ml_model.predict(X)[0]
    proba = ml_model.predict_proba(X)[0]

    class_names = list(label_encoder.classes_)
    attack_class = class_names[pred]
    class_probs = {class_names[i]: float(proba[i]) for i in range(len(class_names))}

    ml_result = MLPrediction(
        is_attack=(attack_class != "Benign"),
        probability=float(proba[pred]),
        attack_class=attack_class if attack_class != "Benign" else None,
        class_probabilities=class_probs,
    )

    technique_info = None
    predicted_steps: List[PredictedStep] = []
    recommendation_text = None

    if not ml_result.is_attack:
        recommendation_text = (
            "Ситуация: трафик классифицирован как Benign.\n"
            "Ожидаемое развитие: признаков атакующего сценария не обнаружено.\n"
            "Рекомендации:\n"
            "1. Продолжить штатный мониторинг сетевого трафика.\n"
            "2. Проверять повторяемость аномальных событий при их появлении.\n"
            "3. Поддерживать актуальность правил мониторинга и журналирования."
        )

    elif enable_rag and rag_service:
        try:
            try:
                rec = await rag_service.generate_recommendation(
                    attack_class=ml_result.attack_class,
                    probability=ml_result.probability,
                    observed_context=normalized_context or None,
                )
            except TypeError:
                rec = await rag_service.generate_recommendation(
                    attack_class=ml_result.attack_class,
                    probability=ml_result.probability,
                )

            technique_used = rec.get("technique_used") or {}
            predicted_steps_raw = rec.get("predicted_steps", []) or []
            recommendation_text = rec.get("recommendation_text")

            technique_id = technique_used.get("id")
            technique_name = technique_used.get("name") or technique_id or "Unknown Technique"

            if technique_id:
                technique_info = TechniqueInfo(
                    id=str(technique_id),
                    short_id=str(technique_id),
                    name=str(technique_name),
                    description=None,
                )

            predicted_steps = []
            for step in predicted_steps_raw:
                if not isinstance(step, dict):
                    continue
                step_id = step.get("id")
                if not step_id:
                    continue
                predicted_steps.append(
                    PredictedStep(
                        technique_id=step_id,
                        short_id=step_id,
                        name=str(step.get("name") or "Unknown"),
                        probability=float(step.get("score", 0.0)),
                        reason=step.get("reason", "graph_transition"),
                    )
                )

        except Exception:
            logger.exception("Ошибка при обращении к RAG/Neo4j/Ollama")
            recommendation_text = (
                "Ситуация: атака классифицирована моделью, но расширенный модуль анализа временно недоступен.\n"
                "Ожидаемое развитие: техника MITRE и возможные следующие шаги не были определены автоматически.\n"
                "Рекомендации:\n"
                "1. Проверить доступность Neo4j и Ollama.\n"
                "2. Повторить анализ после восстановления сервисов.\n"
                "3. Использовать результат ML-классификации для ручной проверки."
            )

    else:
        if ml_result.is_attack:
            recommendation_text = (
                "Ситуация: атака классифицирована ML-моделью.\n"
                "Ожидаемое развитие: расширенная интерпретация MITRE ATT&CK для данного режима не выполнялась.\n"
                "Рекомендации:\n"
                "1. Использовать итоговую агрегацию по PCAP для интерпретации сценария.\n"
                "2. Запускать MITRE/RAG-объяснение только для финального результата файла.\n"
                "3. При необходимости отдельно проверить доступность Neo4j и Ollama."
            )
        else:
            recommendation_text = (
                "Ситуация: трафик классифицирован как Benign.\n"
                "Ожидаемое развитие: признаков атакующего сценария не обнаружено.\n"
                "Рекомендации:\n"
                "1. Продолжить штатный мониторинг сетевого трафика.\n"
                "2. Проверять повторяемость аномальных событий при их появлении.\n"
                "3. Поддерживать актуальность правил мониторинга и журналирования."
            )

    processing_time = (time.time() - start_time) * 1000

    steps_dict = [step.dict() for step in predicted_steps] if predicted_steps else []
    query_logger.log(
        ml_result.attack_class,
        ml_result.probability,
        technique_info.short_id if technique_info else None,
        technique_info.name if technique_info else None,
        steps_dict,
        recommendation_text,
        processing_time,
    )

    return {
        "ml_prediction": ml_result.dict(),
        "technique_info": technique_info.dict() if technique_info else None,
        "predicted_next_steps": steps_dict,
        "recommendation_text": recommendation_text,
        "processing_time_ms": processing_time,
        "observed_context": normalized_context,
    }


def _summarize_batch_results(items: List[Dict[str, Any]]) -> Dict[str, Any]:
    total_rows = len(items)
    success_rows = sum(1 for item in items if item.get("http_status") == 200)
    error_rows = total_rows - success_rows

    class_counter: Counter[str] = Counter()
    attack_class_counter: Counter[str] = Counter()
    src_ip_counter: Counter[str] = Counter()
    dst_ip_counter: Counter[str] = Counter()
    dst_port_counter: Counter[str] = Counter()
    mitre_counter: Counter[str] = Counter()
    mitre_name_map: Dict[str, str] = {}
    next_step_counter: Counter[str] = Counter()
    next_step_name_map: Dict[str, str] = {}

    benign_rows = 0
    attack_rows = 0

    for item in items:
        predicted_class = item.get("predicted_class") or "UNKNOWN"
        class_counter[predicted_class] += 1

        raw_response = item.get("raw_response") or {}
        observed_context = raw_response.get("observed_context", {}) or {}

        if observed_context.get("src_ip"):
            src_ip_counter[str(observed_context["src_ip"])] += 1
        if observed_context.get("dst_ip"):
            dst_ip_counter[str(observed_context["dst_ip"])] += 1
        if observed_context.get("dst_port") is not None:
            dst_port_counter[str(observed_context["dst_port"])] += 1

        if predicted_class == "Benign":
            benign_rows += 1
        elif predicted_class not in {"ERROR", "HTTP_ERROR", "UNKNOWN"}:
            attack_rows += 1
            attack_class_counter[predicted_class] += 1

        technique_info = raw_response.get("technique_info")
        if isinstance(technique_info, dict):
            technique_id = technique_info.get("short_id") or technique_info.get("id")
            technique_name = str(technique_info.get("name") or "Unknown")
            if technique_id:
                mitre_counter[str(technique_id)] += 1
                mitre_name_map[str(technique_id)] = technique_name

        for step in raw_response.get("predicted_next_steps", []) or []:
            if not isinstance(step, dict):
                continue
            step_id = step.get("short_id") or step.get("technique_id")
            step_name = str(step.get("name") or "Unknown")
            if step_id:
                next_step_counter[str(step_id)] += 1
                next_step_name_map[str(step_id)] = step_name

    attack_ratio = (attack_rows / total_rows) if total_rows else 0.0

    risk_level = "Низкий"
    if attack_ratio >= 0.75:
        risk_level = "Высокий"
    elif attack_ratio >= 0.30:
        risk_level = "Средний"

    dominant_attack_class = None
    dominant_attack_count = 0
    if attack_class_counter:
        dominant_attack_class, dominant_attack_count = attack_class_counter.most_common(1)[0]

    executive_summary = (
        f"В загруженном CSV обработано {total_rows} строк, из них {attack_rows} "
        f"({attack_ratio * 100:.1f}%) классифицированы как атакующие."
    )
    if attack_class_counter:
        executive_summary += (
            " Среди наиболее частых классов: "
            + ", ".join([f"{k} — {v}" for k, v in attack_class_counter.items()])
            + "."
        )

    operational_context = (
        f"Наиболее часто встречающиеся Destination IP: "
        f"{', '.join(list(dst_ip_counter.keys())[:3]) if dst_ip_counter else 'нет данных'}. "
        f"Наиболее часто встречающиеся Destination port: "
        f"{', '.join(list(dst_port_counter.keys())[:3]) if dst_port_counter else 'нет данных'}."
    )

    mitre_summary = (
        f"Наиболее частые MITRE-сопоставления: "
        f"{', '.join([f'{k} ({mitre_name_map.get(k, 'Unknown')}) — {v}' for k, v in mitre_counter.items()]) if mitre_counter else 'не выявлены'}. "
        f"Наиболее частые прогнозируемые следующие шаги: "
        f"{', '.join([f'{k} ({next_step_name_map.get(k, 'Unknown')}) — {v}' for k, v in next_step_counter.items()]) if next_step_counter else 'не выявлены'}."
    )

    recommended_actions = [
        "Проверить наиболее часто затрагиваемые целевые узлы и сервисы.",
        "Провести ручную валидацию строк, относящихся к атакующим классам.",
        "Сопоставить MITRE-сопоставления и predicted next steps с журналами доступа и SIEM-событиями.",
    ]

    mitre_distribution = {
        technique_id: {
            "name": mitre_name_map.get(technique_id, "Unknown"),
            "count": count,
        }
        for technique_id, count in mitre_counter.items()
    }

    next_steps_distribution = {
        step_id: {
            "name": next_step_name_map.get(step_id, "Unknown"),
            "count": count,
        }
        for step_id, count in next_step_counter.items()
    }

    return {
        "total_rows": total_rows,
        "success_rows": success_rows,
        "error_rows": error_rows,
        "benign_rows": benign_rows,
        "attack_rows": attack_rows,
        "attack_ratio": attack_ratio,
        "detected_attack_classes": list(attack_class_counter.keys()),
        "attack_class_distribution": dict(attack_class_counter),
        "class_distribution": dict(class_counter),
        "top_src_ips": dict(src_ip_counter.most_common(10)),
        "top_dst_ips": dict(dst_ip_counter.most_common(10)),
        "top_dst_ports": dict(dst_port_counter.most_common(10)),
        "mitre_distribution": mitre_distribution,
        "next_steps_distribution": next_steps_distribution,
        "batch_conclusion": {
            "risk_level": risk_level,
            "dominant_attack_class": dominant_attack_class,
            "dominant_attack_count": dominant_attack_count,
            "executive_summary": executive_summary,
            "operational_context": operational_context,
            "mitre_summary": mitre_summary,
            "recommended_actions": recommended_actions,
        },
    }


def _summary_tables(summary: Dict[str, Any]) -> Dict[str, List[Dict[str, Any]]]:
    return {
        "class_df": [
            {"predicted_class": k, "count": v}
            for k, v in summary.get("class_distribution", {}).items()
        ],
        "attack_class_df": [
            {"attack_class": k, "count": v}
            for k, v in summary.get("attack_class_distribution", {}).items()
        ],
        "src_ip_df": [
            {"src_ip": k, "count": v}
            for k, v in summary.get("top_src_ips", {}).items()
        ],
        "dst_ip_df": [
            {"dst_ip": k, "count": v}
            for k, v in summary.get("top_dst_ips", {}).items()
        ],
        "dst_port_df": [
            {"dst_port": k, "count": v}
            for k, v in summary.get("top_dst_ports", {}).items()
        ],
        "mitre_df": [
            {
                "technique_id": technique_id,
                "technique_name": info.get("name", "Unknown"),
                "count": info.get("count", 0),
                "label": f"{technique_id} — {info.get('name', 'Unknown')}",
            }
            for technique_id, info in summary.get("mitre_distribution", {}).items()
        ],
        "next_steps_df": [
            {
                "step_id": step_id,
                "step_name": info.get("name", "Unknown"),
                "count": info.get("count", 0),
                "label": f"{step_id} — {info.get('name', 'Unknown')}",
            }
            for step_id, info in summary.get("next_steps_distribution", {}).items()
        ],
    }


def _build_batch_narrative_payload(summary: Dict[str, Any], items: List[Dict[str, Any]]) -> Dict[str, Any]:
    class_items = [
        {
            "class_name": class_name,
            "count": count,
            "brief_ru": CLASS_BRIEF_RU.get(class_name, "Класс сетевой угрозы, выявленный моделью."),
        }
        for class_name, count in summary.get("attack_class_distribution", {}).items()
    ]

    mitre_items = [
        {
            "technique_id": technique_id,
            "technique_name": info.get("name", "Unknown"),
            "count": info.get("count", 0),
            "brief_ru": MITRE_BRIEF_RU.get(
                technique_id,
                "Выявленное MITRE-сопоставление, требующее дополнительной интерпретации.",
            ),
        }
        for technique_id, info in summary.get("mitre_distribution", {}).items()
    ]

    next_step_items = [
        {
            "step_id": step_id,
            "step_name": info.get("name", "Unknown"),
            "count": info.get("count", 0),
            "brief_ru": MITRE_BRIEF_RU.get(
                step_id,
                "Прогнозируемый следующий шаг, который может развивать текущую угрозу.",
            ),
        }
        for step_id, info in summary.get("next_steps_distribution", {}).items()
    ]

    representative_attack_rows = []
    for item in items:
        if item.get("predicted_class") in {"Benign", "ERROR", "HTTP_ERROR", "UNKNOWN"}:
            continue

        raw_response = item.get("raw_response") or {}
        observed_context = raw_response.get("observed_context", {}) or {}
        technique_info = raw_response.get("technique_info") or {}

        representative_attack_rows.append(
            {
                "row_index": item.get("row_index"),
                "predicted_class": item.get("predicted_class"),
                "probability": item.get("probability"),
                "src_ip": observed_context.get("src_ip"),
                "dst_ip": observed_context.get("dst_ip"),
                "src_port": observed_context.get("src_port"),
                "dst_port": observed_context.get("dst_port"),
                "protocol": observed_context.get("protocol"),
                "timestamp": observed_context.get("timestamp"),
                "flow_id": observed_context.get("flow_id"),
                "technique_id": technique_info.get("short_id") or technique_info.get("id"),
                "technique_name": technique_info.get("name"),
                "next_steps": [
                    {
                        "step_id": step.get("short_id") or step.get("technique_id"),
                        "step_name": step.get("name"),
                        "probability": step.get("probability"),
                    }
                    for step in (raw_response.get("predicted_next_steps") or [])[:3]
                    if isinstance(step, dict)
                ],
            }
        )

    representative_attack_rows = sorted(
        representative_attack_rows,
        key=lambda x: (x.get("probability") is not None, x.get("probability") or 0.0),
        reverse=True,
    )[:10]

    return {
        "batch_meta": {
            "total_rows": summary.get("total_rows", 0),
            "success_rows": summary.get("success_rows", 0),
            "error_rows": summary.get("error_rows", 0),
            "benign_rows": summary.get("benign_rows", 0),
            "attack_rows": summary.get("attack_rows", 0),
            "attack_ratio": summary.get("attack_ratio", 0.0),
        },
        "risk_assessment": {
            "risk_level": summary.get("batch_conclusion", {}).get("risk_level", "не определен"),
            "dominant_attack_class": summary.get("batch_conclusion", {}).get("dominant_attack_class"),
            "dominant_attack_count": summary.get("batch_conclusion", {}).get("dominant_attack_count", 0),
        },
        "detected_attack_classes": class_items,
        "network_context_summary": {
            "top_src_ips": summary.get("top_src_ips", {}),
            "top_dst_ips": summary.get("top_dst_ips", {}),
            "top_dst_ports": summary.get("top_dst_ports", {}),
        },
        "mitre_coverage": mitre_items,
        "predicted_next_steps": next_step_items,
        "representative_attack_rows": representative_attack_rows,
    }







@app.post("/predict_flow", response_model=RecommendationResponse)
async def predict_flow(request: FlowPredictionRequest, background_tasks: BackgroundTasks):
    observed_context = _normalize_observed_context(
        getattr(request, "context", None) or getattr(request, "observed_context", None)
    )
    result = await _predict_flow_core(request.features, observed_context, enable_rag=True)

    return RecommendationResponse(
        ml_prediction=result["ml_prediction"],
        technique_info=result["technique_info"],
        predicted_next_steps=result["predicted_next_steps"],
        recommendation_text=result["recommendation_text"],
        processing_time_ms=result["processing_time_ms"],
        observed_context=result["observed_context"],
    )


@app.post("/predict", response_model=RecommendationResponse)
async def predict_alias(request: FlowPredictionRequest, background_tasks: BackgroundTasks):
    return await predict_flow(request, background_tasks)


@app.post("/predict_batch")
async def predict_batch(request: BatchPredictRequest):
    if ml_model is None or label_encoder is None or feature_names is None:
        raise HTTPException(status_code=500, detail="ML-модель не загружена")

    if not request.rows:
        raise HTTPException(status_code=400, detail="Пустой batch-запрос: rows отсутствуют")

    normalized_rows = [
        {
            "features": list(row.features),
            "context": row.context or {},
        }
        for row in request.rows
    ]

    batch_signature = request.request_signature or build_exact_match_signature(
        payload={
            "endpoint": "predict_batch",
            "rows": normalized_rows,
        },
        namespace="backend_predict_batch_v4",
    )

    cached_response = get_batch_api_cache(batch_signature)
    if cached_response is not None:
        return {
            **cached_response,
            "_cache": {"hit": True, "source": "disk"},
            "_request_signature": batch_signature,
        }

    batch_items: List[Dict[str, Any]] = []

    for idx, row in enumerate(request.rows):
        try:
            result = await _predict_flow_core(
                features=row.features,
                observed_context=row.context,
                enable_rag=False,
            )

            observed_context = result.get("observed_context") or {}
            technique_fields = _extract_top_level_technique_fields(result)

            batch_items.append(
                {
                    "row_index": idx,
                    "http_status": 200,
                    "predicted_class": _safe_attack_class(result),
                    "probability": _safe_probability(result),
                    "technique_id": technique_fields["technique_id"],
                    "technique_name": technique_fields["technique_name"],
                    "src_ip": observed_context.get("src_ip"),
                    "dst_ip": observed_context.get("dst_ip"),
                    "flow_id": observed_context.get("flow_id"),
                    "error": None,
                    "raw_response": result,
                }
            )
        except HTTPException as e:
            batch_items.append(
                {
                    "row_index": idx,
                    "http_status": e.status_code,
                    "predicted_class": "HTTP_ERROR",
                    "probability": None,
                    "technique_id": None,
                    "technique_name": None,
                    "src_ip": (row.context or {}).get("src_ip") or (row.context or {}).get("IPV4_SRC_ADDR"),
                    "dst_ip": (row.context or {}).get("dst_ip"),
                    "flow_id": (row.context or {}).get("flow_id") or (row.context or {}).get("IPV4_DST_ADDR"),
                    "error": e.detail,
                    "raw_response": None,
                }
            )
        except Exception as e:
            logger.exception("Ошибка в /predict_batch для row_index=%s", idx)
            batch_items.append(
                {
                    "row_index": idx,
                    "http_status": None,
                    "predicted_class": "ERROR",
                    "probability": None,
                    "technique_id": None,
                    "technique_name": None,
                    "src_ip": (row.context or {}).get("src_ip"),
                    "dst_ip": (row.context or {}).get("dst_ip"),
                    "flow_id": (row.context or {}).get("flow_id"),
                    "error": str(e),
                    "raw_response": None,
                }
            )

    summary = _summarize_batch_results(batch_items)
    tables = _summary_tables(summary)
    narrative_payload = _build_batch_narrative_payload(summary, batch_items)

    response_payload = {
        "items": batch_items,
        "summary": summary,
        "tables": tables,
        "narrative_payload": narrative_payload,
        "_cache": {"hit": False, "source": "fresh"},
        "_request_signature": batch_signature,
    }

    set_batch_api_cache(
        batch_signature,
        response_payload,
        request_meta={
            "endpoint": "predict_batch",
            "row_count": len(normalized_rows),
        },
    )

    return response_payload




@app.post("/predict_pcap")
async def predict_pcap(
    file: UploadFile = File(...),
    include_items: bool = False,
    include_report_context: bool = False,
):
    return await run_uploaded_pcap(
        file=file,
        deps=_pcap_pipeline_deps(),
        include_items=include_items,
        include_report_context=include_report_context,
    )


@app.post("/predict_pcap_llm_summary")
async def predict_pcap_llm_summary(request: PcapLLMSummaryRequest):
    global batch_llm_service

    if batch_llm_service is None:
        raise HTTPException(status_code=500, detail="Batch LLM service не инициализирован")

    llm_signature = request.request_signature or build_exact_match_signature(
        payload={
            "endpoint": "predict_pcap_llm_summary",
            "model_name": request.model_name or DEFAULT_BATCH_LLM_MODEL,
            "narrative_payload": request.narrative_payload,
        },
        namespace="backend_predict_pcap_llm_summary_v1",
    )

    cached_response = get_batch_llm_cache(llm_signature)
    if cached_response is not None:
        return {
            **cached_response,
            "_cache": {"hit": True, "source": "disk"},
            "_request_signature": llm_signature,
        }

    try:
        result = batch_llm_service.generate_summary(
            narrative_payload=request.narrative_payload,
            model_name=request.model_name or DEFAULT_BATCH_LLM_MODEL,
            timeout=request.timeout,
        )

        response_payload = {
            **result,
            "_cache": {"hit": False, "source": "fresh"},
            "_request_signature": llm_signature,
        }

        set_batch_llm_cache(
            llm_signature,
            response_payload,
            request_meta={
                "endpoint": "predict_pcap_llm_summary",
                "model_name": request.model_name or DEFAULT_BATCH_LLM_MODEL,
            },
        )

        return response_payload

    except requests.HTTPError as e:
        raise HTTPException(status_code=502, detail=f"Ollama HTTP error: {str(e)}")
    except Exception as e:
        logger.exception("Ошибка в /predict_pcap_llm_summary")
        raise HTTPException(status_code=500, detail=f"Ошибка генерации PCAP LLM summary: {str(e)}")

@app.post("/predict_pcap_report")
async def predict_pcap_report(
    file: UploadFile = File(...),
    include_items: bool = False,
    model_name: Optional[str] = DEFAULT_BATCH_LLM_MODEL,
    timeout: int = 240,
):
    pcap_result = await run_uploaded_pcap(
    file=file,
    deps=_pcap_pipeline_deps(),
    include_items=include_items,
    include_report_context=True,
)

    if pcap_result.get("status") != "ok":
        return {
            **pcap_result,
            "mitre_context": None,
            "narrative_payload": None,
            "llm_summary": None,
            "llm_error": None,
        }

    postprocess_summary = pcap_result.get("postprocess_summary", {}) or {}
    mitre_context = pcap_result.get("mitre_context") or {}
    narrative_payload = pcap_result.get("narrative_payload") or {}

    llm_summary = None
    llm_error = None
    llm_cache = {"hit": False, "source": "fresh"}

    if batch_llm_service is not None:
        llm_signature = build_exact_match_signature(
            payload={
                "endpoint": "predict_pcap_report",
                "model_name": model_name or DEFAULT_BATCH_LLM_MODEL,
                "narrative_payload": narrative_payload,
            },
            namespace="backend_predict_pcap_report_llm_v1",
        )

        cached_llm_summary = get_batch_llm_cache(llm_signature)
        if cached_llm_summary is not None:
            llm_summary = cached_llm_summary
            llm_cache = {"hit": True, "source": "disk"}
        else:
            try:
                llm_summary = batch_llm_service.generate_summary(
                    narrative_payload=narrative_payload,
                    model_name=model_name or DEFAULT_BATCH_LLM_MODEL,
                    timeout=timeout,
                )
                set_batch_llm_cache(
                    llm_signature,
                    llm_summary,
                    request_meta={
                        "endpoint": "predict_pcap_report",
                        "model_name": model_name or DEFAULT_BATCH_LLM_MODEL,
                        "final_file_verdict": postprocess_summary.get("final_file_verdict"),
                    },
                )
            except Exception as e:
                logger.exception("Ошибка в /predict_pcap_report при генерации LLM summary")
                llm_error = str(e)
    
    return {
        **pcap_result,
        "mitre_context": mitre_context,
        "narrative_payload": narrative_payload,
        "llm_summary": llm_summary,
        "llm_error": llm_error,
        "llm_cache": llm_cache,
    }


@app.post("/predict_batch_llm_summary")
async def predict_batch_llm_summary(request: BatchLLMSummaryRequest):
    global batch_llm_service

    if batch_llm_service is None:
        raise HTTPException(status_code=500, detail="Batch LLM service не инициализирован")

    llm_signature = request.request_signature or build_exact_match_signature(
        payload={
            "endpoint": "predict_batch_llm_summary",
            "model_name": request.model_name or DEFAULT_BATCH_LLM_MODEL,
            "narrative_payload": request.narrative_payload,
        },
        namespace="backend_predict_batch_llm_summary_v3",
    )

    cached_response = get_batch_llm_cache(llm_signature)
    if cached_response is not None:
        return {
            **cached_response,
            "_cache": {"hit": True, "source": "disk"},
            "_request_signature": llm_signature,
        }

    try:
        result = batch_llm_service.generate_summary(
            narrative_payload=request.narrative_payload,
            model_name=request.model_name or DEFAULT_BATCH_LLM_MODEL,
            timeout=request.timeout,
        )

        response_payload = {
            **result,
            "_cache": {"hit": False, "source": "fresh"},
            "_request_signature": llm_signature,
        }

        set_batch_llm_cache(
            llm_signature,
            response_payload,
            request_meta={
                "endpoint": "predict_batch_llm_summary",
                "model_name": request.model_name or DEFAULT_BATCH_LLM_MODEL,
            },
        )

        return response_payload

    except requests.HTTPError as e:
        raise HTTPException(status_code=502, detail=f"Ollama HTTP error: {str(e)}")
    except Exception as e:
        logger.exception("Ошибка в /predict_batch_llm_summary")
        raise HTTPException(status_code=500, detail=f"Ошибка генерации batch LLM summary: {str(e)}")
    
    


@app.post("/reviews")
async def create_review(request: ReviewCreateRequest):
    saved_at = request.saved_at or datetime.now(timezone.utc).isoformat()

    conn = _get_reviews_conn()
    try:
        cursor = conn.execute(
            """
            INSERT INTO reviews (
                saved_at,
                review_source,
                page_name,
                sample_id,
                batch_signature,
                row_index,
                flow_id,
                predicted_class,
                probability,
                technique_id,
                src_ip,
                dst_ip,
                verdict,
                analyst_comment
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                saved_at,
                request.review_source,
                request.page_name,
                request.sample_id,
                request.batch_signature,
                request.row_index,
                request.flow_id,
                request.predicted_class,
                request.probability,
                request.technique_id,
                request.src_ip,
                request.dst_ip,
                request.verdict,
                request.analyst_comment,
            ),
        )
        conn.commit()

        row = conn.execute(
            "SELECT * FROM reviews WHERE id = ?",
            (cursor.lastrowid,),
        ).fetchone()

        return {
            "ok": True,
            "item": _row_to_review_dict(row) if row else None,
        }
    finally:
        conn.close()


@app.get("/reviews")
async def get_reviews(
    limit: int = 200,
    verdict: Optional[str] = None,
    predicted_class: Optional[str] = None,
    review_source: Optional[str] = None,
):
    safe_limit = max(1, min(limit, 5000))

    where_parts: List[str] = []
    params: List[Any] = []

    if verdict:
        where_parts.append("verdict = ?")
        params.append(verdict)

    if predicted_class:
        where_parts.append("predicted_class = ?")
        params.append(predicted_class)

    if review_source:
        where_parts.append("review_source = ?")
        params.append(review_source)

    where_sql = ""
    if where_parts:
        where_sql = "WHERE " + " AND ".join(where_parts)

    conn = _get_reviews_conn()
    try:
        total_query = f"SELECT COUNT(*) AS cnt FROM reviews {where_sql}"
        total_row = conn.execute(total_query, params).fetchone()
        total = int(total_row["cnt"]) if total_row else 0

        items_query = f"""
            SELECT *
            FROM reviews
            {where_sql}
            ORDER BY datetime(saved_at) DESC, id DESC
            LIMIT ?
        """
        item_rows = conn.execute(items_query, [*params, safe_limit]).fetchall()

        return {
            "total": total,
            "limit": safe_limit,
            "items": [_row_to_review_dict(row) for row in item_rows],
        }
    finally:
        conn.close()
