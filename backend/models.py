from datetime import datetime
from typing import Any, Dict, List, Optional, Literal

from pydantic import BaseModel, Field


class Event(BaseModel):
    """Сырое событие (лог/пакет)"""
    timestamp: datetime
    src_ip: str
    dst_ip: str
    src_port: int
    dst_port: int
    protocol: str
    packet_size: Optional[int] = 0
    label: Optional[str] = None  # может пригодиться для тестов


class AggregatedFeatures(BaseModel):
    """Агрегированные признаки (после обработки) – для внутреннего использования"""
    window_start: datetime
    window_end: datetime
    event_count: int
    unique_src_ips: int
    unique_dst_ips: int
    unique_dst_ports: int
    mean_size: float
    std_size: float
    total_bytes: int
    is_attack: int
    attack_class: Optional[str] = None


class MLPrediction(BaseModel):
    """Результат ML-модели"""
    is_attack: bool
    probability: float
    attack_class: Optional[str] = None
    class_probabilities: Dict[str, float] = {}


class TechniqueInfo(BaseModel):
    """Информация о технике MITRE"""
    id: str
    short_id: Optional[str] = None
    name: str
    description: Optional[str] = None


class PredictedStep(BaseModel):
    """Предсказанный следующий шаг"""
    technique_id: str
    short_id: Optional[str] = None
    name: str
    probability: float
    reason: str


class FlowContext(BaseModel):
    """Операционный контекст сетевого события/flow"""
    src_ip: Optional[str] = Field(default=None, description="Observed source IP")
    dst_ip: Optional[str] = Field(default=None, description="Observed destination IP")
    src_port: Optional[int] = Field(default=None, description="Observed source port")
    dst_port: Optional[int] = Field(default=None, description="Observed destination port")
    protocol: Optional[int] = Field(default=None, description="Observed transport protocol")
    timestamp: Optional[str] = Field(default=None, description="Observed event timestamp")
    flow_id: Optional[str] = Field(default=None, description="Optional external flow/event identifier")


class RecommendationResponse(BaseModel):
    """Полный ответ системы"""
    ml_prediction: MLPrediction
    technique_info: Optional[TechniqueInfo] = None
    predicted_next_steps: List[PredictedStep] = []
    recommendation_text: Optional[str] = None
    processing_time_ms: float
    observed_context: Optional[FlowContext] = None


class PredictionRequest(BaseModel):
    """Запрос на предсказание по сырым событиям"""
    events: List[Event]
    session_id: Optional[str] = None


class FlowPredictionRequest(BaseModel):
    """Запрос на предсказание по flow-признакам"""
    features: List[float]
    context: Optional[FlowContext] = None
    session_id: Optional[str] = None


class ReviewRequest(BaseModel):
    """Ручной вердикт аналитика по результату анализа"""
    sample_id: Optional[str] = None
    predicted_class: Optional[str] = None
    technique_id: Optional[str] = None
    flow_id: Optional[str] = None
    src_ip: Optional[str] = None
    dst_ip: Optional[str] = None
    verdict: Literal["confirmed_attack", "false_positive", "needs_review"]
    analyst_comment: Optional[str] = None
    review_source: Optional[str] = "mvp_ui"


class ReviewResponse(BaseModel):
    """Сохраненная review-запись"""
    saved_at: str
    sample_id: Optional[str] = None
    predicted_class: Optional[str] = None
    technique_id: Optional[str] = None
    flow_id: Optional[str] = None
    src_ip: Optional[str] = None
    dst_ip: Optional[str] = None
    verdict: Literal["confirmed_attack", "false_positive", "needs_review"]
    analyst_comment: Optional[str] = None
    review_source: Optional[str] = None


class ReviewListResponse(BaseModel):
    """Список review-записей"""
    items: List[ReviewResponse]