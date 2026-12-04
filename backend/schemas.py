from datetime import datetime
from typing import Any, Dict, Optional
from pydantic import BaseModel, Field


class PredictRequest(BaseModel):
    total_packets: float
    total_bytes: float
    duration_us: float
    is_simulated: bool = False


class PredictResponse(BaseModel):
    features: Dict[str, Any]
    rf_prediction: str
    anomaly_score: float
    anomaly_threshold: float
    is_anomaly: bool
    status: str
    is_simulated: bool = False


class EventResponse(BaseModel):
    id: int
    timestamp: datetime
    total_packets: float
    total_bytes: float
    duration_us: float
    duration_s: float
    packets_per_sec: float
    bytes_per_sec: float
    avg_packet_size: float
    rf_prediction_class: str
    rf_confidence: Optional[float] = None
    anomaly_score: float
    anomaly_threshold: float
    is_anomaly: bool
    overall_status: str
    is_simulated: bool = False
    src_ip: Optional[str] = None
    dst_ip: Optional[str] = None
    src_port: Optional[int] = None
    dst_port: Optional[int] = None
    protocol: Optional[int] = None
    protocol_name: Optional[str] = None
    flow_key: Optional[str] = None

    class Config:
        from_attributes = True


class MitigationConfigResponse(BaseModel):
    mitigation_enabled: bool
    dry_run: bool
    rf_confidence_threshold: float
    consecutive_windows: int
    block_duration_sec: int
    require_anomaly_support: bool
    updated_at: str


class MitigationConfigUpdate(BaseModel):
    mitigation_enabled: Optional[bool] = None
    dry_run: Optional[bool] = None
    rf_confidence_threshold: Optional[float] = Field(default=None, ge=0.0, le=1.0)
    consecutive_windows: Optional[int] = Field(default=None, ge=1, le=20)
    block_duration_sec: Optional[int] = Field(default=None, ge=5, le=86400)
    require_anomaly_support: Optional[bool] = None


class MitigationActionResponse(BaseModel):
    id: int
    timestamp: str
    flow_key: str
    canonical_key: str
    src_ip: str
    dst_ip: str
    src_port: int
    dst_port: int
    protocol: int
    protocol_name: str
    source_mac: str
    destination_mac: str
    attack_type: str
    detection_type: str
    rf_confidence: float
    anomaly_score: float
    if_supported: bool
    consecutive_hits: int
    mode: str
    result: str
    action: str
    reason: str
    block_duration_sec: int
    expires_at: Optional[str] = None
    dpid: str


class BlockedFlowResponse(BaseModel):
    id: int
    flow_key: str
    canonical_key: str
    src_ip: str
    dst_ip: str
    src_port: int
    dst_port: int
    protocol: int
    protocol_name: str
    source_mac: str
    destination_mac: str
    attack_type: str
    rf_confidence: float
    anomaly_score: float
    mode: str
    status: str
    dpid: str
    cookie: int
    created_at: str
    expires_at: Optional[str] = None
    unblocked_at: Optional[str] = None
    unblock_requested: bool


class MitigationStatsResponse(BaseModel):
    total_attacks_detected: int
    total_mitigation_actions: int
    active_blocked_count: int
    proposed_active_count: int
    proposed_count: int
    blocked_count: int
    failed_count: int
    unblocked_count: int
    mitigation_enabled: bool
    dry_run: bool
