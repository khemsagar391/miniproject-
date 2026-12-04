# ============================================================
# RouteSense Automatic Attack Mitigation Decision Engine
# ============================================================

from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
import logging
import math

try:
    from .config import (
        BENIGN_LABEL,
        BLOCK_DURATION_SECONDS,
        CONSECUTIVE_ATTACK_WINDOWS,
        DEFAULT_DRY_RUN_MODE,
        DEFAULT_MITIGATION_ENABLED,
        REQUIRE_ANOMALY_SUPPORT,
        RF_CONFIDENCE_THRESHOLD,
    )
    from .flow_collector import get_protocol_name
except ImportError:
    from config import (
        BENIGN_LABEL,
        BLOCK_DURATION_SECONDS,
        CONSECUTIVE_ATTACK_WINDOWS,
        DEFAULT_DRY_RUN_MODE,
        DEFAULT_MITIGATION_ENABLED,
        REQUIRE_ANOMALY_SUPPORT,
        RF_CONFIDENCE_THRESHOLD,
    )
    from flow_collector import get_protocol_name


logger = logging.getLogger("routesense.mitigation")


VALID_DETECTIONS = {"BENIGN", "ATTACK", "ANOMALY"}


@dataclass
class MitigationConfig:
    """Runtime configuration for the mitigation decision engine."""

    mitigation_enabled: bool = DEFAULT_MITIGATION_ENABLED
    dry_run: bool = DEFAULT_DRY_RUN_MODE
    rf_confidence_threshold: float = RF_CONFIDENCE_THRESHOLD
    consecutive_windows: int = CONSECUTIVE_ATTACK_WINDOWS
    require_anomaly_support: bool = REQUIRE_ANOMALY_SUPPORT
    block_duration_sec: int = BLOCK_DURATION_SECONDS

    def __post_init__(self):
        if not (0.0 <= float(self.rf_confidence_threshold) <= 1.0):
            raise ValueError(
                f"rf_confidence_threshold must be in [0.0, 1.0], got {self.rf_confidence_threshold}"
            )
        if int(self.consecutive_windows) < 1:
            raise ValueError(
                f"consecutive_windows must be >= 1, got {self.consecutive_windows}"
            )
        if int(self.block_duration_sec) < 1:
            raise ValueError(
                f"block_duration_sec must be >= 1, got {self.block_duration_sec}"
            )
        self.mitigation_enabled = bool(self.mitigation_enabled)
        self.dry_run = bool(self.dry_run)
        self.rf_confidence_threshold = float(self.rf_confidence_threshold)
        self.consecutive_windows = int(self.consecutive_windows)
        self.require_anomaly_support = bool(self.require_anomaly_support)
        self.block_duration_sec = int(self.block_duration_sec)


@dataclass
class MitigationDecision:
    """Structured output of MitigationEngine.evaluate()."""

    action: str  # NONE | MONITOR | PROPOSE_BLOCK | BLOCK | ALREADY_MITIGATED | SKIPPED_DISABLED
    event_category: str  # BENIGN | ATTACK | ANOMALY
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
    if_supported: bool
    consecutive_hits: int
    mode: str  # dry_run | active
    reason: str
    block_duration_sec: int


class MitigationEngine:
    """Evaluates ML detection outputs over consecutive windows to decide safe flow mitigation."""

    def __init__(self, config: MitigationConfig | None = None):
        self.config = config or MitigationConfig()
        # Consecutive confirmed attack counts keyed by canonical bidirectional flow key
        self._streaks: dict[str, int] = {}
        # Active mitigations keyed by directional flow_key -> dict(metadata)
        self._active_flows: dict[str, dict] = {}
        # Decision audit trail in memory (most recent first or chronological)
        self._decision_history: list[MitigationDecision] = []

    def update_config(self, **kwargs) -> MitigationConfig:
        current = {
            "mitigation_enabled": self.config.mitigation_enabled,
            "dry_run": self.config.dry_run,
            "rf_confidence_threshold": self.config.rf_confidence_threshold,
            "consecutive_windows": self.config.consecutive_windows,
            "require_anomaly_support": self.config.require_anomaly_support,
            "block_duration_sec": self.config.block_duration_sec,
        }
        for key, value in kwargs.items():
            if value is not None and key in current:
                current[key] = value
        self.config = MitigationConfig(**current)
        return self.config

    @staticmethod
    def _utc_now(now: datetime | None = None) -> datetime:
        if now is None:
            return datetime.now(timezone.utc)
        if now.tzinfo is None:
            return now.replace(tzinfo=timezone.utc)
        return now

    @staticmethod
    def validate_flow_info(flow_info: dict) -> dict:
        if not isinstance(flow_info, dict):
            raise ValueError("flow_info must be a dict")

        required = ("src_ip", "dst_ip", "src_port", "dst_port", "protocol")
        for field in required:
            if field not in flow_info or flow_info[field] is None:
                raise ValueError(f"flow_info missing required 5-tuple field '{field}'")

        src_ip = str(flow_info["src_ip"]).strip()
        dst_ip = str(flow_info["dst_ip"]).strip()
        if not src_ip or not dst_ip:
            raise ValueError("src_ip and dst_ip must be non-empty")

        src_port = int(flow_info["src_port"])
        dst_port = int(flow_info["dst_port"])
        protocol = int(flow_info["protocol"])

        if not (0 <= src_port <= 65535) or not (0 <= dst_port <= 65535):
            raise ValueError(f"Invalid port values: src_port={src_port}, dst_port={dst_port}")
        if protocol < 0 or protocol > 255:
            raise ValueError(f"Invalid IP protocol number: {protocol}")

        proto_name = flow_info.get("protocol_name") or get_protocol_name(protocol)
        flow_key = flow_info.get("flow_key") or f"{src_ip}:{src_port}->{dst_ip}:{dst_port}/{proto_name}"

        ep_a = (src_ip, src_port)
        ep_b = (dst_ip, dst_port)
        if ep_a <= ep_b:
            default_canon = f"{ep_a[0]}:{ep_a[1]}<->{ep_b[0]}:{ep_b[1]}/{proto_name}"
        else:
            default_canon = f"{ep_b[0]}:{ep_b[1]}<->{ep_a[0]}:{ep_a[1]}/{proto_name}"

        canonical_key = flow_info.get("canonical_key") or default_canon

        return {
            "flow_key": flow_key,
            "canonical_key": canonical_key,
            "src_ip": src_ip,
            "dst_ip": dst_ip,
            "src_port": src_port,
            "dst_port": dst_port,
            "protocol": protocol,
            "protocol_name": proto_name,
            "source_mac": str(flow_info.get("source_mac") or ""),
            "destination_mac": str(flow_info.get("destination_mac") or ""),
        }

    @staticmethod
    def validate_prediction(prediction: dict) -> dict:
        if not isinstance(prediction, dict):
            raise ValueError("prediction must be a dict")

        required = ("rf_prediction", "rf_confidence", "anomaly_score", "is_anomaly", "detection")
        for field in required:
            if field not in prediction:
                raise ValueError(f"prediction missing required field '{field}'")

        rf_prediction = prediction["rf_prediction"]
        if not isinstance(rf_prediction, str) or not rf_prediction.strip():
            raise ValueError("rf_prediction must be a non-empty string")

        rf_confidence = prediction["rf_confidence"]
        if isinstance(rf_confidence, bool) or not isinstance(rf_confidence, (int, float)):
            raise ValueError(f"rf_confidence must be numeric, got {type(rf_confidence).__name__}")
        rf_confidence = float(rf_confidence)
        if not math.isfinite(rf_confidence) or not (0.0 <= rf_confidence <= 1.0):
            raise ValueError(f"rf_confidence must be finite and in [0.0, 1.0], got {rf_confidence}")

        anomaly_score = prediction["anomaly_score"]
        if isinstance(anomaly_score, bool) or not isinstance(anomaly_score, (int, float)):
            raise ValueError(f"anomaly_score must be numeric, got {type(anomaly_score).__name__}")
        anomaly_score = float(anomaly_score)
        if not math.isfinite(anomaly_score):
            raise ValueError(f"anomaly_score must be finite, got {anomaly_score}")

        is_anomaly = bool(prediction["is_anomaly"])
        detection = str(prediction["detection"])
        if detection not in VALID_DETECTIONS:
            raise ValueError(f"detection must be one of {sorted(VALID_DETECTIONS)}, got {detection!r}")

        return {
            "rf_prediction": rf_prediction.strip(),
            "rf_confidence": rf_confidence,
            "anomaly_score": anomaly_score,
            "is_anomaly": is_anomaly,
            "detection": detection,
        }

    def expire_stale(self, now: datetime | None = None) -> list[dict]:
        """Remove expired active mitigations and return their records."""
        current_time = self._utc_now(now)
        expired: list[dict] = []

        for key in list(self._active_flows.keys()):
            entry = self._active_flows[key]
            expires_at = entry.get("expires_at")
            if expires_at is not None and current_time >= expires_at:
                expired.append(self._active_flows.pop(key))
                canon = entry.get("canonical_key")
                if canon:
                    self._streaks.pop(canon, None)

        return expired

    def is_flow_mitigated(self, flow_key: str, canonical_key: str | None = None, now: datetime | None = None) -> bool:
        self.expire_stale(now=now)
        if flow_key in self._active_flows:
            return True
        if canonical_key:
            for entry in self._active_flows.values():
                if entry.get("canonical_key") == canonical_key:
                    return True
        return False

    def register_active_mitigation(
        self,
        decision: MitigationDecision,
        status: str,
        now: datetime | None = None,
    ) -> dict:
        """Record an active block or dry-run proposal to prevent duplicate mitigations."""
        current_time = self._utc_now(now)
        expires_at = current_time + timedelta(seconds=decision.block_duration_sec)
        entry = {
            "flow_key": decision.flow_key,
            "canonical_key": decision.canonical_key,
            "src_ip": decision.src_ip,
            "dst_ip": decision.dst_ip,
            "src_port": decision.src_port,
            "dst_port": decision.dst_port,
            "protocol": decision.protocol,
            "protocol_name": decision.protocol_name,
            "attack_type": decision.attack_type,
            "mode": decision.mode,
            "status": status,
            "created_at": current_time,
            "expires_at": expires_at,
        }
        self._active_flows[decision.flow_key] = entry
        return entry

    def mark_unblocked(self, flow_key: str) -> dict | None:
        entry = self._active_flows.pop(flow_key, None)
        if entry and entry.get("canonical_key"):
            self._streaks.pop(entry["canonical_key"], None)
        return entry

    def get_active_flows(self, now: datetime | None = None) -> list[dict]:
        self.expire_stale(now=now)
        return list(self._active_flows.values())

    def get_decision_history(self) -> list[MitigationDecision]:
        return list(self._decision_history)

    def _record_decision(self, decision: MitigationDecision) -> MitigationDecision:
        self._decision_history.append(decision)
        if len(self._decision_history) > 1000:
            self._decision_history = self._decision_history[-1000:]
        return decision

    def evaluate(
        self,
        flow_info: dict,
        prediction: dict,
        now: datetime | None = None,
    ) -> MitigationDecision:
        """Evaluate one flow window and decide whether mitigation should occur."""
        flow = self.validate_flow_info(flow_info)
        pred = self.validate_prediction(prediction)
        current_time = self._utc_now(now)
        self.expire_stale(now=current_time)

        rf_label = pred["rf_prediction"]
        rf_conf = pred["rf_confidence"]
        anomaly_score = pred["anomaly_score"]
        is_anom = pred["is_anomaly"]

        is_rf_attack = rf_label != BENIGN_LABEL
        mode = "dry_run" if self.config.dry_run else "active"
        canon = flow["canonical_key"]
        fkey = flow["flow_key"]

        # 1. Legitimate / BENIGN traffic
        if not is_rf_attack and not is_anom:
            self._streaks[canon] = 0
            return self._record_decision(
                MitigationDecision(
                    action="NONE",
                    event_category="BENIGN",
                    attack_type=rf_label,
                    rf_confidence=rf_conf,
                    anomaly_score=anomaly_score,
                    if_supported=False,
                    consecutive_hits=0,
                    mode=mode,
                    reason="Benign flow traffic; no mitigation required.",
                    block_duration_sec=self.config.block_duration_sec,
                    **flow,
                )
            )

        # 2. Pure Isolation Forest ANOMALY without Random Forest attack classification
        if not is_rf_attack and is_anom:
            # Do not reset streak to zero aggressively? Actually if RF says BENIGN,
            # do not advance an attack streak so benign outliers never cause blocking.
            self._streaks[canon] = 0
            return self._record_decision(
                MitigationDecision(
                    action="MONITOR",
                    event_category="ANOMALY",
                    attack_type="ANOMALY",
                    rf_confidence=rf_conf,
                    anomaly_score=anomaly_score,
                    if_supported=True,
                    consecutive_hits=0,
                    mode=mode,
                    reason=(
                        "Isolation Forest flagged anomaly without Random Forest attack "
                        "classification; monitoring only to prevent false-positive blocking."
                    ),
                    block_duration_sec=self.config.block_duration_sec,
                    **flow,
                )
            )

        # 3. Primary Random Forest ATTACK signal (with optional IF supporting signal)
        if rf_conf < self.config.rf_confidence_threshold:
            self._streaks[canon] = 0
            return self._record_decision(
                MitigationDecision(
                    action="MONITOR",
                    event_category="ATTACK",
                    attack_type=rf_label,
                    rf_confidence=rf_conf,
                    anomaly_score=anomaly_score,
                    if_supported=is_anom,
                    consecutive_hits=0,
                    mode=mode,
                    reason=(
                        f"RF predicted {rf_label} with confidence {rf_conf:.4f} below "
                        f"threshold {self.config.rf_confidence_threshold:.4f}; monitoring."
                    ),
                    block_duration_sec=self.config.block_duration_sec,
                    **flow,
                )
            )

        if self.config.require_anomaly_support and not is_anom:
            self._streaks[canon] = 0
            return self._record_decision(
                MitigationDecision(
                    action="MONITOR",
                    event_category="ATTACK",
                    attack_type=rf_label,
                    rf_confidence=rf_conf,
                    anomaly_score=anomaly_score,
                    if_supported=False,
                    consecutive_hits=0,
                    mode=mode,
                    reason=(
                        f"RF predicted {rf_label} ({rf_conf:.4f}), but Isolation Forest "
                        f"corroboration is required and not triggered."
                    ),
                    block_duration_sec=self.config.block_duration_sec,
                    **flow,
                )
            )

        # Confirmed attack observation for this window
        hits = self._streaks.get(canon, 0) + 1
        self._streaks[canon] = hits

        if hits < self.config.consecutive_windows:
            return self._record_decision(
                MitigationDecision(
                    action="MONITOR",
                    event_category="ATTACK",
                    attack_type=rf_label,
                    rf_confidence=rf_conf,
                    anomaly_score=anomaly_score,
                    if_supported=is_anom,
                    consecutive_hits=hits,
                    mode=mode,
                    reason=(
                        f"Confirmed {rf_label} ({rf_conf:.4f}) window "
                        f"{hits}/{self.config.consecutive_windows}; waiting for consecutive confirmation."
                    ),
                    block_duration_sec=self.config.block_duration_sec,
                    **flow,
                )
            )

        # Consecutive threshold reached
        if not self.config.mitigation_enabled:
            return self._record_decision(
                MitigationDecision(
                    action="SKIPPED_DISABLED",
                    event_category="ATTACK",
                    attack_type=rf_label,
                    rf_confidence=rf_conf,
                    anomaly_score=anomaly_score,
                    if_supported=is_anom,
                    consecutive_hits=hits,
                    mode=mode,
                    reason=(
                        f"Automatic mitigation is disabled; {rf_label} reached "
                        f"{hits} consecutive windows."
                    ),
                    block_duration_sec=self.config.block_duration_sec,
                    **flow,
                )
            )

        if self.is_flow_mitigated(fkey, canonical_key=canon, now=current_time):
            return self._record_decision(
                MitigationDecision(
                    action="ALREADY_MITIGATED",
                    event_category="ATTACK",
                    attack_type=rf_label,
                    rf_confidence=rf_conf,
                    anomaly_score=anomaly_score,
                    if_supported=is_anom,
                    consecutive_hits=hits,
                    mode=mode,
                    reason=f"Flow {fkey} already has an active mitigation entry; skipping duplicate.",
                    block_duration_sec=self.config.block_duration_sec,
                    **flow,
                )
            )

        if_note = " + Isolation Forest corroborated" if is_anom else ""
        if self.config.dry_run:
            return self._record_decision(
                MitigationDecision(
                    action="PROPOSE_BLOCK",
                    event_category="ATTACK",
                    attack_type=rf_label,
                    rf_confidence=rf_conf,
                    anomaly_score=anomaly_score,
                    if_supported=is_anom,
                    consecutive_hits=hits,
                    mode="dry_run",
                    reason=(
                        f"DRY-RUN: Would block {fkey} for {self.config.block_duration_sec}s "
                        f"({rf_label}, conf={rf_conf:.4f}, hits={hits}{if_note})."
                    ),
                    block_duration_sec=self.config.block_duration_sec,
                    **flow,
                )
            )

        return self._record_decision(
            MitigationDecision(
                action="BLOCK",
                event_category="ATTACK",
                attack_type=rf_label,
                rf_confidence=rf_conf,
                anomaly_score=anomaly_score,
                if_supported=is_anom,
                consecutive_hits=hits,
                mode="active",
                reason=(
                    f"ACTIVE: Blocking {fkey} for {self.config.block_duration_sec}s "
                    f"({rf_label}, conf={rf_conf:.4f}, hits={hits}{if_note})."
                ),
                block_duration_sec=self.config.block_duration_sec,
                **flow,
            )
        )
