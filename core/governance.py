"""core/governance.py
--------------------
Capa de gobernanza, control de alcance, parada de emergencia,
aprobación humana y registro de auditoría inmutable con cadena SHA-256 para ATOMUM v5.1.
"""

from __future__ import annotations

from datetime import datetime, timezone
from enum import Enum
import hashlib
import ipaddress
import json
from pathlib import PurePosixPath
import threading
from typing import Any, Literal
from urllib.parse import urlparse
import uuid

from pydantic import BaseModel, Field

__all__ = [
    "GENESIS_HASH",
    "ActionImpact",
    "ScopePolicy",
    "GovernanceDecision",
    "ValidatedEvidence",
    "LLMTriage",
    "AuditRecord",
    "AuditFindingEnvelope",
    "EmergencyStop",
    "ScopeGuard",
    "HumanApprovalGate",
    "GovernanceController",
]

GENESIS_HASH = "0" * 64


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


def _canonical_sha256(payload: dict[str, Any]) -> str:
    canonical = json.dumps(
        payload,
        sort_keys=True,
        separators=(",", ":"),
        default=str,
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


class ActionImpact(str, Enum):
    """Clasificación del nivel de impacto o riesgo de una acción del agente."""

    READ_ONLY = "read_only"
    NETWORK_READ = "network_read"
    NETWORK_MUTATION = "network_mutation"
    PASSIVE_RECON = "passive_recon"
    ACTIVE_PROBE = "active_probe"
    LOW_IMPACT = "low_impact"
    MEDIUM_IMPACT = "medium_impact"
    HIGH_IMPACT = "high_impact"
    CRITICAL = "critical"
    EXPLOIT_VERIFICATION = "exploit_verification"
    CREDENTIAL_TEST = "credential_test"
    STATE_MUTATION = "state_mutation"
    WRITE_ACTION = "write_action"
    PR_CREATION = "pr_creation"


class ScopePolicy(BaseModel):
    """Política declarativa de alcance autorizado y límites operativos."""

    allowed_domains: list[str] = Field(default_factory=list)
    allowed_cidrs: list[str] = Field(default_factory=list)
    allowed_ports: list[int] = Field(default_factory=lambda: [80, 443, 8080, 8443])
    allowed_repo_paths: list[str] = Field(
        default_factory=lambda: [
            "skills/",
            "core/",
            "atomum/",
            "autonomous_loop/",
            "utils/",
            "tests/",
        ]
    )
    denied_hosts: list[str] = Field(default_factory=list)
    require_human_approval_for: list[str] = Field(
        default_factory=lambda: [
            ActionImpact.HIGH_IMPACT.value,
            ActionImpact.CRITICAL.value,
            ActionImpact.EXPLOIT_VERIFICATION.value,
            ActionImpact.CREDENTIAL_TEST.value,
            ActionImpact.STATE_MUTATION.value,
            ActionImpact.WRITE_ACTION.value,
            ActionImpact.PR_CREATION.value,
            ActionImpact.NETWORK_MUTATION.value,
        ]
    )
    max_steps: int = Field(default=50, ge=1)
    max_consecutive_errors: int = Field(default=4, ge=1)
    max_runtime_seconds: int = Field(default=900, ge=1)
    max_audit_records: int = Field(default=5000, ge=100)


class GovernanceDecision(BaseModel):
    """Decisión formal emitida por el controlador de gobernanza."""

    allowed: bool
    reason: str
    code: str = "OK"
    requires_human_approval: bool = False
    approval_request_id: str | None = None
    halt_triggered: bool = False
    timestamp: datetime = Field(default_factory=_utcnow)


class ValidatedEvidence(BaseModel):
    """Evidencia técnica validada y sellada con hash SHA-256 determinista."""

    source_tool: str
    target: str
    command_or_query: str
    observed_data: dict[str, Any] = Field(default_factory=dict)
    raw_excerpt: str = ""
    evidence_sha256: str = ""
    collected_at: datetime = Field(default_factory=_utcnow)

    def compute_evidence_hash(self) -> str:
        return _canonical_sha256(
            {
                "source_tool": self.source_tool,
                "target": self.target,
                "command_or_query": self.command_or_query,
                "observed_data": self.observed_data,
                "raw_excerpt": self.raw_excerpt,
            }
        )

    def model_post_init(self, __context: Any) -> None:
        if not self.evidence_sha256:
            self.evidence_sha256 = self.compute_evidence_hash()


class LLMTriage(BaseModel):
    """Clasificación y análisis estructurado producido por el modelo."""

    summary: str
    severity: Literal["critical", "high", "medium", "low", "info"] = "info"
    confidence: float = Field(default=0.5, ge=0.0, le=1.0)
    recommended_next_step: str = ""
    hallucination_risk_notes: list[str] = Field(default_factory=list)


class AuditRecord(BaseModel):
    """Entrada inmutable del registro de auditoría encadenada criptográficamente (SHA-256)."""

    record_id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    timestamp: datetime = Field(default_factory=_utcnow)
    event_type: str
    actor: str
    target: str | None = None
    action: str | None = None
    outcome: Literal["allowed", "blocked", "pending_approval", "halted", "recorded"]
    details: dict[str, Any] = Field(default_factory=dict)
    prev_hash: str = GENESIS_HASH
    record_hash: str = ""

    def compute_hash(self) -> str:
        ts_str = (
            self.timestamp.isoformat()
            if isinstance(self.timestamp, datetime)
            else str(self.timestamp)
        )
        return _canonical_sha256(
            {
                "record_id": self.record_id,
                "timestamp": ts_str,
                "event_type": self.event_type,
                "actor": self.actor,
                "target": self.target,
                "action": self.action,
                "outcome": self.outcome,
                "details": self.details,
                "prev_hash": self.prev_hash,
            }
        )

    def model_post_init(self, __context: Any) -> None:
        if not self.record_hash:
            self.record_hash = self.compute_hash()


class AuditFindingEnvelope(BaseModel):
    """Envoltorio completo que vincula evidencia verificada con triaje LLM."""

    finding_id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    title: str
    evidence: ValidatedEvidence
    triage: LLMTriage
    human_verified: bool = False
    verified_by: str | None = None
    created_at: datetime = Field(default_factory=_utcnow)


class EmergencyStop:
    """Cortocircuito de seguridad hilo-seguro por pasos, errores o tiempo."""

    def __init__(
        self,
        max_steps: int = 50,
        max_consecutive_errors: int = 4,
        max_runtime_seconds: int = 900,
    ) -> None:
        self._lock = threading.Lock()
        self.max_steps = max_steps
        self.max_consecutive_errors = max_consecutive_errors
        self.max_runtime_seconds = max_runtime_seconds
        self.started_at = _utcnow()
        self.steps_taken = 0
        self.consecutive_errors = 0
        self.halted = False
        self.halt_reason: str | None = None

    @property
    def is_triggered(self) -> bool:
        with self._lock:
            return self.halted

    def trigger(self, reason: str) -> None:
        with self._lock:
            if not self.halted:
                self.halted = True
                self.halt_reason = reason

    def reset(self) -> None:
        with self._lock:
            self.started_at = _utcnow()
            self.steps_taken = 0
            self.consecutive_errors = 0
            self.halted = False
            self.halt_reason = None

    def check_active(self) -> tuple[bool, str | None]:
        """Verifica si la parada ya fue activada o si se excedió el tiempo máximo."""
        with self._lock:
            if self.halted:
                return False, self.halt_reason

            elapsed = (_utcnow() - self.started_at).total_seconds()
            if elapsed > self.max_runtime_seconds:
                self.halted = True
                self.halt_reason = (
                    f"Tiempo máximo de ejecución excedido ({self.max_runtime_seconds}s)"
                )
                return False, self.halt_reason

            return True, None

    def record_step(self) -> tuple[bool, str | None]:
        with self._lock:
            if self.halted:
                return False, self.halt_reason

            elapsed = (_utcnow() - self.started_at).total_seconds()
            if elapsed > self.max_runtime_seconds:
                self.halted = True
                self.halt_reason = (
                    f"Tiempo máximo de ejecución excedido ({self.max_runtime_seconds}s)"
                )
                return False, self.halt_reason

            next_step = self.steps_taken + 1
            if next_step > self.max_steps:
                self.halted = True
                self.halt_reason = f"Límite de pasos excedido ({self.max_steps})"
                return False, self.halt_reason

            self.steps_taken = next_step
            return True, None

    def record_error(self, is_error: bool) -> tuple[bool, str | None]:
        with self._lock:
            if self.halted:
                return False, self.halt_reason

            if is_error:
                self.consecutive_errors += 1
                if self.consecutive_errors >= self.max_consecutive_errors:
                    self.halted = True
                    self.halt_reason = (
                        f"Límite de errores consecutivos alcanzado ({self.max_consecutive_errors})"
                    )
                    return False, self.halt_reason
            else:
                self.consecutive_errors = 0

            return True, None

    def status(self) -> dict[str, Any]:
        with self._lock:
            return {
                "halted": self.halted,
                "halt_reason": self.halt_reason,
                "steps_taken": self.steps_taken,
                "max_steps": self.max_steps,
                "consecutive_errors": self.consecutive_errors,
                "max_consecutive_errors": self.max_consecutive_errors,
                "elapsed_seconds": round((_utcnow() - self.started_at).total_seconds(), 2),
                "max_runtime_seconds": self.max_runtime_seconds,
            }


class ScopeGuard:
    """Valida hosts, direcciones IP/CIDR, rutas de repositorio y puertos contra una ScopePolicy."""

    def __init__(self, policy: ScopePolicy) -> None:
        self.policy = policy
        self._domains: list[str] = []
        for raw_domain in policy.allowed_domains:
            cleaned = raw_domain.strip().lower().lstrip("*").lstrip(".")
            if cleaned:
                self._domains.append(cleaned)

        self._repo_paths: list[str] = []
        for raw_path in policy.allowed_repo_paths:
            cleaned_path = raw_path.strip().replace("\\", "/").lstrip("./")
            if cleaned_path and ".." not in PurePosixPath(cleaned_path).parts:
                self._repo_paths.append(cleaned_path)

        self._denied_hosts: set[str] = {
            h.strip().lower() for h in policy.denied_hosts if h and h.strip()
        }
        self._networks: list[ipaddress.IPv4Network | ipaddress.IPv6Network] = [
            ipaddress.ip_network(cidr, strict=False)
            for cidr in policy.allowed_cidrs
            if cidr and cidr.strip()
        ]

    @staticmethod
    def _extract_hostname(candidate: str) -> str:
        raw = candidate.strip()
        if "://" in raw:
            parsed = urlparse(raw)
            return (parsed.hostname or "").strip().lower().rstrip(".")
        return raw.lower().rstrip(".")

    @staticmethod
    def _parse_ip(candidate: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
        cleaned = candidate.strip().split("%", 1)[0]
        try:
            return ipaddress.ip_address(cleaned)
        except ValueError:
            return None

    def _is_allowed_repo_path(self, candidate: str) -> bool:
        """Verifica si el objetivo es una ruta relativa válida dentro del alcance del repositorio."""
        raw = candidate.strip().replace("\\", "/")
        if not raw or "://" in raw or raw.startswith("/"):
            return False
        if self._parse_ip(raw) is not None:
            return False
        if "/" not in raw and "." not in raw:
            return False

        normalized = raw.lstrip("./")
        parts = PurePosixPath(normalized).parts
        if not parts or ".." in parts:
            return False

        if normalized.lower() in self._denied_hosts:
            return False

        if not self._repo_paths:
            return True

        return any(
            normalized == prefix.rstrip("/") or normalized.startswith(prefix.rstrip("/") + "/")
            for prefix in self._repo_paths
        )

    def _host_allowed(self, host: str, *, action_type: str = "") -> bool:
        if action_type == ActionImpact.PR_CREATION.value and self._is_allowed_repo_path(host):
            return True

        if self._is_allowed_repo_path(host) and not self._domains:
            return True

        normalized_host = self._extract_hostname(host)
        if not normalized_host or normalized_host in self._denied_hosts:
            return False

        ip_obj = self._parse_ip(normalized_host)
        if ip_obj is not None:
            if str(ip_obj).lower() in self._denied_hosts:
                return False
            return any(ip_obj in net for net in self._networks)

        return any(
            normalized_host == domain or normalized_host.endswith(f".{domain}")
            for domain in self._domains
        )

    def _ips_allowed(self, resolved_ips: list[str] | None) -> tuple[bool, str | None]:
        if not resolved_ips:
            return True, None

        for raw_ip in resolved_ips:
            ip_obj = self._parse_ip(raw_ip)
            if ip_obj is None:
                return False, f"IP resuelta inválida: {raw_ip}"
            if raw_ip.strip().lower() in self._denied_hosts or str(ip_obj).lower() in self._denied_hosts:
                return False, f"IP resuelta en lista denegada: {raw_ip}"
            if self._networks and not any(ip_obj in net for net in self._networks):
                return False, f"IP resuelta fuera de CIDR permitido: {raw_ip}"

        return True, None

    def check_target(
        self,
        host: str,
        port: int | None = None,
        resolved_ips: list[str] | None = None,
        action_type: str = "",
    ) -> tuple[bool, str]:
        if not self._host_allowed(host, action_type=action_type):
            return False, f"Objetivo '{host}' fuera de alcance o denegado"

        if port is not None and self.policy.allowed_ports:
            if port not in self.policy.allowed_ports:
                return False, f"Puerto {port} no autorizado por política"

        ips_ok, ip_reason = self._ips_allowed(resolved_ips)
        if not ips_ok:
            return False, ip_reason or "IP resuelta fuera de alcance"

        return True, "Objetivo dentro del alcance autorizado"


class HumanApprovalGate:
    """Gestiona solicitudes de aprobación humana para acciones sensibles."""

    def __init__(self, required_actions: list[str] | None = None) -> None:
        self._lock = threading.Lock()
        self.required_actions: set[str] = set(
            required_actions
            or [
                ActionImpact.HIGH_IMPACT.value,
                ActionImpact.CRITICAL.value,
                ActionImpact.EXPLOIT_VERIFICATION.value,
                ActionImpact.CREDENTIAL_TEST.value,
                ActionImpact.STATE_MUTATION.value,
                ActionImpact.WRITE_ACTION.value,
                ActionImpact.NETWORK_MUTATION.value,
            ]
        )
        self._requests: dict[str, dict[str, Any]] = {}

    def requires_approval(self, action_type: str | ActionImpact) -> bool:
        normalized = (
            action_type.value
            if isinstance(action_type, ActionImpact)
            else str(action_type)
        )
        return normalized in self.required_actions

    def create_request(
        self,
        action_type: str | ActionImpact,
        target: str,
        rationale: str,
        metadata: dict[str, Any] | None = None,
    ) -> str:
        normalized = (
            action_type.value
            if isinstance(action_type, ActionImpact)
            else str(action_type)
        )
        req_id = str(uuid.uuid4())
        with self._lock:
            self._requests[req_id] = {
                "request_id": req_id,
                "action_type": normalized,
                "target": target,
                "rationale": rationale,
                "metadata": dict(metadata or {}),
                "status": "pending",
                "approved_by": None,
                "created_at": _utcnow().isoformat(),
                "decided_at": None,
            }
        return req_id

    def approve(self, request_id: str, approver: str) -> bool:
        with self._lock:
            req = self._requests.get(request_id)
            if not req or req.get("status") != "pending":
                return False
            req["status"] = "approved"
            req["approved_by"] = approver
            req["decided_at"] = _utcnow().isoformat()
            return True

    def is_approved(
        self,
        request_id: str | None,
        *,
        target: str | None = None,
    ) -> bool:
        if not request_id:
            return False
        with self._lock:
            req = self._requests.get(request_id)
            if not req or req.get("status") != "approved":
                return False
            if target is not None and req.get("target") and req["target"] != target:
                return False
            return True

    def get_request(self, request_id: str) -> dict[str, Any] | None:
        with self._lock:
            req = self._requests.get(request_id)
            return dict(req) if req else None

    def pending_requests(self) -> list[dict[str, Any]]:
        with self._lock:
            return [
                dict(req)
                for req in self._requests.values()
                if req.get("status") == "pending"
            ]


class GovernanceController:
    """Coordina alcance, parada de emergencia, aprobación humana y auditoría encadenada."""

    def __init__(self, policy: ScopePolicy) -> None:
        self.policy = policy
        self.scope_guard = ScopeGuard(policy)
        self.emergency_stop = EmergencyStop(
            max_steps=policy.max_steps,
            max_consecutive_errors=policy.max_consecutive_errors,
            max_runtime_seconds=policy.max_runtime_seconds,
        )
        self.approval_gate = HumanApprovalGate(
            required_actions=policy.require_human_approval_for
        )
        self._lock = threading.Lock()
        self.audit_log: list[AuditRecord] = []
        self._anchor_hash: str = GENESIS_HASH
        self._external_verified_count: int = 0

    def _record(
        self,
        event_type: str,
        actor: str,
        outcome: Literal["allowed", "blocked", "pending_approval", "halted", "recorded"],
        target: str | None = None,
        action: str | None = None,
        details: dict[str, Any] | None = None,
    ) -> AuditRecord:
        with self._lock:
            prev_hash = self.audit_log[-1].record_hash if self.audit_log else self._anchor_hash
            rec = AuditRecord(
                event_type=event_type,
                actor=actor,
                target=target,
                action=action,
                outcome=outcome,
                details=details or {},
                prev_hash=prev_hash,
            )
            self.audit_log.append(rec)
            if len(self.audit_log) > self.policy.max_audit_records:
                dropped = self.audit_log.pop(0)
                self._anchor_hash = dropped.record_hash
            return rec

    def record_event(
        self,
        event_type: str,
        actor: str = "telemetry_sync",
        target: str | None = None,
        action: str | None = None,
        details: dict[str, Any] | None = None,
    ) -> AuditRecord:
        """Registra de forma pública y segura un evento de telemetría o gobernanza."""
        return self._record(
            event_type=str(event_type or "telemetry_event").strip(),
            actor=str(actor or "telemetry_sync").strip(),
            outcome="recorded",
            target=target,
            action=action,
            details=details or {},
        )

    def sync_external_verified_count(self, count: int) -> int:
        """Actualiza el conteo de referencia observado desde cadenas externas (ej. ContextService)."""
        with self._lock:
            self._external_verified_count = max(0, int(count))
            return self._external_verified_count

    def verify_audit_chain(self) -> tuple[bool, str]:
        """Verifica la integridad criptográfica SHA-256 de toda la cadena de auditoría."""
        with self._lock:
            expected_prev = self._anchor_hash
            verified_count = 0
            ext_count = self._external_verified_count
            for idx, record in enumerate(self.audit_log):
                if record.prev_hash != expected_prev:
                    return False, f"Ruptura de enlace prev_hash en índice {idx} ({record.record_id})"
                recomputed = record.compute_hash()
                if record.record_hash != recomputed:
                    return False, f"Alteración detectada en record_hash en índice {idx} ({record.record_id})"
                expected_prev = record.record_hash
                verified_count += 1
            if verified_count == 0 and ext_count == 0:
                return True, "Cadena de auditoría íntegra (0 registros verificados; sin eventos aún)"
            if verified_count == 0 and ext_count > 0:
                return True, f"Cadena de auditoría íntegra ({ext_count} registros en contexto compartido)"
            return True, f"Cadena de auditoría íntegra ({verified_count} registros verificados)"

    def telemetry_summary(self) -> dict[str, Any]:
        """Devuelve un resumen estructurado de gobernanza y cadena SHA-256 para telemetría."""
        chain_ok, chain_msg = self.verify_audit_chain()
        with self._lock:
            total_records = len(self.audit_log)
            ext_count = self._external_verified_count
            head_hash = self.audit_log[-1].record_hash if self.audit_log else self._anchor_hash
        return {
            "audit_chain_valid": chain_ok,
            "audit_chain_status": chain_msg,
            "verified_records": total_records if chain_ok else 0,
            "external_verified_records": ext_count if chain_ok else 0,
            "total_observed_records": (total_records + ext_count) if chain_ok else 0,
            "anchor_hash": self._anchor_hash,
            "head_hash": head_hash,
            "emergency_stop": self.emergency_stop.status(),
            "pending_approvals": len(self.approval_gate.pending_requests()),
        }

    def authorize_action(
        self,
        actor: str,
        action_type: str | ActionImpact = ActionImpact.LOW_IMPACT,
        target: str = "",
        port: int | None = None,
        resolved_ips: list[str] | None = None,
        approval_request_id: str | None = None,
        rationale: str = "",
        impact: ActionImpact | str | None = None,
        action_name: str | None = None,
        host: str | None = None,
    ) -> GovernanceDecision:
        effective_action = action_name if action_name is not None else action_type
        effective_target = host if host is not None else target

        normalized_action = (
            effective_action.value
            if isinstance(effective_action, ActionImpact)
            else str(effective_action)
        )
        normalized_impact = (
            impact.value if isinstance(impact, ActionImpact) else str(impact) if impact else None
        )

        active_ok, halt_reason = self.emergency_stop.check_active()
        if not active_ok:
            self._record(
                event_type="emergency_stop",
                actor=actor,
                target=effective_target,
                action=normalized_action,
                outcome="halted",
                details={"reason": halt_reason},
            )
            return GovernanceDecision(
                allowed=False,
                code="EMERGENCY_STOP",
                reason=halt_reason or "Ejecución detenida por parada de emergencia",
                halt_triggered=True,
            )

        scope_ok, scope_reason = self.scope_guard.check_target(
            host=effective_target,
            port=port,
            resolved_ips=resolved_ips,
            action_type=normalized_impact or normalized_action,
        )
        if not scope_ok:
            self._record(
                event_type="scope_check",
                actor=actor,
                target=effective_target,
                action=normalized_action,
                outcome="blocked",
                details={"reason": scope_reason, "port": port},
            )
            return GovernanceDecision(
                allowed=False,
                code="OUT_OF_SCOPE",
                reason=scope_reason,
            )

        needs_approval = self.approval_gate.requires_approval(normalized_action) or (
            normalized_impact is not None
            and self.approval_gate.requires_approval(normalized_impact)
        )

        if needs_approval:
            if not self.approval_gate.is_approved(
                approval_request_id,
                target=effective_target,
            ):
                existing_req = (
                    self.approval_gate.get_request(approval_request_id)
                    if approval_request_id
                    else None
                )
                req_id = (
                    approval_request_id
                    if existing_req and existing_req.get("target") == effective_target
                    else self.approval_gate.create_request(
                        action_type=normalized_impact or normalized_action,
                        target=effective_target,
                        rationale=rationale
                        or f"Acción '{normalized_action}' en '{effective_target}'",
                        metadata={
                            "port": port,
                            "actor": actor,
                            "impact": normalized_impact,
                        },
                    )
                )
                self._record(
                    event_type="human_approval",
                    actor=actor,
                    target=effective_target,
                    action=normalized_action,
                    outcome="pending_approval",
                    details={
                        "approval_request_id": req_id,
                        "impact": normalized_impact,
                    },
                )
                return GovernanceDecision(
                    allowed=False,
                    code="APPROVAL_REQUIRED",
                    reason="Se requiere aprobación humana explícita antes de ejecutar",
                    requires_human_approval=True,
                    approval_request_id=req_id,
                )

        step_ok, step_halt_reason = self.emergency_stop.record_step()
        if not step_ok:
            self._record(
                event_type="emergency_stop",
                actor=actor,
                target=effective_target,
                action=normalized_action,
                outcome="halted",
                details={"reason": step_halt_reason},
            )
            return GovernanceDecision(
                allowed=False,
                code="EMERGENCY_STOP",
                reason=step_halt_reason or "Ejecución detenida por límite de pasos",
                halt_triggered=True,
            )

        self._record(
            event_type="action_authorization",
            actor=actor,
            target=effective_target,
            action=normalized_action,
            outcome="allowed",
            details={
                "port": port,
                "approval_request_id": approval_request_id,
                "impact": normalized_impact,
            },
        )
        return GovernanceDecision(
            allowed=True,
            code="AUTHORIZED",
            reason="Acción autorizada bajo política de gobernanza",
            approval_request_id=approval_request_id,
        )

    def record_execution_result(
        self,
        actor: str,
        action_type: str | ActionImpact,
        target: str,
        success: bool,
        error_detail: str | None = None,
    ) -> tuple[bool, str | None]:
        """Registra el resultado de una acción ejecutada y evalúa parada por errores."""
        normalized_action = (
            action_type.value
            if isinstance(action_type, ActionImpact)
            else str(action_type)
        )
        ok, halt_reason = self.emergency_stop.record_error(is_error=not success)
        details: dict[str, Any] = {"success": success}
        if error_detail:
            details["error"] = error_detail
        if halt_reason:
            details["halt_reason"] = halt_reason

        self._record(
            event_type="execution_outcome",
            actor=actor,
            target=target,
            action=normalized_action,
            outcome="halted" if not ok else "recorded",
            details=details,
        )
        return ok, halt_reason

    def export_audit_log_json(self) -> str:
        with self._lock:
            return json.dumps(
                [r.model_dump(mode="json") for r in self.audit_log],
                indent=2,
            )
