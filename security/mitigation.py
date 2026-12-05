from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Dict, Optional

from core.governance import (
    ActionImpact,
    EmergencyStop,
    GovernanceController,
    ScopeGuard,
)
from core.guardrails import (
    EmergencyHaltViolation,
    GuardrailViolation,
    ScopeViolation,
)

__all__ = ["MitigationEngine", "HIGH_IMPACT_TECHNIQUES"]

HIGH_IMPACT_TECHNIQUES: set[str] = {"T1003", "T1098", "T1547", "T1562", "T1078"}


class MitigationEngine:
    """Motor encargado de ejecutar acciones de mitigación y contención para neutralizar amenazas en el SOC autónomo v5.0.

    Esta clase procesa el reporte de amenazas, valida alcance/gobernanza y aplica las
    medidas correctivas según la técnica MITRE ATT&CK detectada.
    """

    def __init__(
        self,
        governance: Optional[GovernanceController] = None,
        scope_guard: Optional[ScopeGuard] = None,
        emergency_stop: Optional[EmergencyStop] = None,
        actor_name: str = "MitigationEngine",
    ) -> None:
        """Inicializa conectores de gobernanza y contención para la remediación."""
        self.governance: Optional[GovernanceController] = governance
        self.scope_guard: Optional[ScopeGuard] = (
            scope_guard or (governance.scope_guard if governance is not None else None)
        )
        self.emergency_stop: Optional[EmergencyStop] = (
            emergency_stop or (governance.emergency_stop if governance is not None else None)
        )
        self.actor_name: str = actor_name
        self.history: list[Dict[str, Any]] = []

    @staticmethod
    def _extract_target(context: Optional[Dict[str, Any]]) -> str:
        if not isinstance(context, dict):
            return "soc.endpoint.local"
        for key in ("target", "endpoint", "host", "ip", "asset", "domain"):
            val = context.get(key)
            if val is not None and str(val).strip():
                return str(val).strip()
        return "soc.endpoint.local"

    def _execute_governed_mitigation(
        self,
        technique_id: str,
        action: str,
        target: str,
        context: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        status_msg = f"Mitigation '{action}' applied for technique {technique_id}"
        record: Dict[str, Any] = {
            "technique_id": technique_id,
            "action_taken": action,
            "status": "success",
            "details": status_msg,
            "target": target,
            "context": dict(context) if isinstance(context, dict) else {},
            "timestamp": datetime.now(timezone.utc).isoformat(),
        }
        self.history.append(record)
        return record

    def apply_mitigation(
        self,
        technique_id: str,
        context: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        """Aplica la mitigación correspondiente a la técnica detectada.

        Args:
            technique_id: ID de la técnica (ej. 'T1003').
            context: Información adicional sobre el endpoint o usuario afectado.

        Returns:
            Estado y detalles de la acción de mitigación ejecutada.
        """
        normalized_tech = str(technique_id or "").strip().upper()
        action = self._determine_action(normalized_tech)
        target = self._extract_target(context)
        approval_req_id = (
            context.get("approval_request_id") if isinstance(context, dict) else None
        )

        if self.emergency_stop is not None and self.emergency_stop.halted:
            return {
                "technique_id": normalized_tech,
                "action_taken": action,
                "status": "halted",
                "target": target,
                "details": self.emergency_stop.halt_reason
                or "Mitigación abortada por EmergencyStop activo",
            }

        if self.governance is not None and normalized_tech in HIGH_IMPACT_TECHNIQUES:
            decision = self.governance.authorize_action(
                actor=self.actor_name,
                action_type=ActionImpact.STATE_MUTATION,
                target=target,
                approval_request_id=approval_req_id,
                rationale=f"Mitigación '{action}' para técnica {normalized_tech} en '{target}'",
                impact=ActionImpact.STATE_MUTATION,
            )
            if decision.halt_triggered:
                return {
                    "technique_id": normalized_tech,
                    "action_taken": action,
                    "status": "halted",
                    "target": target,
                    "details": decision.reason,
                }
            if not decision.allowed:
                return {
                    "technique_id": normalized_tech,
                    "action_taken": action,
                    "status": "pending_approval"
                    if decision.requires_human_approval
                    else "blocked",
                    "approval_request_id": decision.approval_request_id,
                    "target": target,
                    "details": decision.reason,
                }
        elif self.scope_guard is not None:
            allowed_scope, scope_reason = self.scope_guard.check_target(host=target)
            if not allowed_scope:
                return {
                    "technique_id": normalized_tech,
                    "action_taken": action,
                    "status": "blocked",
                    "target": target,
                    "details": scope_reason,
                }

        try:
            return self._execute_governed_mitigation(
                technique_id=normalized_tech,
                action=action,
                target=target,
                context=context,
            )
        except (EmergencyHaltViolation, ScopeViolation, GuardrailViolation) as exc:
            return {
                "technique_id": normalized_tech,
                "action_taken": action,
                "status": "blocked",
                "target": target,
                "details": str(exc),
            }

    def _determine_action(self, technique_id: str) -> str:
        """Determina la acción de contención basada en la técnica."""
        mitigation_map = {
            "T1003": "Isolate Endpoint and Revoke Credentials",  # OS Credential Dumping
            "T1098": "Reset Account Password and Review Sessions",  # Account Manipulation
            "T1547": "Remove Startup Item and Scan Registry",  # Boot or Logon Autostart Execution
            "T1562": "Re-enable Security Controls",  # Impair Defenses
            "T1078": "Disable Compromised Account",  # Valid Accounts
        }

        return mitigation_map.get(str(technique_id or "").strip().upper(), "Log and Monitor Activity")
