from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import json
from typing import Any, Dict, List, Optional, Tuple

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

__all__ = [
    "MitigationEngine",
    "HIGH_IMPACT_TECHNIQUES",
    "CRYPTO_FINDING_MITRE_MAP",
]

# Técnicas MITRE ATT&CK que implican mutación crítica de estado o bloqueo activo
HIGH_IMPACT_TECHNIQUES: set[str] = {
    "T1003",  # OS Credential Dumping
    "T1098",  # Account Manipulation
    "T1547",  # Boot or Logon Autostart Execution
    "T1562",  # Impair Defenses
    "T1078",  # Valid Accounts
    "T1557",  # Adversary-in-the-Middle (TLS / Certificados débiles o expirados)
    "T1600",  # Weaken Encryption (Protocolos obsoletos / Cifrados débiles)
}

# Mapeo de hallazgos de TLSAuditor / CBOMAsset hacia técnicas MITRE ATT&CK
CRYPTO_FINDING_MITRE_MAP: Dict[str, str] = {
    "DEPRECATED_TLS_VERSION": "T1600",
    "WEAK_TLS_VERSION": "T1600",
    "INSECURE_NEGOTIATED_TLS": "T1600",
    "WEAK_CIPHER_SUITE": "T1600",
    "DEPRECATED_CIPHER_TOKEN": "T1600",
    "LOW_SYMMETRIC_STRENGTH": "T1600",
    "CERT_EXPIRED": "T1557",
    "CERT_EXPIRING_SOON": "T1557",
    "SELF_SIGNED_CERT": "T1557",
    "WEAK_RSA_KEY": "T1557",
    "WEAK_ECC_CURVE": "T1557",
    "WEAK_SIGNATURE_ALGORITHM": "T1557",
    "NO_PQC_KEY_EXCHANGE": "T1040",  # Network Sniffing / Harvest Now, Decrypt Later
}


class MitigationEngine:
    """Motor encargado de ejecutar acciones de mitigación, contención y endurecimiento criptográfico
    para neutralizar amenazas en el SOC autónomo v5.1.

    Procesa tanto técnicas MITRE ATT&CK como hallazgos del inventario criptográfico (CBOM / PQC),
    validando alcance y aprobación humana mediante GovernanceController.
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
    def _extract_target_and_port(context: Optional[Dict[str, Any]]) -> Tuple[str, Optional[int]]:
        """Extrae host limpio y puerto opcional desde el diccionario de contexto."""
        if not isinstance(context, dict):
            return "soc.endpoint.local", None

        raw_port = context.get("port")
        parsed_port: Optional[int] = None
        if raw_port is not None and not isinstance(raw_port, bool):
            try:
                p_val = int(str(raw_port).strip())
                if 1 <= p_val <= 65535:
                    parsed_port = p_val
            except (TypeError, ValueError):
                parsed_port = None

        raw_host = "soc.endpoint.local"
        for key in ("target", "endpoint", "host", "ip", "asset", "domain"):
            val = context.get(key)
            if val is not None and str(val).strip():
                raw_host = str(val).strip()
                break

        # Separar host:puerto si el target viene como asset_id (ej. "example.com:443")
        if raw_host.count(":") == 1 and not raw_host.startswith("["):
            host_part, port_part = raw_host.rsplit(":", 1)
            if port_part.isdigit():
                raw_host = host_part.strip()
                if parsed_port is None:
                    p_val = int(port_part)
                    if 1 <= p_val <= 65535:
                        parsed_port = p_val

        return raw_host, parsed_port

    def _execute_governed_mitigation(
        self,
        technique_id: str,
        action: str,
        target: str,
        port: Optional[int] = None,
        context: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        timestamp = datetime.now(timezone.utc).isoformat()
        endpoint_label = f"{target}:{port}" if port else target
        status_msg = f"Mitigation '{action}' applied for technique {technique_id} on {endpoint_label}"

        canonical_payload = json.dumps(
            {
                "technique_id": technique_id,
                "action_taken": action,
                "target": target,
                "port": port,
                "timestamp": timestamp,
            },
            sort_keys=True,
            separators=(",", ":"),
        )
        record_sha256 = hashlib.sha256(canonical_payload.encode("utf-8")).hexdigest()

        record: Dict[str, Any] = {
            "technique_id": technique_id,
            "action_taken": action,
            "status": "success",
            "details": status_msg,
            "target": target,
            "port": port,
            "context": dict(context) if isinstance(context, dict) else {},
            "timestamp": timestamp,
            "record_sha256": record_sha256,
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
            technique_id: ID de la técnica MITRE (ej. 'T1003', 'T1600', 'T1040').
            context: Información adicional sobre el endpoint, puerto, hallazgo CBOM o usuario afectado.

        Returns:
            Estado y detalles de la acción de mitigación ejecutada.
        """
        normalized_tech = str(technique_id or "").strip().upper()
        action = self._determine_action(normalized_tech, context=context)
        target, port = self._extract_target_and_port(context)
        approval_req_id = (
            context.get("approval_request_id") if isinstance(context, dict) else None
        )

        if self.emergency_stop is not None and self.emergency_stop.halted:
            return {
                "technique_id": normalized_tech,
                "action_taken": action,
                "status": "halted",
                "target": target,
                "port": port,
                "details": self.emergency_stop.halt_reason
                or "Mitigación abortada por EmergencyStop activo",
            }

        # Validar siempre gobernanza y alcance (tanto en alto impacto como en monitoreo/bajo impacto)
        if self.governance is not None:
            impact_level = (
                ActionImpact.STATE_MUTATION
                if normalized_tech in HIGH_IMPACT_TECHNIQUES
                else ActionImpact.PASSIVE_OBSERVATION
            )
            decision = self.governance.authorize_action(
                actor=self.actor_name,
                action_type=impact_level,
                target=target,
                port=port,
                approval_request_id=approval_req_id,
                rationale=f"Mitigación '{action}' para técnica {normalized_tech} en '{target}'",
                impact=impact_level,
            )
            if decision.halt_triggered:
                return {
                    "technique_id": normalized_tech,
                    "action_taken": action,
                    "status": "halted",
                    "target": target,
                    "port": port,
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
                    "port": port,
                    "details": decision.reason,
                }
        elif self.scope_guard is not None:
            allowed_scope, scope_reason = self.scope_guard.check_target(host=target, port=port)
            if not allowed_scope:
                return {
                    "technique_id": normalized_tech,
                    "action_taken": action,
                    "status": "blocked",
                    "target": target,
                    "port": port,
                    "details": scope_reason,
                }

        try:
            return self._execute_governed_mitigation(
                technique_id=normalized_tech,
                action=action,
                target=target,
                port=port,
                context=context,
            )
        except (EmergencyHaltViolation, ScopeViolation, GuardrailViolation) as exc:
            return {
                "technique_id": normalized_tech,
                "action_taken": action,
                "status": "blocked",
                "target": target,
                "port": port,
                "details": str(exc),
            }

    def remediate_cbom_asset(
        self,
        cbom_asset: Any,
        approval_request_id: Optional[str] = None,
    ) -> List[Dict[str, Any]]:
        """Evalúa un CBOMAsset (o dict serializado) y ejecuta las mitigaciones gobernadas
        para cada debilidad TLS o carencia Post-Cuántica (PQC) detectada.
        """
        if hasattr(cbom_asset, "model_dump"):
            data = cbom_asset.model_dump(mode="json")
        elif isinstance(cbom_asset, dict):
            data = dict(cbom_asset)
        else:
            raise ValueError("cbom_asset debe ser un CBOMAsset o diccionario válido.")

        target = str(data.get("target") or data.get("asset_id") or "soc.endpoint.local")
        port = data.get("port")
        posture_flags: List[str] = data.get("posture_flags") or []
        remediation_hints: List[str] = data.get("remediation_hints") or []

        results: List[Dict[str, Any]] = []
        processed_techniques: set[str] = set()

        for flag in posture_flags:
            code = str(flag).split(":", 1)[0].strip().upper()
            technique_id = CRYPTO_FINDING_MITRE_MAP.get(code, "T1600")
            if technique_id in processed_techniques:
                continue
            processed_techniques.add(technique_id)

            ctx: Dict[str, Any] = {
                "target": target,
                "port": port,
                "crypto_finding_code": code,
                "posture_flags": posture_flags,
                "remediation_hints": remediation_hints,
                "pqc_ready": bool(data.get("pqc_ready", False)),
                "quantum_risk_level": data.get("quantum_risk_level", "HIGH"),
                "cbom_sha256": data.get("cbom_sha256", ""),
            }
            if approval_request_id:
                ctx["approval_request_id"] = approval_request_id

            results.append(self.apply_mitigation(technique_id=technique_id, context=ctx))

        return results

    def _determine_action(
        self,
        technique_id: str,
        context: Optional[Dict[str, Any]] = None,
    ) -> str:
        """Determina la acción de contención o endurecimiento criptográfico."""
        normalized = str(technique_id or "").strip().upper()

        # Si el contexto trae un código criptográfico específico, afinar la acción
        if isinstance(context, dict):
            crypto_code = str(context.get("crypto_finding_code", "")).strip().upper()
            crypto_actions = {
                "DEPRECATED_TLS_VERSION": "Disable Legacy TLS 1.0/1.1 and Enforce TLS 1.3",
                "WEAK_TLS_VERSION": "Disable Legacy TLS 1.0/1.1 and Enforce TLS 1.3",
                "INSECURE_NEGOTIATED_TLS": "Enforce TLS 1.3 Baseline Configuration",
                "WEAK_CIPHER_SUITE": "Restrict Cipher Suites to AEAD (AES-256-GCM / ChaCha20-Poly1305)",
                "DEPRECATED_CIPHER_TOKEN": "Purge Weak Symmetric Primitives (RC4/3DES/CBC)",
                "CERT_EXPIRED": "Renew X.509 Certificate and Enable Automated Rotation",
                "WEAK_RSA_KEY": "Rotate Asymmetric Key to RSA-3072/ECDSA-P384 (Pre-PQC Transition)",
                "WEAK_SIGNATURE_ALGORITHM": "Re-issue Certificate with SHA-256/SHA-384 Signature",
                "NO_PQC_KEY_EXCHANGE": "Enable Hybrid Post-Quantum Key Exchange (X25519MLKEM768)",
            }
            if crypto_code in crypto_actions:
                return crypto_actions[crypto_code]

        mitigation_map = {
            "T1003": "Isolate Endpoint and Revoke Credentials",  # OS Credential Dumping
            "T1098": "Reset Account Password and Review Sessions",  # Account Manipulation
            "T1547": "Remove Startup Item and Scan Registry",  # Boot or Logon Autostart Execution
            "T1562": "Re-enable Security Controls",  # Impair Defenses
            "T1078": "Disable Compromised Account",  # Valid Accounts
            "T1557": "Rotate X.509 Certificate and Harden PKI Trust Chain",  # Adversary-in-the-Middle
            "T1600": "Harden TLS Protocol and Enforce Modern AEAD Ciphers",  # Weaken Encryption
            "T1040": "Deploy Hybrid Post-Quantum Key Exchange (ML-KEM / Kyber)",  # Network Sniffing / HNDL
        }

        return mitigation_map.get(normalized, "Log and Monitor Activity")
