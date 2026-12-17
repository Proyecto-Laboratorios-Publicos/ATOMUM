from __future__ import annotations

from dataclasses import dataclass, field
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
from security.mitre import MitreMapping, MitreTactic, MitreTechnique

__all__ = [
    "MitigationEngine",
    "MitigationPlan",
    "HIGH_IMPACT_TECHNIQUES",
    "CRYPTO_FINDING_MITRE_MAP",
    "SCAN_SIGNAL_MITRE_MAP",
]

# Técnicas MITRE ATT&CK que implican mutación crítica de estado o bloqueo activo
HIGH_IMPACT_TECHNIQUES: set[str] = {
    "T1003",  # OS Credential Dumping
    MitreTechnique.EXPLOIT_PUBLIC_FACING_APPLICATION.id,  # T1190
    MitreTechnique.VALID_ACCOUNTS.id,  # T1078
    MitreTechnique.ACCOUNT_MANIPULATION.id,  # T1098
    MitreTechnique.CREATE_OR_MODIFY_SYSTEM_PROCESS.id,  # T1543
    MitreTechnique.BOOT_OR_LOGON_AUTORUN_EXECUTION.id,  # T1547
    MitreTechnique.EXPLOITATION_FOR_PRIVILEGE_ESCALATION.id,  # T1068
    MitreTechnique.IMPAIR_DEFENSES.id,  # T1562
    MitreTechnique.ADVERSARY_IN_THE_MIDDLE.id,  # T1557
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
    "CERT_EXPIRED": MitreTechnique.ADVERSARY_IN_THE_MIDDLE.id,
    "CERT_EXPIRING_SOON": MitreTechnique.ADVERSARY_IN_THE_MIDDLE.id,
    "SELF_SIGNED_CERT": MitreTechnique.ADVERSARY_IN_THE_MIDDLE.id,
    "WEAK_RSA_KEY": MitreTechnique.ADVERSARY_IN_THE_MIDDLE.id,
    "WEAK_ECC_KEY": MitreTechnique.ADVERSARY_IN_THE_MIDDLE.id,
    "WEAK_ECC_CURVE": MitreTechnique.ADVERSARY_IN_THE_MIDDLE.id,
    "WEAK_SIGNATURE_ALGORITHM": MitreTechnique.ADVERSARY_IN_THE_MIDDLE.id,
    "NO_PQC_KEY_EXCHANGE": MitreTechnique.NETWORK_SNIFFING.id,
}

# Mapeo directo de señales de escaneo (puertos, exposición, CVE/CBOM) a MITRE ATT&CK
SCAN_SIGNAL_MITRE_MAP: Dict[str, str] = {
    "OPEN_PORT": MitreTechnique.NETWORK_SERVICE_DISCOVERY.id,
    "SERVICE_BANNER": MitreTechnique.NETWORK_SERVICE_DISCOVERY.id,
    "HOST_DISCOVERY": MitreTechnique.SYSTEM_INFORMATION_DISCOVERY.id,
    "VULNERABLE_SERVICE": MitreTechnique.EXPLOIT_PUBLIC_FACING_APPLICATION.id,
    "CVE_MATCH": MitreTechnique.EXPLOIT_PUBLIC_FACING_APPLICATION.id,
    "TLS_WEAKNESS": "T1600",
    "MITM_RISK": MitreTechnique.ADVERSARY_IN_THE_MIDDLE.id,
    "PQC_GAP": MitreTechnique.NETWORK_SNIFFING.id,
}

_CRYPTO_ACTIONS: Dict[str, str] = {
    "DEPRECATED_TLS_VERSION": "Disable Legacy TLS 1.0/1.1 and Enforce TLS 1.3",
    "WEAK_TLS_VERSION": "Disable Legacy TLS 1.0/1.1 and Enforce TLS 1.3",
    "INSECURE_NEGOTIATED_TLS": "Enforce TLS 1.3 Baseline Configuration",
    "WEAK_CIPHER_SUITE": "Restrict Cipher Suites to AEAD (AES-256-GCM / ChaCha20-Poly1305)",
    "DEPRECATED_CIPHER_TOKEN": "Purge Weak Symmetric Primitives (RC4/3DES/CBC)",
    "CERT_EXPIRED": "Renew X.509 Certificate and Enable Automated Rotation",
    "CERT_EXPIRING_SOON": "Schedule X.509 Certificate Renewal Before Expiration",
    "SELF_SIGNED_CERT": "Replace Self-Signed Certificate with Trusted PKI Issuance",
    "WEAK_RSA_KEY": "Rotate Asymmetric Key to RSA-3072/ECDSA-P384 (Pre-PQC Transition)",
    "WEAK_ECC_KEY": "Upgrade Elliptic Curve Key to P-256/P-384 or X25519",
    "WEAK_ECC_CURVE": "Upgrade Elliptic Curve to P-256/P-384 or X25519",
    "WEAK_SIGNATURE_ALGORITHM": "Re-issue Certificate with SHA-256/SHA-384 Signature",
    "NO_PQC_KEY_EXCHANGE": "Enable Hybrid Post-Quantum Key Exchange (X25519MLKEM768)",
}

_MITIGATION_ACTIONS: Dict[str, str] = {
    "T1003": "Isolate Endpoint and Revoke Credentials",
    "T1046": "Restrict Exposed Service Port and Enforce Firewall ACL",
    "T1082": "Harden Host Metadata Exposure and Audit Discovery Signals",
    "T1012": "Restrict Sensitive Registry Query Access and Monitor Changes",
    "T1190": "Patch Exposed Application and Deploy WAF Virtual Rule",
    "T1078": "Disable Compromised Account and Enforce MFA Rotation",
    "T1098": "Reset Account Privileges and Audit Active Sessions",
    "T1543": "Quarantine Unauthorized Service Unit and Restore Baseline",
    "T1547": "Remove Unauthorized Autostart Entry and Verify Persistence",
    "T1068": "Patch Local Privilege Escalation Vector and Restrict SUID/Token",
    "T1112": "Restore Protected Registry Keys and Block Unauthorized Writes",
    "T1562": "Re-enable Security Controls and Verify Telemetry Agents",
    "T1027": "Quarantine Obfuscated Artifact and Inspect Payload Hash",
    "T1557": "Rotate X.509 Certificate and Harden PKI Trust Chain",
    "T1600": "Harden TLS Protocol and Enforce Modern AEAD Ciphers",
    "T1040": "Deploy Hybrid Post-Quantum Key Exchange (ML-KEM / Kyber)",
}


@dataclass(frozen=True)
class MitigationPlan:
    """Plan estructurado y auditable de mitigación para una técnica o hallazgo."""

    technique_id: str
    technique_name: Optional[str]
    tactic: Optional[str]
    action: str
    impact: ActionImpact
    verification_step: str
    rollback_hint: str
    tags: Tuple[str, ...] = field(default_factory=tuple)


class MitigationEngine:
    """Motor de mitigación, contención y endurecimiento criptográfico para ATOMUM.

    Opera íntegramente en memoria con `security/mitre/` sin archivos satélite ni
    consultas web externas, validando alcance, paradas de emergencia y aprobación
    humana a través de `GovernanceController` / `ScopeGuard` / `EmergencyStop`.
    """

    def __init__(
        self,
        governance: Optional[GovernanceController] = None,
        scope_guard: Optional[ScopeGuard] = None,
        emergency_stop: Optional[EmergencyStop] = None,
        mitre_mapping: Optional[MitreMapping] = None,
        actor_name: str = "MitigationEngine",
    ) -> None:
        self.governance: Optional[GovernanceController] = governance
        self.scope_guard: Optional[ScopeGuard] = (
            scope_guard or (governance.scope_guard if governance is not None else None)
        )
        self.emergency_stop: Optional[EmergencyStop] = (
            emergency_stop or (governance.emergency_stop if governance is not None else None)
        )
        self.mitre_mapping: MitreMapping = mitre_mapping or MitreMapping()
        self.actor_name: str = actor_name
        self.history: list[Dict[str, Any]] = []

    @staticmethod
    def _normalize_technique_id(technique_id: Optional[str]) -> str:
        return str(technique_id or "").strip().upper()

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

        if raw_host.count(":") == 1 and not raw_host.startswith("["):
            host_part, port_part = raw_host.rsplit(":", 1)
            if port_part.isdigit():
                raw_host = host_part.strip()
                if parsed_port is None:
                    p_val = int(port_part)
                    if 1 <= p_val <= 65535:
                        parsed_port = p_val

        return raw_host, parsed_port

    @staticmethod
    def _compute_entry_hash(entry: Dict[str, Any]) -> str:
        canonical_payload = json.dumps(
            {
                "technique_id": entry.get("technique_id"),
                "tactic": entry.get("tactic"),
                "action_taken": entry.get("action_taken"),
                "target": entry.get("target"),
                "port": entry.get("port"),
                "approval_request_id": entry.get("approval_request_id"),
                "prev_hash": entry.get("prev_hash"),
                "timestamp": entry.get("timestamp"),
            },
            sort_keys=True,
            separators=(",", ":"),
            default=str,
        )
        return hashlib.sha256(canonical_payload.encode("utf-8")).hexdigest()

    def _resolve_mitre_context(self, technique_id: str) -> Tuple[Optional[str], Optional[str]]:
        """Resuelve nombre de técnica y táctica asociada en memoria."""
        tech = MitreTechnique.from_id(technique_id)
        if tech is not None:
            return tech.value, tech.tactic

        tactic_ids = self.mitre_mapping.get_tactics_for_technique(technique_id)
        if tactic_ids:
            tactic_obj = MitreTactic.from_id(tactic_ids[0])
            return None, tactic_obj.value if tactic_obj is not None else tactic_ids[0]

        return None, None

    def _resolve_impact(self, technique_id: str, action: str) -> ActionImpact:
        """Determina el nivel de impacto para gobernanza."""
        if technique_id in HIGH_IMPACT_TECHNIQUES:
            return ActionImpact.STATE_MUTATION
        lowered = action.lower()
        if any(
            token in lowered
            for token in ("disable", "isolate", "revoke", "quarantine", "purge", "rotate")
        ):
            return ActionImpact.STATE_MUTATION
        return ActionImpact.LOW_IMPACT

    def build_plan(
        self,
        technique_id: str,
        context: Optional[Dict[str, Any]] = None,
    ) -> MitigationPlan:
        """Construye un plan de mitigación estructurado y verificable en memoria."""
        normalized = self._normalize_technique_id(technique_id)
        action = self._determine_action(normalized, context=context)
        tech_name, tactic_name = self._resolve_mitre_context(normalized)
        impact = self._resolve_impact(normalized, action)

        return MitigationPlan(
            technique_id=normalized,
            technique_name=tech_name,
            tactic=tactic_name,
            action=action,
            impact=impact,
            verification_step=f"Re-audit target posture and confirm control for {normalized} ({action})",
            rollback_hint=f"Revert configuration change or restore previous baseline for {normalized}",
            tags=(
                "mitre-attack",
                "in-memory",
                impact.value if hasattr(impact, "value") else str(impact),
            ),
        )

    def _execute_governed_mitigation(
        self,
        plan: MitigationPlan,
        target: str,
        port: Optional[int] = None,
        context: Optional[Dict[str, Any]] = None,
        approval_request_id: Optional[str] = None,
    ) -> Dict[str, Any]:
        timestamp = datetime.now(timezone.utc).isoformat()
        endpoint_label = f"{target}:{port}" if port else target
        status_msg = (
            f"Mitigation '{plan.action}' applied for technique {plan.technique_id} on {endpoint_label}"
        )
        prev_hash = self.history[-1]["record_sha256"] if self.history else "GENESIS"

        base_entry: Dict[str, Any] = {
            "technique_id": plan.technique_id,
            "technique_name": plan.technique_name,
            "tactic": plan.tactic,
            "action_taken": plan.action,
            "status": "success",
            "details": status_msg,
            "target": target,
            "port": port,
            "approval_request_id": approval_request_id,
            "verification_step": plan.verification_step,
            "rollback_hint": plan.rollback_hint,
            "context": dict(context) if isinstance(context, dict) else {},
            "timestamp": timestamp,
            "prev_hash": prev_hash,
        }
        base_entry["record_sha256"] = self._compute_entry_hash(base_entry)
        self.history.append(base_entry)

        if self.governance is not None:
            self.governance.record_execution_result(
                actor=self.actor_name,
                action_type=plan.impact,
                target=target,
                success=True,
            )
        return base_entry

    def verify_history_chain(self) -> bool:
        """Verifica la integridad criptográfica encadenada del historial en memoria."""
        expected_prev = "GENESIS"
        for entry in self.history:
            if not isinstance(entry, dict):
                return False
            if entry.get("prev_hash") != expected_prev:
                return False
            stored_hash = entry.get("record_sha256")
            if not isinstance(stored_hash, str) or not stored_hash:
                return False
            if self._compute_entry_hash(entry) != stored_hash:
                return False
            expected_prev = stored_hash
        return True

    def apply_mitigation(
        self,
        technique_id: str,
        context: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        """Aplica la mitigación correspondiente a una técnica MITRE ATT&CK bajo gobernanza."""
        normalized_tech = self._normalize_technique_id(technique_id)
        target, port = self._extract_target_and_port(context)
        plan = self.build_plan(normalized_tech, context=context)
        approval_req_id = (
            context.get("approval_request_id") if isinstance(context, dict) else None
        )

        if self.emergency_stop is not None and self.emergency_stop.halted:
            return {
                "technique_id": normalized_tech,
                "technique_name": plan.technique_name,
                "tactic": plan.tactic,
                "action_taken": plan.action,
                "status": "halted",
                "target": target,
                "port": port,
                "details": self.emergency_stop.halt_reason
                or "Mitigación abortada por EmergencyStop activo",
            }

        if self.governance is not None:
            decision = self.governance.authorize_action(
                actor=self.actor_name,
                action_type=plan.impact,
                target=target,
                port=port,
                approval_request_id=approval_req_id,
                rationale=f"Mitigación '{plan.action}' para técnica {normalized_tech} en '{target}'",
                impact=plan.impact,
            )
            if decision.halt_triggered:
                return {
                    "technique_id": normalized_tech,
                    "technique_name": plan.technique_name,
                    "tactic": plan.tactic,
                    "action_taken": plan.action,
                    "status": "halted",
                    "target": target,
                    "port": port,
                    "details": decision.reason,
                }
            if not decision.allowed:
                return {
                    "technique_id": normalized_tech,
                    "technique_name": plan.technique_name,
                    "tactic": plan.tactic,
                    "action_taken": plan.action,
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
                    "technique_name": plan.technique_name,
                    "tactic": plan.tactic,
                    "action_taken": plan.action,
                    "status": "blocked",
                    "target": target,
                    "port": port,
                    "details": scope_reason,
                }

        try:
            return self._execute_governed_mitigation(
                plan=plan,
                target=target,
                port=port,
                context=context,
                approval_request_id=approval_req_id,
            )
        except (EmergencyHaltViolation, ScopeViolation, GuardrailViolation) as exc:
            if self.governance is not None:
                self.governance.record_execution_result(
                    actor=self.actor_name,
                    action_type=plan.impact,
                    target=target,
                    success=False,
                    error_detail=str(exc),
                )
            return {
                "technique_id": normalized_tech,
                "technique_name": plan.technique_name,
                "tactic": plan.tactic,
                "action_taken": plan.action,
                "status": "blocked",
                "target": target,
                "port": port,
                "details": str(exc),
            }

    def remediate_scan_finding(
        self,
        finding: Any,
        approval_request_id: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Normaliza un hallazgo de escaneo o diccionario y ejecuta su mitigación gobernada."""
        if hasattr(finding, "model_dump"):
            data = finding.model_dump(mode="json")
        elif isinstance(finding, dict):
            data = dict(finding)
        else:
            raise ValueError("finding debe ser un modelo serializable o diccionario válido.")

        technique_id = self._normalize_technique_id(data.get("technique_id"))
        if not technique_id:
            mitre_list = data.get("mitre")
            if isinstance(mitre_list, list) and mitre_list:
                first_item = mitre_list[0]
                if isinstance(first_item, dict):
                    technique_id = self._normalize_technique_id(first_item.get("technique_id"))

        if not technique_id:
            signal = str(data.get("signal") or data.get("finding_type") or "").strip().upper()
            technique_id = SCAN_SIGNAL_MITRE_MAP.get(
                signal, MitreTechnique.NETWORK_SERVICE_DISCOVERY.id
            )

        ctx: Dict[str, Any] = {
            "target": data.get("target") or data.get("asset") or "soc.endpoint.local",
            "port": data.get("port"),
            "finding_id": data.get("finding_id"),
            "source": data.get("source"),
            "severity": data.get("severity"),
        }
        if isinstance(data.get("evidence"), dict):
            ctx["evidence"] = dict(data["evidence"])
        if approval_request_id:
            ctx["approval_request_id"] = approval_request_id

        return self.apply_mitigation(technique_id=technique_id, context=ctx)

    def remediate_cbom_asset(
        self,
        cbom_asset: Any,
        approval_request_id: Optional[str] = None,
    ) -> List[Dict[str, Any]]:
        """Evalúa un CBOMAsset (o dict serializado) y ejecuta mitigaciones gobernadas
        deduplicadas por técnica MITRE para debilidades TLS o brechas PQC.
        """
        if hasattr(cbom_asset, "model_dump"):
            data = cbom_asset.model_dump(mode="json")
        elif isinstance(cbom_asset, dict):
            data = dict(cbom_asset)
        else:
            raise ValueError("cbom_asset debe ser un CBOMAsset o diccionario válido.")

        raw_target = data.get("target") or data.get("asset_id") or "soc.endpoint.local"
        clean_target, resolved_port = self._extract_target_and_port(
            {"target": raw_target, "port": data.get("port")}
        )
        posture_flags: List[str] = data.get("posture_flags") or []
        remediation_hints: List[str] = data.get("remediation_hints") or []

        results: List[Dict[str, Any]] = []
        processed_techniques: set[str] = set()

        for flag in posture_flags:
            code = str(flag).split(":", 1)[0].strip().upper()
            technique_id = self._normalize_technique_id(CRYPTO_FINDING_MITRE_MAP.get(code, "T1600"))
            if technique_id in processed_techniques:
                continue
            processed_techniques.add(technique_id)

            ctx: Dict[str, Any] = {
                "target": clean_target,
                "port": resolved_port,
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
        normalized = self._normalize_technique_id(technique_id)

        if isinstance(context, dict):
            crypto_code = str(context.get("crypto_finding_code", "")).strip().upper()
            if crypto_code in _CRYPTO_ACTIONS:
                return _CRYPTO_ACTIONS[crypto_code]

        return _MITIGATION_ACTIONS.get(normalized, "Log and Monitor Activity")
