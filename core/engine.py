"""Motor Cognitivo Principal de ATOMUM (AtomumEngine).

Orquesta la seguridad, las llamadas al modelo cognitivo de Gemini, la ejecución aislada,
la gobernanza de alcance/parada de emergencia y los sobres de evidencia auditable.
"""

import asyncio
import multiprocessing
import os
import sys
from typing import Any, Callable, Dict, List, Optional

current_dir = os.path.dirname(os.path.abspath(__file__))
root_dir = os.path.dirname(current_dir)
if root_dir not in sys.path:
    sys.path.insert(0, root_dir)

from google import genai
from google.genai import types
from config.settings import settings
from core.guardrails import Guardrails, GuardrailViolation, validate_user_code
from core.http_client import AsyncHttpClient
from core.logger import get_logger

try:
    from core.guardrails import PromptInjectionGuard
except ImportError:
    PromptInjectionGuard = None  # type: ignore[assignment]

try:
    from core.governance import (
        ActionImpact,
        AuditFindingEnvelope,
        GovernanceController,
        GovernanceDecision,
        LLMTriage,
        ScopePolicy,
        ValidatedEvidence,
    )
    _HAS_GOVERNANCE = True
except ImportError:
    _HAS_GOVERNANCE = False

log = get_logger("atomum.engine")

# Umbrales de severidad que disparan alerta
ALERT_SEVERITIES = {"CRITICAL", "HIGH"}


def _extract_secret_or_str(value: Any) -> Optional[str]:
    """Extrae un string limpio desde un SecretStr o un valor primitivo."""
    if value is None:
        return None
    raw = value.get_secret_value() if hasattr(value, "get_secret_value") else str(value)
    cleaned = raw.strip()
    return cleaned if cleaned else None


def _resolve_gemini_api_key() -> Optional[str]:
    """Obtiene la API Key de Gemini desde settings (minúsculas/mayúsculas) o variables de entorno."""
    for attr_name in ("gemini_api_key", "GEMINI_API_KEY"):
        key = _extract_secret_or_str(getattr(settings, attr_name, None))
        if key:
            return key

    for env_name in ("GEMINI_API_KEY", "GOOGLE_API_KEY"):
        env_key = _extract_secret_or_str(os.getenv(env_name))
        if env_key:
            return env_key

    return None


def _resolve_model_name(default: str = "gemini-2.5-flash") -> str:
    """Obtiene el nombre del modelo configurado en settings con respaldo seguro."""
    for attr_name in ("MODEL_NAME", "model_name"):
        model_val = _extract_secret_or_str(getattr(settings, attr_name, None))
        if model_val:
            return model_val
    return default


def _get_emergency_stop_reason(governance: Optional[Any]) -> Optional[str]:
    """Devuelve el motivo de parada si EmergencyStop está activo, o None si está operativo."""
    if governance is None:
        return None
    stop_obj = getattr(governance, "emergency_stop", None)
    if stop_obj is None:
        return None
    if getattr(stop_obj, "is_triggered", False):
        halt_reason = getattr(stop_obj, "halt_reason", None)
        if halt_reason:
            return str(halt_reason)
        status_map = getattr(stop_obj, "status", None)
        if isinstance(status_map, dict) and status_map.get("reason"):
            return str(status_map["reason"])
        return "Parada de emergencia activa"
    return None


def _inspect_text_for_injection(text: str) -> str:
    """Valida o sanea texto contra Prompt Injection usando PromptInjectionGuard."""
    if not text or PromptInjectionGuard is None:
        return text
    if hasattr(PromptInjectionGuard, "sanitize_or_raise"):
        return PromptInjectionGuard.sanitize_or_raise(text)
    if hasattr(PromptInjectionGuard, "inspect_text"):
        verdict = PromptInjectionGuard.inspect_text(text)
        if isinstance(verdict, dict) and verdict.get("blocked"):
            raise GuardrailViolation(str(verdict.get("reason") or "Inyección detectada"))
    return text


def _isolated_execution_worker(source_code: str, conn: Any) -> None:
    """Función que se ejecuta en un proceso hijo aislado para evitar riesgos en el proceso principal."""
    try:
        # Validación estricta con AST antes de ejecutar
        validate_user_code(source_code)
        # Diccionario local de ejecución controlado sin builtins peligrosos
        local_scope: Dict[str, Any] = {}
        exec(source_code, {"__builtins__": {}}, local_scope)
        conn.send((
            "SUCCESS",
            local_scope.get("result", "Ejecución completada sin retorno explícito"),
        ))
    except Exception as exc:
        conn.send(("ERROR", str(exc)))
    finally:
        conn.close()


class AtomumEngine:
    """Núcleo cognitivo y de ejecución segura de ATOMUM."""

    def __init__(
        self,
        concurrency_limit: int = 20,
        scope_policy: Optional[Any] = None,
        approval_callback: Optional[Callable[[Any], bool]] = None,
    ) -> None:
        safe_concurrency = max(1, int(concurrency_limit))
        self.guardrails = Guardrails()
        self.is_active = True
        self.api_key = _resolve_gemini_api_key()

        # Blindaje del modelo activo
        self.model_name = _resolve_model_name()
        self.http_client = AsyncHttpClient(
            max_connections=100,
            max_concurrency=safe_concurrency,
            timeout=30.0,
            retry_attempts=3,
        )
        self.semaphore = asyncio.Semaphore(safe_concurrency)
        self.approval_callback = approval_callback

        if _HAS_GOVERNANCE:
            policy = scope_policy if scope_policy is not None else ScopePolicy()
            self.governance: Optional[GovernanceController] = GovernanceController(policy)
        else:
            self.governance = None

        if self.api_key:
            try:
                self.client: Optional[genai.Client] = genai.Client(api_key=self.api_key)
                log.info("Cliente oficial de Gemini inicializado con éxito.")
            except Exception as exc:
                self.client = None
                log.error(f"No se pudo inicializar el cliente de Gemini: {exc}")
        else:
            self.client = None
            log.warning("No se encontró API Key de Gemini configurada en Settings (Modo Local).")

    def execute_code_safely(self, source_code: str, timeout: float = 5.0) -> Any:
        """Ejecuta código de manera aislada utilizando un proceso hijo con control de tiempo límite."""
        if not isinstance(source_code, str) or not source_code.strip():
            raise ValueError("El código fuente a ejecutar no puede estar vacío.")

        halt_reason = _get_emergency_stop_reason(self.governance)
        if halt_reason:
            raise RuntimeError(f"Ejecución bloqueada por EmergencyStop: {halt_reason}")

        parent_conn, child_conn = multiprocessing.Pipe()
        # Forzar método 'spawn' para compatibilidad total y aislamiento limpio
        ctx = multiprocessing.get_context("spawn")
        process = ctx.Process(
            target=_isolated_execution_worker, args=(source_code, child_conn)
        )
        process.start()

        try:
            # Esperar respuesta con timeout estricto para evitar bloqueos / DoS
            if parent_conn.poll(timeout):
                status, result = parent_conn.recv()
                process.join()
                if self.governance and hasattr(self.governance.emergency_stop, "record_error"):
                    self.governance.emergency_stop.record_error(is_error=(status == "ERROR"))
                if status == "ERROR":
                    raise RuntimeError(f"Error en ejecución aislada: {result}")
                return result

            process.terminate()
            process.join()
            if self.governance and hasattr(self.governance.emergency_stop, "record_error"):
                self.governance.emergency_stop.record_error(is_error=True)
            raise TimeoutError("La ejecución excedió el tiempo límite permitido.")
        finally:
            parent_conn.close()
            if not child_conn.closed:
                child_conn.close()

    async def process_instruction(self, instruction: str) -> str:
        """Procesa una directiva técnica aplicando guardarraíses, control de parada y modelo activo."""
        if not instruction or not isinstance(instruction, str):
            return "Directiva vacía o inválida recibida."

        cleaned_instruction = instruction.strip()
        log.info(f"Procesando directiva: '{cleaned_instruction}'")

        halt_reason = _get_emergency_stop_reason(self.governance)
        if halt_reason:
            return f"Ejecución detenida por EmergencyStop: {halt_reason}"

        try:
            cleaned_instruction = _inspect_text_for_injection(cleaned_instruction)
        except GuardrailViolation as inj_err:
            return f"Ejecución detenida por señal de inyección/override: {inj_err}"

        if self.governance and hasattr(self.governance.emergency_stop, "record_step"):
            self.governance.emergency_stop.record_step()
            halt_after_step = _get_emergency_stop_reason(self.governance)
            if halt_after_step:
                return f"Ejecución detenida por EmergencyStop: {halt_after_step}"

        if not self.guardrails.validate_action(cleaned_instruction):
            return "Ejecución denegada por los guardarraíses de seguridad."

        if self.client:
            try:
                active_model = _resolve_model_name(self.model_name)
                system_prompt = (
                    "Actúas como el núcleo cognitivo autónomo de ATOMUM. "
                    "Responde de forma directa, técnica y analítica."
                )

                async with self.semaphore:
                    response = await self.client.aio.models.generate_content(
                        model=active_model,
                        contents=f"{system_prompt}\n\nDato de instrucción:\n{cleaned_instruction}",
                        config=types.GenerateContentConfig(
                            temperature=0.2,
                            max_output_tokens=getattr(settings, "MAX_TOKENS", 1024),
                        ),
                    )

                if self.governance and hasattr(self.governance.emergency_stop, "record_error"):
                    self.governance.emergency_stop.record_error(is_error=False)
                return (response.text or "").strip()
            except Exception as exc:
                if self.governance and hasattr(self.governance.emergency_stop, "record_error"):
                    self.governance.emergency_stop.record_error(is_error=True)
                log.error(f"Fallo en la llamada al SDK de Gemini: {exc}")
                return f"Fallo en la llamada al SDK de Gemini: {exc}"

        return "Modo Autónomo Local: Falta configurar la API Key de Gemini."

    def build_finding_envelope(
        self,
        source_tool: str,
        target: str,
        observed_data: Dict[str, Any],
        raw_excerpt: Optional[str] = None,
        port: Optional[int] = None,
        protocol: Optional[str] = None,
        scope_verified: bool = True,
        triage_summary: Optional[str] = None,
        risk_priority: str = "info",
    ) -> Optional[Any]:
        """Construye un sobre auditable separando evidencia técnica observada de triaje LLM."""
        safe_excerpt = _inspect_text_for_injection(raw_excerpt) if raw_excerpt else raw_excerpt

        if not _HAS_GOVERNANCE:
            return {
                "scope_verified": scope_verified,
                "validated_evidence": {
                    "source_tool": source_tool,
                    "target": target,
                    "port": port,
                    "protocol": protocol,
                    "observed_data": observed_data,
                    "raw_excerpt": safe_excerpt,
                },
                "llm_triage": None,
            }

        evidence = ValidatedEvidence(
            source_tool=source_tool,
            target=target,
            port=port,
            protocol=protocol,
            observed_data=observed_data,
            raw_excerpt=safe_excerpt,
        )

        triage: Optional[LLMTriage] = None
        if triage_summary:
            valid_priorities = {"info", "low", "medium", "high", "critical"}
            norm_prio = (
                risk_priority.lower()
                if isinstance(risk_priority, str) and risk_priority.lower() in valid_priorities
                else "info"
            )
            triage = LLMTriage(
                model_name=self.model_name,
                summary=triage_summary,
                rationale="Hipótesis generada a partir de evidencia observada; verificar en contexto.",
                recommended_next_step="Validar hallazgo y correlacionar con base CPE/CBOM.",
                risk_priority=norm_prio,  # type: ignore[arg-type]
            )

        return AuditFindingEnvelope(
            scope_verified=scope_verified,
            validated_evidence=evidence,
            llm_triage=triage,
        )

    async def close(self) -> None:
        """Cierra recursos asíncronos abiertos por el motor."""
        await self.http_client.close()

    async def aclose(self) -> None:
        """Alias asíncrono para cerrar recursos del motor."""
        await self.close()


def _flatten_findings(report: Dict[str, Any]) -> List[Dict[str, Any]]:
    """Convierte la estructura anidada del JSON (p.ej. por archivo) en una lista plana."""
    flat: List[Dict[str, Any]] = []
    for entry in report.get("results") or []:
        if not isinstance(entry, dict):
            continue
        file_path = entry.get("file", "")
        for issue in entry.get("issues") or []:
            if not isinstance(issue, dict):
                continue
            issue_copy = issue.copy()
            issue_copy["file"] = file_path
            flat.append(issue_copy)
    return flat


def process_security_report(report: Dict[str, Any]) -> List[Dict[str, Any]]:
    """Analiza el JSON del escáner y devuelve hallazgos CRITICAL / HIGH.

    Además, solicita recomendaciones de remediación al motor cognitivo de Gemini
    utilizando siempre el modelo activo configurado.
    """
    flat_findings = _flatten_findings(report)
    alerts = [f for f in flat_findings if f.get("severity") in ALERT_SEVERITIES]

    # Integración opcional con Gemini (cognitivo)
    gemini_key = _resolve_gemini_api_key()
    if gemini_key and alerts:
        try:
            client = genai.Client(api_key=gemini_key)
            prompt = (
                "You are a security analyst. For each of the following findings, "
                "provide a concise remediation recommendation (max 2 sentences).\n\n"
            )
            for idx, alert in enumerate(alerts, 1):
                sev = alert.get("severity", "UNKNOWN")
                finding_id = alert.get("id", "N/A")
                file_name = alert.get("file", "unknown")
                title = alert.get("title", "Sin título")
                prompt += f"{idx}. [{sev}] {finding_id} in {file_name}: {title}\n"

            # Blindaje absoluto del modelo en el análisis de seguridad
            active_security_model = _resolve_model_name()

            response = client.models.generate_content(
                model=active_security_model,
                contents=prompt,
                config=types.GenerateContentConfig(
                    temperature=0.2,
                    max_output_tokens=1024,
                ),
            )

            recommendations = (response.text or "").strip().splitlines()
            for rec, alert in zip(recommendations, alerts):
                cleaned_rec = rec.partition(".")[2].strip() or rec.strip()
                if cleaned_rec:
                    alert["remediation"] = cleaned_rec
        except Exception as exc:
            log.warning(f"Integración con Gemini falló: {exc}")

    return alerts
