"""
atomum/inference/service.py
---------------------------
Servicio de inferencia v5.1 con sanitización previa contra Prompt Injection,
reintentos con exponential backoff, circuit breaker ligero y normalización de contrato.
"""

from __future__ import annotations

import asyncio
import logging
import random
import threading
import time
from typing import Any, Dict, Optional

from atomum.inference.gemini_client import GeminiInferenceClient
from atomum.interfaces.inference import InferenceEngine
from config.settings import settings

logger = logging.getLogger(__name__)

if not logger.handlers:
    handler = logging.StreamHandler()
    formatter = logging.Formatter(
        fmt="%(asctime)s - %(name)s - %(levelname)s - %(message)s"
    )
    handler.setFormatter(formatter)
    logger.addHandler(handler)
    logger.setLevel(logging.INFO)

try:
    from core.guardrails import PromptInjectionGuard, PromptInjectionViolation
except Exception as exc:  # pragma: no cover - fallback defensivo
    logger.warning(
        "No se pudo importar PromptInjectionGuard desde core.guardrails (%s); usando fallback.",
        exc,
    )
    PromptInjectionGuard = None  # type: ignore[assignment]
    PromptInjectionViolation = ValueError  # type: ignore[assignment]


class InferenceService(InferenceEngine):
    """Servicio de inferencia que delega la ejecución al cliente subyacente.

    Normaliza el contrato de salida y añade resiliencia (backoff exponencial,
    circuit breaker y guardia contra prompt injection) para ATOMUM v5.1.
    """

    TRANSIENT_MARKERS: tuple[str, ...] = (
        "503",
        "429",
        "unavailable",
        "high demand",
        "rate limit",
        "temporarily",
        "timeout",
        "timed out",
        "connection",
        "overloaded",
    )

    def __init__(
        self,
        client: InferenceEngine | None = None,
        *,
        max_retries: int = 3,
        base_backoff_sec: float = 1.0,
        circuit_breaker_threshold: int = 5,
        circuit_cooldown_sec: float = 30.0,
        enable_prompt_guard: bool = True,
    ) -> None:
        if client:
            self.client: InferenceEngine | None = client
        elif getattr(settings, "GEMINI_API_KEY", None):
            self.client = GeminiInferenceClient(
                settings.GEMINI_API_KEY.get_secret_value()
            )
        else:
            self.client = None

        self.max_retries = max(1, max_retries)
        self.base_backoff_sec = max(0.1, base_backoff_sec)
        self.circuit_breaker_threshold = max(2, circuit_breaker_threshold)
        self.circuit_cooldown_sec = max(5.0, circuit_cooldown_sec)
        self.enable_prompt_guard = enable_prompt_guard

        self._lock = threading.Lock()
        self._consecutive_failures = 0
        self._circuit_opened_at: Optional[float] = None

    def _is_circuit_open(self) -> tuple[bool, float]:
        with self._lock:
            if self._circuit_opened_at is None:
                return False, 0.0
            elapsed = time.monotonic() - self._circuit_opened_at
            if elapsed >= self.circuit_cooldown_sec:
                self._circuit_opened_at = None
                self._consecutive_failures = 0
                return False, 0.0
            return True, round(self.circuit_cooldown_sec - elapsed, 1)

    def _record_success(self) -> None:
        with self._lock:
            self._consecutive_failures = 0
            self._circuit_opened_at = None

    def _record_failure(self) -> None:
        with self._lock:
            self._consecutive_failures += 1
            if self._consecutive_failures >= self.circuit_breaker_threshold:
                self._circuit_opened_at = time.monotonic()
                logger.error(
                    "⚡ [InferenceService] Circuit breaker abierto tras %d fallos consecutivos (cooldown %.0fs).",
                    self._consecutive_failures,
                    self.circuit_cooldown_sec,
                )

    def _compute_backoff_delay(self, attempt: int) -> float:
        return self.base_backoff_sec * (2 ** (attempt - 1)) + random.uniform(0.0, 0.25)

    @classmethod
    def _is_transient_error(cls, error_text: str) -> bool:
        lowered = (error_text or "").lower()
        return any(marker in lowered for marker in cls.TRANSIENT_MARKERS)

    def _sanitize_messages(self, messages: list[Any]) -> list[Any]:
        """Valida los mensajes de usuario con PromptInjectionGuard antes de invocar el LLM."""
        if not self.enable_prompt_guard or PromptInjectionGuard is None:
            return messages

        sanitized: list[Any] = []
        for msg in messages:
            if not isinstance(msg, dict):
                sanitized.append(msg)
                continue
            role = str(msg.get("role", "")).strip().lower()
            content = msg.get("content")
            if role == "user" and isinstance(content, str):
                clean_content = PromptInjectionGuard.sanitize_or_raise(content)
                updated_msg = dict(msg)
                updated_msg["content"] = clean_content
                sanitized.append(updated_msg)
            else:
                sanitized.append(msg)
        return sanitized

    def health_check(self) -> Dict[str, Any]:
        """Devuelve el estado operativo del servicio de inferencia para monitoreo/healthz."""
        circuit_open, remaining = self._is_circuit_open()
        with self._lock:
            failures = self._consecutive_failures
        return {
            "configured": self.client is not None,
            "model": getattr(settings, "MODEL_NAME", None),
            "circuit_open": circuit_open,
            "circuit_retry_in_sec": remaining,
            "consecutive_failures": failures,
        }

    async def run(self, model_id: str, payload: Dict[str, Any]) -> Dict[str, Any]:
        """Orquesta y valida la ejecución de la inferencia a través del motor configurado.

        Fuerza globalmente el uso del modelo activo, aplica guardia contra prompt injection
        y reintenta fallos transitorios con exponential backoff.
        """
        active_model = getattr(settings, "MODEL_NAME", None) or model_id

        if not isinstance(payload, dict) or not payload:
            error_msg = "El payload está vacío."
            logger.error(error_msg)
            return {"status": "error", "error_message": error_msg}

        messages = payload.get("messages", [])
        if not isinstance(messages, list) or not messages:
            error_msg = "El payload no contiene mensajes para procesar."
            logger.error(error_msg)
            return {"status": "error", "error_message": error_msg}

        if not self.client:
            error_msg = (
                "El cliente de inferencia no está configurado (falta API Key de Gemini)."
            )
            logger.error(error_msg)
            return {"status": "error", "error_message": error_msg}

        circuit_open, remaining = self._is_circuit_open()
        if circuit_open:
            error_msg = (
                f"Circuit breaker activo en InferenceService. Reintenta en {remaining}s."
            )
            logger.warning(error_msg)
            return {
                "status": "error",
                "error_type": "circuit_open",
                "error_message": error_msg,
            }

        try:
            clean_messages = self._sanitize_messages(messages)
        except PromptInjectionViolation as sec_exc:
            logger.warning("🛡️ [InferenceService] Prompt bloqueado por guardrail: %s", sec_exc)
            return {
                "status": "error",
                "error_type": "prompt_injection_blocked",
                "error_message": str(sec_exc),
            }

        safe_payload = dict(payload)
        safe_payload["messages"] = clean_messages

        last_error: Dict[str, Any] = {
            "status": "error",
            "error_type": "unexpected_error",
            "error_message": "Error desconocido al ejecutar inferencia.",
        }

        for attempt in range(1, self.max_retries + 1):
            try:
                result = await self.client.run(active_model, safe_payload)

                if not isinstance(result, dict):
                    logger.warning(
                        "La respuesta del motor LLM no es un diccionario. Adaptando estructura..."
                    )
                    text_val = str(result)
                    self._record_success()
                    return {
                        "status": "success",
                        "content": text_val,
                        "output": text_val,
                        "text": text_val,
                        "adapted_response": result,
                    }

                raw_status = str(result.get("status", "")).lower()
                if raw_status in ("ok", "success", "partial", "success_adapted"):
                    extracted_text = (
                        result.get("content")
                        or result.get("output")
                        or result.get("text")
                        or result.get("response")
                        or result.get("summary")
                        or ""
                    )
                    normalized = dict(result)
                    normalized["status"] = "success"
                    normalized.setdefault("content", extracted_text)
                    normalized.setdefault("output", extracted_text)
                    normalized.setdefault("text", extracted_text)
                    self._record_success()
                    return normalized

                err_msg = str(result.get("error_message") or result.get("error") or "")
                last_error = result
                if attempt < self.max_retries and self._is_transient_error(err_msg):
                    delay = self._compute_backoff_delay(attempt)
                    logger.warning(
                        "⚠️ [InferenceService] Fallo transitorio (intento %d/%d): %s. Reintentando en %.2fs...",
                        attempt,
                        self.max_retries,
                        err_msg,
                        delay,
                    )
                    await asyncio.sleep(delay)
                    continue

                self._record_failure()
                return result

            except (ConnectionError, TimeoutError) as exc:
                err_type = "timeout" if isinstance(exc, TimeoutError) else "connection_error"
                err_msg = str(exc) or (
                    "La solicitud de inferencia excedió el tiempo máximo permitido."
                    if isinstance(exc, TimeoutError)
                    else "Error de conexión al servicio de inferencia."
                )
                last_error = {
                    "status": "error",
                    "error_type": err_type,
                    "error_message": err_msg,
                }
                if attempt < self.max_retries:
                    delay = self._compute_backoff_delay(attempt)
                    logger.warning(
                        "⚠️ [InferenceService] %s (intento %d/%d). Reintentando en %.2fs...",
                        err_type,
                        attempt,
                        self.max_retries,
                        delay,
                    )
                    await asyncio.sleep(delay)
                    continue
                logger.exception("Fallo definitivo tras reintentos (%s).", err_type)
                self._record_failure()
                return last_error

            except RuntimeError as exc:
                err_msg = str(exc) or "Error interno del motor."
                last_error = {
                    "status": "error",
                    "error_type": "runtime_error",
                    "error_message": err_msg,
                }
                if attempt < self.max_retries and self._is_transient_error(err_msg):
                    delay = self._compute_backoff_delay(attempt)
                    await asyncio.sleep(delay)
                    continue
                logger.exception("Error interno del motor de inferencia.")
                self._record_failure()
                return last_error

            except Exception as exc:
                logger.exception("Error inesperado al ejecutar la inferencia.")
                self._record_failure()
                return {
                    "status": "error",
                    "error_type": "unexpected_error",
                    "error_message": str(exc)
                    or "Ocurrió un error inesperado al procesar la inferencia.",
                }

        self._record_failure()
        return last_error
