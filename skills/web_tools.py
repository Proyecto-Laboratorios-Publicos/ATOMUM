from __future__ import annotations

import ipaddress
import json
import logging
import math
import socket
import urllib.error
import urllib.parse
import urllib.request
from typing import Any, Dict, List, Optional, Union

from core.governance import ActionImpact, GovernanceController
from core.guardrails import (
    EmergencyHaltViolation,
    GuardrailViolation,
    ScopeViolation,
    enforce_policy,
)

__all__ = ["WebTools", "DEFAULT_MAX_RESPONSE_BYTES"]

logger = logging.getLogger("atomum.skills.web")
DEFAULT_MAX_RESPONSE_BYTES: int = 2 * 1024 * 1024  # 2 MB
_BLOCKED_HOSTS: set[str] = {"localhost", "metadata.google.internal"}


class WebTools:
    """Herramientas de consulta HTTP seguras para ATOMUM."""

    def __init__(
        self,
        governance: Optional[GovernanceController] = None,
        actor_name: str = "WebTools",
        max_response_bytes: int = DEFAULT_MAX_RESPONSE_BYTES,
        allow_private_networks: bool = False,
    ) -> None:
        self.governance: Optional[GovernanceController] = governance
        self.actor_name: str = actor_name
        try:
            parsed_bytes = int(max_response_bytes)
        except (OverflowError, TypeError, ValueError):
            parsed_bytes = DEFAULT_MAX_RESPONSE_BYTES
        self.max_response_bytes: int = (
            parsed_bytes if parsed_bytes > 0 else DEFAULT_MAX_RESPONSE_BYTES
        )
        self.allow_private_networks: bool = bool(allow_private_networks)
        logger.info("Herramientas avanzadas de red y consultas HTTP inicializadas.")

    @staticmethod
    def _normalize_timeout(timeout: Union[int, float]) -> float:
        try:
            val = float(timeout)
            return max(0.5, min(120.0, val)) if math.isfinite(val) else 15.0
        except (OverflowError, TypeError, ValueError):
            return 15.0

    def _validate_target_url(self, url: str) -> tuple[bool, str]:
        """Valida esquema HTTP/HTTPS y bloquea destinos locales/privados salvo permiso explícito."""
        if not isinstance(url, str) or not url.strip():
            return False, "La URL no puede estar vacía."

        parsed = urllib.parse.urlparse(url.strip())
        if parsed.scheme not in ("http", "https"):
            return False, f"Esquema no permitido en URL: '{parsed.scheme or 'desconocido'}'."

        host = (parsed.hostname or "").strip().lower()
        if not host:
            return False, "La URL no contiene un host válido."

        if self.allow_private_networks:
            return True, ""

        if host in _BLOCKED_HOSTS or host.endswith(".local") or host.endswith(".internal"):
            return False, f"Destino restringido por política de red: '{host}'."

        try:
            addr_info = socket.getaddrinfo(host, None)
            for item in addr_info:
                ip_str = item[4][0]
                ip_obj = ipaddress.ip_address(ip_str)
                if (
                    ip_obj.is_private
                    or ip_obj.is_loopback
                    or ip_obj.is_link_local
                    or ip_obj.is_multicast
                    or ip_obj.is_reserved
                    or ip_obj.is_unspecified
                ):
                    return False, f"Dirección IP no permitida para '{host}': {ip_str}."
        except socket.gaierror:
            return False, f"No se pudo resolver el host '{host}'."
        except ValueError:
            return False, f"Dirección inválida asociada a '{host}'."

        return True, ""

    @staticmethod
    def _read_bounded_body(response: Any, max_bytes: int) -> str:
        raw_bytes: bytes = response.read(max_bytes + 1)
        if len(raw_bytes) > max_bytes:
            raise ValueError(f"La respuesta excede el límite máximo de {max_bytes} bytes.")
        return raw_bytes.decode("utf-8", errors="replace")

    @enforce_policy(impact=ActionImpact.NETWORK_READ, action_name="fetch_url_text")
    def fetch_url_text(
        self,
        url: str,
        headers: Optional[Dict[str, str]] = None,
        timeout: Union[int, float] = 15,
    ) -> str:
        """Realiza una consulta GET para obtener el contenido de texto de una URL."""
        logger.info("Consultando endpoint GET: '%s'", url)
        valid, reason = self._validate_target_url(url)
        if not valid:
            error_msg = f"❌ [Skills: Web Error] URL bloqueada: {reason}"
            logger.warning("%s", error_msg)
            return error_msg

        default_headers: Dict[str, str] = {"User-Agent": "Mozilla/5.0 (AtomumAgent/5.1)"}
        if headers:
            default_headers.update(headers)

        safe_timeout = self._normalize_timeout(timeout)

        try:
            req = urllib.request.Request(url.strip(), headers=default_headers, method="GET")
            with urllib.request.urlopen(req, timeout=safe_timeout) as response:
                content = self._read_bounded_body(response, self.max_response_bytes)
                logger.info("Datos obtenidos con éxito (%d caracteres).", len(content))
                return content
        except (GuardrailViolation, ScopeViolation, EmergencyHaltViolation):
            raise
        except urllib.error.HTTPError as e:
            error_msg = f"❌ [Skills: Web Error] Error HTTP {e.code}: {e.reason}"
            logger.warning("%s", error_msg)
            return error_msg
        except urllib.error.URLError as e:
            error_msg = f"❌ [Skills: Web Error] Error de conexión URL: {e.reason}"
            logger.warning("%s", error_msg)
            return error_msg
        except Exception as e:
            error_msg = f"❌ [Skills: Web Error] Fallo inesperado en la consulta: {e}"
            logger.error("%s", error_msg)
            return error_msg

    @enforce_policy(impact=ActionImpact.NETWORK_READ, action_name="fetch_url_json")
    def fetch_url_json(
        self,
        url: str,
        headers: Optional[Dict[str, str]] = None,
        timeout: Union[int, float] = 15,
    ) -> Union[Dict[str, Any], List[Any], None]:
        """Realiza una consulta GET y deserializa automáticamente la respuesta a JSON."""
        valid, reason = self._validate_target_url(url)
        if not valid:
            logger.warning("URL bloqueada en fetch_url_json: %s", reason)
            return None

        default_headers: Dict[str, str] = {
            "User-Agent": "Mozilla/5.0 (AtomumAgent/5.1)",
            "Accept": "application/json",
        }
        if headers:
            default_headers.update(headers)

        safe_timeout = self._normalize_timeout(timeout)

        try:
            req = urllib.request.Request(url.strip(), headers=default_headers, method="GET")
            with urllib.request.urlopen(req, timeout=safe_timeout) as response:
                raw_text = self._read_bounded_body(response, self.max_response_bytes)
            data = json.loads(raw_text)
            logger.info("Respuesta JSON parseada correctamente.")
            return data
        except (GuardrailViolation, ScopeViolation, EmergencyHaltViolation):
            raise
        except urllib.error.HTTPError as e:
            logger.warning("Error HTTP %s en fetch_url_json: %s", e.code, e.reason)
            return None
        except urllib.error.URLError as e:
            logger.warning("Error de conexión URL en fetch_url_json: %s", e.reason)
            return None
        except json.JSONDecodeError as e:
            logger.error("La respuesta no tiene un formato JSON válido: %s", e)
            return None
        except Exception as e:
            logger.error("Fallo inesperado en la consulta JSON: %s", e)
            return None

    @enforce_policy(impact=ActionImpact.NETWORK_MUTATION, action_name="post_url_json")
    def post_url_json(
        self,
        url: str,
        payload: Dict[str, Any],
        headers: Optional[Dict[str, str]] = None,
        timeout: Union[int, float] = 15,
    ) -> Dict[str, Any]:
        """Envía una petición POST con cuerpo JSON y devuelve la respuesta parseada."""
        logger.info("Enviando petición POST JSON a: '%s'", url)
        valid, reason = self._validate_target_url(url)
        if not valid:
            error_msg = f"URL bloqueada: {reason}"
            logger.warning("%s", error_msg)
            return {"ok": False, "status": "error", "error": error_msg}

        default_headers: Dict[str, str] = {
            "User-Agent": "AtomumAgent/5.1",
            "Content-Type": "application/json",
            "Accept": "application/vnd.github+json",
        }
        if headers:
            default_headers.update(headers)

        safe_timeout = self._normalize_timeout(timeout)

        try:
            encoded_body = json.dumps(payload, ensure_ascii=False, default=str).encode("utf-8")
            req = urllib.request.Request(
                url.strip(),
                data=encoded_body,
                headers=default_headers,
                method="POST",
            )
            with urllib.request.urlopen(req, timeout=safe_timeout) as response:
                raw_text = self._read_bounded_body(response, self.max_response_bytes)
                http_code = getattr(response, "status", 200)

            if not raw_text.strip():
                return {"ok": True, "status": "ok", "http_status": http_code, "data": {}}

            parsed = json.loads(raw_text)
            logger.info("Respuesta POST JSON recibida correctamente.")
            result: Dict[str, Any] = {
                "ok": True,
                "status": "ok",
                "http_status": http_code,
                "data": parsed,
            }
            if isinstance(parsed, dict):
                for k, v in parsed.items():
                    if k not in result:
                        result[k] = v
            return result
        except (GuardrailViolation, ScopeViolation, EmergencyHaltViolation):
            raise
        except urllib.error.HTTPError as e:
            error_msg = f"Error HTTP {e.code}: {e.reason}"
            logger.warning("%s", error_msg)
            return {"ok": False, "status": "error", "http_status": e.code, "error": error_msg}
        except urllib.error.URLError as e:
            error_msg = f"Error de conexión URL: {e.reason}"
            logger.warning("%s", error_msg)
            return {"ok": False, "status": "error", "error": error_msg}
        except json.JSONDecodeError as e:
            error_msg = f"Respuesta JSON inválida en POST: {e}"
            logger.error("%s", error_msg)
            return {"ok": False, "status": "error", "error": error_msg}
        except Exception as e:
            error_msg = f"Fallo inesperado en POST JSON: {e}"
            logger.error("%s", error_msg)
            return {"ok": False, "status": "error", "error": error_msg}
