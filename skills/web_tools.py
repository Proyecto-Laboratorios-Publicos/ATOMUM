from __future__ import annotations

import ipaddress
import json
import socket
import urllib.error
import urllib.parse
import urllib.request
from typing import Any, Dict, List, Optional, Union

from core.governance import ActionImpact, GovernanceController
from core.guardrails import enforce_policy

__all__ = ["WebTools", "DEFAULT_MAX_RESPONSE_BYTES"]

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
        self.max_response_bytes: int = max_response_bytes
        self.allow_private_networks: bool = allow_private_networks
        print("🌐 [Skills: Web] Herramientas avanzadas de red y consultas HTTP inicializadas.")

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
        timeout: int = 15,
    ) -> str:
        """Realiza una consulta GET para obtener el contenido de texto de una URL."""
        print(f"🌐 [Skills: Web] Consultando endpoint GET: '{url}'")
        valid, reason = self._validate_target_url(url)
        if not valid:
            error_msg = f"❌ [Skills: Web Error] URL bloqueada: {reason}"
            print(error_msg)
            return error_msg

        default_headers: Dict[str, str] = {"User-Agent": "Mozilla/5.0 (AtomumAgent/2.0)"}
        if headers:
            default_headers.update(headers)

        try:
            req = urllib.request.Request(url.strip(), headers=default_headers, method="GET")
            with urllib.request.urlopen(req, timeout=timeout) as response:
                content = self._read_bounded_body(response, self.max_response_bytes)
                print(f"✅ [Skills: Web] Datos obtenidos con éxito ({len(content)} caracteres).")
                return content
        except urllib.error.HTTPError as e:
            error_msg = f"❌ [Skills: Web Error] Error HTTP {e.code}: {e.reason}"
            print(error_msg)
            return error_msg
        except urllib.error.URLError as e:
            error_msg = f"❌ [Skills: Web Error] Error de conexión URL: {e.reason}"
            print(error_msg)
            return error_msg
        except Exception as e:
            error_msg = f"❌ [Skills: Web Error] Fallo inesperado en la consulta: {e}"
            print(error_msg)
            return error_msg

    @enforce_policy(impact=ActionImpact.NETWORK_READ, action_name="fetch_url_json")
    def fetch_url_json(
        self,
        url: str,
        headers: Optional[Dict[str, str]] = None,
        timeout: int = 15,
    ) -> Union[Dict[str, Any], List[Any], None]:
        """Realiza una consulta GET y deserializa automáticamente la respuesta a JSON."""
        valid, reason = self._validate_target_url(url)
        if not valid:
            print(f"❌ [Skills: Web Error] URL bloqueada: {reason}")
            return None

        default_headers: Dict[str, str] = {
            "User-Agent": "Mozilla/5.0 (AtomumAgent/2.0)",
            "Accept": "application/json",
        }
        if headers:
            default_headers.update(headers)

        try:
            req = urllib.request.Request(url.strip(), headers=default_headers, method="GET")
            with urllib.request.urlopen(req, timeout=timeout) as response:
                raw_text = self._read_bounded_body(response, self.max_response_bytes)
            data = json.loads(raw_text)
            print("✅ [Skills: Web] Respuesta JSON parseada correctamente.")
            return data
        except urllib.error.HTTPError as e:
            print(f"❌ [Skills: Web Error] Error HTTP {e.code}: {e.reason}")
            return None
        except urllib.error.URLError as e:
            print(f"❌ [Skills: Web Error] Error de conexión URL: {e.reason}")
            return None
        except json.JSONDecodeError as e:
            print(f"❌ [Skills: Web Error] La respuesta no tiene un formato JSON válido: {e}")
            return None
        except Exception as e:
            print(f"❌ [Skills: Web Error] Fallo inesperado en la consulta JSON: {e}")
            return None

    @enforce_policy(impact=ActionImpact.NETWORK_MUTATION, action_name="post_url_json")
    def post_url_json(
        self,
        url: str,
        payload: Dict[str, Any],
        headers: Optional[Dict[str, str]] = None,
        timeout: int = 15,
    ) -> Dict[str, Any]:
        """Envía una petición POST con cuerpo JSON y devuelve la respuesta parseada."""
        print(f"🚀 [Skills: Web] Enviando petición POST JSON a: '{url}'")
        valid, reason = self._validate_target_url(url)
        if not valid:
            error_msg = f"URL bloqueada: {reason}"
            print(f"❌ [Skills: Web Error] {error_msg}")
            return {"ok": False, "error": error_msg}

        default_headers: Dict[str, str] = {
            "User-Agent": "AtomumAgent/2.0",
            "Content-Type": "application/json",
            "Accept": "application/vnd.github+json",
        }
        if headers:
            default_headers.update(headers)

        try:
            encoded_body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
            req = urllib.request.Request(
                url.strip(),
                data=encoded_body,
                headers=default_headers,
                method="POST",
            )
            with urllib.request.urlopen(req, timeout=timeout) as response:
                raw_text = self._read_bounded_body(response, self.max_response_bytes)
                status_code = getattr(response, "status", 200)

            if not raw_text.strip():
                return {"ok": True, "status": status_code, "data": {}}

            parsed = json.loads(raw_text)
            print("✅ [Skills: Web] Respuesta POST JSON recibida correctamente.")
            if isinstance(parsed, dict):
                return {"ok": True, "status": status_code, **parsed}
            return {"ok": True, "status": status_code, "data": parsed}
        except urllib.error.HTTPError as e:
            error_msg = f"Error HTTP {e.code}: {e.reason}"
            print(f"❌ [Skills: Web Error] {error_msg}")
            return {"ok": False, "status": e.code, "error": error_msg}
        except urllib.error.URLError as e:
            error_msg = f"Error de conexión URL: {e.reason}"
            print(f"❌ [Skills: Web Error] {error_msg}")
            return {"ok": False, "error": error_msg}
        except json.JSONDecodeError as e:
            error_msg = f"Respuesta JSON inválida en POST: {e}"
            print(f"❌ [Skills: Web Error] {error_msg}")
            return {"ok": False, "error": error_msg}
        except Exception as e:
            error_msg = f"Fallo inesperado en POST JSON: {e}"
            print(f"❌ [Skills: Web Error] {error_msg}")
            return {"ok": False, "error": error_msg}
