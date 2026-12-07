"""
Auditoría pasiva/no intrusiva de higiene web para ATOMUM:
- Cabeceras de seguridad HTTP (HSTS, CSP, X-Frame-Options, X-Content-Type-Options, Referrer-Policy, Permissions-Policy).
- Verificación de redirección HTTP (80) -> HTTPS (443) y fuga de versiones en cabeceras.
- Fallback automático al vhost del certificado (ej. www.<dominio>) si el dominio raíz responde 404.
- Consulta estándar de /.well-known/security.txt (RFC 9116) y /robots.txt.
"""

from __future__ import annotations

import asyncio
from dataclasses import dataclass, field
import ssl
from typing import Any, Dict, List, Optional, Tuple
from urllib import error as url_error
from urllib import request as url_request


SECURITY_HEADERS_CHECKLIST: List[Tuple[str, str, str]] = [
    (
        "strict-transport-security",
        "HSTS (Strict-Transport-Security)",
        "Fuerza conexiones HTTPS y mitiga ataques de downgrade / SSL stripping.",
    ),
    (
        "content-security-policy",
        "CSP (Content-Security-Policy)",
        "Restringe orígenes de scripts/recursos y reduce superficie ante XSS e inyección.",
    ),
    (
        "x-frame-options",
        "X-Frame-Options",
        "Ayuda a prevenir ataques de clickjacking en contextos embebidos.",
    ),
    (
        "x-content-type-options",
        "X-Content-Type-Options",
        "Previene MIME-sniffing forzando respetar el Content-Type declarado.",
    ),
    (
        "referrer-policy",
        "Referrer-Policy",
        "Controla la fuga de URLs o parámetros sensibles en la cabecera Referer.",
    ),
    (
        "permissions-policy",
        "Permissions-Policy",
        "Limita el acceso del navegador a APIs sensibles (cámara, micrófono, geolocalización).",
    ),
]


@dataclass
class WebHygieneFinding:
    target: str
    scheme: str
    port: int
    audited_host: Optional[str] = None
    status_code: Optional[int] = None
    final_url: Optional[str] = None
    redirects_to_https: bool = False
    server_header: Optional[str] = None
    powered_by_header: Optional[str] = None
    present_headers: Dict[str, str] = field(default_factory=dict)
    missing_headers: List[str] = field(default_factory=list)
    security_txt_found: bool = False
    security_txt_preview: List[str] = field(default_factory=list)
    robots_txt_found: bool = False
    robots_disallow_sample: List[str] = field(default_factory=list)
    risk_notes: List[str] = field(default_factory=list)
    error: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        return {
            "target": self.target,
            "audited_host": self.audited_host or self.target,
            "scheme": self.scheme,
            "port": self.port,
            "status_code": self.status_code,
            "final_url": self.final_url,
            "redirects_to_https": self.redirects_to_https,
            "server_header": self.server_header,
            "powered_by_header": self.powered_by_header,
            "present_headers": self.present_headers,
            "missing_headers": self.missing_headers,
            "security_txt_found": self.security_txt_found,
            "security_txt_preview": self.security_txt_preview,
            "robots_txt_found": self.robots_txt_found,
            "robots_disallow_sample": self.robots_disallow_sample,
            "risk_notes": self.risk_notes,
            "error": self.error,
        }


class _NoRedirectHandler(url_request.HTTPRedirectHandler):
    """Permite inspeccionar respuestas 301/302 sin seguir redirecciones automáticamente."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _build_ssl_context(verify_ssl: bool = False) -> ssl.SSLContext:
    ctx = ssl.create_default_context()
    if not verify_ssl:
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    return ctx


def _fetch_http_sync(
    url: str,
    timeout: float = 4.0,
    follow_redirects: bool = True,
    verify_ssl: bool = False,
) -> Tuple[Optional[int], Dict[str, str], str, str]:
    """Realiza una petición GET segura y retorna (status, headers_lower, body_text, final_url)."""
    handlers: List[Any] = []
    ssl_ctx = _build_ssl_context(verify_ssl=verify_ssl)
    handlers.append(url_request.HTTPSHandler(context=ssl_ctx))
    if not follow_redirects:
        handlers.append(_NoRedirectHandler())

    opener = url_request.build_opener(*handlers)
    req = url_request.Request(
        url=url,
        method="GET",
        headers={
            "User-Agent": "ATOMUM-WebHygiene/5.3 (+https://github.com/Proyecto-Laboratorios-Publicos/ATOMUM)",
            "Accept": "text/html,text/plain,*/*;q=0.8",
            "Connection": "close",
        },
    )

    try:
        with opener.open(req, timeout=timeout) as resp:
            status = getattr(resp, "status", None) or resp.getcode()
            final_url = resp.geturl() or url
            raw_headers = dict(resp.headers.items()) if resp.headers else {}
            headers_lower = {k.lower(): v for k, v in raw_headers.items()}
            body_bytes = resp.read(16384)
            body_text = body_bytes.decode("utf-8", errors="replace")
            return status, headers_lower, body_text, final_url
    except url_error.HTTPError as http_err:
        status = http_err.code
        raw_headers = dict(http_err.headers.items()) if http_err.headers else {}
        headers_lower = {k.lower(): v for k, v in raw_headers.items()}
        try:
            body_text = http_err.read(8192).decode("utf-8", errors="replace")
        except Exception:
            body_text = ""
        final_url = http_err.geturl() or url
        return status, headers_lower, body_text, final_url
    except Exception:
        return None, {}, "", url


def _audit_endpoint_sync(
    host: str,
    port: int,
    use_https: bool,
    timeout: float = 4.0,
    check_governance_files: bool = True,
    fallback_vhost: Optional[str] = None,
) -> WebHygieneFinding:
    scheme = "https" if use_https else "http"
    default_port = 443 if use_https else 80
    effective_host = host
    base_url = (
        f"{scheme}://{effective_host}"
        if port == default_port
        else f"{scheme}://{effective_host}:{port}"
    )

    # 1. Petición sin seguir redirección para detectar 301/302 hacia HTTPS en HTTP
    status_raw, headers_raw, _body_raw, _ = _fetch_http_sync(
        url=base_url,
        timeout=timeout,
        follow_redirects=False,
    )

    # Si el dominio raíz devuelve 404 (vhost no configurado en raíz) y existe un CN alternativo
    # (ej. www.dominio.com), reintentar contra el vhost del certificado
    clean_fallback = (fallback_vhost or "").strip().lstrip("*.")
    if (
        status_raw == 404
        and clean_fallback
        and clean_fallback.lower() != host.lower()
    ):
        fb_url = (
            f"{scheme}://{clean_fallback}"
            if port == default_port
            else f"{scheme}://{clean_fallback}:{port}"
        )
        fb_status, fb_headers, _fb_body, _ = _fetch_http_sync(
            url=fb_url,
            timeout=timeout,
            follow_redirects=False,
        )
        if fb_status is not None and fb_status != 404:
            effective_host = clean_fallback
            base_url = fb_url
            status_raw = fb_status
            headers_raw = fb_headers

    finding = WebHygieneFinding(
        target=host,
        audited_host=effective_host,
        scheme=scheme,
        port=port,
    )

    if status_raw is None and not headers_raw:
        finding.error = f"Sin respuesta HTTP/HTTPS en {base_url}"
        return finding

    location_hdr = headers_raw.get("location", "")
    if (
        not use_https
        and status_raw in {301, 302, 307, 308}
        and location_hdr.lower().startswith("https://")
    ):
        finding.redirects_to_https = True

    # 2. Petición siguiendo redirección para auditar cabeceras efectivas
    status_eff, headers_eff, _body_eff, final_url = _fetch_http_sync(
        url=base_url,
        timeout=timeout,
        follow_redirects=True,
    )
    headers_map = headers_eff or headers_raw
    finding.status_code = status_eff if status_eff is not None else status_raw
    finding.final_url = final_url

    if effective_host.lower() != host.lower():
        finding.risk_notes.append(f"Vhost resuelto vía CN certificado: {effective_host}")

    finding.server_header = headers_map.get("server")
    finding.powered_by_header = headers_map.get("x-powered-by")

    if finding.server_header:
        finding.risk_notes.append(f"Cabecera Server expuesta: {finding.server_header}")
    if finding.powered_by_header:
        finding.risk_notes.append(f"Cabecera X-Powered-By expuesta: {finding.powered_by_header}")

    if not use_https and not finding.redirects_to_https and not str(final_url).startswith("https://"):
        finding.risk_notes.append("Puerto HTTP sin redirección estricta hacia HTTPS")

    # 3. Evaluación de cabeceras de seguridad
    for header_key, label, _desc in SECURITY_HEADERS_CHECKLIST:
        if header_key in headers_map:
            finding.present_headers[label] = headers_map[header_key]
        else:
            if header_key == "strict-transport-security" and not use_https and not finding.redirects_to_https:
                continue
            finding.missing_headers.append(label)

    if finding.missing_headers:
        finding.risk_notes.append(
            f"Cabeceras de seguridad ausentes: {', '.join(finding.missing_headers)}"
        )

    # 4. Archivos públicos de gobernanza (/security.txt y /robots.txt)
    if check_governance_files and (finding.status_code or 500) < 400:
        sec_url = f"{base_url}/.well-known/security.txt"
        sec_status, _sec_hdrs, sec_body, _ = _fetch_http_sync(
            url=sec_url,
            timeout=min(timeout, 3.0),
            follow_redirects=True,
        )
        if sec_status == 200 and sec_body.strip():
            finding.security_txt_found = True
            finding.security_txt_preview = [
                ln.strip()
                for ln in sec_body.splitlines()
                if ln.strip() and not ln.strip().startswith("#")
            ][:6]

        robots_url = f"{base_url}/robots.txt"
        rob_status, _rob_hdrs, rob_body, _ = _fetch_http_sync(
            url=robots_url,
            timeout=min(timeout, 3.0),
            follow_redirects=True,
        )
        if rob_status == 200 and rob_body.strip():
            finding.robots_txt_found = True
            disallow_lines = [
                ln.strip()
                for ln in rob_body.splitlines()
                if ln.strip().lower().startswith("disallow:")
            ]
            finding.robots_disallow_sample = disallow_lines[:8]

    return finding


class WebHygieneAuditor:
    """Ejecutor asíncrono no intrusivo para higiene HTTP/HTTPS en puertos web detectados."""

    def __init__(self, timeout: float = 4.0) -> None:
        self.timeout = max(1.0, timeout)

    async def audit_ports(
        self,
        host: str,
        open_ports: List[int],
        tls_ports_detected: Optional[List[int]] = None,
        fallback_vhost: Optional[str] = None,
    ) -> List[WebHygieneFinding]:
        tls_set = set(tls_ports_detected or [])
        web_candidates = [
            p
            for p in sorted(set(open_ports))
            if p in {80, 81, 85, 443, 3000, 3001, 5000, 8000, 8008, 8080, 8081, 8443, 8888, 9000, 9090, 9443}
            or p in tls_set
        ]
        if not web_candidates:
            return []

        # Inferir www.<host> como fallback si no se pasó explícitamente y host no empieza con www.
        effective_fallback = fallback_vhost
        if not effective_fallback and "." in host and not host.lower().startswith("www."):
            effective_fallback = f"www.{host}"

        loop = asyncio.get_running_loop()
        tasks = []
        # Priorizar HTTPS para consultar security.txt/robots.txt en el endpoint cifrado si existe
        has_https_candidate = any((p in {443, 8443, 9443}) or (p in tls_set) for p in web_candidates)

        for idx, port in enumerate(web_candidates):
            use_https = (port in {443, 8443, 9443}) or (port in tls_set)
            should_check_gov = use_https if has_https_candidate else (idx == 0)
            tasks.append(
                loop.run_in_executor(
                    None,
                    _audit_endpoint_sync,
                    host,
                    port,
                    use_https,
                    self.timeout,
                    should_check_gov,
                    effective_fallback,
                )
            )

        raw_findings = await asyncio.gather(*tasks, return_exceptions=True)
        results: List[WebHygieneFinding] = []
        for item in raw_findings:
            if isinstance(item, WebHygieneFinding) and item.error is None:
                results.append(item)
        return results
