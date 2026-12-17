"""Auditoría pasiva/no intrusiva de higiene web para ATOMUM.

Evalúa:
- Cabeceras de seguridad HTTP (HSTS, CSP, X-Frame-Options, X-Content-Type-Options,
  Referrer-Policy, Permissions-Policy).
- Verificación de redirección HTTP -> HTTPS y fuga de versiones en cabeceras.
- Fallback automático al vhost del certificado (ej. www.<dominio>) si el dominio raíz responde 404.
- Consulta estándar de /.well-known/security.txt (RFC 9116) y /robots.txt.
- Mapeo determinista a técnicas MITRE ATT&CK en memoria sin archivos satélite.
"""

from __future__ import annotations

import asyncio
from dataclasses import dataclass, field
import ssl
from typing import Any
from urllib import error as url_error
from urllib import parse as url_parse
from urllib import request as url_request

from security.mitre import MitreTechnique

__all__ = [
    "SECURITY_HEADERS_CHECKLIST",
    "WebHygieneFinding",
    "WebHygieneAuditor",
]

SECURITY_HEADERS_CHECKLIST: list[tuple[str, str, str]] = [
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

_DEFAULT_WEB_PORTS: set[int] = {
    80,
    81,
    85,
    443,
    3000,
    3001,
    5000,
    8000,
    8008,
    8080,
    8081,
    8443,
    8888,
    9000,
    9090,
    9443,
}

_HTTPS_PORTS: set[int] = {443, 8443, 9443}
_REDIRECT_CODES: set[int] = {301, 302, 307, 308}


@dataclass
class WebHygieneFinding:
    target: str
    scheme: str
    port: int
    audited_host: str | None = None
    status_code: int | None = None
    final_url: str | None = None
    redirects_to_https: bool = False
    server_header: str | None = None
    powered_by_header: str | None = None
    present_headers: dict[str, str] = field(default_factory=dict)
    missing_headers: list[str] = field(default_factory=list)
    security_txt_found: bool = False
    security_txt_preview: list[str] = field(default_factory=list)
    robots_txt_found: bool = False
    robots_disallow_sample: list[str] = field(default_factory=list)
    mitre_techniques: list[str] = field(default_factory=list)
    severity: str = "info"
    hygiene_score: float = 100.0
    risk_notes: list[str] = field(default_factory=list)
    error: str | None = None

    def to_dict(self) -> dict[str, Any]:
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
            "mitre_techniques": self.mitre_techniques,
            "severity": self.severity,
            "hygiene_score": self.hygiene_score,
            "risk_notes": self.risk_notes,
            "error": self.error,
        }


class _NoRedirectHandler(url_request.HTTPRedirectHandler):
    """Permite inspeccionar respuestas 301/302/307/308 sin seguir redirecciones."""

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
) -> tuple[int | None, dict[str, str], str, str]:
    """Realiza una petición GET segura y retorna (status, headers_lower, body_text, final_url)."""
    handlers: list[Any] = [url_request.HTTPSHandler(context=_build_ssl_context(verify_ssl=verify_ssl))]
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
            body_text = resp.read(16384).decode("utf-8", errors="replace")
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


def _looks_like_html_error_page(body: str) -> bool:
    sample = (body or "").lstrip()[:250].lower()
    return sample.startswith(("<!doctype html", "<html", "<head", "<body"))


def _classify_hygiene_and_mitre(finding: WebHygieneFinding, use_https: bool) -> None:
    """Calcula puntuación de higiene, severidad y técnicas MITRE ATT&CK en memoria."""
    techniques: list[str] = [MitreTechnique.NETWORK_SERVICE_DISCOVERY.id]
    penalty = 0.0

    if not use_https and not finding.redirects_to_https:
        penalty += 25.0
        techniques.append(MitreTechnique.ADVERSARY_IN_THE_MIDDLE.id)

    if finding.server_header or finding.powered_by_header:
        penalty += 10.0
        techniques.append(MitreTechnique.EXPLOIT_PUBLIC_FACING_APPLICATION.id)

    if finding.missing_headers:
        penalty += min(45.0, float(len(finding.missing_headers)) * 9.0)
        if any("HSTS" in h for h in finding.missing_headers):
            techniques.append(MitreTechnique.ADVERSARY_IN_THE_MIDDLE.id)
        if any(("CSP" in h or "X-Frame-Options" in h) for h in finding.missing_headers):
            techniques.append(MitreTechnique.EXPLOIT_PUBLIC_FACING_APPLICATION.id)

    deduped_techs: list[str] = []
    for tech in techniques:
        if tech not in deduped_techs:
            deduped_techs.append(tech)

    finding.mitre_techniques = deduped_techs
    finding.hygiene_score = round(max(0.0, 100.0 - penalty), 1)

    if finding.hygiene_score < 50.0:
        finding.severity = "high"
    elif finding.hygiene_score < 80.0:
        finding.severity = "medium"
    elif finding.hygiene_score < 95.0:
        finding.severity = "low"
    else:
        finding.severity = "info"


def _audit_endpoint_sync(
    host: str,
    port: int,
    use_https: bool,
    timeout: float = 4.0,
    check_governance_files: bool = True,
    fallback_vhost: str | None = None,
    verify_ssl: bool = False,
) -> WebHygieneFinding:
    scheme = "https" if use_https else "http"
    default_port = 443 if use_https else 80
    effective_host = host
    base_url = (
        f"{scheme}://{effective_host}"
        if port == default_port
        else f"{scheme}://{effective_host}:{port}"
    )

    status_raw, headers_raw, _body_raw, final_raw = _fetch_http_sync(
        url=base_url,
        timeout=timeout,
        follow_redirects=False,
        verify_ssl=verify_ssl,
    )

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
        fb_status, fb_headers, _fb_body, fb_final = _fetch_http_sync(
            url=fb_url,
            timeout=timeout,
            follow_redirects=False,
            verify_ssl=verify_ssl,
        )
        if fb_status is not None and fb_status != 404:
            effective_host = clean_fallback
            base_url = fb_url
            status_raw = fb_status
            headers_raw = fb_headers
            final_raw = fb_final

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
    resolved_location = url_parse.urljoin(base_url, location_hdr) if location_hdr else ""
    if (
        not use_https
        and status_raw in _REDIRECT_CODES
        and resolved_location.lower().startswith("https://")
    ):
        finding.redirects_to_https = True

    if status_raw in _REDIRECT_CODES:
        status_eff, headers_eff, _body_eff, final_url = _fetch_http_sync(
            url=base_url,
            timeout=timeout,
            follow_redirects=True,
            verify_ssl=verify_ssl,
        )
        headers_map = headers_eff or headers_raw
        finding.status_code = status_eff if status_eff is not None else status_raw
        finding.final_url = final_url or resolved_location or base_url
    else:
        headers_map = headers_raw
        finding.status_code = status_raw
        finding.final_url = final_raw or base_url

    if not use_https and not finding.redirects_to_https and str(finding.final_url).lower().startswith("https://"):
        finding.redirects_to_https = True

    if effective_host.lower() != host.lower():
        finding.risk_notes.append(f"Vhost resuelto vía CN certificado: {effective_host}")

    finding.server_header = headers_map.get("server")
    finding.powered_by_header = headers_map.get("x-powered-by")

    if finding.server_header:
        finding.risk_notes.append(f"Cabecera Server expuesta: {finding.server_header}")
    if finding.powered_by_header:
        finding.risk_notes.append(f"Cabecera X-Powered-By expuesta: {finding.powered_by_header}")

    if not use_https and not finding.redirects_to_https:
        finding.risk_notes.append("Puerto HTTP sin redirección estricta hacia HTTPS")

    for header_key, label, _desc in SECURITY_HEADERS_CHECKLIST:
        if header_key in headers_map:
            finding.present_headers[label] = headers_map[header_key]
        else:
            if (
                header_key == "strict-transport-security"
                and not use_https
                and not finding.redirects_to_https
            ):
                continue
            finding.missing_headers.append(label)

    if finding.missing_headers:
        finding.risk_notes.append(
            f"Cabeceras de seguridad ausentes: {', '.join(finding.missing_headers)}"
        )

    if check_governance_files and (finding.status_code or 500) < 400:
        sec_url = f"{base_url}/.well-known/security.txt"
        sec_status, _sec_hdrs, sec_body, _ = _fetch_http_sync(
            url=sec_url,
            timeout=min(timeout, 3.0),
            follow_redirects=True,
            verify_ssl=verify_ssl,
        )
        if sec_status == 200 and sec_body.strip() and not _looks_like_html_error_page(sec_body):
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
            verify_ssl=verify_ssl,
        )
        if rob_status == 200 and rob_body.strip() and not _looks_like_html_error_page(rob_body):
            finding.robots_txt_found = True
            disallow_lines: list[str] = []
            for ln in rob_body.splitlines():
                stripped = ln.strip()
                if stripped.lower().startswith("disallow:"):
                    rule_val = stripped.split(":", 1)[1].strip()
                    if rule_val and stripped not in disallow_lines:
                        disallow_lines.append(stripped)
            finding.robots_disallow_sample = disallow_lines[:8]

    _classify_hygiene_and_mitre(finding=finding, use_https=use_https)
    return finding


class WebHygieneAuditor:
    """Ejecutor asíncrono no intrusivo para higiene HTTP/HTTPS en puertos web detectados."""

    def __init__(
        self,
        timeout: float = 4.0,
        verify_ssl: bool = False,
        max_concurrency: int = 8,
    ) -> None:
        self.timeout = max(1.0, timeout)
        self.verify_ssl = bool(verify_ssl)
        self.max_concurrency = max(1, int(max_concurrency))

    async def audit_ports(
        self,
        host: str,
        open_ports: list[int],
        tls_ports_detected: list[int] | None = None,
        fallback_vhost: str | None = None,
    ) -> list[WebHygieneFinding]:
        tls_set = set(tls_ports_detected or [])
        web_candidates = [
            p
            for p in sorted(set(open_ports))
            if p in _DEFAULT_WEB_PORTS or p in tls_set
        ]
        if not web_candidates:
            return []

        effective_fallback = fallback_vhost
        if not effective_fallback and "." in host and not host.lower().startswith("www."):
            effective_fallback = f"www.{host}"

        sem = asyncio.Semaphore(self.max_concurrency)
        has_https_candidate = any((p in _HTTPS_PORTS) or (p in tls_set) for p in web_candidates)

        async def _run_single(idx: int, port: int) -> WebHygieneFinding:
            use_https = (port in _HTTPS_PORTS) or (port in tls_set)
            should_check_gov = use_https if has_https_candidate else (idx == 0)
            async with sem:
                return await asyncio.to_thread(
                    _audit_endpoint_sync,
                    host,
                    port,
                    use_https,
                    self.timeout,
                    should_check_gov,
                    effective_fallback,
                    self.verify_ssl,
                )

        tasks = [_run_single(idx, port) for idx, port in enumerate(web_candidates)]
        raw_findings = await asyncio.gather(*tasks, return_exceptions=True)

        results: list[WebHygieneFinding] = []
        for item in raw_findings:
            if isinstance(item, WebHygieneFinding) and item.error is None:
                results.append(item)
        return results
