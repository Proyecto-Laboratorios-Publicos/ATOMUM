from __future__ import annotations

import asyncio
from dataclasses import asdict
from pathlib import Path
import re
import time
from typing import Any, Callable

from core.governance import (
    ActionImpact,
    EmergencyStop,
    GovernanceController,
    ScopeGuard,
)
from core.guardrails import EmergencyHaltViolation, ScopeViolation
from security.cve_cbom import (
    CBOMAnalyzer,
    CBOMAsset,
    OfflineCPERepository,
    enrich_service_finding,
)
from security.mitre import MitreTechnique
from .tls_auditor import TLSAuditor
from .utils import DEFAULT_TLS_PORTS

__all__ = [
    "PortResult",
    "BannerResult",
    "COMMON_SERVICE_MAP",
    "TLS_PORTS",
    "HTTP_CANDIDATE_PORTS",
    "WAF_SIGNATURES",
    "PortScanner",
]

PortResult = tuple[str, int, bool, str | None]
BannerResult = tuple[str, int, bool, str | None, str, str, str]

COMMON_SERVICE_MAP: dict[int, str] = {
    21: "FTP",
    22: "SSH",
    23: "Telnet",
    25: "SMTP",
    53: "DNS",
    80: "HTTP",
    110: "POP3",
    143: "IMAP",
    443: "HTTPS",
    445: "SMB",
    465: "SMTPS",
    636: "LDAPS",
    993: "IMAPS",
    995: "POP3S",
    1433: "MSSQL",
    3306: "MySQL",
    3389: "RDP",
    5432: "PostgreSQL",
    6379: "Redis",
    8000: "HTTP-Alt",
    8080: "HTTP-Proxy",
    8443: "HTTPS-Alt",
    9443: "HTTPS-Alt2",
    27017: "MongoDB",
}

TLS_PORTS: set[int] = set(DEFAULT_TLS_PORTS)
HTTP_CANDIDATE_PORTS: set[int] = {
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

WAF_SIGNATURES: dict[str, str] = {
    "cf-ray": "Cloudflare WAF/CDN",
    "cloudflare": "Cloudflare WAF/CDN",
    "akamai": "Akamai Edge/WAF",
    "x-akamai": "Akamai Edge/WAF",
    "x-iinfo": "Imperva Incapsula WAF",
    "incapsula": "Imperva Incapsula WAF",
    "x-sucuri": "Sucuri WAF",
    "awselb": "AWS ELB/WAF",
    "x-amz-cf": "AWS CloudFront",
    "bigip": "F5 BIG-IP",
}

_SHORT_TOKEN_PATTERNS: dict[str, tuple[re.Pattern[str], str]] = {
    "f5": (re.compile(r"(?:^|[\s:/;(|])f5(?:$|[\s:/;)|-])", re.IGNORECASE), "F5 BIG-IP"),
}


def _detect_waf_signature(raw_headers_or_banner: str | None) -> str | None:
    """Identifica presencia de WAF, CDN o balanceador perimetral en cabeceras HTTP o banner."""
    if not raw_headers_or_banner:
        return None
    lowered = raw_headers_or_banner.lower()
    for sig, label in WAF_SIGNATURES.items():
        if sig in lowered:
            return label
    for pattern, label in _SHORT_TOKEN_PATTERNS.values():
        if pattern.search(raw_headers_or_banner):
            return label
    return None


def _guess_os_and_service(
    port: int,
    banner: str | None,
    observed_crypto: dict[str, Any] | None = None,
) -> tuple[str, str]:
    """Estima servicio y posible sistema operativo a partir del puerto, banner y telemetría TLS."""
    service = COMMON_SERVICE_MAP.get(port, f"TCP/{port}")
    banner_text = (banner or "").strip()
    banner_lower = banner_text.lower()
    os_guess = "Desconocido"

    if observed_crypto and observed_crypto.get("tls_supported") and port not in TLS_PORTS:
        service = f"HTTPS/TLS ({port})"

    if "ubuntu" in banner_lower:
        os_guess = "Linux (Ubuntu)"
    elif "debian" in banner_lower:
        os_guess = "Linux (Debian)"
    elif "centos" in banner_lower or "red hat" in banner_lower or "rhel" in banner_lower:
        os_guess = "Linux (RHEL/CentOS)"
    elif "alpine" in banner_lower:
        os_guess = "Linux (Alpine)"
    elif "linux" in banner_lower or "openssh" in banner_lower:
        os_guess = "Linux"
    elif "windows" in banner_lower or "microsoft" in banner_lower or "iis" in banner_lower:
        os_guess = "Windows"
    elif "freebsd" in banner_lower:
        os_guess = "FreeBSD"

    if banner_text:
        first_token = banner_text.split()[0]
        if (
            "/" in first_token
            and not first_token.upper().startswith("HTTP/")
            and port in COMMON_SERVICE_MAP
        ):
            service = f"{service} ({first_token})"

    return service, os_guess


def _check_known_vulnerabilities(
    port: int,
    banner: str | None,
    has_layer7_response: bool = False,
) -> str:
    """Heurística rápida de riesgos/CVEs conocidos por puerto, banner y respuesta en capa 7."""
    findings: list[str] = []
    b = (banner or "").lower()

    if port == 21:
        findings.append("Servicio FTP (riesgo de tráfico/credenciales en claro si no usa FTPS/SFTP)")
    elif port == 23:
        findings.append("Servicio Telnet sin cifrado (alto riesgo de intercepción)")
    elif port == 445:
        findings.append("SMB expuesto (verificar segmentación, SMBv1 y parches críticos)")
    elif port == 3389:
        findings.append("RDP expuesto (verificar MFA, NLA y restricción de origen)")
    elif port == 6379:
        findings.append("Redis expuesto (verificar autenticación y bind a red privada)")
    elif port == 27017:
        findings.append("MongoDB expuesto (verificar autenticación y acceso restringido)")

    if "vsftpd 2.3.4" in b:
        findings.append("CVE-2011-2523 (vsftpd 2.3.4 backdoor)")
    if "openssh" in b:
        for old_ver in ("6.", "7.0", "7.1", "7.2", "7.3", "7.4", "7.5", "7.6", "7.7"):
            if f"openssh_{old_ver}" in b or f"openssh {old_ver}" in b:
                findings.append(f"OpenSSH {old_ver} desactualizado (revisar CVEs aplicables)")
                break
    if "apache/2.2" in b or "apache/2.4.49" in b or "apache/2.4.50" in b:
        findings.append("Versión de Apache con historial de CVEs relevantes (verificar actualización)")

    waf_detected = _detect_waf_signature(banner)
    if waf_detected:
        findings.append(f"Perímetro protegido por {waf_detected}")
    elif not has_layer7_response and port not in COMMON_SERVICE_MAP:
        findings.append("Posible filtro perimetral / TCP SYN Proxy (sin banner en capa 7)")

    return " | ".join(findings) if findings else "Sin CVE crítico directo en heurística base"


class PortScanner:
    """Escáner TCP asíncrono v5.3 en memoria con gobernanza de alcance,
    sonda adaptativa HTTP/TLS, correlación MITRE ATT&CK y auditoría Post-Cuántica (CBOM),
    sin requerir archivos satélite externos.
    """

    def __init__(
        self,
        concurrency: int = 150,
        timeout: float = 1.5,
        banner_timeout: float = 1.0,
        on_open: Callable[[BannerResult], None] | None = None,
        on_close: Callable[[PortResult], None] | None = None,
        cpe_db_path: str | Path | None = None,
        cpe_repository: OfflineCPERepository | None = None,
        governance: GovernanceController | None = None,
        scope_guard: ScopeGuard | None = None,
        emergency_stop: EmergencyStop | None = None,
    ) -> None:
        self.concurrency = max(1, int(concurrency))
        self.timeout = max(0.2, float(timeout))
        self.banner_timeout = max(0.1, float(banner_timeout))
        self.on_open = on_open
        self.on_close = on_close
        self.semaphore = asyncio.Semaphore(self.concurrency)
        self.governance: GovernanceController | None = governance
        self.scope_guard: ScopeGuard | None = (
            scope_guard or (governance.scope_guard if governance is not None else None)
        )
        self.emergency_stop: EmergencyStop | None = (
            emergency_stop or (governance.emergency_stop if governance is not None else None)
        )
        self._crypto_analyzer = CBOMAnalyzer()
        self._tls_auditor = TLSAuditor(timeout=max(2.0, self.timeout))
        self._cpe_repo: OfflineCPERepository = self._init_cpe_repo(
            cpe_repository=cpe_repository,
            cpe_db_path=cpe_db_path,
        )
        self.last_cbom_assets: list[CBOMAsset] = []
        self.last_tls_audits: list[dict[str, Any]] = []
        self.last_port_metrics: dict[int, dict[str, Any]] = {}
        self.last_mitre_techniques: list[str] = []
        self._seen_mitre: set[str] = set()

    @staticmethod
    def _init_cpe_repo(
        cpe_repository: OfflineCPERepository | None,
        cpe_db_path: str | Path | None,
    ) -> OfflineCPERepository:
        """Inicializa el repositorio CPE en memoria (con opción explícita a JSON si se indica)."""
        if cpe_repository is not None:
            return cpe_repository
        if cpe_db_path:
            try:
                return OfflineCPERepository.from_json_file(cpe_db_path)
            except Exception:
                pass
        return OfflineCPERepository()

    def _is_halted(self) -> bool:
        return bool(self.emergency_stop is not None and self.emergency_stop.halted)

    def _record_mitre_techniques(self, techs: list[str]) -> None:
        for tech in techs:
            norm = str(tech or "").strip().upper()
            if norm and norm not in self._seen_mitre:
                self._seen_mitre.add(norm)
                self.last_mitre_techniques.append(norm)

    def _emit_open(self, result: BannerResult) -> None:
        if self.on_open is None:
            return
        try:
            self.on_open(result)
        except Exception:
            pass

    def _emit_close(self, result: PortResult) -> None:
        if self.on_close is None:
            return
        try:
            self.on_close(result)
        except Exception:
            pass

    def _check_governance(self, host: str, port: int | None = None) -> None:
        if self._is_halted():
            reason = (
                self.emergency_stop.halt_reason
                if self.emergency_stop is not None
                else None
            )
            raise EmergencyHaltViolation(reason or "Escaneo abortado por EmergencyStop activo")
        if self.governance is not None:
            decision = self.governance.authorize_action(
                actor="PortScanner",
                action_type=ActionImpact.ACTIVE_PROBE,
                target=host,
                port=port,
                impact=ActionImpact.ACTIVE_PROBE,
            )
            if decision.halt_triggered:
                raise EmergencyHaltViolation(decision.reason)
            if not decision.allowed:
                raise ScopeViolation(decision.reason)
        elif self.scope_guard is not None:
            allowed, reason = self.scope_guard.check_target(host=host, port=port)
            if not allowed:
                raise ScopeViolation(reason)

    async def _probe_tls_metadata(
        self,
        host: str,
        port: int,
        force_probe: bool = False,
    ) -> dict[str, Any] | None:
        """Ejecuta auditoría TLS completa (certificado, suites débiles y sonda PQC)."""
        if not force_probe and port not in TLS_PORTS:
            return None
        try:
            audit_result = await self._tls_auditor.audit_endpoint(host=host, port=port)
            if not audit_result.tls_supported:
                return None
            audit_dict = (
                audit_result.to_dict()
                if hasattr(audit_result, "to_dict")
                else asdict(audit_result)
            )
            self.last_tls_audits.append(audit_dict)
            return audit_dict
        except Exception:
            return None

    @staticmethod
    def _extract_http_summary(raw_response: str) -> str:
        """Extrae la cabecera más informativa (Server, X-Powered-By, Location o Status HTTP)."""
        lines = [ln.strip() for ln in raw_response.splitlines() if ln.strip()]
        if not lines:
            return ""
        status_line = lines[0]
        headers_map: dict[str, str] = {}
        for ln in lines[1:]:
            if ":" in ln:
                k, v = ln.split(":", 1)
                headers_map[k.strip().lower()] = v.strip()

        parts: list[str] = []
        if "server" in headers_map:
            parts.append(f"Server: {headers_map['server']}")
        if "x-powered-by" in headers_map:
            parts.append(f"X-Powered-By: {headers_map['x-powered-by']}")
        if "location" in headers_map and status_line.startswith("HTTP/"):
            parts.append(f"{status_line.split(' ', 1)[-1]} -> {headers_map['location']}")
        elif status_line.startswith("HTTP/") and not parts:
            parts.append(status_line)

        waf = _detect_waf_signature(raw_response)
        if waf and waf not in " ".join(parts):
            parts.append(f"WAF: {waf}")

        return " | ".join(parts)[:240] if parts else lines[0][:240]

    async def _grab_banner(
        self,
        host: str,
        port: int,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
    ) -> tuple[str | None, bool]:
        """Intenta lectura pasiva rápida y luego sonda HTTP adaptativa."""
        passive_wait = min(self.banner_timeout, 0.45)
        try:
            data = await asyncio.wait_for(reader.read(256), timeout=passive_wait)
            if data:
                decoded = data.decode("utf-8", errors="replace").strip()
                if decoded:
                    first_line = next((ln.strip() for ln in decoded.splitlines() if ln.strip()), "")
                    if first_line:
                        return first_line[:240], True
        except Exception:
            pass

        if port in HTTP_CANDIDATE_PORTS or port >= 1024:
            try:
                probe = (
                    f"HEAD / HTTP/1.1\r\nHost: {host}\r\n"
                    f"User-Agent: ATOMUM-Scanner/5.3\r\nConnection: close\r\n\r\n"
                ).encode("utf-8", errors="ignore")
                writer.write(probe)
                await writer.drain()
                data = await asyncio.wait_for(reader.read(1024), timeout=self.banner_timeout)
                if data:
                    decoded = data.decode("utf-8", errors="replace")
                    summary = self._extract_http_summary(decoded)
                    if summary:
                        return summary, True
            except Exception:
                pass

        return None, False

    def _enrich_vulns(
        self,
        host: str,
        port: int,
        banner: str | None,
        base_vulns: str,
        observed_crypto: dict[str, Any] | None = None,
    ) -> tuple[str, list[str], float]:
        """Enriquece el hallazgo con CPE/CVE en memoria, CBOM PQC y técnicas MITRE."""
        default_mitre = [MitreTechnique.NETWORK_SERVICE_DISCOVERY.id]
        try:
            enriched = enrich_service_finding(
                target=host,
                port=port,
                banner=banner or "",
                repository=self._cpe_repo,
                crypto_analyzer=self._crypto_analyzer,
                observed_crypto=observed_crypto,
            )
            cbom_asset = enriched.get("cbom_asset")
            if isinstance(cbom_asset, CBOMAsset):
                self.last_cbom_assets.append(cbom_asset)

            mitre_techs: list[str] = list(enriched.get("mitre_techniques") or default_mitre)
            self._record_mitre_techniques(mitre_techs)

            risk_score = float(enriched.get("risk_score") or 0.0)

            parts: list[str] = []
            if "Sin CVE crítico directo" not in base_vulns:
                parts.append(base_vulns)

            if banner:
                cves: list[str] = enriched.get("cves") or []
                matches = enriched.get("cpe_matches") or []

                if cves:
                    new_cves = [c for c in cves if c not in base_vulns]
                    if new_cves:
                        parts.append(f"CVEs (CPE): {', '.join(new_cves[:8])}")
                elif matches:
                    top_match = matches[0]
                    if top_match.cpe_uri and top_match.cpe_uri not in base_vulns:
                        parts.append(f"CPE: {top_match.cpe_uri}")

            if isinstance(cbom_asset, CBOMAsset):
                pqc_tag = f"PQC:{'OK' if cbom_asset.pqc_ready else cbom_asset.quantum_risk_level}"
                if cbom_asset.posture_flags:
                    parts.append(f"CBOM [{pqc_tag}]: {', '.join(cbom_asset.posture_flags)}")
                else:
                    parts.append(f"CBOM [{pqc_tag}]")

            return (parts and " | ".join(parts)) or base_vulns, mitre_techs, risk_score
        except Exception:
            self._record_mitre_techniques(default_mitre)
            return base_vulns, default_mitre, 0.0

    async def _probe_port(self, host: str, port: int) -> None:
        if self._is_halted():
            return
        async with self.semaphore:
            if self._is_halted():
                return
            writer: asyncio.StreamWriter | None = None
            start_ts = time.perf_counter()
            try:
                reader, writer = await asyncio.wait_for(
                    asyncio.open_connection(host=host, port=port),
                    timeout=self.timeout,
                )
                if self._is_halted():
                    return
                latency_ms = round((time.perf_counter() - start_ts) * 1000, 2)

                banner, has_l7 = await self._grab_banner(
                    host=host, port=port, reader=reader, writer=writer
                )
                if self._is_halted():
                    return

                should_probe_tls = (port in TLS_PORTS) or (
                    not has_l7 and port not in COMMON_SERVICE_MAP
                )
                observed_crypto = await self._probe_tls_metadata(
                    host=host,
                    port=port,
                    force_probe=should_probe_tls,
                )
                if observed_crypto and observed_crypto.get("tls_supported"):
                    has_l7 = True
                    if not banner:
                        tls_ver = observed_crypto.get("tls_version") or "TLS"
                        cn_match = re.search(
                            r"CN=([^,]+)", str(observed_crypto.get("cert_subject") or "")
                        )
                        cn_label = f" | CN={cn_match.group(1)}" if cn_match else ""
                        banner = f"{tls_ver} Handshake{cn_label}"

                service, os_guess = _guess_os_and_service(
                    port=port, banner=banner, observed_crypto=observed_crypto
                )
                base_vulns = _check_known_vulnerabilities(
                    port=port, banner=banner, has_layer7_response=has_l7
                )
                vulns, mitre_techs, risk_score = self._enrich_vulns(
                    host=host,
                    port=port,
                    banner=banner,
                    base_vulns=base_vulns,
                    observed_crypto=observed_crypto,
                )

                self.last_port_metrics[port] = {
                    "latency_ms": latency_ms,
                    "has_layer7_response": has_l7,
                    "tls_supported": bool(
                        observed_crypto and observed_crypto.get("tls_supported")
                    ),
                    "waf_detected": _detect_waf_signature(banner),
                    "mitre_techniques": mitre_techs,
                    "risk_score": risk_score,
                }

                result: BannerResult = (
                    host,
                    port,
                    True,
                    banner,
                    service,
                    os_guess,
                    vulns,
                )
                self._emit_open(result)
            except (EmergencyHaltViolation, ScopeViolation):
                raise
            except Exception:
                closed_result: PortResult = (host, port, False, None)
                self._emit_close(closed_result)
            finally:
                if writer is not None:
                    writer.close()
                    try:
                        await writer.wait_closed()
                    except Exception:
                        pass

    async def scan_ports(self, host: str, ports: list[int]) -> None:
        target_host = (host or "").strip()
        valid_ports: list[int] = []
        for p in dict.fromkeys(ports):
            if not isinstance(p, bool) and isinstance(p, int) and 1 <= p <= 65535:
                valid_ports.append(p)
        if not valid_ports:
            return

        self._check_governance(
            host=target_host,
            port=valid_ports[0] if len(valid_ports) == 1 else None,
        )
        self.last_cbom_assets = []
        self.last_tls_audits = []
        self.last_port_metrics = {}
        self.last_mitre_techniques = []
        self._seen_mitre.clear()

        tasks = [
            asyncio.create_task(self._probe_port(host=target_host, port=p))
            for p in valid_ports
        ]
        await asyncio.gather(*tasks, return_exceptions=True)

        self.last_tls_audits.sort(key=lambda item: int(item.get("port") or 0))
