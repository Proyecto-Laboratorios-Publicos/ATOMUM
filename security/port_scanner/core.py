from __future__ import annotations

import asyncio
from dataclasses import asdict
from pathlib import Path
import re
import time
from typing import Any, Callable, Dict, List, Optional, Tuple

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
from .tls_auditor import TLSAuditor

PortResult = Tuple[str, int, bool, Optional[str]]
BannerResult = Tuple[str, int, bool, Optional[str], str, str, str]

COMMON_SERVICE_MAP = {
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

TLS_PORTS = {443, 465, 636, 993, 995, 3389, 5432, 6379, 8443, 9443}
HTTP_CANDIDATE_PORTS = {80, 81, 85, 443, 3000, 3001, 5000, 8000, 8008, 8080, 8081, 8443, 8888, 9000, 9090, 9443}

WAF_SIGNATURES = {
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
    "f5": "F5 BIG-IP",
}


def _find_cpe_database() -> Optional[Path]:
    """Busca cpe_database.json en ubicaciones esperadas sin fallar si no existe."""
    here = Path(__file__).resolve()
    candidates = [
        here.parent.parent / "cpe_database.json",          # security/cpe_database.json
        here.parent.parent.parent / "cpe_database.json",   # <repo>/cpe_database.json
        here.parent.parent.parent / "data" / "cpe_database.json",
        Path.cwd() / "security" / "cpe_database.json",
        Path.cwd() / "cpe_database.json",
    ]
    for path in candidates:
        if path.is_file():
            return path
    return None


def _detect_waf_signature(raw_headers_or_banner: Optional[str]) -> Optional[str]:
    """Identifica presencia de WAF, CDN o balanceador perimetral en cabeceras HTTP."""
    if not raw_headers_or_banner:
        return None
    lowered = raw_headers_or_banner.lower()
    for sig, label in WAF_SIGNATURES.items():
        if sig in lowered:
            return label
    return None


def _guess_os_and_service(
    port: int,
    banner: Optional[str],
    observed_crypto: Optional[Dict[str, Any]] = None,
) -> Tuple[str, str]:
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
        if "/" in first_token and not first_token.startswith("HTTP/") and port in COMMON_SERVICE_MAP:
            service = f"{service} ({first_token})"

    return service, os_guess


def _check_known_vulnerabilities(
    port: int,
    banner: Optional[str],
    has_layer7_response: bool = False,
) -> str:
    """Heurística rápida de riesgos/CVEs conocidos por puerto, banner y respuesta en capa 7."""
    findings: List[str] = []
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
    """Escáner TCP asíncrono v5.2 con gobernanza de alcance, sonda adaptativa HTTP/TLS,
    detección de anomalías de borde y auditoría Post-Cuántica (CBOM)."""

    def __init__(
        self,
        concurrency: int = 150,
        timeout: float = 1.5,
        banner_timeout: float = 1.0,
        on_open: Optional[Callable[[BannerResult], None]] = None,
        on_close: Optional[Callable[[PortResult], None]] = None,
        cpe_db_path: Optional[str | Path] = None,
        governance: Optional[GovernanceController] = None,
        scope_guard: Optional[ScopeGuard] = None,
        emergency_stop: Optional[EmergencyStop] = None,
    ) -> None:
        self.concurrency = max(1, concurrency)
        self.timeout = max(0.2, timeout)
        self.banner_timeout = max(0.1, banner_timeout)
        self.on_open = on_open
        self.on_close = on_close
        self.semaphore = asyncio.Semaphore(self.concurrency)
        self.governance: Optional[GovernanceController] = governance
        self.scope_guard: Optional[ScopeGuard] = (
            scope_guard or (governance.scope_guard if governance is not None else None)
        )
        self.emergency_stop: Optional[EmergencyStop] = (
            emergency_stop or (governance.emergency_stop if governance is not None else None)
        )
        self._crypto_analyzer = CBOMAnalyzer()
        self._tls_auditor = TLSAuditor(timeout=max(2.0, self.timeout))
        self._cpe_repo: Optional[OfflineCPERepository] = self._load_cpe_repo(cpe_db_path)
        self.last_cbom_assets: List[CBOMAsset] = []
        self.last_tls_audits: List[Dict[str, Any]] = []
        self.last_port_metrics: Dict[int, Dict[str, Any]] = {}

    def _load_cpe_repo(self, cpe_db_path: Optional[str | Path]) -> Optional[OfflineCPERepository]:
        target_path = Path(cpe_db_path) if cpe_db_path else _find_cpe_database()
        if not target_path:
            return None
        try:
            return OfflineCPERepository.from_json_file(target_path)
        except Exception:
            return None

    def _check_governance(self, host: str, port: Optional[int] = None) -> None:
        if self.emergency_stop is not None and self.emergency_stop.halted:
            raise EmergencyHaltViolation(
                self.emergency_stop.halt_reason or "Escaneo abortado por EmergencyStop activo"
            )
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
    ) -> Optional[Dict[str, Any]]:
        """Ejecuta auditoría TLS completa (certificado, suites débiles y sonda PQC) en puertos candidatos
        o cuando una sonda de respaldo detecta TLS sobre un puerto no estándar."""
        if not force_probe and port not in TLS_PORTS:
            return None
        try:
            audit_result = await self._tls_auditor.audit_endpoint(host=host, port=port)
            if not audit_result.tls_supported:
                return None
            audit_dict = asdict(audit_result)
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
        headers_map: Dict[str, str] = {}
        for ln in lines[1:]:
            if ":" in ln:
                k, v = ln.split(":", 1)
                headers_map[k.strip().lower()] = v.strip()

        parts: List[str] = []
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
    ) -> Tuple[Optional[str], bool]:
        """Intenta lectura pasiva rápida y luego sonda HTTP adaptativa.
        Retorna (banner_o_cabecera, hubo_respuesta_capa_7)."""
        # 1. Lectura pasiva rápida (SSH, FTP, SMTP, Redis, banners directos)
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

        # 2. Sonda HTTP HEAD para puertos web o puertos altos sin banner pasivo
        if port in HTTP_CANDIDATE_PORTS or port >= 1024:
            try:
                probe = (
                    f"HEAD / HTTP/1.1\r\nHost: {host}\r\n"
                    f"User-Agent: ATOMUM-Scanner/5.2\r\nConnection: close\r\n\r\n"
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
        banner: Optional[str],
        base_vulns: str,
        observed_crypto: Optional[Dict[str, Any]] = None,
    ) -> str:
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

            parts: List[str] = []
            if "Sin CVE crítico directo" not in base_vulns:
                parts.append(base_vulns)

            # Correlación CPE/CVE (solo si hay banner y repositorio cargado)
            if banner and self._cpe_repo is not None:
                cves: List[str] = enriched.get("cves") or []
                matches = enriched.get("cpe_matches") or []

                if cves:
                    new_cves = [c for c in cves if c not in base_vulns]
                    if new_cves:
                        parts.append(f"CVEs (CPE): {', '.join(new_cves[:8])}")
                elif matches:
                    top_match = matches[0]
                    if top_match.cpe_uri and top_match.cpe_uri not in base_vulns:
                        parts.append(f"CPE: {top_match.cpe_uri}")

            # Hallazgos criptográficos y postura Post-Cuántica (independiente del banner)
            if isinstance(cbom_asset, CBOMAsset):
                pqc_tag = f"PQC:{'OK' if cbom_asset.pqc_ready else cbom_asset.quantum_risk_level}"
                if cbom_asset.posture_flags:
                    parts.append(f"CBOM [{pqc_tag}]: {', '.join(cbom_asset.posture_flags)}")
                else:
                    parts.append(f"CBOM [{pqc_tag}]")

            return " | ".join(parts) if parts else base_vulns
        except Exception:
            return base_vulns

    async def _probe_port(self, host: str, port: int) -> None:
        if self.emergency_stop is not None and self.emergency_stop.halted:
            return
        async with self.semaphore:
            if self.emergency_stop is not None and self.emergency_stop.halted:
                return
            writer: Optional[asyncio.StreamWriter] = None
            start_ts = time.perf_counter()
            try:
                reader, writer = await asyncio.wait_for(
                    asyncio.open_connection(host=host, port=port),
                    timeout=self.timeout,
                )
                latency_ms = round((time.perf_counter() - start_ts) * 1000, 2)

                banner, has_l7 = await self._grab_banner(
                    host=host, port=port, reader=reader, writer=writer
                )

                # Si es puerto TLS estándar O si no hubo respuesta en texto plano (posible HTTPS en puerto alto),
                # lanzamos la auditoría TLS / Post-Cuántica
                should_probe_tls = (port in TLS_PORTS) or (not has_l7)
                observed_crypto = await self._probe_tls_metadata(
                    host=host,
                    port=port,
                    force_probe=should_probe_tls,
                )
                if observed_crypto and observed_crypto.get("tls_supported"):
                    has_l7 = True
                    if not banner:
                        tls_ver = observed_crypto.get("tls_version") or "TLS"
                        cn_match = re.search(r"CN=([^,]+)", str(observed_crypto.get("cert_subject") or ""))
                        cn_label = f" | CN={cn_match.group(1)}" if cn_match else ""
                        banner = f"{tls_ver} Handshake{cn_label}"

                service, os_guess = _guess_os_and_service(
                    port=port, banner=banner, observed_crypto=observed_crypto
                )
                base_vulns = _check_known_vulnerabilities(
                    port=port, banner=banner, has_layer7_response=has_l7
                )
                vulns = self._enrich_vulns(
                    host=host,
                    port=port,
                    banner=banner,
                    base_vulns=base_vulns,
                    observed_crypto=observed_crypto,
                )

                self.last_port_metrics[port] = {
                    "latency_ms": latency_ms,
                    "has_layer7_response": has_l7,
                    "tls_supported": bool(observed_crypto and observed_crypto.get("tls_supported")),
                    "waf_detected": _detect_waf_signature(banner),
                }

                if self.on_open is not None:
                    result: BannerResult = (
                        host,
                        port,
                        True,
                        banner,
                        service,
                        os_guess,
                        vulns,
                    )
                    self.on_open(result)
            except Exception:
                if self.on_close is not None:
                    closed_result: PortResult = (host, port, False, None)
                    self.on_close(closed_result)
            finally:
                if writer is not None:
                    writer.close()
                    try:
                        await writer.wait_closed()
                    except Exception:
                        pass

    async def scan_ports(self, host: str, ports: List[int]) -> None:
        unique_ports = list(dict.fromkeys(ports))
        if not unique_ports:
            return
        self._check_governance(host=host, port=unique_ports[0] if len(unique_ports) == 1 else None)
        self.last_cbom_assets = []
        self.last_tls_audits = []
        self.last_port_metrics = {}
        tasks = [asyncio.create_task(self._probe_port(host=host, port=p)) for p in unique_ports]
        await asyncio.gather(*tasks, return_exceptions=True)
