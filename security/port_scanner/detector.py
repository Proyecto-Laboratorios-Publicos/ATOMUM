from __future__ import annotations

import asyncio
from concurrent.futures import ThreadPoolExecutor
from dataclasses import asdict, dataclass, field
from enum import Enum
import ssl
import time
from typing import Any, Coroutine, Dict, List, Optional

from security.cve_cbom import CBOMAnalyzer
from .tls_auditor import TLSAuditor


class PortState(str, Enum):
    CONFIRMED_OPEN = "confirmed_open"
    CLOSED = "closed"
    FILTERED_OR_AMBIGUOUS = "filtered_or_ambiguous"


@dataclass
class PortProbeResult:
    host: str
    port: int
    state: PortState
    latency_ms: float
    banner: Optional[str] = None
    evidence_confirmed: bool = False
    detail: str = ""
    extra: Dict[str, Any] = field(default_factory=dict)


@dataclass
class ScanSummary:
    host: str
    confirmed_open: List[PortProbeResult]
    filtered_or_ambiguous_count: int
    closed_count: int
    edge_anomaly_detected: bool
    anomaly_reason: Optional[str] = None
    total_scanned: int = 0
    scope_verified: bool = True

    def to_dict(self) -> Dict[str, Any]:
        """Serializa el resumen del escaneo a diccionario listo para JSON o memoria."""
        return {
            "host": self.host,
            "total_scanned": self.total_scanned,
            "scope_verified": self.scope_verified,
            "confirmed_open": [
                {
                    **asdict(r),
                    "state": r.state.value if isinstance(r.state, PortState) else str(r.state),
                }
                for r in self.confirmed_open
            ],
            "filtered_or_ambiguous_count": self.filtered_or_ambiguous_count,
            "closed_count": self.closed_count,
            "edge_anomaly_detected": self.edge_anomaly_detected,
            "anomaly_reason": self.anomaly_reason,
        }


TLS_PORTS = {443, 465, 636, 853, 993, 995, 3389, 5432, 6379, 8443, 9443}
HTTP_PORTS = {80, 443, 8000, 8080, 8443, 9443}


def _sanitize_banner(raw: str, max_len: int = 240) -> str:
    """Limpia caracteres de control y recorta el banner a una longitud segura."""
    cleaned = "".join(ch if ch.isprintable() else " " for ch in raw)
    return " ".join(cleaned.split())[:max_len]


def _validate_port(port: int) -> int:
    val = int(port)
    if val < 1 or val > 65535:
        raise ValueError(f"Puerto TCP fuera de rango válido (1-65535): {port}")
    return val


def _run_coro_sync(coro: Coroutine[Any, Any, Any]) -> Any:
    """Ejecuta una corrutina de forma síncrona incluso si ya hay un event loop en curso."""
    try:
        running_loop = asyncio.get_running_loop()
    except RuntimeError:
        running_loop = None

    if running_loop is None:
        return asyncio.run(coro)

    with ThreadPoolExecutor(max_workers=1) as pool:
        future = pool.submit(asyncio.run, coro)
        return future.result()


class HardenedPortDetector:
    """Sonda TCP asíncrona orientada a reducir falsos positivos en CDNs, WAFs y redes filtradas."""

    def __init__(
        self,
        timeout: float = 1.5,
        banner_timeout: float = 1.0,
        max_concurrency: int = 15,
        per_probe_delay: float = 0.02,
        anomaly_open_threshold: int = 25,
        enable_active_probe: bool = True,
        enable_tls_audit: bool = True,
        crypto_analyzer: Optional[CBOMAnalyzer] = None,
        tls_auditor: Optional[TLSAuditor] = None,
        governance: Optional[Any] = None,
    ) -> None:
        self.timeout = max(0.2, timeout)
        self.banner_timeout = max(0.1, banner_timeout)
        self.semaphore = asyncio.Semaphore(max(1, max_concurrency))
        self.per_probe_delay = max(0.0, per_probe_delay)
        self.anomaly_open_threshold = max(1, anomaly_open_threshold)
        self.enable_active_probe = enable_active_probe
        self.enable_tls_audit = enable_tls_audit
        self._crypto_analyzer = crypto_analyzer or CBOMAnalyzer()
        self._tls_auditor = tls_auditor or TLSAuditor(timeout=max(2.0, self.timeout))
        self._governance = governance

    def _build_ssl_context(self, verify: bool = True) -> ssl.SSLContext:
        ctx = ssl.create_default_context() if verify else ssl._create_unverified_context()
        ctx.check_hostname = verify
        ctx.verify_mode = ssl.CERT_REQUIRED if verify else ssl.CERT_NONE
        return ctx

    async def _close_writer(self, writer: Optional[asyncio.StreamWriter]) -> None:
        if writer is None:
            return
        writer.close()
        try:
            await writer.wait_closed()
        except Exception:
            pass

    async def _open_stream(
        self, host: str, port: int
    ) -> tuple[Optional[asyncio.StreamReader], Optional[asyncio.StreamWriter], Dict[str, Any]]:
        meta: Dict[str, Any] = {}
        if port in TLS_PORTS:
            for verify in (True, False):
                writer: Optional[asyncio.StreamWriter] = None
                try:
                    ssl_ctx = self._build_ssl_context(verify=verify)
                    reader, writer = await asyncio.wait_for(
                        asyncio.open_connection(
                            host=host,
                            port=port,
                            ssl=ssl_ctx,
                            server_hostname=host,
                        ),
                        timeout=self.timeout,
                    )
                    ssl_obj = writer.get_extra_info("ssl_object")
                    if ssl_obj:
                        meta["tls_version"] = ssl_obj.version()
                        cipher_info = ssl_obj.cipher()
                        if cipher_info:
                            meta["cipher_suite"] = cipher_info[0]
                    meta["tls_cert_verified"] = verify
                    return reader, writer, meta
                except ssl.SSLCertVerificationError:
                    await self._close_writer(writer)
                    continue
                except Exception:
                    await self._close_writer(writer)
                    raise

        writer = None
        try:
            reader, writer = await asyncio.wait_for(
                asyncio.open_connection(host=host, port=port),
                timeout=self.timeout,
            )
            return reader, writer, meta
        except Exception:
            await self._close_writer(writer)
            raise

    async def _attach_cbom_metadata(self, host: str, port: int, meta: Dict[str, Any]) -> None:
        """Ejecuta auditoría TLS/PQC profunda si está habilitada y adjunta el CBOMAsset a meta."""
        if not (meta.get("tls_version") or meta.get("cipher_suite")):
            return

        observed_payload: Dict[str, Any] = {
            "host": host,
            "port": port,
            "tls_version": meta.get("tls_version"),
            "cipher_suite": meta.get("cipher_suite"),
        }

        if self.enable_tls_audit:
            try:
                tls_audit = await self._tls_auditor.audit_endpoint(host=host, port=port)
                if getattr(tls_audit, "tls_supported", False):
                    audit_dict = asdict(tls_audit)
                    meta["tls_audit"] = audit_dict
                    observed_payload = audit_dict
            except Exception:
                pass

        try:
            cbom_asset = self._crypto_analyzer.inspect_crypto_observation(
                target=host,
                observed_crypto=observed_payload,
                port=port,
                protocol="tls",
            )
            meta["cbom"] = cbom_asset.model_dump(mode="json")
            meta["pqc_ready"] = cbom_asset.pqc_ready
            meta["quantum_risk_level"] = cbom_asset.quantum_risk_level
        except Exception:
            pass

    @staticmethod
    def _extract_http_headers(lines: List[str], meta: Dict[str, Any]) -> Optional[str]:
        """Extrae banner principal y guarda cabeceras clave en meta."""
        headers_map: Dict[str, str] = {}
        for ln in lines[1:]:
            if ":" in ln:
                k, v = ln.split(":", 1)
                headers_map[k.strip().lower()] = _sanitize_banner(v.strip(), max_len=120)

        interesting = {
            key: headers_map[key]
            for key in ("server", "x-powered-by", "via", "alt-svc")
            if key in headers_map
        }
        if interesting:
            meta["http_headers"] = interesting

        server_hdr = next(
            (ln for ln in lines if ln.lower().startswith("server:")),
            None,
        )
        return _sanitize_banner(server_hdr or lines[0])

    async def _read_banner_or_probe(
        self,
        host: str,
        port: int,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
        meta: Dict[str, Any],
    ) -> Optional[str]:
        try:
            data = await asyncio.wait_for(reader.read(256), timeout=self.banner_timeout)
            if data:
                lines = [
                    ln.strip()
                    for ln in data.decode("utf-8", errors="replace").splitlines()
                    if ln.strip()
                ]
                if lines:
                    meta["probe_mode"] = "passive"
                    await self._attach_cbom_metadata(host, port, meta)
                    return _sanitize_banner(lines[0])
        except (asyncio.TimeoutError, TimeoutError, OSError):
            pass

        if self.enable_active_probe and port in HTTP_PORTS:
            payload = (
                f"HEAD / HTTP/1.1\r\nHost: {host}\r\n"
                f"User-Agent: ATOMUM-Detector/2.1\r\nConnection: close\r\n\r\n"
            ).encode("utf-8", errors="ignore")
            try:
                writer.write(payload)
                await writer.drain()
                data = await asyncio.wait_for(reader.read(1024), timeout=self.banner_timeout)
                if data:
                    lines = [
                        ln.strip()
                        for ln in data.decode("utf-8", errors="replace").splitlines()
                        if ln.strip()
                    ]
                    if lines:
                        meta["probe_mode"] = "http_head"
                        await self._attach_cbom_metadata(host, port, meta)
                        return self._extract_http_headers(lines, meta)
            except (asyncio.TimeoutError, TimeoutError, OSError):
                pass

        if meta.get("tls_version"):
            meta["probe_mode"] = "tls_handshake"
            await self._attach_cbom_metadata(host, port, meta)
            cert_status = "cert_ok" if meta.get("tls_cert_verified") else "cert_unverified"
            pqc_status = (
                "PQC:OK"
                if meta.get("pqc_ready")
                else f"PQC:{meta.get('quantum_risk_level', 'HIGH')}"
            )
            return _sanitize_banner(f"TLS {meta['tls_version']} ({cert_status} | {pqc_status})")

        return None

    async def probe_port(self, host: str, port: int) -> PortProbeResult:
        clean_host = (host or "").strip()
        if not clean_host:
            raise ValueError("El parámetro 'host' no puede estar vacío.")
        clean_port = _validate_port(port)

        async with self.semaphore:
            if self.per_probe_delay > 0:
                await asyncio.sleep(self.per_probe_delay)

            start = time.perf_counter()
            writer: Optional[asyncio.StreamWriter] = None
            extra: Dict[str, Any] = {}

            try:
                reader, writer, extra = await self._open_stream(host=clean_host, port=clean_port)
                assert reader is not None and writer is not None
                banner_text = await self._read_banner_or_probe(
                    host=clean_host,
                    port=clean_port,
                    reader=reader,
                    writer=writer,
                    meta=extra,
                )
                latency_ms = round((time.perf_counter() - start) * 1000, 2)

                evidence_confirmed = (
                    bool(banner_text)
                    or clean_port in HTTP_PORTS
                    or bool(extra.get("tls_version"))
                )
                detail = (
                    f"Evidencia obtenida ({extra.get('probe_mode', 'tcp')})."
                    if banner_text
                    else "Conexión TCP completada sin banner inicial."
                )
                return PortProbeResult(
                    host=clean_host,
                    port=clean_port,
                    state=PortState.CONFIRMED_OPEN,
                    latency_ms=latency_ms,
                    banner=banner_text,
                    evidence_confirmed=evidence_confirmed,
                    detail=detail,
                    extra=extra,
                )
            except ConnectionRefusedError as exc:
                latency_ms = round((time.perf_counter() - start) * 1000, 2)
                return PortProbeResult(
                    host=clean_host,
                    port=clean_port,
                    state=PortState.CLOSED,
                    latency_ms=latency_ms,
                    evidence_confirmed=True,
                    detail=f"Rechazo explícito de conexión: {exc}",
                    extra=extra,
                )
            except (asyncio.TimeoutError, TimeoutError) as exc:
                latency_ms = round((time.perf_counter() - start) * 1000, 2)
                return PortProbeResult(
                    host=clean_host,
                    port=clean_port,
                    state=PortState.FILTERED_OR_AMBIGUOUS,
                    latency_ms=latency_ms,
                    evidence_confirmed=False,
                    detail=f"Timeout / sin respuesta concluyente: {exc or 'timeout'}",
                    extra=extra,
                )
            except OSError as exc:
                latency_ms = round((time.perf_counter() - start) * 1000, 2)
                return PortProbeResult(
                    host=clean_host,
                    port=clean_port,
                    state=PortState.FILTERED_OR_AMBIGUOUS,
                    latency_ms=latency_ms,
                    evidence_confirmed=False,
                    detail=f"Respuesta de red no concluyente (OS/filtrado): {exc}",
                    extra=extra,
                )
            finally:
                await self._close_writer(writer)

    async def scan_ports(self, host: str, ports: List[int]) -> ScanSummary:
        clean_host = (host or "").strip()
        if not clean_host:
            raise ValueError("El parámetro 'host' no puede estar vacío.")

        valid_ports: List[int] = []
        for p in dict.fromkeys(ports):
            try:
                valid_ports.append(_validate_port(p))
            except ValueError:
                continue

        tasks = [self.probe_port(host=clean_host, port=p) for p in valid_ports]
        results = await asyncio.gather(*tasks)

        confirmed_open = [r for r in results if r.state == PortState.CONFIRMED_OPEN]
        filtered_or_ambiguous = [r for r in results if r.state == PortState.FILTERED_OR_AMBIGUOUS]
        closed = [r for r in results if r.state == PortState.CLOSED]

        no_banner_open = sum(1 for r in confirmed_open if not r.banner)
        edge_anomaly = (
            len(confirmed_open) >= self.anomaly_open_threshold
            and no_banner_open >= int(len(confirmed_open) * 0.7)
        )
        anomaly_reason = None
        if edge_anomaly:
            anomaly_reason = (
                f"Posible comportamiento de CDN/WAF/borde o filtrado: {len(confirmed_open)} "
                f"puertos con conexión inicial y {no_banner_open} sin banner distintivo."
            )

        return ScanSummary(
            host=clean_host,
            confirmed_open=confirmed_open,
            filtered_or_ambiguous_count=len(filtered_or_ambiguous),
            closed_count=len(closed),
            edge_anomaly_detected=edge_anomaly,
            anomaly_reason=anomaly_reason,
            total_scanned=len(valid_ports),
            scope_verified=True,
        )

    def scan_ports_sync(self, host: str, ports: List[int]) -> ScanSummary:
        """Ejecuta scan_ports de forma síncrona para integraciones no asíncronas."""
        return _run_coro_sync(self.scan_ports(host=host, ports=ports))
