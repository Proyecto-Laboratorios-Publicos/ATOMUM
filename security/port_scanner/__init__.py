"""Paquete modular de reconocimiento, escaneo TCP, auditoría TLS/PQC e higiene web de ATOMUM."""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

from .core import BannerResult, PortResult, PortScanner
from .detector import HardenedPortDetector, PortProbeResult, PortState, ScanSummary
from .osint_recon import OSINTReconResult, PassiveOSINTRecon
from .tls_auditor import TLSAuditor, TLSAuditResult
from .utils import (
    DEFAULT_TLS_PORTS,
    get_scan_mitre_techniques,
    parse_port_range,
    validate_target,
)
from .web_hygiene import WebHygieneAuditor, WebHygieneFinding

if TYPE_CHECKING:
    from .ui import render_port_scanner_tab

__all__ = [
    "BannerResult",
    "DEFAULT_TLS_PORTS",
    "HardenedPortDetector",
    "OSINTReconResult",
    "PassiveOSINTRecon",
    "PortProbeResult",
    "PortResult",
    "PortScanner",
    "PortState",
    "ScanSummary",
    "TLSAuditor",
    "TLSAuditResult",
    "WebHygieneAuditor",
    "WebHygieneFinding",
    "get_scan_mitre_techniques",
    "parse_port_range",
    "render_port_scanner_tab",
    "validate_target",
]


def __getattr__(name: str) -> Any:
    """Carga perezosa de la interfaz Streamlit para no penalizar imports headless/CLI."""
    if name == "render_port_scanner_tab":
        try:
            from .ui import render_port_scanner_tab

            return render_port_scanner_tab
        except ImportError as exc:
            raise ImportError(
                "No se pudo cargar render_port_scanner_tab desde security.port_scanner.ui: "
                f"{exc}"
            ) from exc
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
