from __future__ import annotations

"""Paquete principal de seguridad, correlación MITRE ATT&CK y auditoría de ATOMUM.

Opera íntegramente en memoria y sobre catálogos locales sin requerir archivos satélite.
"""

from .cve_cbom import (
    CBOMAnalyzer,
    CBOMAsset,
    CPEMatch,
    OfflineCPERepository,
    ServiceEnrichmentResult,
    enrich_service_finding,
)
from .mitigation import (
    CRYPTO_FINDING_MITRE_MAP,
    HIGH_IMPACT_TECHNIQUES,
    SCAN_SIGNAL_MITRE_MAP,
    MitigationEngine,
    MitigationPlan,
)
from .mitre import (
    MitreMapping,
    MitreTactic,
    MitreTechnique,
    SecurityAnalyzer,
)
from .port_scanner.core import PortScanner

__all__ = [
    "PortScanner",
    "SecurityAnalyzer",
    "MitreTactic",
    "MitreTechnique",
    "MitreMapping",
    "MitigationEngine",
    "MitigationPlan",
    "HIGH_IMPACT_TECHNIQUES",
    "CRYPTO_FINDING_MITRE_MAP",
    "SCAN_SIGNAL_MITRE_MAP",
    "OfflineCPERepository",
    "CBOMAnalyzer",
    "CBOMAsset",
    "CPEMatch",
    "ServiceEnrichmentResult",
    "enrich_service_finding",
]
