"""Módulo de correlación MITRE ATT&CK en memoria para el SOC autónomo de ATOMUM.

Expone:
- `MitreTactic`: tácticas oficiales de MITRE ATT&CK (`TAxxxx`).
- `MitreTechnique`: técnicas normalizadas en memoria (`Txxxx`) con su táctica asociada.
- `MitreMapping`: relaciones táctica-técnica en memoria sin archivos satélite.
- `SecurityAnalyzer`: orquestador de correlación y recomendaciones preliminares.
"""

from __future__ import annotations

try:
    from .mappings import MitreMapping
    from .securityanalyzer import SecurityAnalyzer
    from .tactics import MitreTactic
    from .techniques import MitreTechnique
except ImportError as exc:
    raise ImportError(
        f"Error al inicializar el paquete de correlación MITRE (security.mitre): {exc}"
    ) from exc

__all__ = [
    "MitreTactic",
    "MitreTechnique",
    "MitreMapping",
    "SecurityAnalyzer",
]
