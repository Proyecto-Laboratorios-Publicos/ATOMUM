from __future__ import annotations

from typing import Any

from security.mitre.mappings import MitreMapping
from security.mitre.tactics import MitreTactic
from security.mitre.techniques import MitreTechnique

__all__ = ["SecurityAnalyzer"]

_SPECIFIC_MITIGATIONS: dict[str, str] = {
    MitreTechnique.NETWORK_SERVICE_DISCOVERY.id: (
        "Restringir exposición de puertos innecesarios, segmentar redes, aplicar reglas de "
        "firewall/WAF y monitorear conexiones entrantes anómalas (T1046)."
    ),
    MitreTechnique.SYSTEM_INFORMATION_DISCOVERY.id: (
        "Limitar banners y metadatos expuestos en servicios, endurecer permisos de lectura y "
        "auditar consultas de inventario o enumeración (T1082)."
    ),
    MitreTechnique.EXPLOIT_PUBLIC_FACING_APPLICATION.id: (
        "Mantener parches de seguridad al día, desplegar WAF con reglas actualizadas, "
        "validar entradas y aislar servicios expuestos (T1190)."
    ),
    MitreTechnique.VALID_ACCOUNTS.id: (
        "Aplicar MFA resistente a phishing, rotación de credenciales, principio de mínimo "
        "privilegio y alertas ante accesos fuera de patrón (T1078)."
    ),
    MitreTechnique.ADVERSARY_IN_THE_MIDDLE.id: (
        "Exigir TLS moderno con HSTS y validación estricta de certificados X.509/CAA, "
        "evitando downgrades o suplantación en red (T1557)."
    ),
    MitreTechnique.NETWORK_SNIFFING.id: (
        "Cifrar todo el tráfico en tránsito con TLS 1.3 y grupos híbridos PQC (ej. "
        "X25519MLKEM768) para mitigar 'Harvest Now, Decrypt Later' y captura pasiva (T1040)."
    ),
    MitreTechnique.WEAKEN_ENCRYPTION.id: (
        "Deshabilitar protocolos obsoletos (SSLv3, TLS 1.0/1.1), suites sin PFS o con RC4/3DES/CBC "
        "y algoritmos de firma débiles como SHA-1 o MD5 (T1600)."
    ),
}


class SecurityAnalyzer:
    """Orquestador central para el análisis de seguridad basado en MITRE ATT&CK.

    Correlaciona técnicas detectadas con sus tácticas correspondientes en memoria,
    sin depender de archivos satélite externos.
    """

    def __init__(self, mapping: MitreMapping | None = None) -> None:
        self.mapping = mapping if mapping is not None else MitreMapping()

    @staticmethod
    def _normalize_technique_id(technique_id: str | MitreTechnique | None) -> str:
        if isinstance(technique_id, MitreTechnique):
            return technique_id.id.strip().upper()
        if not isinstance(technique_id, str):
            return ""
        cleaned = technique_id.strip()
        if not cleaned:
            return ""
        by_id = MitreTechnique.from_id(cleaned)
        if by_id is not None:
            return by_id.id.strip().upper()
        by_name = MitreTechnique.from_name(cleaned)
        if by_name is not None:
            return by_name.id.strip().upper()
        return cleaned.upper()

    def analyze_event(self, technique_id: str | MitreTechnique) -> dict[str, Any]:
        """Analiza una técnica detectada y devuelve un reporte con las tácticas asociadas.

        Args:
            technique_id: ID o nombre de la técnica de MITRE ATT&CK (ej. 'T1046', 'T1003', 'T1600').

        Returns:
            Un diccionario con el ID normalizado, técnica (si está registrada),
            tácticas asociadas y estado del análisis.
        """
        normalized_id = self._normalize_technique_id(technique_id)
        if not normalized_id:
            return {
                "technique_id": "",
                "technique_name": None,
                "tactics": [],
                "tactic_ids": [],
                "status": "invalid_technique",
            }

        technique = MitreTechnique.from_id(normalized_id)

        associated_tactics: list[str] = []
        associated_tactic_ids: list[str] = []

        for tactic in MitreTactic:
            mapped = self.mapping.map_tactic_to_technique(tactic.id, normalized_id)
            tactic_matches = bool(mapped) or (
                technique is not None and technique.tactic.lower() == tactic.value.lower()
            )
            if tactic_matches:
                tactic_label = str(tactic)
                if tactic_label not in associated_tactics:
                    associated_tactics.append(tactic_label)
                if tactic.id not in associated_tactic_ids:
                    associated_tactic_ids.append(tactic.id)

        return {
            "technique_id": normalized_id,
            "technique_name": technique.value if technique is not None else None,
            "tactics": associated_tactics,
            "tactic_ids": associated_tactic_ids,
            "status": "threat_identified" if associated_tactics else "unknown_technique",
        }

    def analyze_events(self, technique_ids: list[str | MitreTechnique]) -> list[dict[str, Any]]:
        """Analiza una secuencia de técnicas de forma determinista sin duplicar resultados."""
        results: list[dict[str, Any]] = []
        seen: set[str] = set()
        for raw_id in technique_ids:
            normalized = self._normalize_technique_id(raw_id)
            if normalized in seen:
                continue
            seen.add(normalized)
            results.append(self.analyze_event(raw_id))
        return results

    def summarize_events(self, technique_ids: list[str | MitreTechnique]) -> dict[str, Any]:
        """Genera un resumen consolidado de técnicas y tácticas a partir de una lista."""
        analyzed = self.analyze_events(technique_ids)
        unique_techniques: list[str] = []
        unique_tactics: list[str] = []
        unique_tactic_ids: list[str] = []

        for item in analyzed:
            tid = item.get("technique_id")
            if tid and tid not in unique_techniques:
                unique_techniques.append(tid)
            for tac in item.get("tactics") or []:
                if tac not in unique_tactics:
                    unique_tactics.append(tac)
            for tac_id in item.get("tactic_ids") or []:
                if tac_id not in unique_tactic_ids:
                    unique_tactic_ids.append(tac_id)

        return {
            "total_unique_techniques": len(unique_techniques),
            "technique_ids": unique_techniques,
            "tactics": unique_tactics,
            "tactic_ids": unique_tactic_ids,
            "events": analyzed,
        }

    def get_mitigation_recommendation(self, technique_id: str | MitreTechnique) -> str:
        """Obtiene una recomendación de mitigación basada en la técnica detectada."""
        normalized_id = self._normalize_technique_id(technique_id)
        if not normalized_id:
            return (
                "Proporcionar un identificador válido de técnica MITRE ATT&CK "
                "para evaluar mitigaciones."
            )

        if normalized_id in _SPECIFIC_MITIGATIONS:
            return _SPECIFIC_MITIGATIONS[normalized_id]

        technique = MitreTechnique.from_id(normalized_id)
        if technique is not None:
            return (
                f"Revisar controles de detección y mitigación para {technique.value} "
                f"({technique.id}) bajo la táctica {technique.tactic} según MITRE ATT&CK."
            )
        return (
            f"Revisar controles de detección y mitigación para la técnica {normalized_id} "
            "según el marco MITRE ATT&CK."
        )
