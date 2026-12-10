from typing import Any
from security.mitre.mappings import MitreMapping
from security.mitre.tactics import MitreTactic
from security.mitre.techniques import MitreTechnique


class SecurityAnalyzer:
    """Orquestador central para el análisis de seguridad basado en MITRE ATT&CK.

    Correlaciona técnicas detectadas con sus tácticas correspondientes en memoria,
    sin depender de archivos satélite externos.
    """

    def __init__(self, mapping: MitreMapping | None = None) -> None:
        self.mapping = mapping if mapping is not None else MitreMapping()

    def analyze_event(self, technique_id: str) -> dict[str, Any]:
        """Analiza una técnica detectada y devuelve un reporte con las tácticas asociadas.

        Args:
            technique_id: ID de la técnica de MITRE ATT&CK (ej. 'T1046', 'T1003').

        Returns:
            Un diccionario con el ID normalizado, técnica (si está registrada),
            tácticas asociadas y estado del análisis.
        """
        normalized_id = technique_id.strip().upper()
        technique = MitreTechnique.from_id(normalized_id)

        associated_tactics: list[str] = []
        for tactic in MitreTactic:
            mapped = self.mapping.map_tactic_to_technique(tactic.id, normalized_id)
            tactic_matches = bool(mapped) or (
                technique is not None and technique.tactic.lower() == tactic.value.lower()
            )
            if tactic_matches and str(tactic) not in associated_tactics:
                associated_tactics.append(str(tactic))

        return {
            "technique_id": normalized_id,
            "technique_name": technique.value if technique is not None else None,
            "tactics": associated_tactics,
            "status": "threat_identified" if associated_tactics else "unknown_technique",
        }

    def get_mitigation_recommendation(self, technique_id: str) -> str:
        """Obtiene una recomendación de mitigación preliminar basada en la técnica detectada."""
        normalized_id = technique_id.strip().upper()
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
