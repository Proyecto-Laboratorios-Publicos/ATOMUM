from typing import Dict, List


class MitreMapping:
    """Gestiona el mapeo entre las tácticas de MITRE ATT&CK, sus técnicas correspondientes y las reglas de detección del SOC autónomo."""

    def __init__(self) -> None:
        # Mapeo completo y estructurado de Tácticas a Técnicas críticas
        self.mappings: Dict[str, List[str]] = {
            "TA0003": ["T1003", "T1098", "T1547"],  # Persistence
            "TA0004": ["T1068", "T1078", "T1548"],  # Privilege Escalation
            "TA0005": ["T1083", "T1027", "T1562"],  # Defense Evasion
            "TA0007": ["T1082", "T1071", "T1012"],  # Discovery
            "TA0009": ["T1213", "T1005", "T1114"],  # Collection
            "TA0040": ["T1531", "T1490"],  # Impact
            "TA0002": ["T1596", "T1204"],  # Execution
        }

    def get_techniques(self, tactic_id: str) -> List[str]:
        """Obtiene una lista de técnicas mapeadas a una táctica específica."""
        return self.mappings.get(tactic_id, [])

    def map_tactic_to_technique(self, tactic_id: str, technique_id: str) -> bool:
        """Verifica si una técnica pertenece a una táctica dada."""
        return technique_id in self.mappings.get(tactic_id, [])

    def add_mapping(self, tactic_id: str, technique_ids: List[str]) -> None:
        """Permite agregar dinámicamente nuevas relaciones durante la ejecución."""
        if tactic_id in self.mappings:
            self.mappings[tactic_id].extend(
                [t for t in technique_ids if t not in self.mappings[tactic_id]]
            )
        else:
            self.mappings[tactic_id] = technique_ids
