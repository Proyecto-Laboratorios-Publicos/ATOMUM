from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Union

from core.governance import ActionImpact, GovernanceController
from core.guardrails import enforce_policy

__all__ = ["DataTools"]


class DataTools:
    """
    Herramientas de procesamiento de datos para ATOMUM v5.0.

    Encapsula lectura segura de archivos JSON y generación de resúmenes
    de métricas/eventos manteniendo 100% de retrocompatibilidad y cumplimiento
    con SafeASTVisitor (sin importaciones restringidas como ``os``).
    """

    def __init__(
        self,
        governance: Optional[GovernanceController] = None,
        actor_name: str = "DataTools",
    ) -> None:
        """Inicializa la clase mostrando un mensaje informativo."""
        self.governance: Optional[GovernanceController] = governance
        self.actor_name: str = actor_name
        print("📊 [Skills: Data] Herramientas de procesamiento de datos inicializadas.")

    @enforce_policy(impact=ActionImpact.READ_ONLY, action_name="read_json_file")
    def read_json_file(self, file_path: Union[str, Path]) -> Optional[Dict[str, Any]]:
        """
        Lee y carga datos estructurados de un archivo JSON de forma segura.

        Args:
            file_path: Ruta al archivo JSON a leer. Puede ser una cadena o un
                objeto :class:`pathlib.Path`.

        Returns:
            Un diccionario con el contenido del JSON si la operación tiene éxito
            y la raíz es un objeto JSON, o ``None`` en caso de error.
        """
        path: Path = Path(file_path)

        if not path.is_file():
            print(f"❌ [Skills: Data Error] El archivo '{file_path}' no existe.")
            return None

        try:
            with path.open("r", encoding="utf-8") as f:
                data: Any = json.load(f)
            if not isinstance(data, dict):
                print(
                    f"❌ [Skills: Data Error] El JSON en '{file_path}' no contiene un objeto raíz (dict)."
                )
                return None
            print(f"✅ [Skills: Data] Archivo JSON leído con éxito: '{file_path}'")
            return data
        except json.JSONDecodeError as jde:
            print(f"❌ [Skills: Data Error] No se pudo parsear el JSON: {jde}")
        except OSError as ose:
            print(f"❌ [Skills: Data Error] Error al abrir/leer el archivo: {ose}")
        except Exception as e:
            print(f"❌ [Skills: Data Error] Error inesperado: {e}")

        return None

    def summarize_metrics(self, data_list: Optional[Iterable[Any]]) -> Dict[str, Any]:
        """
        Genera un resumen de una secuencia de eventos o métricas.

        Args:
            data_list: Lista o iterable de elementos (diccionarios, números, etc.).

        Returns:
            Un diccionario con ``total_records``, ``sample_records`` y
            ``numeric_stats`` (si hay valores numéricos).
        """
        items: List[Any] = list(data_list) if data_list is not None else []
        total_items: int = len(items)
        numeric_values: List[float] = [
            float(x) for x in items if isinstance(x, (int, float)) and not isinstance(x, bool)
        ]

        summary: Dict[str, Any] = {
            "total_records": total_items,
            "sample_records": items[:3] if total_items > 0 else [],
        }
        if numeric_values:
            summary["numeric_stats"] = {
                "min": min(numeric_values),
                "max": max(numeric_values),
                "avg": round(sum(numeric_values) / len(numeric_values), 4),
            }

        print(f"📈 [Skills: Data] Resumen generado para {total_items} registros.")
        return summary


if __name__ == "__main__":
    tools = DataTools()
    tools.read_json_file("memory/atomum_memory.json")
