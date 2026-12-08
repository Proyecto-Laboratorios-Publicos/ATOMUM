from __future__ import annotations

import json
import logging
import math
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Union

from core.governance import ActionImpact, GovernanceController
from core.guardrails import enforce_policy

__all__ = ["DataTools"]

logger = logging.getLogger("atomum.skills.data")
DEFAULT_MAX_JSON_BYTES: int = 5 * 1024 * 1024  # 5 MB


def _safe_finite_float(value: Any) -> Optional[float]:
    """Convierte un valor numérico (excluyendo booleanos) a ``float`` finito si es posible.

    Args:
        value (Any): Valor a evaluar y convertir.

    Returns:
        Optional[float]: El valor flotante finito o ``None`` si la conversión no es válida.
    """
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    try:
        numeric: float = float(value)
    except (OverflowError, TypeError, ValueError) as err:
        logger.debug("Fallo al convertir valor a float: %s", err)
        return None
    return numeric if math.isfinite(numeric) else None


class DataTools:
    """Herramientas de procesamiento de datos para ATOMUM v5.0.

    Encapsula lectura segura de archivos JSON y generación de resúmenes
    de métricas/eventos manteniendo 100% de retrocompatibilidad y cumplimiento
    con SafeASTVisitor (sin importaciones restringidas como ``os``).
    """

    governance: Optional[GovernanceController]
    actor_name: str
    max_file_bytes: int

    def __init__(
        self,
        governance: Optional[GovernanceController] = None,
        actor_name: str = "DataTools",
        max_file_bytes: int = DEFAULT_MAX_JSON_BYTES,
    ) -> None:
        """Inicializa la clase ``DataTools`` con los parámetros de control y gobernanza.

        Args:
            governance (Optional[GovernanceController]): Controlador de gobernanza opcional asociado.
            actor_name (str): Identificador del actor que invoca las operaciones.
            max_file_bytes (int): Límite máximo permitido en bytes para leer archivos JSON.
        """
        self.governance = governance
        self.actor_name = actor_name
        try:
            parsed_limit: int = int(max_file_bytes)
        except (OverflowError, TypeError, ValueError) as err:
            logger.warning("Límite de tamaño inválido, usando por defecto: %s", err)
            parsed_limit = DEFAULT_MAX_JSON_BYTES
        self.max_file_bytes = (
            parsed_limit if parsed_limit > 0 else DEFAULT_MAX_JSON_BYTES
        )
        print("📊 [Skills: Data] Herramientas de procesamiento de datos inicializadas.")

    @enforce_policy(impact=ActionImpact.READ_ONLY, action_name="read_json_file")
    def read_json_file(self, file_path: Union[str, Path]) -> Optional[Dict[str, Any]]:
        """Lee y carga datos estructurados de un archivo JSON de forma segura.

        Args:
            file_path (Union[str, Path]): Ruta al archivo JSON a leer. Puede ser una cadena o un
                objeto :class:`pathlib.Path`.

        Returns:
            Optional[Dict[str, Any]]: Un diccionario con el contenido del JSON si la operación tiene éxito
            y la raíz es un objeto JSON, o ``None`` en caso de error.
        """
        path: Path = Path(file_path)

        if not path.is_file():
            msg: str = f"❌ [Skills: Data Error] El archivo '{file_path}' no existe."
            print(msg)
            logger.warning(msg)
            return None

        try:
            file_size: int = path.stat().st_size
            if file_size > self.max_file_bytes:
                msg = (
                    f"❌ [Skills: Data Error] El archivo '{file_path}' excede el límite "
                    f"permitido ({file_size} > {self.max_file_bytes} bytes)."
                )
                print(msg)
                logger.warning(msg)
                return None

            with path.open("r", encoding="utf-8") as f:
                data: Any = json.load(f)

            if not isinstance(data, dict):
                msg = (
                    f"❌ [Skills: Data Error] El JSON en '{file_path}' "
                    "no contiene un objeto raíz (dict)."
                )
                print(msg)
                logger.warning(msg)
                return None

            print(f"✅ [Skills: Data] Archivo JSON leído con éxito: '{file_path}'")
            return data
        except UnicodeDecodeError as ude:
            msg = f"❌ [Skills: Data Error] Error de codificación UTF-8 en '{file_path}': {ude}"
            print(msg)
            logger.error("UnicodeDecodeError leyendo %s: %s", file_path, ude)
        except json.JSONDecodeError as jde:
            msg = f"❌ [Skills: Data Error] No se pudo parsear el JSON: {jde}"
            print(msg)
            logger.error("JSONDecodeError leyendo %s: %s", file_path, jde)
        except OSError as ose:
            msg = f"❌ [Skills: Data Error] Error al abrir/leer el archivo: {ose}"
            print(msg)
            logger.error("OSError leyendo %s: %s", file_path, ose)
        except Exception as e:
            msg = f"❌ [Skills: Data Error] Error inesperado: {e}"
            print(msg)
            logger.exception("Error inesperado leyendo %s", file_path)

        return None

    def summarize_metrics(self, data_list: Optional[Iterable[Any]]) -> Dict[str, Any]:
        """Genera un resumen estadístico y de conteos de una secuencia de eventos o métricas.

        Args:
            data_list (Optional[Iterable[Any]]): Lista o iterable de elementos (diccionarios, números, etc.).

        Returns:
            Dict[str, Any]: Un diccionario con ``total_records``, ``sample_records`` y
            ``numeric_stats`` / ``status_counts`` cuando correspondan.
        """
        items: List[Any] = list(data_list) if data_list is not None else []
        total_items: int = len(items)
        numeric_values: List[float] = []
        status_counts: Dict[str, int] = {}

        for item in items:
            numeric: Optional[float] = _safe_finite_float(item)
            if numeric is not None:
                numeric_values.append(numeric)

            if isinstance(item, dict):
                raw_status: Any = item.get("status") or item.get("severity")
                if raw_status is not None:
                    key: str = str(raw_status).strip().lower()
                    if key:
                        status_counts[key] = status_counts.get(key, 0) + 1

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
        if status_counts:
            summary["status_counts"] = status_counts

        print(f"📈 [Skills: Data] Resumen generado para {total_items} registros.")
        return summary


if __name__ == "__main__":
    tools = DataTools()
    tools.read_json_file("memory/atomum_memory.json")
