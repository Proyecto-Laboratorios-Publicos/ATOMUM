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
DEFAULT_MAX_JSON_BYTES = 5 * 1024 * 1024  # 5 MB
DEFAULT_METRICS_DECIMALS = 6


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
        numeric = float(value)
    except (OverflowError, TypeError, ValueError) as err:
        logger.debug("Fallo al convertir valor a float: %s", err)
        return None
    return numeric if math.isfinite(numeric) else None


def _percentile_linear(sorted_values: List[float], pct: float) -> float:
    """Calcula un percentil [0, 100] con interpolación lineal sobre una lista ya ordenada."""
    n = len(sorted_values)
    if n == 0:
        return 0.0
    if n == 1:
        return sorted_values[0]
    clamped = max(0.0, min(100.0, float(pct)))
    pos = (clamped / 100.0) * (n - 1)
    lower = math.floor(pos)
    upper = math.ceil(pos)
    if lower == upper:
        return sorted_values[lower]
    weight = pos - lower
    return sorted_values[lower] * (1.0 - weight) + sorted_values[upper] * weight


class DataTools:
    """Herramientas de procesamiento de datos para ATOMUM v5.0.

    Encapsula lectura segura de archivos JSON y generación de resúmenes
    de métricas/eventos con agregación numérica estable y cumplimiento
    con SafeASTVisitor (sin importaciones restringidas como ``os``).
    """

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
        self.governance: Optional[GovernanceController] = governance
        self.actor_name: str = actor_name
        try:
            parsed_limit = int(max_file_bytes)
        except (OverflowError, TypeError, ValueError) as err:
            logger.warning("Límite de tamaño inválido, usando por defecto: %s", err)
            parsed_limit = DEFAULT_MAX_JSON_BYTES
        self.max_file_bytes: int = (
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
        if not str(file_path).strip():
            msg = "❌ [Skills: Data Error] La ruta del archivo JSON está vacía."
            print(msg)
            logger.warning(msg)
            return None

        path: Path = Path(file_path)

        if not path.is_file():
            msg = f"❌ [Skills: Data Error] El archivo '{file_path}' no existe."
            print(msg)
            logger.warning(msg)
            return None

        try:
            file_size = path.stat().st_size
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

    def summarize_metrics(
        self,
        data_list: Optional[Iterable[Any]],
        *,
        decimals: int = DEFAULT_METRICS_DECIMALS,
    ) -> Dict[str, Any]:
        """Genera un resumen estadístico estable de una secuencia de eventos o métricas.

        Utiliza acumulación de una pasada (Welford) para media y dispersión, junto con
        percentiles (p50, p95) y métricas robustas frente a valores atípicos (IQR, MAD).

        Args:
            data_list (Optional[Iterable[Any]]): Lista o iterable de elementos.
            decimals (int): Cantidad de decimales para redondear métricas flotantes.

        Returns:
            Dict[str, Any]: Diccionario con ``total_records``, ``sample_records`` y,
            cuando aplique, ``numeric_stats`` y ``status_counts``.
        """
        safe_decimals = max(0, min(12, int(decimals))) if not isinstance(decimals, bool) else DEFAULT_METRICS_DECIMALS
        items: List[Any] = list(data_list) if data_list is not None else []
        total_items: int = len(items)

        w_count = 0
        w_mean = 0.0
        w_m2 = 0.0
        w_min: Optional[float] = None
        w_max: Optional[float] = None
        numeric_values: List[float] = []
        status_counts: Dict[str, int] = {}

        for item in items:
            numeric = _safe_finite_float(item)
            if numeric is not None:
                numeric_values.append(numeric)
                w_count += 1
                delta = numeric - w_mean
                w_mean += delta / w_count
                delta2 = numeric - w_mean
                w_m2 += delta * delta2
                w_min = numeric if w_min is None or numeric < w_min else w_min
                w_max = numeric if w_max is None or numeric > w_max else w_max

            if isinstance(item, dict):
                raw_status = item.get("status") or item.get("severity")
                if raw_status is not None:
                    key = str(raw_status).strip().lower()
                    if key:
                        status_counts[key] = status_counts.get(key, 0) + 1

        summary: Dict[str, Any] = {
            "total_records": total_items,
            "sample_records": items[:3] if total_items > 0 else [],
        }

        if w_count > 0 and w_min is not None and w_max is not None:
            variance = w_m2 / w_count
            std_dev = math.sqrt(max(0.0, variance))
            sorted_vals = sorted(numeric_values)
            p50 = _percentile_linear(sorted_vals, 50.0)
            p95 = _percentile_linear(sorted_vals, 95.0)
            q25 = _percentile_linear(sorted_vals, 25.0)
            q75 = _percentile_linear(sorted_vals, 75.0)
            iqr = q75 - q25
            abs_devs = sorted(abs(v - p50) for v in sorted_vals)
            mad = _percentile_linear(abs_devs, 50.0)

            summary["numeric_stats"] = {
                "count": w_count,
                "min": round(w_min, safe_decimals),
                "max": round(w_max, safe_decimals),
                "avg": round(w_mean, safe_decimals),
                "std": round(std_dev, safe_decimals),
                "p50": round(p50, safe_decimals),
                "p95": round(p95, safe_decimals),
                "iqr": round(iqr, safe_decimals),
                "mad": round(mad, safe_decimals),
            }

        if status_counts:
            summary["status_counts"] = status_counts

        print(f"📈 [Skills: Data] Resumen generado para {total_items} registros.")
        return summary


if __name__ == "__main__":
    tools = DataTools()
    tools.read_json_file("memory/atomum_memory.json")
