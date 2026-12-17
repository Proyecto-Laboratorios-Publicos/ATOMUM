#!/usr/bin/env python3
"""
security_runner.py
------------------
Orquesta el flujo completo:
1️⃣ Ejecuta core.security_analyzer
2️⃣ Procesa el JSON con core.engine
3️⃣ Exporta a Word con utils.exporter
"""

from __future__ import annotations

import argparse
from datetime import datetime
import json
import logging
from pathlib import Path
import subprocess
import sys
from typing import Any, List, Optional

# Asegurar que el directorio raíz del repositorio tenga prioridad en sys.path
REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from core.engine import process_security_report
from utils.exporter import export_security_report_to_word

__all__ = ["run_analyzer", "main", "REPO_ROOT"]

# ----------------------------------------------------------------------
# Configuración de logging
# ----------------------------------------------------------------------
log = logging.getLogger("security_runner")
log.setLevel(logging.INFO)
if not log.handlers:
    handler = logging.StreamHandler()
    formatter = logging.Formatter(
        "%(asctime)s | %(levelname)-8s | %(message)s", "%Y-%m-%d %H:%M:%S"
    )
    handler.setFormatter(formatter)
    log.addHandler(handler)


def build_analyzer_cmd(
    target_path: str = ".",
    output_json: Path = REPO_ROOT / "security_report.json",
) -> List[str]:
    """Construye el comando para invocar core.security_analyzer con el intérprete actual."""
    return [
        sys.executable,
        "-m",
        "core.security_analyzer",
        "--path",
        target_path,
        "--format",
        "json",
        "--output",
        str(output_json),
    ]


def run_analyzer(
    target_path: str = ".",
    output_json: Path = REPO_ROOT / "security_report.json",
    timeout_sec: float = 300.0,
) -> Path:
    """Ejecuta el módulo core.security_analyzer y devuelve la ruta del JSON."""
    cmd = build_analyzer_cmd(target_path=target_path, output_json=output_json)
    log.info("Iniciando escaneo de seguridad con core.security_analyzer sobre '%s'…", target_path)
    try:
        subprocess.run(
            cmd,
            check=True,
            cwd=str(REPO_ROOT),
            timeout=max(1.0, float(timeout_sec)),
        )
    except subprocess.TimeoutExpired as exc:
        log.error("Timeout (%ss) excedido ejecutando security_analyzer: %s", timeout_sec, exc)
        raise SystemExit(1) from exc
    except subprocess.CalledProcessError as exc:
        log.error("Fallo al ejecutar security_analyzer (código %s): %s", exc.returncode, exc)
        raise SystemExit(1) from exc
    except OSError as exc:
        log.error("Error de sistema al lanzar security_analyzer: %s", exc)
        raise SystemExit(1) from exc

    if not output_json.is_file():
        log.error("El archivo de salida esperado no se encontró: %s", output_json)
        raise SystemExit(1)

    log.info("Escaneo completado → %s", output_json)
    return output_json


def _parse_args(argv: Optional[List[str]] = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Orquesta el análisis de seguridad, procesamiento y exportación a Word."
    )
    parser.add_argument(
        "--path",
        default=".",
        help="Ruta objetivo a analizar por core.security_analyzer (por defecto: '.').",
    )
    parser.add_argument(
        "--json-output",
        type=Path,
        default=REPO_ROOT / "security_report.json",
        help="Ruta del archivo JSON intermedio de salida.",
    )
    parser.add_argument(
        "--docx-output",
        type=Path,
        default=None,
        help="Ruta destino del informe .docx (por defecto: reports/security_report_<timestamp>.docx).",
    )
    parser.add_argument(
        "--timeout",
        type=float,
        default=300.0,
        help="Tiempo máximo en segundos para el escáner (por defecto: 300).",
    )
    return parser.parse_args(argv)


def main(argv: Optional[List[str]] = None) -> None:
    args = _parse_args(argv)

    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    report_docx: Path = (
        args.docx_output
        if args.docx_output is not None
        else REPO_ROOT / "reports" / f"security_report_{timestamp}.docx"
    )

    # 1️⃣ Ejecutar el escáner
    json_path = run_analyzer(
        target_path=args.path,
        output_json=args.json_output,
        timeout_sec=args.timeout,
    )

    # 2️⃣ Cargar y procesar resultados
    try:
        with json_path.open("r", encoding="utf-8") as f:
            report_data: Any = json.load(f)
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        log.error("No se pudo leer o parsear el JSON de seguridad '%s': %s", json_path, exc)
        raise SystemExit(1) from exc

    if not isinstance(report_data, dict):
        log.error("El JSON de seguridad en '%s' no contiene un objeto raíz válido.", json_path)
        raise SystemExit(1)

    # 2️⃣→3️⃣ Procesar con el motor cognitivo y obtener una lista de alertas
    raw_alerts = process_security_report(report_data)
    alerts: List[dict[str, Any]] = (
        [item for item in raw_alerts if isinstance(item, dict)]
        if isinstance(raw_alerts, list)
        else []
    )

    # 3️⃣ Exportar a Word
    report_docx.parent.mkdir(parents=True, exist_ok=True)
    export_security_report_to_word(report_data, alerts, report_docx)

    log.info("Informe final generado → %s", report_docx)

    # Salida de consola resumida
    if alerts:
        log.warning("Se detectaron %d vulnerabilidades críticas/alto riesgo.", len(alerts))
        for a in alerts:
            sev = a.get("severity", "UNKNOWN")
            alert_id = a.get("id", "N/A")
            title = a.get("title", "Sin título")
            log.warning("- [%s] %s: %s", sev, alert_id, title)
    else:
        log.info("No se encontraron vulnerabilidades críticas o de alto riesgo.")


if __name__ == "__main__":
    main()
