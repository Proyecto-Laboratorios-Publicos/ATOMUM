#!/usr/bin/env python3
"""
migrate_context.py
------------------
Migra registros JSON desde el directorio legado hacia ContextService.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import logging
from pathlib import Path
import sys
from typing import Any, List, Optional

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from atomum.context.service import ContextService
from atomum.core.logger import get_logger

__all__ = ["migrate_legacy_memory", "main", "REPO_ROOT"]

logger = get_logger("atomum.migration")


async def migrate_legacy_memory(
    legacy_dir: str | Path = "memory",
    *,
    dry_run: bool = False,
) -> dict[str, int]:
    """Migra registros JSON desde el directorio legado hacia ContextService."""
    source_path = Path(legacy_dir)
    if not source_path.is_absolute():
        source_path = (REPO_ROOT / source_path).resolve()

    if not source_path.exists() or not source_path.is_dir():
        logger.warning("Directorio legado '%s' no encontrado. Nada que migrar.", source_path)
        return {"migrated": 0, "failed": 0}

    context_service = ContextService()
    migrated_count = 0
    failed_count = 0

    try:
        json_files = sorted(source_path.glob("*.json"))
        for json_file in json_files:
            if not json_file.is_file():
                continue
            try:
                raw_text = json_file.read_text(encoding="utf-8")
                data: Any = json.loads(raw_text)
                key = f"legacy:{json_file.stem}"
                if dry_run:
                    logger.info("[dry-run] Migraría %s -> %s", json_file.name, key)
                else:
                    await context_service.set(key, data)
                    logger.info("Migrado correctamente: %s -> %s", json_file.name, key)
                migrated_count += 1
            except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
                failed_count += 1
                logger.error("Error leyendo/parseando %s: %s", json_file.name, exc)
            except Exception as exc:
                failed_count += 1
                logger.error("Error migrando %s: %s", json_file.name, exc)
    finally:
        for close_name in ("aclose", "close"):
            closer = getattr(context_service, close_name, None)
            if callable(closer):
                try:
                    res = closer()
                    if asyncio.iscoroutine(res):
                        await res
                except Exception as exc:
                    logger.debug("Error al cerrar ContextService (%s): %s", close_name, exc)

    logger.info(
        "Migración finalizada. Total migrados: %d | Errores: %d",
        migrated_count,
        failed_count,
    )
    return {"migrated": migrated_count, "failed": failed_count}


def _parse_args(argv: Optional[List[str]] = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Migra archivos JSON legados hacia ContextService."
    )
    parser.add_argument(
        "--legacy-dir",
        default="memory",
        help="Directorio que contiene los archivos JSON legados (por defecto: 'memory').",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Simula la migración sin escribir en ContextService.",
    )
    return parser.parse_args(argv)


def main(argv: Optional[List[str]] = None) -> None:
    args = _parse_args(argv)
    stats = asyncio.run(
        migrate_legacy_memory(legacy_dir=args.legacy_dir, dry_run=args.dry_run)
    )
    if stats.get("failed", 0) > 0:
        raise SystemExit(1)


if __name__ == "__main__":
    main()
