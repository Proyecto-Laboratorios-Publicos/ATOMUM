"""scheduler.py
------------
GoalScheduler: Determina las áreas del código que necesitan mejora
basándose en objetivos pendientes (improvement.json / tasks.json),
existencia real de archivos y deuda técnica priorizada.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
import json
import os
from pathlib import Path
from typing import Any, Dict, List, Optional


@dataclass
class Goal:
    """Representa un objetivo técnico concreto para el ciclo autónomo."""

    id: str
    description: str
    context_files: List[str]
    summary: str
    target_file: Optional[str] = None
    source: str = "fallback"
    metadata: Dict[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if not self.target_file and self.context_files:
            self.target_file = self.context_files[0]


class GoalScheduler:
    """Planificador de objetivos prioritarios de auto-mejora para ATOMUM."""

    DEFAULT_IMPROVEMENT_FILE = "improvement.json"
    DEFAULT_TASKS_FILE = "tasks.json"

    FALLBACK_GOALS: List[Dict[str, Any]] = [
        {
            "id": "goal-001",
            "description": "Mejorar tipado estático, manejo explícito de excepciones y docstrings en skills/data_tools.py manteniendo 100% de compatibilidad.",
            "context_files": ["skills/data_tools.py"],
            "summary": "Endurecer tipado y manejo de errores en DataTools",
        },
        {
            "id": "goal-002",
            "description": "Mejorar la robustez del manejo de excepciones y observabilidad en los motores de ejecución.",
            "context_files": ["core/engine.py", "core/guardrails.py"],
            "summary": "Refactorizar manejo de errores y excepciones en el motor",
        },
        {
            "id": "goal-003",
            "description": "Reforzar validación de entradas y cobertura de pruebas unitarias en herramientas de archivos y sistema.",
            "context_files": ["skills/file_tools.py", "skills/system_tools.py"],
            "summary": "Fortalecer validaciones defensivas en skills de sistema",
        },
    ]

    @staticmethod
    def _filter_existing_files(paths: List[str], repo_root: str = ".") -> List[str]:
        """Conserva únicamente rutas relativas válidas que existan en el repositorio."""
        valid: List[str] = []
        root = Path(repo_root).resolve()
        for raw_path in paths:
            if not raw_path or not isinstance(raw_path, str):
                continue
            cleaned = raw_path.strip().lstrip("./")
            candidate = (root / cleaned).resolve()
            if root in candidate.parents and candidate.is_file():
                valid.append(cleaned)
        return valid

    @staticmethod
    def _load_json_entries(file_path: str) -> List[Dict[str, Any]]:
        """Carga entradas estructuradas desde un JSON (lista o dict con 'goals'/'tasks')."""
        if not os.path.isfile(file_path):
            return []
        try:
            with open(file_path, "r", encoding="utf-8") as fh:
                data = json.load(fh)
        except Exception:
            return []

        if isinstance(data, list):
            return [item for item in data if isinstance(item, dict)]
        if isinstance(data, dict):
            for key in ("goals", "improvements", "tasks", "items"):
                seq = data.get(key)
                if isinstance(seq, list):
                    return [item for item in seq if isinstance(item, dict)]
        return []

    @classmethod
    def _goal_from_entry(
        cls,
        entry: Dict[str, Any],
        *,
        source: str,
        repo_root: str = ".",
    ) -> Goal:
        """Convierte un diccionario de improvement.json o tasks.json en un Goal."""
        raw_id = str(entry.get("id") or f"{source}-auto").strip()
        description = str(
            entry.get("description")
            or entry.get("goal")
            or entry.get("task")
            or "Optimizar calidad y resiliencia del módulo."
        ).strip()
        summary = str(entry.get("summary") or entry.get("title") or description[:80]).strip()

        raw_files: List[str] = []
        if isinstance(entry.get("context_files"), list):
            raw_files.extend(str(f) for f in entry["context_files"])
        for single_key in ("target_file", "file", "path"):
            if entry.get(single_key):
                raw_files.insert(0, str(entry[single_key]))

        # Deduplicar preservando orden y filtrar existencia real
        deduped = list(dict.fromkeys(raw_files))
        existing_files = cls._filter_existing_files(deduped, repo_root=repo_root)
        if not existing_files:
            existing_files = cls._filter_existing_files(
                ["skills/data_tools.py", "core/engine.py"], repo_root=repo_root
            ) or ["skills/data_tools.py"]

        return Goal(
            id=raw_id,
            description=description,
            context_files=existing_files,
            summary=summary,
            target_file=existing_files[0],
            source=source,
            metadata={
                "priority": entry.get("priority", "normal"),
                "status": entry.get("status", "pending"),
            },
        )

    @classmethod
    def select_next_goal(
        cls,
        *,
        repo_root: str = ".",
        improvement_file: str = DEFAULT_IMPROVEMENT_FILE,
        tasks_file: str = DEFAULT_TASKS_FILE,
    ) -> Goal:
        """Selecciona el siguiente objetivo prioritario de mejora."""
        imp_path = os.path.join(repo_root, improvement_file)
        for entry in cls._load_json_entries(imp_path):
            status = str(entry.get("status", "pending")).strip().lower()
            if status in ("pending", "queued", "open"):
                return cls._goal_from_entry(entry, source="improvement.json", repo_root=repo_root)

        tasks_path = os.path.join(repo_root, tasks_file)
        for entry in cls._load_json_entries(tasks_path):
            status = str(entry.get("status", "pending")).strip().lower()
            has_target = any(entry.get(k) for k in ("target_file", "context_files", "file"))
            if status == "pending" and has_target:
                return cls._goal_from_entry(entry, source="tasks.json", repo_root=repo_root)

        # Fallback: selecciona el primer objetivo de respaldo con archivos existentes
        for fallback in cls.FALLBACK_GOALS:
            valid_files = cls._filter_existing_files(
                fallback["context_files"], repo_root=repo_root
            )
            if valid_files:
                return Goal(
                    id=fallback["id"],
                    description=fallback["description"],
                    context_files=valid_files,
                    summary=fallback["summary"],
                    target_file=valid_files[0],
                    source="fallback",
                )

        return Goal(
            id="goal-001",
            description="Mejorar la robustez del manejo de excepciones en los motores de ejecución.",
            context_files=["core/engine.py", "core/guardrails.py"],
            summary="Refactorizar manejo de errores y excepciones en el motor",
            target_file="core/engine.py",
            source="fallback",
        )

    @classmethod
    def mark_goal_status(
        cls,
        goal_id: str,
        new_status: str,
        *,
        repo_root: str = ".",
        improvement_file: str = DEFAULT_IMPROVEMENT_FILE,
    ) -> bool:
        """Actualiza atómicamente el estado de un objetivo en improvement.json."""
        imp_path = os.path.join(repo_root, improvement_file)
        if not os.path.isfile(imp_path):
            return False

        try:
            with open(imp_path, "r", encoding="utf-8") as fh:
                raw_data = json.load(fh)
        except Exception:
            return False

        items = raw_data if isinstance(raw_data, list) else (
            raw_data.get("goals") or raw_data.get("improvements") or []
        )
        updated = False
        for item in items:
            if isinstance(item, dict) and str(item.get("id")) == str(goal_id):
                item["status"] = new_status
                item["updated_at"] = datetime.now(timezone.utc).isoformat()
                updated = True
                break

        if not updated:
            return False

        tmp_path = f"{imp_path}.tmp"
        with open(tmp_path, "w", encoding="utf-8") as fh:
            json.dump(raw_data, fh, indent=2, ensure_ascii=False)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp_path, imp_path)
        return True
