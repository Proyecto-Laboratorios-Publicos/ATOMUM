from __future__ import annotations

import json
import re
from typing import Any, Dict, List, Optional, TypedDict

from atomum.interfaces.inference import InferenceEngine
from atomum.interfaces.planning import Planner
from config.settings import settings

try:
    from core.guardrails import PromptInjectionGuard, PromptInjectionViolation
except Exception:
    PromptInjectionGuard = None  # type: ignore[assignment]
    PromptInjectionViolation = ValueError  # type: ignore[assignment]


class Step(TypedDict, total=False):
    """Representa un paso individual del plan generado."""

    step: int
    action: str
    details: Any
    impact: str
    requires_approval: bool


class PlanGenerationError(Exception):
    """Excepción lanzada cuando no se puede generar un plan válido."""

    def __init__(self, message: str, *, cause: Exception | None = None) -> None:
        super().__init__(message)
        self.__cause__ = cause


class CognitivePlanner(Planner):
    """
    Implementación v5.0 de :class:`atomum.interfaces.planning.Planner` que delega
    la generación de planes a un motor de inferencia LLM con sanitización de entrada
    y extracción resiliente de pasos estructurados.

    Parameters
    ----------
    inference_engine: InferenceEngine
        Instancia del motor de inferencia desacoplado que ejecuta peticiones
        contra el modelo LLM.
    enable_prompt_guard: bool, optional
        Activa la verificación previa contra prompt injection sobre ``goal``.
    """

    def __init__(
        self,
        inference_engine: InferenceEngine,
        *,
        enable_prompt_guard: bool = True,
    ) -> None:
        self.inference_engine = inference_engine
        self.enable_prompt_guard = enable_prompt_guard

    @staticmethod
    def _coerce_step_number(raw_step: Any, fallback_idx: int) -> int:
        if isinstance(raw_step, bool) or raw_step is None:
            return fallback_idx
        try:
            return int(float(str(raw_step).strip()))
        except (TypeError, ValueError):
            return fallback_idx

    @classmethod
    def _parse_json_candidates(cls, text: str) -> Optional[Any]:
        """Intenta parsear JSON puro, bloques ```json``` embebidos o arreglos [...] en texto mixto."""
        candidates: List[str] = []
        stripped = text.strip()
        if stripped:
            candidates.append(stripped)

        fenced_blocks = re.findall(
            r"```(?:json)?\s*\n?(.*?)\n?\s*```",
            stripped,
            flags=re.IGNORECASE | re.DOTALL,
        )
        candidates.extend(block.strip() for block in fenced_blocks if block.strip())

        bracket_match = re.search(r"(\[[\s\S]*\]|\{[\s\S]*\})", stripped)
        if bracket_match:
            candidates.append(bracket_match.group(1).strip())

        for candidate in candidates:
            try:
                return json.loads(candidate)
            except (json.JSONDecodeError, TypeError, ValueError):
                continue
        return None

    @classmethod
    def _extract_steps_from_content(cls, raw_content: Any) -> List[Step]:
        """Intenta extraer pasos estructurados desde JSON o bloques Markdown;
        si es texto plano, encapsula el contenido en un paso único compatible.
        """
        if isinstance(raw_content, list) and raw_content:
            steps: List[Step] = []
            for idx, item in enumerate(raw_content, start=1):
                if isinstance(item, dict):
                    step_obj: Step = Step(
                        step=cls._coerce_step_number(item.get("step"), idx),
                        action=str(item.get("action") or f"step_{idx}"),
                        details=item.get("details", item),
                    )
                    if "impact" in item and item["impact"] is not None:
                        step_obj["impact"] = str(item["impact"])
                    if "requires_approval" in item:
                        step_obj["requires_approval"] = bool(item["requires_approval"])
                    steps.append(step_obj)
                else:
                    steps.append(Step(step=idx, action=f"step_{idx}", details=str(item)))
            return steps

        text = str(raw_content).strip()
        parsed = cls._parse_json_candidates(text)
        if isinstance(parsed, list) and parsed:
            return cls._extract_steps_from_content(parsed)
        if isinstance(parsed, dict):
            nested = parsed.get("steps") or parsed.get("plan")
            if isinstance(nested, list) and nested:
                return cls._extract_steps_from_content(nested)

        return [Step(step=1, action="parse_goal", details=raw_content)]

    async def create_plan(self, goal: str, context: Dict[str, Any]) -> List[Step]:
        """
        Genera un plan estructurado basado en el objetivo y el contexto actual.

        Parameters
        ----------
        goal: str
            Descripción del objetivo que se desea alcanzar.
        context: Dict[str, Any]
            Información adicional que puede influir en la generación del plan.

        Returns
        -------
        List[Step]
            Lista de pasos del plan. Cada paso es un diccionario con las claves
            ``step``, ``action`` y ``details``.

        Raises
        ------
        PlanGenerationError
            Si la llamada al motor de inferencia falla, se detecta una inyección
            de instrucciones o la respuesta no contiene los datos esperados.
        """
        if not goal or not str(goal).strip():
            raise PlanGenerationError("El objetivo (goal) para generar el plan no puede estar vacío.")

        clean_goal = str(goal).strip()
        if self.enable_prompt_guard and PromptInjectionGuard is not None:
            try:
                clean_goal = PromptInjectionGuard.sanitize_or_raise(clean_goal)
            except PromptInjectionViolation as sec_exc:
                raise PlanGenerationError(
                    f"Objetivo bloqueado por política de seguridad: {sec_exc}",
                    cause=sec_exc,
                ) from sec_exc

        context_str = ""
        if context:
            try:
                context_str = f"\nContexto operativo: {json.dumps(context, ensure_ascii=False, default=str)}"
            except TypeError:
                context_str = f"\nContexto operativo: {context!r}"

        prompt: str = (
            f"Dado el objetivo: '{clean_goal}', desglosa un plan de pasos secuenciales "
            f"en formato JSON (lista de objetos con 'step', 'action' y 'details').{context_str}"
        )
        payload: Dict[str, Any] = {
            "messages": [{"role": "user", "content": prompt}],
            "temperature": 0.3,
        }

        try:
            response: Dict[str, Any] = await self.inference_engine.run(
                settings.MODEL_NAME, payload
            )
        except Exception as exc:  # pylint: disable=broad-except
            raise PlanGenerationError(
                "Error al ejecutar la inferencia del motor LLM.", cause=exc
            ) from exc

        if not isinstance(response, dict):
            raise PlanGenerationError("Respuesta del motor LLM no es un diccionario.")

        status: str = str(response.get("status", "")).lower()
        if status == "error":
            err_msg = response.get("error_message") or response.get("error") or str(response)
            raise PlanGenerationError(f"El motor LLM reportó un error al planificar: {err_msg}")

        content: Any = (
            response.get("content")
            if response.get("content") is not None
            else response.get("output")
            or response.get("text")
            or response.get("response")
            or response.get("summary")
        )

        if (
            status in ("success", "ok", "partial", "success_adapted")
            and content is not None
            and str(content).strip() != ""
        ):
            return self._extract_steps_from_content(content)

        error_detail: str = (
            f"Respuesta inesperada del motor LLM: {response!r}"
            if response
            else "Respuesta vacía del motor LLM."
        )
        raise PlanGenerationError(error_detail)
