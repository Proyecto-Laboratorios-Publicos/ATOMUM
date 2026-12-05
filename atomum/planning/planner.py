from __future__ import annotations

import json
import re
from typing import Any, Dict, List, TypedDict

from atomum.interfaces.inference import InferenceEngine
from atomum.interfaces.planning import Planner
from config.settings import settings


class Step(TypedDict, total=False):
    """Representa un paso individual del plan generado."""

    step: int
    action: str
    details: Any


class PlanGenerationError(Exception):
    """Excepción lanzada cuando no se puede generar un plan válido."""

    def __init__(self, message: str, *, cause: Exception | None = None) -> None:
        super().__init__(message)
        self.__cause__ = cause


class CognitivePlanner(Planner):
    """
    Implementación de :class:`atomum.interfaces.planning.Planner` que delega
    la generación de planes a un motor de inferencia LLM.

    Parameters
    ----------
    inference_engine: InferenceEngine
        Instancia del motor de inferencia desacoplado que ejecuta peticiones
        contra el modelo LLM.

    Notes
    -----
    La clase es completamente asíncrona; el método :meth:`create_plan` debe
    invocarse dentro de un bucle de eventos ``asyncio``.
    """

    def __init__(self, inference_engine: InferenceEngine) -> None:
        self.inference_engine = inference_engine

    @staticmethod
    def _extract_steps_from_content(raw_content: Any) -> List[Step]:
        """Intenta extraer pasos estructurados desde JSON o bloques Markdown;
        si es texto plano, encapsula el contenido en un paso único compatible.
        """
        if isinstance(raw_content, list) and raw_content:
            steps: List[Step] = []
            for idx, item in enumerate(raw_content, start=1):
                if isinstance(item, dict):
                    steps.append(
                        Step(
                            step=int(item.get("step", idx)),
                            action=str(item.get("action", f"step_{idx}")),
                            details=item.get("details", item),
                        )
                    )
                else:
                    steps.append(Step(step=idx, action=f"step_{idx}", details=str(item)))
            return steps

        text = str(raw_content).strip()
        cleaned = re.sub(r"^```(?:json)?\s*|\s*```$", "", text, flags=re.IGNORECASE | re.DOTALL).strip()

        try:
            parsed = json.loads(cleaned)
            if isinstance(parsed, list) and parsed:
                return CognitivePlanner._extract_steps_from_content(parsed)
            if isinstance(parsed, dict):
                nested = parsed.get("steps") or parsed.get("plan")
                if isinstance(nested, list) and nested:
                    return CognitivePlanner._extract_steps_from_content(nested)
        except (json.JSONDecodeError, TypeError, ValueError):
            pass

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
            Si la llamada al motor de inferencia falla o la respuesta no contiene
            los datos esperados.
        """
        if not goal or not str(goal).strip():
            raise PlanGenerationError("El objetivo (goal) para generar el plan no puede estar vacío.")

        context_str = ""
        if context:
            try:
                context_str = f"\nContexto operativo: {json.dumps(context, ensure_ascii=False)}"
            except TypeError:
                context_str = f"\nContexto operativo: {context!r}"

        prompt: str = (
            f"Dado el objetivo: '{goal}', desglosa un plan de pasos secuenciales "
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

        if status in ("success", "ok", "partial", "success_adapted") and content is not None and str(content).strip() != "":
            return self._extract_steps_from_content(content)

        error_detail: str = (
            f"Respuesta inesperada del motor LLM: {response!r}"
            if response
            else "Respuesta vacía del motor LLM."
        )
        raise PlanGenerationError(error_detail)
