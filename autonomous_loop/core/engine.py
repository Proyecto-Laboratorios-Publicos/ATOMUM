"""
engine.py
---------
CognitiveEngine: Envía el objetivo y el contexto al modelo cognitivo de Groq
para proponer un parche estructurado en formato unified diff.
"""
from typing import Any
import httpx
from atomum.core.config import settings


class InvalidDiffError(ValueError):
    """Se lanza cuando la respuesta del modelo no contiene un diff válido."""


class CognitiveEngine:

    @classmethod
    async def propose_patch(cls, goal: Any) -> str:
        """Solicita al modelo cognitivo un parche en formato unified diff."""
        url = "https://api.groq.com/openai/v1/chat/completions"
        headers = {
            "Authorization": f"Bearer {settings.groq_api_key}",
            "Content-Type": "application/json",
        }

        context_file = goal.context_files[0] if getattr(goal, "context_files", None) else "desconocido"

        prompt = f"""
Actúa como un ingeniero de software autónomo. Analiza el siguiente objetivo y proponé un parche en formato unified diff para solucionarlo.
Objetivo: {goal.description}
Archivo de contexto: {context_file}

Devolvé SOLO el diff unificado válido sin bloques de código markdown, solo el texto plano del diff.
""".strip()

        payload = {
            "model": settings.default_model,
            "messages": [
                {
                    "role": "system",
                    "content": "Eres un experto en refactorización y parches de código en formato unified diff.",
                },
                {"role": "user", "content": prompt},
            ],
            "temperature": 0.1,
        }

        try:
            async with httpx.AsyncClient(timeout=30.0) as client:
                response = await client.post(url, headers=headers, json=payload)
                response.raise_for_status()
                data = response.json()
        except httpx.HTTPError as exc:
            raise RuntimeError(f"Error de red o de la API de Groq al solicitar el parche: {exc}") from exc
        except Exception as exc:
            raise RuntimeError(f"Error inesperado durante la llamada a Groq: {exc}") from exc

        try:
            diff_content = data["choices"][0]["message"]["content"].strip()
        except (KeyError, IndexError, TypeError, AttributeError) as exc:
            raise ValueError(f"Estructura de respuesta inesperada de Groq: {data}") from exc

        # Limpieza preventiva por si el modelo incluyó fences de markdown
        if diff_content.startswith("```"):
            lines = diff_content.splitlines()
            if lines and lines[0].startswith("```"):
                lines = lines[1:]
            if lines and lines[-1].strip() == "```":
                lines = lines[:-1]
            diff_content = "\n".join(lines).strip()

        # Validación básica de unified diff
        has_headers = "--- " in diff_content and "+++ " in diff_content
        has_hunks = "@@ " in diff_content
        if not (has_headers or has_hunks):
            raise InvalidDiffError(
                "La respuesta del modelo no contiene encabezados ni hunks válidos de un unified diff."
            )

        return diff_content
