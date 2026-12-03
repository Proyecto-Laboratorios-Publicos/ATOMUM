"""engine.py
---------
CognitiveEngine: Envía el objetivo y el contexto al modelo cognitivo de Gemini para proponer un parche estructurado en formato unified diff.
"""

from typing import Any
from google import genai
from google.genai import types
from atomum.core.config import settings

class InvalidDiffError(ValueError):
    """Se lanza cuando la respuesta del modelo no contiene un diff válido."""

class CognitiveEngine:

    @classmethod
    async def propose_patch(cls, goal: Any) -> str:
        """Solicita al modelo cognitivo un parche en formato unified diff."""
        client = genai.Client(api_key=settings.gemini_api_key)
        
        context_file = goal.context_files[0] if getattr(goal, "context_files", None) else "desconocido"
        
        prompt = f"""Actúa como un ingeniero de software autónomo. Analiza el siguiente objetivo y proponé un parche en formato unified diff para solucionarlo.
Objetivo: {goal.description}
Archivo de contexto: {context_file}
Devolvé SOLO el diff unificado válido sin bloques de código markdown, solo el texto plano del diff."""

        try:
            response = await client.models.generate_content_async(
                model=settings.MODEL_NAME,
                contents=prompt,
                config=types.GenerateContentConfig(
                    temperature=0.1, # Temperatura baja para mayor precisión en la generación de código
                )
            )
            return response.text
        except Exception as e:
            raise RuntimeError(f"Error al generar el parche con Gemini API: {e}")
