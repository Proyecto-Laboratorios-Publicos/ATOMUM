from typing import Dict, Any
import httpx
from atomum.core.config import settings


class CognitiveEngine:

    @classmethod
    async def propose_patch(cls, goal: Any) -> str:
        """Solicita al modelo cognitivo un parche en formato unified diff."""
        url = "https://api.groq.com/openai/v1/chat/completions"
        headers = {
            "Authorization": f"Bearer {settings.groq_api_key}",
            "Content-Type": "application/json",
        }

        prompt = f"""
        Actúa como un ingeniero de software autónomo. Analiza el siguiente objetivo y aplica un parche en formato unified diff para solucionarlo.
        Objetivo: {goal.description}
        Archivo de contexto: {goal.context_files[0]}
        
        Devuelve SOLO el diff unificado válido sin bloques de código markdown, solo el texto plano del diff.
        """

        payload = {
            "model": settings.default_model,
            "messages": [
                {"role": "system", "content": "Eres un experto en refactorización y parches de código."},
                {"role": "user", "content": prompt},
            ],
            "temperature": 0.1,
        }

        async with httpx.AsyncClient() as client:
            response = client.post(url, headers=headers, json=payload, timeout=30.0)
            response.raise_for_status()
            data = response.json()
            return data["choices"][0]["message"]["content"]
