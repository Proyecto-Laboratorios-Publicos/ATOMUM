import os
import json
from typing import Any, Dict, List
from google import genai
from google.genai import types
from atomum.core.config import settings

class GeminiInferenceClient:
    def __init__(self) -> None:
        self.api_key = os.getenv("GEMINI_API_KEY")
        if not self.api_key:
            raise ValueError("La API key para Gemini no ha sido configurada.")
        self.client = genai.Client(api_key=self.api_key)

    async def run(self, prompt: str, payload: Dict[str, Any] | List[Any] | str) -> Dict[str, Any]:
        """Ejecuta la inferencia de forma asíncrona utilizando la API de Google Gemini."""
        full_content = f"{prompt}\n\nDatos del payload:\n{str(payload)}"
        
        system_instruction = (
            "Eres un motor de inferencia que debe responder EXCLUSIVAMENTE con un JSON plano. "
            "No incluyas introducciones, bloques de código markdown (```json), ni notas explicativas. "
            "La respuesta debe ser solo el objeto JSON con las claves y valores solicitados."
        )
        
        try:
            response = await self.client.aio.models.generate_content(
                model='gemini-3.5-flash-lite',
                contents=full_content,
                config=types.GenerateContentConfig(
                    temperature=0.7,
                    response_mime_type="application/json",
                    system_instruction=system_instruction
                )
            )
            
            # Limpieza adicional por si el modelo incluye markdown a pesar de la instrucción
            text = response.text.strip()
            if text.startswith("```json"):
                text = text[7:]
            if text.endswith("```"):
                text = text[:-3]
            text = text.strip()
                
            return json.loads(text)
        except Exception as e:
            raise RuntimeError(f"Error al conectar con Gemini API: {e}")
