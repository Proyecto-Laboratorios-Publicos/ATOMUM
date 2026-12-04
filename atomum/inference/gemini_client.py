import os
import json
from typing import Any, Dict, List
from google import genai
from google.genai import types
from atomum.core.config import settings
from pydantic import BaseModel, Field

# Definimos el esquema base esperado para la respuesta
class ResponseSchema(BaseModel):
    status: str = Field(description="Estado de la ejecución")
    data: Dict[str, Any] = Field(description="Datos resultantes del procesamiento")

class GeminiInferenceClient:
    def __init__(self) -> None:
        self.api_key = os.getenv("GEMINI_API_KEY")
        if not self.api_key:
            raise ValueError("La API key para Gemini no ha sido configurada.")
        self.client = genai.Client(api_key=self.api_key)

    async def run(self, prompt: str, payload: Dict[str, Any] | List[Any] | str) -> Dict[str, Any]:
        """Ejecuta la inferencia de forma asíncrona utilizando la API de Google Gemini y response_schema."""
        full_content = f"{prompt}\n\nDatos del payload:\n{str(payload)}"
        
        system_instruction = (
            "Eres un motor de inferencia que debe responder EXCLUSIVAMENTE con un JSON plano. "
            "La respuesta debe respetar el esquema definido."
        )
        
        try:
            response = await self.client.aio.models.generate_content(
                model='gemini-3.5-flash-lite',
                contents=full_content,
                config=types.GenerateContentConfig(
                    temperature=0.7,
                    response_mime_type="application/json",
                    response_schema=ResponseSchema,
                    system_instruction=system_instruction
                )
            )
            
            # Al usar response_schema, la librería deserializa directamente usando Pydantic
            return json.loads(response.text)
        except Exception as e:
            raise RuntimeError(f"Error al conectar con Gemini API: {e}")
