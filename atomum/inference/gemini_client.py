import os
import json
from typing import Any, Dict, List, Optional
from google import genai
from google.genai import types
from pydantic import BaseModel, Field


class ResponseSchema(BaseModel):
    status: str = Field(description="Estado de la ejecución (ej. 'success' o 'error')")
    summary: str = Field(description="Resumen breve del resultado del procesamiento")
    data_json: str = Field(
        description="Objeto JSON serializado como texto con los datos resultantes del procesamiento"
    )


class GeminiInferenceClient:
    def __init__(self, api_key: Optional[str] = None, model: str = "gemini-2.5-flash") -> None:
        self.api_key = api_key or os.getenv("GEMINI_API_KEY")
        if not self.api_key:
            raise ValueError("La API key para Gemini no ha sido configurada.")
        self.model = model
        self.client = genai.Client(api_key=self.api_key)

    async def run(
        self, prompt: str, payload: Dict[str, Any] | List[Any] | str
    ) -> Dict[str, Any]:
        """Ejecuta la inferencia de forma asíncrona utilizando la API de Google Gemini y response_schema."""
        payload_str = (
            payload if isinstance(payload, str) else json.dumps(payload, ensure_ascii=False)
        )
        full_content = f"{prompt}\n\nDatos del payload:\n{payload_str}"

        system_instruction = (
            "Eres un motor de inferencia que debe responder EXCLUSIVAMENTE con un JSON válido "
            "que respete el esquema definido. Coloca los datos estructurados dentro de 'data_json' "
            "como una cadena JSON válida."
        )

        try:
            response = await self.client.aio.models.generate_content(
                model=self.model,
                contents=full_content,
                config=types.GenerateContentConfig(
                    temperature=0.2,
                    response_mime_type="application/json",
                    response_schema=ResponseSchema,
                    system_instruction=system_instruction,
                ),
            )

            parsed: ResponseSchema = response.parsed
            try:
                parsed_data = json.loads(parsed.data_json)
            except json.JSONDecodeError:
                parsed_data = {"raw": parsed.data_json}

            return {
                "status": parsed.status,
                "summary": parsed.summary,
                "data": parsed_data,
            }

        except Exception as e:
            raise RuntimeError(f"Error al conectar con Gemini API: {e}") from e
