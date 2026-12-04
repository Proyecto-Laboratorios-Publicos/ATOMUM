import json
import os
from typing import Any, Dict, List, Optional

from google import genai
from google.genai import types


class GeminiInferenceClient:
    def __init__(
        self,
        api_key: Optional[str] = None,
        model: str = "gemini-2.5-flash",
    ) -> None:
        self.api_key = api_key or os.getenv("GEMINI_API_KEY")
        if not self.api_key:
            raise ValueError("La API key para Gemini no ha sido configurada.")
        self.model = model
        self.client = genai.Client(api_key=self.api_key)

    async def run(
        self,
        prompt: str,
        payload: Dict[str, Any] | List[Any] | str,
    ) -> Dict[str, Any]:
        """Ejecuta la inferencia de forma asíncrona solicitando un JSON estructurado."""
        payload_str = (
            payload
            if isinstance(payload, str)
            else json.dumps(payload, ensure_ascii=False)
        )
        full_content = f"{prompt}\n\nDatos del payload:\n{payload_str}"
        system_instruction = (
            "Eres un motor de inferencia que debe responder EXCLUSIVAMENTE con un objeto JSON válido "
            "con las claves 'status', 'summary' y 'data_json'. "
            "Coloca los datos estructurados dentro de 'data_json' como una cadena JSON válida."
        )

        try:
            response = await self.client.aio.models.generate_content(
                model=self.model,
                contents=full_content,
                config=types.GenerateContentConfig(
                    temperature=0.2,
                    response_mime_type="application/json",
                    system_instruction=system_instruction,
                ),
            )

            raw_text = response.text or "{}"
            try:
                parsed = json.loads(raw_text)
            except json.JSONDecodeError:
                parsed = {
                    "status": "ok",
                    "summary": "Respuesta recibida en formato texto",
                    "data_json": raw_text,
                }

            if not isinstance(parsed, dict):
                parsed = {
                    "status": "ok",
                    "summary": "Respuesta recibida",
                    "data_json": json.dumps(parsed, ensure_ascii=False),
                }

            raw_data_json = parsed.get("data_json", "{}")
            if isinstance(raw_data_json, dict):
                parsed_data = raw_data_json
            else:
                try:
                    parsed_data = json.loads(str(raw_data_json))
                except json.JSONDecodeError:
                    parsed_data = {"raw": str(raw_data_json)}

            return {
                "status": parsed.get("status", "ok"),
                "summary": parsed.get("summary", ""),
                "data": parsed_data,
            }
        except Exception as e:
            raise RuntimeError(f"Error al conectar con Gemini API: {e}") from e
