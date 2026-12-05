import json
from typing import Any, Dict, List, Optional
from google import genai
from google.genai import types
from config.settings import settings


class GeminiInferenceClient:
    def __init__(
        self, api_key: Optional[str] = None, model: str = settings.MODEL_NAME
    ) -> None:
        raw_key = api_key or (
            settings.GEMINI_API_KEY.get_secret_value()
            if settings.GEMINI_API_KEY
            else None
        )
        if not raw_key:
            raise ValueError("La API key para Gemini no ha sido configurada.")
        self.api_key = raw_key
        self.model = model
        self.client = genai.Client(api_key=self.api_key)

    async def run(
        self,
        prompt: str,
        payload: Dict[str, Any] | List[Any] | str,
    ) -> Dict[str, Any]:
        """Ejecuta la inferencia soportando tanto salida de texto/código como JSON estructurado."""
        payload_str = (
            payload
            if isinstance(payload, str)
            else json.dumps(payload, ensure_ascii=False)
        )
        is_code_or_chat = "```python" in payload_str or isinstance(payload, dict) and "messages" in payload

        try:
            if is_code_or_chat:
                # Modo directo para Consola Cognitiva y generación de código en Auto-Mejora
                messages = payload.get("messages", []) if isinstance(payload, dict) else []
                sys_msg = next((m["content"] for m in messages if m.get("role") == "system"), None)
                user_msg = next(
                    (m["content"] for m in reversed(messages) if m.get("role") == "user"),
                    payload_str,
                )

                response = await self.client.aio.models.generate_content(
                    model=self.model,
                    contents=user_msg,
                    config=types.GenerateContentConfig(
                        temperature=0.2,
                        system_instruction=sys_msg,
                    ),
                )
                text_out = response.text or ""
                return {
                    "status": "ok",
                    "output": text_out,
                    "text": text_out,
                    "summary": text_out[:200],
                    "data": {"raw": text_out},
                }

            # Modo estructurado JSON para tareas analíticas
            full_content = f"{prompt}\n\nDatos del payload:\n{payload_str}"
            system_instruction = (
                "Eres un motor de inferencia técnico de precisión para la plataforma ATOMUM. "
                "Tu única salida permitida es un único objeto JSON válido en texto plano, sin bloques Markdown. "
                "El objeto JSON raíz debe contener EXACTAMENTE estas tres claves: "
                "'status' ('ok', 'partial' o 'error'), 'summary' (máximo 2 oraciones) y "
                "'data_json' (string JSON válido serializado)."
            )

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
                parsed = {"status": "ok", "summary": "Respuesta recibida", "data_json": raw_text}

            raw_data_json = parsed.get("data_json", "{}")
            if isinstance(raw_data_json, dict):
                parsed_data = raw_data_json
            else:
                try:
                    parsed_data = json.loads(str(raw_data_json))
                except json.JSONDecodeError:
                    parsed_data = {"raw": str(raw_data_json)}

            formatted_output = f"**{parsed.get('summary', '')}**\n\n```json\n{json.dumps(parsed_data, indent=2, ensure_ascii=False)}\n```"
            return {
                "status": parsed.get("status", "ok"),
                "summary": parsed.get("summary", ""),
                "data": parsed_data,
                "output": formatted_output,
                "text": formatted_output,
            }
        except Exception as e:
            raise RuntimeError(f"Error al conectar con Gemini API: {e}") from e
