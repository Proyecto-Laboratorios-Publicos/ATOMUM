import logging
from typing import Any, Dict
from atomum.interfaces.inference import InferenceEngine
from atomum.inference.gemini_client import GeminiInferenceClient
from config.settings import settings

logger = logging.getLogger(__name__)

if not logger.handlers:
    handler = logging.StreamHandler()
    formatter = logging.Formatter(fmt="%(asctime)s - %(name)s - %(levelname)s - %(message)s")
    handler.setFormatter(formatter)
    logger.addHandler(handler)
    logger.setLevel(logging.INFO)


class InferenceService(InferenceEngine):
    """Servicio de inferencia que delega la ejecución al cliente subyacente.
    Se ha ampliado el manejo de excepciones para capturar fallos de red, límites de cuota y cualquier otro error inesperado.
    """

    def __init__(self, client: InferenceEngine | None = None) -> None:
        if client:
            self.client = client
        elif settings.GEMINI_API_KEY:
            self.client = GeminiInferenceClient(settings.GEMINI_API_KEY.get_secret_value())
        else:
            self.client = None

    async def run(self, model_id: str, payload: Dict[str, Any]) -> Dict[str, Any]:
        """Orquesta y valida la ejecución de la inferencia a través del motor configurado.
        Fuerza globalmente el uso del modelo activo para evitar llamadas a modelos deprecados.
        """
        active_model = settings.MODEL_NAME

        if not payload:
            error_msg = "El payload está vacío."
            logger.error(error_msg)
            return {"status": "error", "error_message": error_msg}

        messages = payload.get("messages", [])
        if not messages:
            error_msg = "El payload no contiene mensajes para procesar."
            logger.error(error_msg)
            return {"status": "error", "error_message": error_msg}

        if not self.client:
            error_msg = "El cliente de inferencia no está configurado (falta API Key de Gemini)."
            logger.error(error_msg)
            return {"status": "error", "error_message": error_msg}

        try:
            result = await self.client.run(active_model, payload)
            
            # Validación adaptativa: garantiza que el resultado sea siempre un diccionario
            if not isinstance(result, dict):
                logger.warning("La respuesta del motor LLM no es un diccionario. Adaptando estructura...")
                result = {"adapted_response": result, "status": "success_adapted"}
            return result

        except ConnectionError as exc:
            logger.exception("Error de conexión al intentar ejecutar la inferencia.")
            return {
                "status": "error",
                "error_type": "connection_error",
                "error_message": str(exc) or "Error de conexión al servicio de inferencia.",
            }
        except TimeoutError as exc:
            logger.exception("Timeout al ejecutar la inferencia.")
            return {
                "status": "error",
                "error_type": "timeout",
                "error_message": str(exc) or "La solicitud de inferencia excedió el tiempo máximo permitido.",
            }
        except RuntimeError as exc:
            logger.exception("Error interno del motor de inferencia.")
            return {
                "status": "error",
                "error_type": "runtime_error",
                "error_message": str(exc) or "Error interno del motor.",
            }
        except Exception as exc:
            logger.exception("Error inesperado al ejecutar la inferencia.")
            return {
                "status": "error",
                "error_type": "unexpected_error",
                "error_message": str(exc) or "Ocurrió un error inesperado al procesar la inferencia.",
            }
