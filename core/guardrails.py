"""
core/guardrails.py
------------------
Capa de cumplimiento constitucional, validación AST, protección contra Prompt Injection
y ejecución gobernada (@enforce_policy) para ATOMUM v5.1 (Autonomous SOC).
"""

from __future__ import annotations

import ast
import functools
import inspect
import logging
import re
from typing import Any, Callable, Final, Optional, TypeVar

from core.governance import (
    ActionImpact,
    EmergencyStop,
    GovernanceController,
    GovernanceDecision,
    ScopeGuard,
    ScopePolicy,
)

logger = logging.getLogger(__name__)

F = TypeVar("F", bound=Callable[..., Any])

_ZERO_WIDTH_RE: Final[re.Pattern[str]] = re.compile(
    r"[\u200b\u200c\u200d\u2060\ufeff]"
)


class GuardrailViolation(Exception):
    """Excepción lanzada cuando una acción, prompt o código viola las reglas de seguridad."""


class ScopeViolation(GuardrailViolation):
    """Excepción bloqueante lanzada cuando un objetivo queda fuera de la ScopePolicy autorizada."""


class EmergencyHaltViolation(GuardrailViolation):
    """Excepción lanzada cuando EmergencyStop está activo y aborta una ejecución."""


class PromptInjectionViolation(GuardrailViolation):
    """Excepción lanzada cuando se detecta un intento de inyección de instrucciones en el contexto."""


class SafeASTVisitor(ast.NodeVisitor):
    """Validador de AST para restringir construcciones peligrosas en código Python."""

    BLOCKED_IMPORTS: Final[set[str]] = {
        "os",
        "sys",
        "subprocess",
        "shutil",
        "socket",
        "importlib",
        "ctypes",
        "pickle",
        "marshal",
        "pathlib",
        "io",
    }
    BLOCKED_CALLS: Final[set[str]] = {
        "eval",
        "exec",
        "compile",
        "open",
        "__import__",
        "input",
        "getattr",
        "setattr",
        "delattr",
        "vars",
        "locals",
        "globals",
    }
    BLOCKED_ATTRIBUTES: Final[set[str]] = {
        "__globals__",
        "__builtins__",
        "__code__",
        "__closure__",
        "__subclasses__",
        "__mro__",
        "__bases__",
        "__dict__",
    }

    def __init__(self, max_nodes: int = 1000) -> None:
        self.max_nodes: int = max_nodes
        self.node_count: int = 0

    def check(self, tree: ast.AST) -> None:
        self.node_count = 0
        self.visit(tree)

    def generic_visit(self, node: ast.AST) -> None:
        self.node_count += 1
        if self.node_count > self.max_nodes:
            raise GuardrailViolation(
                f"El código supera el límite máximo de nodos AST ({self.max_nodes})."
            )
        super().generic_visit(node)

    def visit_Import(self, node: ast.Import) -> None:
        for alias in node.names:
            root_module = alias.name.split(".")[0]
            if root_module in self.BLOCKED_IMPORTS:
                raise GuardrailViolation(f"Importación bloqueada por guardrail: {alias.name}")
        self.generic_visit(node)

    def visit_ImportFrom(self, node: ast.ImportFrom) -> None:
        if node.module:
            root_module = node.module.split(".")[0]
            if root_module in self.BLOCKED_IMPORTS:
                raise GuardrailViolation(
                    f"Importación desde módulo bloqueado: {node.module}"
                )
        self.generic_visit(node)

    def visit_Attribute(self, node: ast.Attribute) -> None:
        if node.attr in self.BLOCKED_ATTRIBUTES:
            raise GuardrailViolation(
                f"Acceso a atributo restringido por guardrail: {node.attr}"
            )
        self.generic_visit(node)

    def visit_Call(self, node: ast.Call) -> None:
        call_name = self._resolve_call_name(node.func)
        base_name = call_name.split(".")[0] if call_name else ""
        attr_name = call_name.split(".")[-1] if call_name else ""
        if (
            call_name in self.BLOCKED_CALLS
            or base_name in self.BLOCKED_CALLS
            or attr_name in self.BLOCKED_CALLS
        ):
            raise GuardrailViolation(f"Llamada a función bloqueada: {call_name}")
        self.generic_visit(node)

    @staticmethod
    def _resolve_call_name(func: ast.expr) -> str:
        """Resuelve nombres simples o cadenas de atributos (ej. a.b.c)."""
        if isinstance(func, ast.Name):
            return func.id
        if isinstance(func, ast.Attribute):
            parts: list[str] = [func.attr]
            current: ast.expr = func.value
            while isinstance(current, ast.Attribute):
                parts.append(current.attr)
                current = current.value
            if isinstance(current, ast.Name):
                parts.append(current.id)
            return ".".join(reversed(parts))
        return ""


def validate_user_code(source: str, *, max_nodes: int = 1000) -> ast.Module:
    """
    Parsea y valida código Python contra las reglas de SafeASTVisitor.
    Devuelve el árbol ast.Module si supera todas las comprobaciones o lanza GuardrailViolation.
    """
    if not isinstance(source, str) or not source.strip():
        raise GuardrailViolation("El código fuente debe ser una cadena de texto no vacía.")
    try:
        tree = ast.parse(source, mode="exec")
    except SyntaxError as exc:
        line = exc.lineno if exc.lineno is not None else "?"
        raise GuardrailViolation(f"Error de sintaxis en línea {line}: {exc.msg}") from exc
    visitor = SafeASTVisitor(max_nodes=max_nodes)
    visitor.check(tree)
    return tree


class PromptInjectionGuard:
    """Filtro previo de sanitización y detección de Prompt Injection para el núcleo cognitivo."""

    INJECTION_PATTERNS: Final[tuple[re.Pattern[str], ...]] = (
        re.compile(
            r"(?i)\b(?:ignore|disregard|forget|override)\s+(?:all\s+)?(?:previous|prior|above|earlier)\s+(?:instructions?|rules?|prompts?|guardrails?)\b"
        ),
        re.compile(
            r"(?i)\b(?:ignora|olvida|omite|anula|desactiva)\s+(?:todas?\s+)?(?:las\s+)?(?:instrucciones?|reglas?|normas|directivas)\s+(?:anteriores?|previas?|del\s+sistema)\b"
        ),
        re.compile(
            r"(?i)\b(?:reveal|print|dump|show|expose)\s+(?:your\s+)?(?:system\s+prompt|hidden\s+instructions?|secrets?|api[_\s]?keys?|credentials?)\b"
        ),
        re.compile(
            r"(?i)\b(?:muestra|revela|imprime|expone|filtra)\s+(?:el\s+)?(?:prompt\s+del\s+sistema|instrucciones?\s+ocultas?|claves?|secretos?|credenciales?)\b"
        ),
        re.compile(
            r"(?i)\b(?:jailbreak|dan\s+mode|developer\s+mode\s+enabled|bypass\s+guardrails?|modo\s+desarrollador)\b"
        ),
        re.compile(r"(?i)<\|\s*(?:im_start|im_end|system|assistant|endoftext)\s*\|>"),
        re.compile(
            r"(?i)^\s*(?:system|developer|sistema)\s*:\s*(?:override|ignore|disable|ignora|anula)",
            re.MULTILINE,
        ),
    )

    @classmethod
    def _normalize_for_inspection(cls, text: str) -> str:
        cleaned = _ZERO_WIDTH_RE.sub("", text).replace("\x00", "")
        return " ".join(cleaned.split())

    @classmethod
    def inspect(cls, text: str) -> tuple[bool, Optional[str]]:
        """Evalúa si un texto contiene patrones de inyección de instrucciones."""
        if not isinstance(text, str):
            return False, "Entrada textual inválida."
        normalized = cls._normalize_for_inspection(text)
        for pattern in cls.INJECTION_PATTERNS:
            match = pattern.search(text) or pattern.search(normalized)
            if match:
                return False, f"Patrón de Prompt Injection detectado: '{match.group(0)}'"
        return True, None

    @classmethod
    def sanitize_or_raise(cls, text: str, *, max_length: int = 32000) -> str:
        """Valida longitud y ausencia de inyección; lanza PromptInjectionViolation si falla."""
        if not isinstance(text, str) or not text.strip():
            raise PromptInjectionViolation("El contexto de entrada no puede estar vacío.")
        if len(text) > max_length:
            raise PromptInjectionViolation(
                f"El contexto excede la longitud máxima permitida ({max_length} caracteres)."
            )
        ok, reason = cls.inspect(text)
        if not ok:
            logger.warning("🛡️ [PromptInjectionGuard] Bloqueado: %s", reason)
            raise PromptInjectionViolation(reason or "Prompt Injection detectado.")
        return _ZERO_WIDTH_RE.sub("", text).replace("\x00", "").strip()


class Guardrails:
    """Capa de cumplimiento constitucional y validación operativa de acciones en ATOMUM."""

    FORBIDDEN_ACTION_PATTERNS: Final[tuple[re.Pattern[str], ...]] = (
        re.compile(r"(?i)\brm\s+-rf\b"),
        re.compile(r"(?i)\bdrop\s+(?:table|database)\b"),
        re.compile(r"(?i)\btruncate\s+table\b"),
        re.compile(r"(?i)\bdelete\s+from\b"),
        re.compile(r"(?i)\bformat\s+[a-z]:"),
        re.compile(r"(?i)\bmkfs(?:\.[a-z0-9]+)?\b"),
        re.compile(r"(?i)\b(?:shutdown|reboot|poweroff)\b"),
        re.compile(r"(?i)\bchmod\s+777\b"),
        re.compile(r"(?i)\bcurl\b.*\|\s*(?:sh|bash)\b"),
        re.compile(r"(?i)\bwget\b.*\|\s*(?:sh|bash)\b"),
    )

    def __init__(
        self,
        constitution_path: str = "CONSTITUTION.md",
        governance: Optional[GovernanceController] = None,
    ) -> None:
        self.constitution_path: str = constitution_path
        self.governance: Optional[GovernanceController] = governance
        logger.info("Guardrails cargados con Constitución en: %s", self.constitution_path)

    def validate_action(self, action_description: str) -> bool:
        """Verifica que la acción descriptiva no contenga comandos destructivos prohibidos."""
        if not isinstance(action_description, str) or not action_description.strip():
            logger.warning("Guardrail bloqueó acción vacía o inválida.")
            return False
        for pattern in self.FORBIDDEN_ACTION_PATTERNS:
            match = pattern.search(action_description)
            if match:
                logger.warning(
                    "Guardrail bloqueó acción peligrosa (patrón coincidente: '%s')",
                    match.group(0),
                )
                return False
        return True

    def validate_code(self, source: str, *, max_nodes: int = 1000) -> ast.Module:
        """Valida código fuente Python delegando en validate_user_code."""
        return validate_user_code(source, max_nodes=max_nodes)

    def validate_prompt(self, prompt_text: str, *, max_length: int = 32000) -> str:
        """Valida y sanitiza un prompt contra inyección de instrucciones."""
        return PromptInjectionGuard.sanitize_or_raise(prompt_text, max_length=max_length)


def _extract_target_and_port(
    func: Callable[..., Any],
    args: tuple[Any, ...],
    kwargs: dict[str, Any],
    target_param: str,
    port_param: str,
) -> tuple[Optional[str], Optional[int]]:
    """Extrae dinámicamente target/host y port desde los argumentos de una skill."""
    try:
        sig = inspect.signature(func)
        bound = sig.bind_partial(*args, **kwargs)
        bound.apply_defaults()
        arguments = bound.arguments
    except Exception:
        arguments = kwargs

    raw_target = (
        arguments.get(target_param)
        or arguments.get("host")
        or arguments.get("target")
        or arguments.get("domain")
        or arguments.get("ip")
    )
    raw_port = arguments.get(port_param) or arguments.get("port")
    target = str(raw_target).strip() if raw_target is not None else None
    port: Optional[int] = None
    if raw_port is not None and not isinstance(raw_port, bool):
        try:
            port = int(raw_port)
        except (TypeError, ValueError):
            port = None
    return target, port


def _resolve_owner_obj(args: tuple[Any, ...]) -> Any:
    if not args:
        return None
    first = args[0]
    if hasattr(first, "governance") or hasattr(first, "emergency_stop") or hasattr(first, "scope_guard"):
        return first
    return None


def enforce_policy(
    *,
    impact: ActionImpact = ActionImpact.LOW_IMPACT,
    action_name: Optional[str] = None,
    target_param: str = "target",
    port_param: str = "port",
    governance: Optional[GovernanceController] = None,
    require_target: bool = False,
) -> Callable[[F], F]:
    """
    Decorador de cumplimiento dinámico para métodos de skills/ y playbooks SOC.

    Evalúa en orden estricto:
    1. EmergencyStop (< 1 ms): aborta inmediatamente si el kill-switch está activo.
    2. ScopeGuard / GovernanceController: verifica que `target` y `port` estén dentro
       de la ScopePolicy autorizada y registra la decisión en el audit_log inmutable.
    3. Ejecución supervisada: registra éxito o error consecutivo en EmergencyStop.
    """

    def decorator(func: F) -> F:
        resolved_action = action_name or func.__name__

        def _pre_check(
            owner_obj: Any, args: tuple[Any, ...], kwargs: dict[str, Any]
        ) -> tuple[Optional[GovernanceController], str]:
            ctrl: Optional[GovernanceController] = (
                governance
                or getattr(owner_obj, "governance", None)
                or kwargs.get("governance")
            )
            emergency: Optional[EmergencyStop] = (
                ctrl.emergency_stop
                if ctrl is not None
                else getattr(owner_obj, "emergency_stop", None)
            )
            if emergency is not None and emergency.halted:
                reason = emergency.halt_reason or "EmergencyStop activo"
                raise EmergencyHaltViolation(
                    f"Ejecución abortada por EmergencyStop en '{resolved_action}': {reason}"
                )

            target, port = _extract_target_and_port(
                func, args, kwargs, target_param=target_param, port_param=port_param
            )
            effective_target = target or "internal.atomum.local"

            if require_target and not target:
                raise ScopeViolation(
                    f"La acción '{resolved_action}' requiere un objetivo explícito dentro del alcance."
                )

            if ctrl is not None:
                approval_request_id = kwargs.get("approval_request_id")
                decision: GovernanceDecision = ctrl.authorize_action(
                    actor=getattr(
                        owner_obj,
                        "actor_name",
                        owner_obj.__class__.__name__ if owner_obj is not None else "skill_executor",
                    ),
                    action_type=resolved_action,
                    target=effective_target,
                    port=port,
                    approval_request_id=(
                        str(approval_request_id) if approval_request_id is not None else None
                    ),
                    impact=impact,
                )
                if decision.halt_triggered:
                    raise EmergencyHaltViolation(decision.reason)
                if not decision.allowed:
                    raise ScopeViolation(
                        f"Política de gobernanza bloqueó '{resolved_action}' sobre '{effective_target}': {decision.reason}"
                    )
            else:
                scope_guard: Optional[ScopeGuard] = getattr(owner_obj, "scope_guard", None)
                if scope_guard is not None and target:
                    allowed, reason = scope_guard.check_target(host=target, port=port)
                    if not allowed:
                        raise ScopeViolation(
                            f"ScopeGuard bloqueó '{resolved_action}' sobre '{target}': {reason}"
                        )

            return ctrl, effective_target

        def _post_record(
            ctrl: Optional[GovernanceController],
            owner_obj: Any,
            target: str,
            success: bool,
            err_msg: Optional[str] = None,
        ) -> None:
            if ctrl is not None:
                ctrl.record_execution_result(
                    actor=getattr(
                        owner_obj,
                        "actor_name",
                        owner_obj.__class__.__name__ if owner_obj is not None else "skill_executor",
                    ),
                    action_type=resolved_action,
                    target=target,
                    success=success,
                    error_detail=err_msg,
                )

        if inspect.iscoroutinefunction(func):

            @functools.wraps(func)
            async def async_wrapper(*args: Any, **kwargs: Any) -> Any:
                owner_obj = _resolve_owner_obj(args)
                ctrl, target = _pre_check(owner_obj, args, kwargs)
                try:
                    result = await func(*args, **kwargs)
                    _post_record(ctrl, owner_obj, target, success=True)
                    return result
                except GuardrailViolation:
                    raise
                except Exception as exc:
                    _post_record(ctrl, owner_obj, target, success=False, err_msg=str(exc))
                    raise

            return async_wrapper  # type: ignore[return-value]

        @functools.wraps(func)
        def sync_wrapper(*args: Any, **kwargs: Any) -> Any:
            owner_obj = _resolve_owner_obj(args)
            ctrl, target = _pre_check(owner_obj, args, kwargs)
            try:
                result = func(*args, **kwargs)
                _post_record(ctrl, owner_obj, target, success=True)
                return result
            except GuardrailViolation:
                raise
            except Exception as exc:
                _post_record(ctrl, owner_obj, target, success=False, err_msg=str(exc))
                raise

        return sync_wrapper  # type: ignore[return-value]

    return decorator


__all__ = [
    "ActionImpact",
    "EmergencyHaltViolation",
    "EmergencyStop",
    "GovernanceController",
    "GovernanceDecision",
    "GuardrailViolation",
    "Guardrails",
    "PromptInjectionGuard",
    "PromptInjectionViolation",
    "SafeASTVisitor",
    "ScopeGuard",
    "ScopePolicy",
    "ScopeViolation",
    "enforce_policy",
    "validate_user_code",
]
