from __future__ import annotations

import asyncio
import inspect
import logging
import os
import signal
import sys
import uuid
from typing import Any, Optional

current_dir = os.path.dirname(os.path.abspath(__file__))
root_dir = os.path.dirname(current_dir)
if root_dir not in sys.path:
    sys.path.insert(0, root_dir)

from autonomous_loop.core.decision import AcceptancePolicy
from autonomous_loop.core.engine import CognitiveEngine
from autonomous_loop.core.feedback import FeedbackCollector
from autonomous_loop.core.guardrails import ASTValidator
from autonomous_loop.core.patch import PatchBuilder
from autonomous_loop.core.test_runner import SandboxTestRunner
from autonomous_loop.core.vcs import GitInterface
from autonomous_loop.github_pr_client import GitHubPRClient
from autonomous_loop.pr_guard import ProtectedPullRequestWorkflow
from core.governance import GovernanceController, ScopePolicy

try:
    from config.settings import settings as _app_settings
except Exception:
    _app_settings = None  # type: ignore[assignment]

try:
    from autonomous_loop.core.scheduler import GoalScheduler  # type: ignore[attr-defined]
except Exception:
    GoalScheduler = None  # type: ignore[assignment]

__all__ = ["autonomous_iteration", "main_loop"]

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
)
logger = logging.getLogger("autonomous_loop")

_STOP_REQUESTED = False


def _handle_stop_signal(signum: int, _frame: Any) -> None:
    global _STOP_REQUESTED
    _STOP_REQUESTED = True
    logger.info("🛑 Señal de detención recibida (%s). Finalizando al término del ciclo...", signum)


def _get_setting(attr_name: str, env_names: tuple[str, ...], default: Any) -> Any:
    """Obtiene un parámetro desde settings o variables de entorno con respaldo seguro."""
    if _app_settings is not None:
        val = getattr(_app_settings, attr_name, None)
        if val is not None:
            resolved = val.get_secret_value() if hasattr(val, "get_secret_value") else val
            if str(resolved).strip():
                return resolved

    for env_key in env_names:
        env_val = os.getenv(env_key, "").strip()
        if env_val:
            return env_val

    return default


async def _maybe_await(value: Any) -> Any:
    """Resuelve el resultado si es awaitable o corrutina."""
    if inspect.isawaitable(value):
        return await value
    return value


def _select_goal() -> Any:
    """Selecciona el siguiente objetivo de auto-mejora si existe un planificador configurado."""
    if GoalScheduler is not None and hasattr(GoalScheduler, "select_next_goal"):
        return GoalScheduler.select_next_goal()

    raise RuntimeError(
        "GoalScheduler no está disponible en el paquete autonomous_loop.core; "
        "define un planificador de objetivos antes de ejecutar autonomous_iteration()."
    )


async def _propose_patch(goal: Any) -> Any:
    """Solicita una propuesta de parche a CognitiveEngine (soportando instancia o clase)."""
    if hasattr(CognitiveEngine, "propose_patch"):
        raw = CognitiveEngine.propose_patch(goal=goal)
        return await _maybe_await(raw)

    engine = CognitiveEngine()
    raw = engine.propose_patch(goal=goal)
    return await _maybe_await(raw)


def _build_patch(diff: Any) -> Any:
    """Construye la propuesta de parche con PatchBuilder."""
    if hasattr(PatchBuilder, "build"):
        try:
            return PatchBuilder.build(diff=diff)
        except TypeError:
            return PatchBuilder().build(diff=diff)
    return PatchBuilder().build(diff=diff)


def _validate_ast(patch_proposal: Any) -> None:
    """Valida el parche mediante ASTValidator."""
    if hasattr(ASTValidator, "validate"):
        try:
            ASTValidator.validate(patch_proposal)
            return
        except TypeError:
            ASTValidator().validate(patch_proposal)
            return
    ASTValidator().validate(patch_proposal)


def _accept_feedback(feedback: Any) -> bool:
    """Evalúa la política de aceptación sobre el feedback de pruebas."""
    policy = AcceptancePolicy()
    if hasattr(policy, "accept"):
        return bool(policy.accept(feedback=feedback))
    return bool(AcceptancePolicy.accept(feedback=feedback))


def _build_governance(github_repo: str) -> GovernanceController:
    clean_repo = (github_repo or "").strip() or GitHubPRClient.DEFAULT_REPO
    domains = ["github.com", clean_repo]
    if "/" in clean_repo:
        owner = clean_repo.split("/", 1)[0].strip()
        if owner and owner not in domains:
            domains.append(owner)
    return GovernanceController(ScopePolicy(allowed_domains=domains))


def _record_loop_event(
    governance: GovernanceController,
    event_type: str,
    target: str,
    details: dict[str, Any],
) -> None:
    if hasattr(governance, "record_event"):
        try:
            governance.record_event(
                event_type=event_type,
                actor="autonomous_loop",
                target=target,
                details=details,
            )
        except Exception:
            pass


def _extract_candidate_code(patch_proposal: Any, repo_path: str) -> Optional[str]:
    for attr in ("candidate_code", "updated_code", "code"):
        val = getattr(patch_proposal, attr, None)
        if isinstance(val, str) and val.strip():
            return val
    rel_path = getattr(patch_proposal, "file_path", None)
    if isinstance(rel_path, str) and rel_path.strip():
        full_path = os.path.join(repo_path, rel_path.lstrip("/"))
        if os.path.isfile(full_path) and full_path.endswith(".py"):
            try:
                with open(full_path, "r", encoding="utf-8") as fh:
                    return fh.read()
            except Exception:
                return None
    return None


async def _sleep_interruptible(seconds: float) -> None:
    """Espera en pasos cortos para responder rápido a señales de detención."""
    remaining = max(0.0, float(seconds))
    step = 1.0
    while remaining > 0.0 and not _STOP_REQUESTED:
        chunk = min(step, remaining)
        await asyncio.sleep(chunk)
        remaining -= chunk


async def autonomous_iteration() -> None:
    """Ejecuta una única iteración del ciclo de auto-mejora."""
    logger.info("🔄 Iniciando nueva iteración del bucle autónomo...")

    repo_path: str = str(_get_setting("repo_path", ("ATOMUM_REPO_PATH",), root_dir))
    default_author: str = str(
        _get_setting(
            "default_author",
            ("GIT_AUTHOR_NAME",),
            "ATOMUM Autonomous Bot <bot@atomum.local>",
        )
    )
    raw_github_repo: str = str(
        _get_setting(
            "github_repo",
            ("GITHUB_REPOSITORY", "ATOMUM_GITHUB_REPO"),
            GitHubPRClient.DEFAULT_REPO,
        )
    ).strip()
    github_repo: str = raw_github_repo if "/" in raw_github_repo else GitHubPRClient.DEFAULT_REPO
    github_token: Optional[str] = _get_setting(
        "github_api_key",
        ("GH_TOKEN", "GITHUB_TOKEN"),
        None,
    )

    governance = _build_governance(github_repo)
    active_ok, halt_reason = governance.emergency_stop.check_active()
    if not active_ok:
        msg = halt_reason or "EmergencyStop activo"
        _record_loop_event(
            governance,
            event_type="loop_blocked_emergency_stop",
            target=github_repo,
            details={"reason": msg},
        )
        logger.warning("🛑 Iteración detenida por EmergencyStop: %s", msg)
        return

    goal = _select_goal()
    goal_desc = " ".join(str(getattr(goal, "description", goal)).split()).strip()
    logger.info("🎯 Objetivo seleccionado: %s", goal_desc)

    diff = await _propose_patch(goal=goal)
    logger.info("🛠️ Parche propuesto por CognitiveEngine.")

    patch_proposal = _build_patch(diff=diff)
    _validate_ast(patch_proposal)
    logger.info("🧱 Parche validado por AST.")

    runner = SandboxTestRunner(repo_path=repo_path)
    diff_path = getattr(patch_proposal, "file_path", patch_proposal)
    feedback_payload = runner.run(diff_path=diff_path)
    logger.info("🧪 Pruebas en sandbox ejecutadas.")

    feedback = FeedbackCollector(test_result=feedback_payload)
    logger.info(feedback.summary())

    if _accept_feedback(feedback=feedback):
        active_ok, halt_reason = governance.emergency_stop.check_active()
        if not active_ok:
            msg = halt_reason or "EmergencyStop activo tras pruebas"
            _record_loop_event(
                governance,
                event_type="loop_blocked_before_push",
                target=github_repo,
                details={"reason": msg, "goal": goal_desc},
            )
            logger.warning("🛑 Publicación detenida por EmergencyStop: %s", msg)
            return

        logger.info("👍 Parche aprobado por la política de aceptación.")
        if not github_token:
            _record_loop_event(
                governance,
                event_type="loop_pr_skipped_no_token",
                target=github_repo,
                details={"goal": goal_desc},
            )
            logger.warning("⚠️ GH_TOKEN / GITHUB_TOKEN no configurado; se omite publicación de PR.")
            return

        git = GitInterface(repo_path=repo_path)
        slug = "".join(ch if ch.isalnum() else "-" for ch in goal_desc.lower()).strip("-")[:20]
        branch_name = f"fix/{slug or 'patch'}-{uuid.uuid4().hex[:6]}"
        git.create_branch(branch_name)
        git.apply_patch(diff_path=diff_path, branch=branch_name)
        git.commit(
            author=default_author,
            message=f"fix: {goal_desc}",
            branch=branch_name,
        )
        git.push()

        pr_client = GitHubPRClient(token=github_token)
        workflow = ProtectedPullRequestWorkflow(
            governance=governance,
            pr_client=pr_client,
            approval_callback=lambda _decision: True,
        )

        body_md = (
            feedback.to_markdown()
            if hasattr(feedback, "to_markdown")
            else str(feedback.summary())
        )
        candidate_code = _extract_candidate_code(patch_proposal, repo_path)
        result = workflow.request_and_create_pr(
            actor="autonomous_agent",
            repo=github_repo,
            head_branch=branch_name,
            base_branch="main",
            title=goal_desc,
            body=body_md,
            candidate_python_code=candidate_code,
            approver="automation_gate",
        )

        if getattr(result, "created", False):
            pr_num = (getattr(result, "pr_info", None) or {}).get("number")
            logger.info("🚀 PR creado con éxito: #%s", pr_num)
        else:
            reason = getattr(getattr(result, "decision", None), "reason", "Motivo no especificado")
            logger.warning("🛑 PR no creado: %s", reason)
    else:
        _record_loop_event(
            governance,
            event_type="loop_patch_rejected",
            target=github_repo,
            details={"goal": goal_desc, "summary": str(feedback.summary())},
        )
        logger.info("🛑 Parche rechazado por la política de aceptación.")

    logger.info("✅ Iteración completada con éxito.")


async def main_loop() -> None:
    """Bucle principal resiliente con backoff exponencial."""
    backoff = 1.0
    while not _STOP_REQUESTED:
        try:
            await autonomous_iteration()
            backoff = 1.0
        except Exception as exc:
            logger.exception("❌ Error inesperado en el bucle: %s", exc)
            if _STOP_REQUESTED:
                break
            await _sleep_interruptible(backoff)
            backoff = min(backoff * 2.0, 60.0)
        else:
            if _STOP_REQUESTED:
                break
            await _sleep_interruptible(30.0)


if __name__ == "__main__":
    signal.signal(signal.SIGINT, _handle_stop_signal)
    if hasattr(signal, "SIGTERM"):
        signal.signal(signal.SIGTERM, _handle_stop_signal)

    logger.info("🚀 Iniciando servicio de Bucle Autónomo ATOMUM...")
    try:
        asyncio.run(main_loop())
    except KeyboardInterrupt:
        logger.info("🛑 Detenido manualmente por el operador.")
