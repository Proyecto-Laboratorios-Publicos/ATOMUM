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

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
)
logger = logging.getLogger("autonomous_loop")

_STOP_REQUESTED = False


def _handle_stop_signal(signum: int, _frame: Any) -> None:
    global _STOP_REQUESTED
    _STOP_REQUESTED = True
    logger.info(f"🛑 Señal de detención recibida ({signum}). Finalizando al término del ciclo...")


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
    github_repo: str = str(
        _get_setting(
            "github_repo",
            ("GITHUB_REPOSITORY", "ATOMUM_GITHUB_REPO"),
            GitHubPRClient.DEFAULT_REPO,
        )
    )
    github_token: Optional[str] = _get_setting(
        "github_api_key",
        ("GH_TOKEN", "GITHUB_TOKEN"),
        None,
    )

    goal = _select_goal()
    goal_desc = str(getattr(goal, "description", goal)).strip()
    logger.info(f"🎯 Objetivo seleccionado: {goal_desc}")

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
        logger.info("👍 Parche aprobado por la política de aceptación.")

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
        owner = github_repo.split("/", 1)[0]
        governance = GovernanceController(
            ScopePolicy(allowed_domains=["github.com", owner])
        )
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
        result = workflow.request_and_create_pr(
            actor="autonomous_agent",
            repo=github_repo,
            head_branch=branch_name,
            base_branch="main",
            title=goal_desc,
            body=body_md,
            approver="automation_gate",
        )

        if getattr(result, "created", False):
            pr_num = (getattr(result, "pr_info", None) or {}).get("number")
            logger.info(f"🚀 PR creado con éxito: #{pr_num}")
        else:
            reason = getattr(getattr(result, "decision", None), "reason", "Motivo no especificado")
            logger.warning(f"🛑 PR no creado: {reason}")
    else:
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
            logger.exception(f"❌ Error inesperado en el bucle: {exc}")
            await asyncio.sleep(backoff)
            backoff = min(backoff * 2.0, 60.0)
        else:
            if _STOP_REQUESTED:
                break
            await asyncio.sleep(30.0)


if __name__ == "__main__":
    signal.signal(signal.SIGINT, _handle_stop_signal)
    if hasattr(signal, "SIGTERM"):
        signal.signal(signal.SIGTERM, _handle_stop_signal)

    logger.info("🚀 Iniciando servicio de Bucle Autónomo ATOMUM...")
    try:
        asyncio.run(main_loop())
    except KeyboardInterrupt:
        logger.info("🛑 Detenido manualmente por el operador.")
