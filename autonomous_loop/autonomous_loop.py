import asyncio
import signal
import sys
import logging
import uuid
from atomum.core.config import settings
from autonomous_loop.core.scheduler import GoalScheduler, Goal
from autonomous_loop.core.engine import CognitiveEngine
from autonomous_loop.core.patch import PatchBuilder
from autonomous_loop.core.guardrails import ASTValidator
from autonomous_loop.core.test_runner import SandboxTestRunner
from autonomous_loop.core.feedback import FeedbackCollector
from autonomous_loop.core.decision import AcceptancePolicy
from autonomous_loop.core.vcs import GitInterface
from autonomous_loop.github_pr_client import GitHubPRClient
from autonomous_loop.pr_guard import ProtectedPullRequestWorkflow
from core.governance import GovernanceController, ScopePolicy

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(name)s: %(message)s")
logger = logging.getLogger("autonomous_loop")

def _handle_sigterm():
    logger.info("SIGTERM recibido – cerrando bucle autónomo de forma limpia.")
    sys.exit(0)

try:
    signal.signal(signal.SIGTERM, lambda *_: _handle_sigterm())
except ValueError:
    logger.warning("No se pudo configurar el manejador SIGTERM; es posible que no estemos en el hilo principal.")

async def autonomous_iteration():
    """Ejecuta una única iteración del ciclo de auto-mejora."""
    logger.info("🔄 Iniciando nueva iteración del bucle autónomo...")
    
    goal: Goal = GoalScheduler.select_next_goal()
    logger.info(f"🎯 Objetivo seleccionado: {goal.description}")
    
    diff = await CognitiveEngine.propose_patch(goal=goal)
    logger.info("🛠️ Parche propuesto por CognitiveEngine.")
    
    patch_proposal = PatchBuilder.build(diff=diff)
    ASTValidator.validate(patch_proposal)
    logger.info("🧱 Parche validado por AST.")
    
    runner = SandboxTestRunner(repo_path=settings.repo_path)
    feedback_payload = runner.run(diff_path=patch_proposal.file_path)
    logger.info("🧪 Pruebas en sandbox ejecutadas.")
    
    feedback = FeedbackCollector(test_result=feedback_payload)
    logger.info(feedback.summary())
    
    policy = AcceptancePolicy()
    if policy.accept(feedback=feedback):
        logger.info("👍 Parche aprobado por la política de aceptación.")
        
        git = GitInterface(repo_path=settings.repo_path)
        branch_name = f"fix/{goal.description.replace(' ', '-').lower()[:20]}-{uuid.uuid4().hex[:6]}"
        git.create_branch(branch_name, create_new=True)
        git.apply_patch(diff_path=patch_proposal.file_path, branch=branch_name)
        git.commit(author=settings.default_author, message=f"fix: {goal.description}", branch=branch_name)
        git.push()
        
        pr_client = GitHubPRClient(token=settings.github_api_key)
        governance = GovernanceController(ScopePolicy(allowed_domains=["github.com", settings.github_repo.split('/')[0]]))
        workflow = ProtectedPullRequestWorkflow(governance=governance, pr_client=pr_client, approval_callback=lambda _decision: True)
        
        result = workflow.request_and_create_pr(
            actor="autonomous_agent",
            repo=settings.github_repo,
            head_branch=git.get_current_branch(),
            base_branch="main",
            title=goal.description,
            body=feedback.to_markdown(),
            approver="automation_gate"
        )
        if result.created:
            logger.info(f"🚀 PR creado con éxito: # {result.pr_info.get('number')}")
        else:
            logger.warning(f"🛑 PR no creado: {result.decision.reason}")
    else:
        logger.info("🛑 Parche rechazado por la política de aceptación.")
    logger.info("✅ Iteración completada con éxito.")

async def main_loop():
    backoff = 1
    while True:
        try:
            await autonomous_iteration()
            backoff = 1
        except Exception as exc:
            logger.exception(f"❌ Error inesperado en el bucle: {exc}")
            await asyncio.sleep(backoff)
            backoff = min(backoff * 2, 60)
        else:
            await asyncio.sleep(30)

if __name__ == "__main__":
    logger.info("🚀 Iniciando servicio de Bucle Autónomo ATOMUM...")
    try:
        asyncio.run(main_loop())
    except KeyboardInterrupt:
        logger.info("🛑 Detenido manualmente por el operador.")
