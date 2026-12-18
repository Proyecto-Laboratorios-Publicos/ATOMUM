from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Callable, Dict, Optional, Protocol

from core.governance import (
    ActionImpact,
    GovernanceController,
    GovernanceDecision,
)
from core.guardrails import validate_user_code

__all__ = [
    "PullRequestClient",
    "PRGuardResult",
    "ProtectedPullRequestWorkflow",
]


class PullRequestClient(Protocol):
    """Adaptador para crear un Pull Request en VCS (GitHub API, Git CLI, etc.)."""

    def create_pull_request(
        self,
        repo: str,
        head_branch: str,
        base_branch: str,
        title: str,
        body: str,
    ) -> Dict[str, Any]:
        ...


@dataclass
class PRGuardResult:
    created: bool
    status: str
    decision: GovernanceDecision
    pr_info: Optional[Dict[str, Any]] = None
    error_code: Optional[str] = None


class ProtectedPullRequestWorkflow:
    """Coordina validación previa, HumanApprovalGate y creación de PR con ActionImpact.PR_CREATION."""

    def __init__(
        self,
        governance: GovernanceController,
        pr_client: PullRequestClient,
        approval_callback: Optional[Callable[[GovernanceDecision], bool]] = None,
    ) -> None:
        self.governance = governance
        self.pr_client = pr_client
        self.approval_callback = approval_callback

    @staticmethod
    def _resolve_target_host(repo: str) -> str:
        cleaned = (repo or "").strip()
        if not cleaned:
            return "github.com"
        if "/" in cleaned and not cleaned.startswith("http"):
            return "github.com"
        return cleaned

    def _record_audit(
        self,
        event_type: str,
        actor: str,
        target: str,
        details: Dict[str, Any],
    ) -> None:
        if hasattr(self.governance, "record_event"):
            self.governance.record_event(
                event_type=event_type,
                actor=actor,
                target=target,
                action=ActionImpact.PR_CREATION.value,
                details=details,
            )

    def _check_emergency_stop(self) -> tuple[bool, str]:
        stop = self.governance.emergency_stop
        if hasattr(stop, "check_active"):
            active_ok, reason = stop.check_active()
            if not active_ok:
                status_info = stop.status() if hasattr(stop, "status") else {}
                return True, (
                    reason
                    or status_info.get("halt_reason")
                    or status_info.get("reason")
                    or getattr(stop, "halt_reason", None)
                    or "Parada activa"
                )
        if getattr(stop, "is_triggered", getattr(stop, "halted", False)):
            status_info = stop.status() if hasattr(stop, "status") else {}
            return True, (
                status_info.get("halt_reason")
                or status_info.get("reason")
                or getattr(stop, "halt_reason", None)
                or "Parada activa"
            )
        return False, ""

    def _validate_candidate_patch(
        self,
        actor: str,
        repo: str,
        candidate_python_code: Optional[str],
    ) -> Optional[GovernanceDecision]:
        if not candidate_python_code or not candidate_python_code.strip():
            return None
        try:
            validate_user_code(candidate_python_code)
            return None
        except Exception as exc:
            reason = f"Código candidato rechazado antes de solicitar PR: {exc}"
            denied = GovernanceDecision(
                allowed=False,
                code="PR_PATCH_AST_INVALID",
                reason=reason,
            )
            self._record_audit(
                event_type="pr_patch_rejected",
                actor=actor,
                target=repo,
                details={"code": "PR_PATCH_AST_INVALID", "reason": reason},
            )
            return denied

    def request_and_create_pr(
        self,
        actor: str,
        repo: str,
        head_branch: str,
        base_branch: str,
        title: str,
        body: str,
        candidate_python_code: Optional[str] = None,
        approver: str = "human_reviewer",
    ) -> PRGuardResult:
        clean_repo = (repo or "").strip()
        clean_head = (head_branch or "").strip()
        clean_base = (base_branch or "").strip()
        clean_title = (title or "").strip()
        target_host = self._resolve_target_host(clean_repo)

        halted, halt_reason = self._check_emergency_stop()
        if halted:
            blocked_reason = f"Creación de PR bloqueada por EmergencyStop: {halt_reason}"
            blocked = GovernanceDecision(
                allowed=False,
                code="EMERGENCY_STOP_ACTIVE",
                reason=blocked_reason,
                halt_triggered=True,
            )
            self._record_audit(
                event_type="pr_blocked_emergency_stop",
                actor=actor,
                target=target_host,
                details={
                    "code": "EMERGENCY_STOP_ACTIVE",
                    "repo": clean_repo,
                    "reason": blocked_reason,
                },
            )
            return PRGuardResult(
                created=False,
                status="blocked_emergency_stop",
                decision=blocked,
                error_code="EMERGENCY_STOP_ACTIVE",
            )

        if not clean_repo or not clean_head or not clean_base or not clean_title:
            invalid_reason = (
                "Datos de PR incompletos: se requieren repositorio, head_branch, base_branch y title."
            )
            invalid_dec = GovernanceDecision(
                allowed=False,
                code="INVALID_PR_INPUT",
                reason=invalid_reason,
            )
            return PRGuardResult(
                created=False,
                status="invalid_input",
                decision=invalid_dec,
                error_code="INVALID_PR_INPUT",
            )

        ast_rejection = self._validate_candidate_patch(
            actor=actor,
            repo=target_host,
            candidate_python_code=candidate_python_code,
        )
        if ast_rejection is not None:
            return PRGuardResult(
                created=False,
                status="rejected_ast",
                decision=ast_rejection,
                error_code="PR_PATCH_AST_INVALID",
            )

        rationale = f"Crear PR '{clean_title}' ({clean_head} -> {clean_base}) en {clean_repo}"
        decision = self.governance.authorize_action(
            actor=actor,
            action_type=ActionImpact.PR_CREATION,
            target=target_host,
            rationale=rationale,
            impact=ActionImpact.PR_CREATION,
        )

        if decision.requires_human_approval and decision.approval_request_id:
            approved_by_user = (
                bool(self.approval_callback(decision))
                if self.approval_callback is not None
                else False
            )
            if approved_by_user:
                ok = self.governance.approval_gate.approve(
                    decision.approval_request_id,
                    approver=(approver or "").strip() or "human_reviewer",
                )
                if ok:
                    decision = self.governance.authorize_action(
                        actor=actor,
                        action_type=ActionImpact.PR_CREATION,
                        target=target_host,
                        approval_request_id=decision.approval_request_id,
                        rationale=rationale,
                        impact=ActionImpact.PR_CREATION,
                    )

        if not decision.allowed:
            status = (
                "pending_human_approval"
                if decision.requires_human_approval
                else "denied_by_governance"
            )
            return PRGuardResult(
                created=False,
                status=status,
                decision=decision,
                error_code=decision.code,
            )

        try:
            raw_pr_info = self.pr_client.create_pull_request(
                repo=clean_repo,
                head_branch=clean_head,
                base_branch=clean_base,
                title=clean_title,
                body=body,
            )
            pr_info: Dict[str, Any] = (
                dict(raw_pr_info)
                if isinstance(raw_pr_info, dict)
                else {"raw_response": raw_pr_info}
            )
            self.governance.emergency_stop.record_error(is_error=False)
            self._record_audit(
                event_type="pr_created",
                actor=actor,
                target=target_host,
                details={
                    "repo": clean_repo,
                    "branch": clean_head,
                    "pr_number": pr_info.get("number"),
                },
            )
            return PRGuardResult(
                created=True,
                status="created_with_approval",
                decision=decision,
                pr_info=pr_info,
            )
        except Exception as exc:
            self.governance.emergency_stop.record_error(is_error=True)
            err_reason = f"Fallo al crear PR en {clean_repo}: {exc}"
            err_dec = GovernanceDecision(
                allowed=False,
                code="PR_CREATION_ERROR",
                reason=err_reason,
            )
            self._record_audit(
                event_type="pr_creation_error",
                actor=actor,
                target=target_host,
                details={
                    "code": "PR_CREATION_ERROR",
                    "repo": clean_repo,
                    "reason": err_reason,
                },
            )
            return PRGuardResult(
                created=False,
                status="error",
                decision=err_dec,
                error_code="PR_CREATION_ERROR",
            )
