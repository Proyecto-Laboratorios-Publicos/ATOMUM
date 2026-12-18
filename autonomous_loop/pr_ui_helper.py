from __future__ import annotations

from typing import Any, Dict, Optional
import uuid
import streamlit as st

from autonomous_loop.pr_guard import (
    PRGuardResult,
    ProtectedPullRequestWorkflow,
    PullRequestClient,
)
from core.governance import GovernanceController, ScopePolicy
from core.guardrails import validate_user_code

__all__ = [
    "get_or_init_governance",
    "validate_pr_candidate_code",
    "stage_pr_proposal",
    "execute_staged_pr_with_approval",
    "render_protected_pr_section",
    "asdict_like",
]


def _ensure_domain_in_governance(
    governance: GovernanceController,
    repo_or_domain: str,
) -> None:
    """Agrega un dominio/slug válido a la política en memoria si no estaba listado."""
    cleaned = (repo_or_domain or "").strip()
    if not cleaned or "://" in cleaned:
        return
    scope_guard = getattr(governance, "scope_guard", None)
    policy = getattr(governance, "policy", None)
    if policy is not None and isinstance(getattr(policy, "allowed_domains", None), list):
        if cleaned not in policy.allowed_domains:
            policy.allowed_domains.append(cleaned)
    if scope_guard is not None and isinstance(getattr(scope_guard, "_domains", None), list):
        normalized = cleaned.lower().lstrip("*").lstrip(".")
        if normalized and normalized not in scope_guard._domains:
            scope_guard._domains.append(normalized)


def get_or_init_governance(
    allowed_domains: Optional[list[str]] = None,
) -> GovernanceController:
    if "atomum_governance" not in st.session_state:
        domains = allowed_domains or [
            "github.com",
            "Proyecto-Laboratorios-Publicos/ATOMUM",
        ]
        st.session_state["atomum_governance"] = GovernanceController(
            ScopePolicy(allowed_domains=domains)
        )
    gov: GovernanceController = st.session_state["atomum_governance"]
    for dom in allowed_domains or []:
        _ensure_domain_in_governance(gov, dom)
    return gov


def validate_pr_candidate_code(code: str) -> tuple[bool, Optional[str]]:
    if not code.strip():
        return True, None
    try:
        validate_user_code(code)
        return True, None
    except Exception as exc:
        return False, str(exc)


def _get_halt_reason(governance: GovernanceController) -> str:
    status_data = governance.emergency_stop.status()
    return (
        status_data.get("halt_reason")
        or status_data.get("reason")
        or governance.emergency_stop.halt_reason
        or "EmergencyStop activo"
    )


def _is_emergency_stopped(governance: GovernanceController) -> tuple[bool, str]:
    stop = governance.emergency_stop
    if hasattr(stop, "check_active"):
        active_ok, reason = stop.check_active()
        if not active_ok:
            return True, reason or _get_halt_reason(governance)
    if stop.is_triggered:
        return True, _get_halt_reason(governance)
    return False, ""


def _record_pr_guard_audit(
    governance: GovernanceController,
    event_type: str,
    target: str,
    details: Dict[str, Any],
) -> None:
    if hasattr(governance, "record_event"):
        try:
            governance.record_event(
                event_type=event_type,
                actor="pr_ui_helper",
                target=target,
                action="create_pull_request",
                details=details,
            )
        except Exception:
            pass


def stage_pr_proposal(
    governance: GovernanceController,
    repo: str,
    head_branch: str,
    base_branch: str,
    title: str,
    body: str,
    candidate_code: str,
    actor: str = "atomum_ui",
) -> tuple[bool, str]:
    """Valida campos y AST y deja preparada la propuesta en session_state para aprobación HITL."""
    halted, reason = _is_emergency_stopped(governance)
    if halted:
        return False, f"Bloqueado por EmergencyStop: {reason}"

    clean_repo = repo.strip()
    clean_head = head_branch.strip()
    clean_base = base_branch.strip()
    clean_title = title.strip()
    clean_body = body.strip()

    if not clean_repo or not clean_head or not clean_base or not clean_title:
        return (
            False,
            "Completa repositorio, rama origen (head), rama destino (base) y título del PR.",
        )

    ast_ok, ast_err = validate_pr_candidate_code(candidate_code)
    if not ast_ok:
        _record_pr_guard_audit(
            governance,
            event_type="pr_proposal_ast_rejected",
            target=clean_repo,
            details={"title": clean_title, "error": ast_err},
        )
        return False, f"Código rechazado por validación AST: {ast_err}"

    _ensure_domain_in_governance(governance, clean_repo)

    st.session_state["pending_pr_proposal"] = {
        "actor": actor.strip() or "atomum_ui",
        "repo": clean_repo,
        "head_branch": clean_head,
        "base_branch": clean_base,
        "title": clean_title,
        "body": clean_body,
        "candidate_code": candidate_code,
    }
    _record_pr_guard_audit(
        governance,
        event_type="pr_proposal_staged",
        target=clean_repo,
        details={"head_branch": clean_head, "base_branch": clean_base, "title": clean_title},
    )
    return (
        True,
        "Propuesta validada con AST. Requiere aprobación humana explícita para crear el PR.",
    )


def execute_staged_pr_with_approval(
    governance: GovernanceController,
    pr_client: PullRequestClient,
    approver: str,
    approved: bool,
) -> Optional[PRGuardResult]:
    proposal: Optional[Dict[str, Any]] = st.session_state.get("pending_pr_proposal")
    if not proposal:
        return None
    if not approved:
        _record_pr_guard_audit(
            governance,
            event_type="pr_proposal_rejected_by_human",
            target=proposal.get("repo", ""),
            details={
                "approver": approver.strip() or "human_reviewer",
                "title": proposal.get("title", ""),
            },
        )
        st.session_state.pop("pending_pr_proposal", None)
        return None

    _ensure_domain_in_governance(governance, proposal["repo"])
    clean_approver = approver.strip() or "human_reviewer"

    workflow = ProtectedPullRequestWorkflow(
        governance=governance,
        pr_client=pr_client,
        approval_callback=lambda _decision: True,
    )
    result = workflow.request_and_create_pr(
        actor=proposal["actor"],
        repo=proposal["repo"],
        head_branch=proposal["head_branch"],
        base_branch=proposal["base_branch"],
        title=proposal["title"],
        body=proposal["body"],
        candidate_python_code=proposal["candidate_code"],
        approver=clean_approver,
    )
    history = st.session_state.setdefault("pr_guard_history", [])
    reason_text = (
        getattr(getattr(result, "decision", None), "reason", None)
        or getattr(result, "error_message", None)
        or ""
    )
    history.append(
        {
            "created": bool(getattr(result, "created", False)),
            "status": getattr(result, "status", "unknown"),
            "code": getattr(result, "error_code", None),
            "reason": reason_text,
            "approver": clean_approver,
            "pr_info": dict(result.pr_info) if isinstance(getattr(result, "pr_info", None), dict) else {},
        }
    )
    _record_pr_guard_audit(
        governance,
        event_type="pr_proposal_execution_finished",
        target=proposal["repo"],
        details={
            "created": bool(getattr(result, "created", False)),
            "status": getattr(result, "status", "unknown"),
            "approver": clean_approver,
        },
    )
    st.session_state.pop("pending_pr_proposal", None)
    return result


def _reset_head_branch() -> None:
    st.session_state["pr_head_branch"] = (
        f"feat/hardening-governance-{uuid.uuid4().hex[:6]}"
    )


def render_protected_pr_section(pr_client: PullRequestClient) -> None:
    """Renderiza el bloque de creación de PRs protegido por AST + HumanApprovalGate."""
    st.subheader("Creación Protegida de Pull Request (Human-in-the-Loop)")
    governance = get_or_init_governance()
    halted, halt_reason = _is_emergency_stopped(governance)
    if halted:
        st.error(f"EmergencyStop activo: {halt_reason}")

    if "pr_head_branch" not in st.session_state:
        _reset_head_branch()

    with st.form("atomum_protected_pr_form"):
        repo = st.text_input(
            "Repositorio / Target", value="Proyecto-Laboratorios-Publicos/ATOMUM"
        )
        col1, col2 = st.columns(2)
        with col1:
            head_branch = st.text_input(
                "Rama origen (head)",
                value=st.session_state["pr_head_branch"],
                disabled=True,
            )
        with col2:
            base_branch = st.text_input("Rama destino (base)", value="main")
        title = st.text_input(
            "Título del PR", value="Harden governance and PR guardrails"
        )
        body = st.text_area(
            "Descripción del cambio",
            value="Validates AST and requires explicit approval.",
        )
        candidate_code = st.text_area(
            "Código candidato a validar con AST (opcional)",
            value="x = 1\nresult = x + 1\n",
            height=120,
        )

        submitted = st.form_submit_button("1. Validar AST y preparar aprobación")
        if submitted:
            ok, msg = stage_pr_proposal(
                governance=governance,
                repo=repo,
                head_branch=head_branch,
                base_branch=base_branch,
                title=title,
                body=body,
                candidate_code=candidate_code,
            )
            st.session_state["pr_last_feedback"] = (
                "info" if ok else "warning",
                msg,
            )

    pending = st.session_state.get("pending_pr_proposal")
    if pending:
        st.markdown("**Propuesta lista para revisión humana:**")
        st.caption(
            f"Repo: `{pending['repo']}` | `{pending['head_branch']}` -> `{pending['base_branch']}` | Título: `{pending['title']}`"
        )
        approver = st.text_input(
            "Aprobado por (revisor humano)",
            value="totem_reviewer",
            key="pr_guard_approver",
        )
        c_app, c_rej = st.columns(2)
        with c_app:
            if st.button("2. Aprobar y crear PR", type="primary"):
                res = execute_staged_pr_with_approval(
                    governance=governance,
                    pr_client=pr_client,
                    approver=approver,
                    approved=True,
                )
                if res and res.created:
                    pr_info = res.pr_info if isinstance(res.pr_info, dict) else {}
                    pr_num = pr_info.get("number") or "ok"
                    pr_url = pr_info.get("html_url") or ""
                    extra = f" — {pr_url}" if pr_url else ""
                    st.session_state["pr_last_feedback"] = (
                        "success",
                        f"PR creado (#{pr_num}){extra}.",
                    )
                    _reset_head_branch()
                    st.rerun()
                elif res:
                    reason_msg = (
                        getattr(getattr(res, "decision", None), "reason", None)
                        or getattr(res, "error_message", None)
                        or "Sin detalle"
                    )
                    st.session_state["pr_last_feedback"] = (
                        "error",
                        f"PR no creado ({res.status}): {reason_msg}",
                    )
                    st.rerun()
        with c_rej:
            if st.button("Rechazar propuesta"):
                execute_staged_pr_with_approval(
                    governance=governance,
                    pr_client=pr_client,
                    approver=approver,
                    approved=False,
                )
                st.session_state["pr_last_feedback"] = (
                    "info",
                    "Propuesta descartada antes de crear el PR.",
                )
                _reset_head_branch()
                st.rerun()

    feedback = st.session_state.get("pr_last_feedback")
    if feedback:
        level, text = feedback
        if level == "success":
            st.success(text)
        elif level == "warning":
            st.warning(text)
        elif level == "error":
            st.error(text)
        else:
            st.info(text)

    history = st.session_state.get("pr_guard_history", [])
    if history:
        st.markdown("**Historial de intentos de PR en esta sesión:**")
        for item in reversed(history[-5:]):
            st.write(asdict_like(item))


def asdict_like(item: Dict[str, Any]) -> Dict[str, Any]:
    pr_info = item.get("pr_info") if isinstance(item.get("pr_info"), dict) else {}
    return {
        "created": item.get("created"),
        "status": item.get("status"),
        "decision_code": item.get("code"),
        "reason": item.get("reason"),
        "pr_number": pr_info.get("number"),
        "pr_url": pr_info.get("html_url"),
    }
