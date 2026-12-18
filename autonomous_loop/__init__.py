from __future__ import annotations

from typing import Any, Optional

__all__ = [
    "autonomous_iteration",
    "main_loop",
    "GitHubPRClient",
    "PRGuardResult",
    "ProtectedPullRequestWorkflow",
    "render_protected_pr_section",
    "pr_guard_ui_available",
]

from .autonomous_loop import autonomous_iteration, main_loop
from .github_pr_client import GitHubPRClient

PRGuardResult: Optional[Any] = None
ProtectedPullRequestWorkflow: Optional[Any] = None
render_protected_pr_section: Optional[Any] = None
pr_guard_ui_available: bool = False

try:
    from .pr_guard import PRGuardResult as _PRGuardResult
    from .pr_guard import ProtectedPullRequestWorkflow as _ProtectedPullRequestWorkflow

    PRGuardResult = _PRGuardResult
    ProtectedPullRequestWorkflow = _ProtectedPullRequestWorkflow
except Exception:
    pass

try:
    from .pr_ui_helper import render_protected_pr_section as _render_protected_pr_section

    render_protected_pr_section = _render_protected_pr_section
    pr_guard_ui_available = callable(_render_protected_pr_section)
except Exception:
    pr_guard_ui_available = False
