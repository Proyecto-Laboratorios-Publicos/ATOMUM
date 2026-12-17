from __future__ import annotations

import base64
import logging
import os
from pathlib import Path
import re
from typing import Any, Dict, List, Optional

import git

from skills.web_tools import WebTools

try:
    from config.settings import settings
except Exception:
    settings = None  # type: ignore[assignment]

__all__ = ["GitOperations"]

logger = logging.getLogger("atomum.skills.git")
_INVALID_BRANCH_RE = re.compile(r"[\s~^:?*\[\\]|\.\.")


def _is_valid_proposal_branch(branch_name: str) -> bool:
    cleaned = (branch_name or "").strip()
    if not cleaned or cleaned in ("main", "master"):
        return False
    if cleaned.startswith(("/", "-")) or cleaned.endswith(("/", ".")):
        return False
    return not _INVALID_BRANCH_RE.search(cleaned)


class GitOperations:
    """Operaciones de Git y GitHub REST API con guardarraíles de rama."""

    def __init__(self, repo_path: str = ".") -> None:
        self.repo_path = repo_path
        self.web = WebTools()
        self.last_error: str = ""
        try:
            self.repo: Optional[git.Repo] = git.Repo(
                self.repo_path, search_parent_directories=True
            )
            logger.info("Repositorio vinculado y listo para operaciones avanzadas.")
        except Exception as e:
            self.last_error = f"No se pudo inicializar el repositorio en '{repo_path}': {e}"
            logger.error("%s", self.last_error)
            self.repo = None

    def _get_token(self, token: Optional[str] = None) -> str:
        settings_token = ""
        if settings is not None and getattr(settings, "GH_TOKEN", None):
            try:
                raw_val = settings.GH_TOKEN
                settings_token = (
                    raw_val.get_secret_value()
                    if hasattr(raw_val, "get_secret_value")
                    else str(raw_val or "")
                )
            except Exception:
                settings_token = ""
        return (
            token
            or os.getenv("GH_TOKEN")
            or os.getenv("GITHUB_TOKEN")
            or settings_token
            or ""
        ).strip()

    def _ensure_git_identity(self) -> None:
        if not self.repo:
            return
        try:
            with self.repo.config_writer() as cw:
                try:
                    cw.get_value("user", "name")
                except Exception:
                    cw.set_value("user", "name", "ATOMUM Autonomous Agent")
                try:
                    cw.get_value("user", "email")
                except Exception:
                    cw.set_value("user", "email", "atomum-agent@users.noreply.github.com")
        except Exception as exc:
            logger.debug("No se pudo asegurar identidad Git local: %s", exc)

    def get_status(self) -> Any:
        """Devuelve los archivos modificados, pendientes o no rastreados en el repositorio."""
        if not self.repo:
            return "Repositorio no disponible."
        try:
            unstaged_files = [item.a_path for item in self.repo.index.diff(None) if item.a_path]
            untracked_files = list(self.repo.untracked_files)
            try:
                active_branch = self.repo.active_branch.name
            except TypeError:
                active_branch = f"HEAD@{self.repo.head.commit.hexsha[:7]}"
            status_info = {
                "active_branch": active_branch,
                "modified": unstaged_files,
                "untracked": untracked_files,
            }
            logger.info("Estado actual obtenido: %s", status_info)
            return status_info
        except Exception as e:
            return f"❌ Error obteniendo estado de Git: {e}"

    def checkout_branch(self, branch_name: str) -> bool:
        """Cambia de forma segura a una rama existente en el repositorio."""
        if not self.repo or not branch_name:
            return False
        try:
            if branch_name in self.repo.heads:
                self.repo.heads[branch_name].checkout()
            else:
                self.repo.git.checkout(branch_name)
            self.last_error = ""
            return True
        except Exception as e:
            self.last_error = f"No se pudo cambiar a la rama '{branch_name}': {e}"
            logger.error("%s", self.last_error)
            return False

    def create_proposal_branch(self, branch_name: str, base_branch: str = "main") -> bool:
        """Crea y cambia a una rama aislada de propuesta (nunca opera directo sobre main)."""
        if not self.repo:
            self.last_error = "Repositorio Git no inicializado."
            return False
        if not _is_valid_proposal_branch(branch_name):
            self.last_error = f"Nombre de rama de propuesta inválido o prohibido: '{branch_name}'."
            logger.warning("Guardrail bloqueó rama: %s", self.last_error)
            return False
        try:
            if branch_name in self.repo.heads:
                self.repo.heads[branch_name].checkout()
            else:
                new_branch = self.repo.create_head(branch_name)
                new_branch.checkout()
            self.last_error = ""
            logger.info("Rama de propuesta activa: '%s' (base: '%s')", branch_name, base_branch)
            return True
        except Exception as e:
            self.last_error = f"No se pudo crear o activar la rama '{branch_name}': {e}"
            logger.error("%s", self.last_error)
            return False

    def commit_changes(self, message: str, add_all: bool = True) -> bool:
        """Agrega los cambios al stage y realiza un commit automático (bloqueado en main)."""
        if not self.repo:
            self.last_error = "Repositorio no disponible para commit."
            logger.error("%s", self.last_error)
            return False
        if not (message or "").strip():
            self.last_error = "El mensaje de commit no puede estar vacío."
            logger.error("%s", self.last_error)
            return False
        try:
            try:
                current_branch = self.repo.active_branch.name
                if current_branch in ("main", "master"):
                    self.last_error = "Commit directo bloqueado en rama principal."
                    logger.warning("Guardrail bloqueó commit: %s", self.last_error)
                    return False
            except TypeError:
                current_branch = "detached"

            self._ensure_git_identity()
            if add_all:
                self.repo.git.add(A=True)
            if not self.repo.is_dirty(untracked_files=True):
                self.last_error = "No hay cambios pendientes para commitear."
                logger.info("%s", self.last_error)
                return False

            self.repo.index.commit(message.strip())
            self.last_error = ""
            logger.info("Commit realizado con éxito en '%s': '%s'", current_branch, message.strip())
            return True
        except Exception as e:
            self.last_error = f"No se pudo realizar el commit: {e}"
            logger.error("%s", self.last_error)
            return False

    def _collect_changed_files(self, base_branch: str = "main") -> List[str]:
        """Recolecta rutas relativas modificadas respecto a base_branch, working tree o sin rastrear."""
        if not self.repo:
            return []
        collected: List[str] = []

        try:
            diff_output = self.repo.git.diff("--name-only", f"{base_branch}..HEAD")
            for line in diff_output.splitlines():
                rel = line.strip()
                if rel and rel not in collected:
                    collected.append(rel)
        except Exception:
            pass

        try:
            for item in self.repo.index.diff(None):
                if item.a_path and item.a_path not in collected:
                    collected.append(item.a_path)
        except Exception:
            pass

        for untracked in self.repo.untracked_files:
            if untracked and untracked not in collected:
                collected.append(untracked)

        return collected

    def push_branch_via_api(
        self,
        branch_name: str,
        repo_slug: str = "Proyecto-Laboratorios-Publicos/ATOMUM",
        base_branch: str = "main",
        token: Optional[str] = None,
    ) -> bool:
        """Crea la rama remota si no existe y publica el contenido de los archivos modificados vía GitHub API."""
        gh_token = self._get_token(token)
        if not gh_token or not self.repo or not _is_valid_proposal_branch(branch_name):
            return False

        headers = {
            "Authorization": f"Bearer {gh_token}",
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28",
        }
        try:
            changed_files = self._collect_changed_files(base_branch=base_branch)
            if not changed_files:
                self.last_error = "No se detectaron archivos modificados para publicar vía API."
                return False

            ref_resp = self.web.get_url_json(
                f"https://api.github.com/repos/{repo_slug}/git/ref/heads/{base_branch}",
                headers=headers,
            )
            if ref_resp.get("status") != "ok":
                return False
            base_sha = (ref_resp.get("data") or {}).get("object", {}).get("sha")
            if not base_sha:
                return False

            head_check = self.web.get_url_json(
                f"https://api.github.com/repos/{repo_slug}/git/ref/heads/{branch_name}",
                headers=headers,
            )
            if head_check.get("status") != "ok":
                create_ref = self.web.post_url_json(
                    f"https://api.github.com/repos/{repo_slug}/git/refs",
                    payload={"ref": f"refs/heads/{branch_name}", "sha": base_sha},
                    headers=headers,
                )
                if create_ref.get("status") != "ok":
                    return False

            published_any = False
            root_path = Path(self.repo.working_tree_dir or self.repo_path).resolve()
            for rel_path in changed_files:
                candidate = (root_path / rel_path).resolve()
                if not candidate.is_relative_to(root_path) or not candidate.is_file():
                    continue
                encoded_content = base64.b64encode(candidate.read_bytes()).decode("ascii")
                safe_rel = candidate.relative_to(root_path).as_posix()

                existing = self.web.get_url_json(
                    f"https://api.github.com/repos/{repo_slug}/contents/{safe_rel}?ref={branch_name}",
                    headers=headers,
                )
                put_payload: Dict[str, Any] = {
                    "message": f"feat(atomum): actualizar {safe_rel} en {branch_name}",
                    "content": encoded_content,
                    "branch": branch_name,
                }
                if existing.get("status") == "ok" and isinstance(existing.get("data"), dict):
                    existing_sha = existing["data"].get("sha")
                    if existing_sha:
                        put_payload["sha"] = existing_sha

                put_res = self.web.put_url_json(
                    f"https://api.github.com/repos/{repo_slug}/contents/{safe_rel}",
                    payload=put_payload,
                    headers=headers,
                )
                if put_res.get("status") != "ok":
                    self.last_error = f"API GitHub rechazó publicar '{safe_rel}': {put_res}"
                    return False
                published_any = True

            if not published_any:
                return False

            self.last_error = ""
            logger.info("Rama '%s' publicada vía GitHub Contents API.", branch_name)
            return True
        except Exception as e:
            self.last_error = f"Fallback por GitHub API falló: {e}"
            logger.error("%s", self.last_error)
            return False

    def push_branch(self, branch_name: str, token: Optional[str] = None) -> bool:
        """Sube la rama de propuesta al remoto origin sin persistir el token en .git/config."""
        if not self.repo or not _is_valid_proposal_branch(branch_name):
            return False
        gh_token = self._get_token(token)
        try:
            origin = self.repo.remote(name="origin")
            remote_url = origin.url
            if gh_token and remote_url.startswith("https://"):
                basic_b64 = base64.b64encode(
                    f"x-access-token:{gh_token}".encode("utf-8")
                ).decode("ascii")
                self.repo.git.config("--local", "http.extraHeader", f"AUTHORIZATION: Basic {basic_b64}")
                try:
                    origin.push(refspec=f"{branch_name}:{branch_name}")
                finally:
                    try:
                        self.repo.git.config("--local", "--unset-all", "http.extraHeader")
                    except Exception:
                        pass
            else:
                origin.push(refspec=f"{branch_name}:{branch_name}")
            self.last_error = ""
            logger.info("Rama '%s' subida a origin.", branch_name)
            return True
        except Exception as e:
            err_msg = f"Falló git push de '{branch_name}': {type(e).__name__}: {e}"
            logger.warning("%s", err_msg)
            if self.push_branch_via_api(branch_name=branch_name, token=gh_token):
                return True
            self.last_error = err_msg
            logger.error("%s", err_msg)
            return False

    def create_pull_request(
        self,
        title: str,
        body: str,
        head_branch: str,
        base_branch: str = "main",
        repo_slug: str = "Proyecto-Laboratorios-Publicos/ATOMUM",
        token: Optional[str] = None,
    ) -> dict:
        """Abre un Pull Request en GitHub mediante la API REST oficial."""
        gh_token = self._get_token(token)
        if not gh_token:
            return {"status": "error", "error": "GH_TOKEN no configurado."}

        clean_head = head_branch.split(":", 1)[-1].strip()
        if not _is_valid_proposal_branch(clean_head):
            return {
                "status": "error",
                "error": f"Rama head inválida o protegida para PR: '{clean_head}'.",
            }

        api_url = f"https://api.github.com/repos/{repo_slug}/pulls"
        headers = {
            "Authorization": f"Bearer {gh_token}",
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28",
        }
        payload = {
            "title": (title or "").strip(),
            "body": body or "",
            "head": clean_head,
            "base": (base_branch or "main").strip(),
        }
        res = self.web.post_url_json(api_url, payload=payload, headers=headers)
        if res.get("status") == "ok":
            data = res.get("data") if isinstance(res.get("data"), dict) else {}
            pr_url = data.get("html_url", "")
            logger.info("Pull Request creado: %s", pr_url)
            return {"status": "ok", "pr_url": pr_url, "number": data.get("number")}
        return res

    def get_latest_log(self, max_count: int = 1) -> Any:
        """Obtiene información de los últimos commits realizados."""
        if not self.repo:
            return "Repositorio no disponible."
        try:
            safe_count = max(1, int(max_count))
            commits = list(self.repo.iter_commits(max_count=safe_count))
            return [
                {"sha": c.hexsha[:7], "message": c.message.strip(), "author": str(c.author)}
                for c in commits
            ]
        except Exception as e:
            return f"❌ Error obteniendo log de Git: {e}"
