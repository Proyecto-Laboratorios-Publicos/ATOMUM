from __future__ import annotations

import base64
import os
from typing import Any, Dict, Optional

import git

from skills.web_tools import WebTools

try:
    from config.settings import settings
except Exception:
    settings = None  # type: ignore[assignment]


class GitOperations:
    def __init__(self, repo_path: str = ".") -> None:
        self.repo_path = repo_path
        self.web = WebTools()
        self.last_error: str = ""
        try:
            self.repo: Optional[git.Repo] = git.Repo(self.repo_path, search_parent_directories=True)
            print("🦾 [Skills: Git] Repositorio vinculado y listo para operaciones avanzadas.")
        except Exception as e:
            self.last_error = f"No se pudo inicializar el repositorio en '{repo_path}': {e}"
            print(f"❌ [Skills: Git Error] {self.last_error}")
            self.repo = None

    def _get_token(self, token: Optional[str] = None) -> str:
        settings_token = ""
        if settings is not None and getattr(settings, "GH_TOKEN", None):
            try:
                settings_token = settings.GH_TOKEN.get_secret_value() or ""
            except Exception:
                settings_token = ""
        return (token or os.getenv("GH_TOKEN") or settings_token or "").strip()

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
        except Exception:
            pass

    def get_status(self) -> Any:
        """Devuelve los archivos modificados, pendientes o no rastreados en el repositorio."""
        if not self.repo:
            return "Repositorio no disponible."
        try:
            unstaged_files = [item.a_path for item in self.repo.index.diff(None)]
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
            print(f"📂 [Skills: Git] Estado actual obtenido: {status_info}")
            return status_info
        except Exception as e:
            return f"❌ Error obteniendo estado de Git: {e}"

    def create_proposal_branch(self, branch_name: str, base_branch: str = "main") -> bool:
        """Crea y cambia a una rama aislada de propuesta (nunca opera directo sobre main)."""
        if not self.repo:
            self.last_error = "Repositorio Git no inicializado."
            return False
        if branch_name in ("main", "master"):
            self.last_error = "Prohibido usar 'main' o 'master' como rama de propuesta."
            print("🛡️ [Skills: Guardrail] Prohibido usar 'main' o 'master' como rama de propuesta.")
            return False
        try:
            if branch_name in self.repo.heads:
                self.repo.heads[branch_name].checkout()
            else:
                new_branch = self.repo.create_head(branch_name)
                new_branch.checkout()
            self.last_error = ""
            print(f"🌿 [Skills: Git] Rama de propuesta activa: '{branch_name}'")
            return True
        except Exception as e:
            self.last_error = f"No se pudo crear o activar la rama '{branch_name}': {e}"
            print(f"❌ [Skills: Git Error] {self.last_error}")
            return False

    def commit_changes(self, message: str, add_all: bool = True) -> bool:
        """Agrega los cambios al stage y realiza un commit automático (bloqueado en main)."""
        if not self.repo:
            self.last_error = "Repositorio no disponible para commit."
            print(f"❌ [Skills: Git Error] {self.last_error}")
            return False
        try:
            try:
                current_branch = self.repo.active_branch.name
                if current_branch in ("main", "master"):
                    self.last_error = "Commit directo bloqueado en rama principal."
                    print(f"🛡️ [Skills: Guardrail] {self.last_error}")
                    return False
            except TypeError:
                current_branch = "detached"

            self._ensure_git_identity()
            if add_all:
                self.repo.git.add(A=True)
            if not self.repo.is_dirty(untracked_files=True):
                self.last_error = "No hay cambios pendientes para commitear."
                print(f"ℹ️ [Skills: Git] {self.last_error}")
                return False

            self.repo.index.commit(message)
            self.last_error = ""
            print(f"✅ [Skills: Git] Commit realizado con éxito en '{current_branch}': '{message}'")
            return True
        except Exception as e:
            self.last_error = f"No se pudo realizar el commit: {e}"
            print(f"❌ [Skills: Git Error] {self.last_error}")
            return False

    def push_branch_via_api(
        self,
        branch_name: str,
        repo_slug: str = "Proyecto-Laboratorios-Publicos/ATOMUM",
        base_branch: str = "main",
        token: Optional[str] = None,
    ) -> bool:
        """Crea la rama remota si no existe y publica el contenido del archivo modificado vía GitHub API."""
        gh_token = self._get_token(token)
        if not gh_token or not self.repo:
            return False

        headers = {
            "Authorization": f"Bearer {gh_token}",
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28",
        }
        try:
            changed_files = []
            try:
                diffs = self.repo.head.commit.diff(None)
                changed_files = [d.a_path for d in diffs if d.a_path]
            except Exception:
                pass
            if not changed_files:
                changed_files = list(self.repo.untracked_files)
            if not changed_files:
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

            for rel_path in changed_files:
                full_path = os.path.join(self.repo.working_tree_dir or self.repo_path, rel_path)
                if not os.path.isfile(full_path):
                    continue
                with open(full_path, "rb") as fh:
                    encoded_content = base64.b64encode(fh.read()).decode("ascii")

                existing = self.web.get_url_json(
                    f"https://api.github.com/repos/{repo_slug}/contents/{rel_path}?ref={branch_name}",
                    headers=headers,
                )
                put_payload: Dict[str, Any] = {
                    "message": f"feat(atomum): actualizar {rel_path} en {branch_name}",
                    "content": encoded_content,
                    "branch": branch_name,
                }
                if existing.get("status") == "ok" and isinstance(existing.get("data"), dict):
                    existing_sha = existing["data"].get("sha")
                    if existing_sha:
                        put_payload["sha"] = existing_sha

                put_res = self.web.put_url_json(
                    f"https://api.github.com/repos/{repo_slug}/contents/{rel_path}",
                    payload=put_payload,
                    headers=headers,
                )
                if put_res.get("status") != "ok":
                    self.last_error = f"API GitHub rechazó publicar '{rel_path}': {put_res}"
                    return False

            self.last_error = ""
            print(f"🌐 [Skills: Git] Rama '{branch_name}' publicada vía GitHub Contents API.")
            return True
        except Exception as e:
            self.last_error = f"Fallback por GitHub API falló: {e}"
            return False

    def push_branch(self, branch_name: str, token: Optional[str] = None) -> bool:
        """Sube la rama de propuesta al remoto origin autenticando mediante GH_TOKEN."""
        if not self.repo or branch_name in ("main", "master"):
            return False
        gh_token = self._get_token(token)
        try:
            origin = self.repo.remote(name="origin")
            original_url = origin.url
            if gh_token and original_url.startswith("https://") and "@" not in original_url:
                auth_url = original_url.replace("https://", f"https://x-access-token:{gh_token}@", 1)
                origin.set_url(auth_url)
                try:
                    origin.push(refspec=f"{branch_name}:{branch_name}")
                finally:
                    origin.set_url(original_url)
            else:
                origin.push(refspec=f"{branch_name}:{branch_name}")
            self.last_error = ""
            print(f"🚀 [Skills: Git] Rama '{branch_name}' subida a origin.")
            return True
        except Exception as e:
            err_msg = f"Falló git push de '{branch_name}': {type(e).__name__}: {e}"
            print(f"⚠️ [Skills: Git Warning] {err_msg}")
            if self.push_branch_via_api(branch_name=branch_name, token=gh_token):
                return True
            self.last_error = err_msg
            print(f"❌ [Skills: Git Error] {err_msg}")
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

        api_url = f"https://api.github.com/repos/{repo_slug}/pulls"
        headers = {
            "Authorization": f"Bearer {gh_token}",
            "Accept": "application/vnd.github+json",
        }
        clean_head = head_branch.split(":", 1)[-1]
        payload = {
            "title": title,
            "body": body,
            "head": clean_head,
            "base": base_branch,
        }
        res = self.web.post_url_json(api_url, payload=payload, headers=headers)
        if res.get("status") == "ok":
            pr_url = res["data"].get("html_url", "")
            print(f"🎉 [Skills: Git] Pull Request creado: {pr_url}")
            return {"status": "ok", "pr_url": pr_url, "number": res["data"].get("number")}
        return res

    def get_latest_log(self, max_count: int = 1) -> Any:
        """Obtiene información de los últimos commits realizados."""
        if not self.repo:
            return "Repositorio no disponible."
        try:
            commits = list(self.repo.iter_commits(max_count=max_count))
            return [
                {"sha": c.hexsha[:7], "message": c.message.strip(), "author": str(c.author)}
                for c in commits
            ]
        except Exception as e:
            return f"❌ Error obteniendo log de Git: {e}"
