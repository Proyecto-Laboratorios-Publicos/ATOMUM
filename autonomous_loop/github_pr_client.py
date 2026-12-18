from __future__ import annotations

import base64
from datetime import datetime, timezone
import os
from typing import Any, Dict, List, Optional

import httpx

try:
    from config.settings import settings
except Exception:
    settings = None  # type: ignore[assignment]

__all__ = ["GitHubPRClient"]


def _clean_branch_name(branch: str) -> str:
    cleaned = (branch or "").strip().split(":", 1)[-1]
    return cleaned.removeprefix("refs/heads/").strip()


def _clean_repo_path(path: str) -> str:
    return (path or "").strip().lstrip("/")


class GitHubPRClient:
    """Cliente robusto para gestionar ramas, Pull Requests y Workflows vía API REST de GitHub."""

    DEFAULT_REPO = "Proyecto-Laboratorios-Publicos/ATOMUM"

    def __init__(self, token: Optional[str] = None) -> None:
        settings_token = (
            settings.GH_TOKEN.get_secret_value()
            if settings is not None and getattr(settings, "GH_TOKEN", None)
            else None
        )
        self.token = (token or os.getenv("GH_TOKEN") or settings_token or "").strip()
        if not self.token:
            raise ValueError("Se requiere un GH_TOKEN para autenticar con la API de GitHub.")
        self.base_url = "https://api.github.com"

    def _headers(self) -> Dict[str, str]:
        return {
            "Authorization": f"Bearer {self.token}",
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28",
        }

    def _resolve_repo(self, repo: Optional[str]) -> str:
        cleaned = (repo or "").strip()
        return cleaned or self.DEFAULT_REPO

    def _get_branch_sha(self, client: httpx.Client, repo: str, branch: str) -> Optional[str]:
        clean_branch = _clean_branch_name(branch)
        if not clean_branch:
            return None
        resp = client.get(
            f"{self.base_url}/repos/{repo}/git/ref/heads/{clean_branch}",
            headers=self._headers(),
        )
        if resp.status_code == 200:
            return resp.json().get("object", {}).get("sha")
        return None

    def create_branch(
        self,
        new_branch: str,
        base_branch: str = "main",
        *,
        repo: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Crea una rama nueva a partir de base_branch si no existe todavía."""
        target_repo = self._resolve_repo(repo)
        clean_new = _clean_branch_name(new_branch)
        clean_base = _clean_branch_name(base_branch) or "main"
        if not clean_new:
            raise ValueError("Se requiere un nombre válido para new_branch.")

        with httpx.Client(timeout=20.0) as client:
            base_sha = self._get_branch_sha(client, target_repo, clean_base)
            if not base_sha:
                raise RuntimeError(
                    f"No se encontró la rama base '{clean_base}' en '{target_repo}' (verifica permisos de GH_TOKEN)."
                )
            existing_sha = self._get_branch_sha(client, target_repo, clean_new)
            if existing_sha:
                return {
                    "status": "exists",
                    "branch": clean_new,
                    "sha": existing_sha,
                }
            create_ref = client.post(
                f"{self.base_url}/repos/{target_repo}/git/refs",
                headers=self._headers(),
                json={"ref": f"refs/heads/{clean_new}", "sha": base_sha},
            )
            if create_ref.status_code not in (200, 201):
                raise RuntimeError(
                    f"No se pudo crear la rama '{clean_new}' ({create_ref.status_code}): {create_ref.text}"
                )
            data = create_ref.json() if create_ref.text else {}
            return {
                "status": "created",
                "branch": clean_new,
                "sha": (data.get("object") or {}).get("sha") or base_sha,
            }

    def upsert_file(
        self,
        path: str,
        content: str,
        message: str,
        branch: str,
        *,
        repo: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Crea o actualiza un archivo en una rama específica vía Contents API."""
        target_repo = self._resolve_repo(repo)
        clean_path = _clean_repo_path(path)
        clean_branch = _clean_branch_name(branch)
        if not clean_path or not clean_branch:
            raise ValueError("Se requieren path y branch válidos para upsert_file.")

        encoded = base64.b64encode(content.encode("utf-8")).decode("ascii")
        contents_url = f"{self.base_url}/repos/{target_repo}/contents/{clean_path}"

        with httpx.Client(timeout=25.0) as client:
            existing_sha: Optional[str] = None
            get_resp = client.get(
                contents_url,
                headers=self._headers(),
                params={"ref": clean_branch},
            )
            if get_resp.status_code == 200 and isinstance(get_resp.json(), dict):
                existing_sha = get_resp.json().get("sha")

            payload: Dict[str, Any] = {
                "message": message,
                "content": encoded,
                "branch": clean_branch,
            }
            if existing_sha:
                payload["sha"] = existing_sha

            put_resp = client.put(contents_url, headers=self._headers(), json=payload)
            if put_resp.status_code not in (200, 201):
                raise RuntimeError(
                    f"No se pudo escribir '{clean_path}' en '{clean_branch}' ({put_resp.status_code}): {put_resp.text}"
                )
            return put_resp.json()

    def _ensure_head_branch_with_diff(
        self,
        client: httpx.Client,
        repo: str,
        head_branch: str,
        base_branch: str,
        title: str,
        body: str,
    ) -> None:
        """Garantiza que `head_branch` exista en GitHub y tenga al menos un commit distinto de `base_branch`."""
        clean_head = _clean_branch_name(head_branch)
        clean_base = _clean_branch_name(base_branch) or "main"

        base_sha = self._get_branch_sha(client, repo, clean_base)
        if not base_sha:
            raise RuntimeError(
                f"No se encontró la rama base '{clean_base}' en '{repo}' (verifica permisos de GH_TOKEN)."
            )

        head_sha = self._get_branch_sha(client, repo, clean_head)
        if not head_sha:
            create_ref = client.post(
                f"{self.base_url}/repos/{repo}/git/refs",
                headers=self._headers(),
                json={"ref": f"refs/heads/{clean_head}", "sha": base_sha},
            )
            if create_ref.status_code not in (200, 201):
                raise RuntimeError(
                    f"No se pudo crear la rama '{clean_head}' ({create_ref.status_code}): {create_ref.text}"
                )
            head_sha = base_sha

        # GitHub devuelve 422 si head y base apuntan exactamente al mismo commit (0 commits ahead)
        if head_sha == base_sha:
            stamp = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S")
            proposal_path = f".atomum/proposals/{clean_head.replace('/', '_')}_{stamp}.md"
            md_content = (
                f"# {title}\n\n"
                f"- **Rama origen:** `{clean_head}`\n"
                f"- **Rama destino:** `{clean_base}`\n"
                f"- **Fecha (UTC):** `{stamp}`\n\n"
                f"## Descripción\n\n{body}\n"
            )
            encoded = base64.b64encode(md_content.encode("utf-8")).decode("ascii")
            put_file = client.put(
                f"{self.base_url}/repos/{repo}/contents/{proposal_path}",
                headers=self._headers(),
                json={
                    "message": f"chore(atomum): registrar propuesta {clean_head}",
                    "content": encoded,
                    "branch": clean_head,
                },
            )
            if put_file.status_code not in (200, 201):
                raise RuntimeError(
                    f"No se pudo registrar el commit de propuesta en '{clean_head}' ({put_file.status_code}): {put_file.text}"
                )

    def create_pull_request(
        self,
        repo: str,
        head_branch: str,
        base_branch: str,
        title: str,
        body: str,
    ) -> Dict[str, Any]:
        """Crea un Pull Request en el repositorio especificado, preparando la rama origen si es necesario."""
        target_repo = self._resolve_repo(repo)
        url = f"{self.base_url}/repos/{target_repo}/pulls"
        clean_head = _clean_branch_name(head_branch)
        clean_base = _clean_branch_name(base_branch) or "main"

        with httpx.Client(timeout=30.0) as client:
            self._ensure_head_branch_with_diff(
                client=client,
                repo=target_repo,
                head_branch=clean_head,
                base_branch=clean_base,
                title=title,
                body=body,
            )

            payload = {
                "title": title,
                "head": clean_head,
                "base": clean_base,
                "body": body,
            }
            response = client.post(url, headers=self._headers(), json=payload)

            if response.status_code not in (200, 201):
                try:
                    err_detail = response.json()
                except Exception:
                    err_detail = response.text
                raise RuntimeError(
                    f"Error al crear el PR en GitHub ({response.status_code}): {err_detail}"
                )

            return response.json()

    def trigger_workflow(
        self,
        workflow_id: str = "autonomous_soc.yml",
        *,
        repo: str = DEFAULT_REPO,
        ref: str = "main",
        inputs: Optional[Dict[str, str]] = None,
    ) -> Dict[str, Any]:
        """Dispara un workflow de GitHub Actions vía workflow_dispatch (ejecución remota sin bloqueo)."""
        target_repo = self._resolve_repo(repo)
        clean_ref = _clean_branch_name(ref) or "main"
        url = f"{self.base_url}/repos/{target_repo}/actions/workflows/{workflow_id}/dispatches"
        clean_inputs = {k: str(v) for k, v in (inputs or {}).items() if v is not None}
        payload: Dict[str, Any] = {"ref": clean_ref}
        if clean_inputs:
            payload["inputs"] = clean_inputs

        with httpx.Client(timeout=20.0) as client:
            response = client.post(url, headers=self._headers(), json=payload)
            if response.status_code not in (200, 201, 204):
                try:
                    err_detail = response.json()
                except Exception:
                    err_detail = response.text
                raise RuntimeError(
                    f"No se pudo disparar el workflow '{workflow_id}' ({response.status_code}): {err_detail}"
                )

        return {
            "status": "dispatched",
            "repo": target_repo,
            "workflow_id": workflow_id,
            "ref": clean_ref,
            "inputs": clean_inputs,
            "actions_url": f"https://github.com/{target_repo}/actions/workflows/{workflow_id}",
            "dispatched_at": datetime.now(timezone.utc).isoformat(),
        }

    def get_recent_workflow_runs(
        self,
        workflow_id: str = "autonomous_soc.yml",
        *,
        repo: str = DEFAULT_REPO,
        limit: int = 5,
    ) -> List[Dict[str, Any]]:
        """Consulta las últimas ejecuciones del worker autónomo en GitHub Actions."""
        target_repo = self._resolve_repo(repo)
        url = f"{self.base_url}/repos/{target_repo}/actions/workflows/{workflow_id}/runs"
        params = {"per_page": max(1, min(int(limit), 20))}

        with httpx.Client(timeout=15.0) as client:
            response = client.get(url, headers=self._headers(), params=params)
            if response.status_code != 200:
                return []
            runs = response.json().get("workflow_runs") or []
            return [
                {
                    "id": r.get("id"),
                    "status": r.get("status"),
                    "conclusion": r.get("conclusion"),
                    "event": r.get("event"),
                    "created_at": r.get("created_at"),
                    "html_url": r.get("html_url"),
                }
                for r in runs
            ]
