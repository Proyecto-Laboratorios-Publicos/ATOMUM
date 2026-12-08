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

    def _get_branch_sha(self, client: httpx.Client, repo: str, branch: str) -> Optional[str]:
        clean_branch = branch.split(":", 1)[-1]
        resp = client.get(
            f"{self.base_url}/repos/{repo}/git/ref/heads/{clean_branch}",
            headers=self._headers(),
        )
        if resp.status_code == 200:
            return resp.json().get("object", {}).get("sha")
        return None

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
        clean_head = head_branch.split(":", 1)[-1]
        clean_base = base_branch.split(":", 1)[-1]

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
        url = f"{self.base_url}/repos/{repo}/pulls"
        clean_head = head_branch.split(":", 1)[-1]
        clean_base = base_branch.split(":", 1)[-1]

        with httpx.Client(timeout=30.0) as client:
            self._ensure_head_branch_with_diff(
                client=client,
                repo=repo,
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
        url = f"{self.base_url}/repos/{repo}/actions/workflows/{workflow_id}/dispatches"
        clean_inputs = {k: str(v) for k, v in (inputs or {}).items() if v is not None}
        payload: Dict[str, Any] = {"ref": ref}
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
            "repo": repo,
            "workflow_id": workflow_id,
            "ref": ref,
            "inputs": clean_inputs,
            "actions_url": f"https://github.com/{repo}/actions/workflows/{workflow_id}",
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
        url = f"{self.base_url}/repos/{repo}/actions/workflows/{workflow_id}/runs"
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
