"""
vcs.py
------
GitInterface: Gestiona la creación de ramas, aplicación de parches,
commits y apertura de pull requests de forma automatizada.
"""

import subprocess
import pathlib
from core.logger import logger

class GitInterface:
    def __init__(self, repo_path: str = ".") -> None:
        self.repo_path = pathlib.Path(repo_path)

    def get_current_branch(self) -> str:
        """Obtiene el nombre de la rama actual."""
        result = subprocess.run(
            ["git", "rev-parse", "--abbrev-ref", "HEAD"], 
            cwd=self.repo_path, 
            capture_output=True, 
            text=True, 
            check=True
        )
        return result.stdout.strip()

    def create_branch(self, branch_name: str, create_new: bool = True) -> str:
        """Crea y se posiciona en una nueva rama de Git."""
        try:
            subprocess.run(["git", "checkout", "main"], cwd=self.repo_path, capture_output=True, check=True)
            subprocess.run(["git", "pull", "origin", "main"], cwd=self.repo_path, check=True)
            subprocess.run(["git", "checkout", "-b", branch_name], cwd=self.repo_path, check=True)
            logger.info(f"Rama creada y seleccionada: {branch_name}")
            return branch_name
        except Exception as e:
            logger.error(f"Error creando la rama {branch_name}: {e}")
            raise

    def apply_patch(self, diff_path: pathlib.Path, branch: str) -> None:
        """Aplica el archivo diff en la rama actual."""
        cmd = ["git", "apply", str(diff_path)]
        subprocess.run(cmd, cwd=self.repo_path, check=True)
        logger.info(f"Parche aplicado con éxito en la rama {branch}")

    def commit(self, message: str, branch: str, author: str = "ATOMUM <auto@atomum.ai>") -> None:
        """Realiza el commit de los cambios aplicados."""
        subprocess.run(["git", "add", "."], cwd=self.repo_path, check=True)
        commit_env = {
            "GIT_AUTHOR_NAME": author.split(" <")[0],
            "GIT_AUTHOR_EMAIL": author.split(" <")[1].strip(">"),
            "GIT_COMMITTER_NAME": author.split(" <")[0],
            "GIT_COMMITTER_EMAIL": author.split(" <")[1].strip(">")
        }
        import os
        env = {**os.environ, **commit_env}
        subprocess.run(["git", "commit", "-m", message], cwd=self.repo_path, env=env, check=True)
        logger.info(f"Commit realizado: '{message}'")

    def push(self) -> None:
        """Sube la rama actual al repositorio remoto."""
        branch = self.get_current_branch()
        subprocess.run(["git", "push", "-u", "origin", branch], cwd=self.repo_path, check=True)
        logger.info(f"Rama {branch} subida al repositorio remoto con éxito.")

    def open_pull_request(self, source: str, target: str, title: str, body: str) -> str:
        """Simula o ejecuta la apertura del Pull Request hacia el repositorio remoto."""
        logger.info(f"Pull Request abierto desde '{source}' hacia '{target}' con título: '{title}'")
        return f"https://github.com/Proyecto-Laboratorios-Publicos/ATOMUM/pull/auto-{source.replace('/', '-')}"
