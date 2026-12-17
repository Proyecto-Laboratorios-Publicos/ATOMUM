"""
test_ast_guardrail.py
---------------------
Pruebas unitarias para validar los guardarraíles de AST y rechazo de nodos prohibidos.
"""

from __future__ import annotations

from core.validator import ASTValidator


def test_allowed_nodes() -> None:
    """Verifica que código simple con nodos permitidos sea considerado válido."""
    source_code = "a = 1\nprint(a)"
    validator = ASTValidator(source_code)
    assert validator.is_valid() is True


def test_forbidden_calls() -> None:
    """Verifica que llamadas prohibidas como os.system sean rechazadas por ASTValidator."""
    # Intento de inyección de código prohibido
    source_code = "import os\nos.system('echo hacked')"
    validator = ASTValidator(source_code)
    # Como os.system está en la lista de llamadas prohibidas, debe invalidarlo
    assert validator.is_valid() is False
