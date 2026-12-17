from __future__ import annotations

import pytest

from security.mitigation import MitigationEngine
from security.mitre.securityanalyzer import SecurityAnalyzer


@pytest.fixture
def security_analyzer() -> SecurityAnalyzer:
    """Provee una instancia limpia de SecurityAnalyzer en memoria."""
    return SecurityAnalyzer()


@pytest.fixture
def mitigation_engine() -> MitigationEngine:
    """Provee una instancia limpia de MitigationEngine sin dependencias externas."""
    return MitigationEngine()


def test_security_analyzer_mapping(security_analyzer: SecurityAnalyzer) -> None:
    """Valida que el SecurityAnalyzer mapee correctamente técnicas conocidas de MITRE."""
    technique_id = "T1003"
    report = security_analyzer.analyze_event(technique_id)

    assert isinstance(report, dict)
    assert report.get("technique_id") == technique_id
    assert report.get("status") == "threat_identified"
    assert isinstance(report.get("tactics"), list)
    assert len(report["tactics"]) > 0


def test_mitigation_engine_action(mitigation_engine: MitigationEngine) -> None:
    """Valida que el MitigationEngine determine la acción correcta para T1003."""
    technique_id = "T1003"
    mitigation_report = mitigation_engine.apply_mitigation(technique_id)

    assert isinstance(mitigation_report, dict)
    assert mitigation_report.get("technique_id") == technique_id
    assert mitigation_report.get("status") == "success"
    assert (
        mitigation_report.get("action_taken")
        == "Isolate Endpoint and Revoke Credentials"
    )


def test_unknown_technique(
    security_analyzer: SecurityAnalyzer,
    mitigation_engine: MitigationEngine,
) -> None:
    """Valida el comportamiento ante una técnica no mapeada."""
    unknown_id = "T9999"

    report = security_analyzer.analyze_event(unknown_id)
    assert report.get("status") == "unknown_technique"

    mitigation_report = mitigation_engine.apply_mitigation(unknown_id)
    assert mitigation_report.get("technique_id") == unknown_id
    assert mitigation_report.get("action_taken") == "Log and Monitor Activity"


@pytest.mark.parametrize("technique_id", ["T1046", "T1600"])
def test_scanner_related_techniques_analyzed(
    security_analyzer: SecurityAnalyzer,
    technique_id: str,
) -> None:
    """Verifica que técnicas asociadas a escaneo y cifrado se analicen sin errores."""
    report = security_analyzer.analyze_event(technique_id)

    assert isinstance(report, dict)
    assert report.get("technique_id") == technique_id
    assert report.get("status") == "threat_identified"
    assert len(report.get("tactics") or []) > 0
