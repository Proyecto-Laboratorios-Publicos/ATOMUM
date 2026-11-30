import pytest
from security.mitigation import MitigationEngine
from security.mitre.securityanalyzer import SecurityAnalyzer


def test_security_analyzer_mapping():
    """Valida que el SecurityAnalyzer mapee correctamente las técnicas de MITRE."""
    analyzer = SecurityAnalyzer()

    # Test con una técnica conocida: OS Credential Dumping
    technique_id = "T1003"
    report = analyzer.analyze_event(technique_id)

    assert report["technique_id"] == technique_id
    assert report["status"] == "threat_identified"
    assert len(report["tactics"]) > 0


def test_mitigation_engine_action():
    """Valida que el MitigationEngine determine la acción correcta."""
    engine = MitigationEngine()

    # Test con una técnica conocida: OS Credential Dumping
    technique_id = "T1003"
    mitigation_report = engine.apply_mitigation(technique_id)

    assert mitigation_report["technique_id"] == technique_id
    assert mitigation_report["status"] == "success"
    assert "action_taken" in mitigation_report
    assert (
        mitigation_report["action_taken"]
        == "Isolate Endpoint and Revoke Credentials"
    )


def test_unknown_technique():
    """Valida el comportamiento ante una técnica no mapeada."""
    analyzer = SecurityAnalyzer()
    engine = MitigationEngine()

    unknown_id = "T9999"

    report = analyzer.analyze_event(unknown_id)
    assert report["status"] == "unknown_technique"

    mitigation_report = engine.apply_mitigation(unknown_id)
    assert mitigation_report["action_taken"] == "Log and Monitor Activity"
