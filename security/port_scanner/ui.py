"""Interfaz visual para el Escáner de Puertos TCP de ATOMUM con Banner Grabbing,
reconocimiento OSINT pasivo (DNS/crt.sh), correlación de CVEs, auditoría TLS/Post-Cuántica (CBOM),
higiene HTTP/cabeceras de seguridad, correlación MITRE ATT&CK en memoria,
Resumen Ejecutivo con IA (Gemini) y Exportación Multiformato.
"""

from __future__ import annotations

import asyncio
from datetime import datetime
import html
import io
import json
import os
import re
import socket
from typing import Any

import pandas as pd
import streamlit as st

from config.settings import settings
from security.mitigation import MitigationEngine
from security.mitre import MitreTechnique, SecurityAnalyzer
from security.port_scanner.core import BannerResult, PortResult, PortScanner
from security.port_scanner.osint_recon import PassiveOSINTRecon
from security.port_scanner.utils import (
    get_scan_mitre_techniques,
    parse_port_range,
    validate_target,
)
from security.port_scanner.web_hygiene import WebHygieneAuditor


def call_gemini_api(prompt: str) -> str:
    """Ejecuta la inferencia utilizando la API de Google Gemini para el informe del escáner."""
    api_key = os.getenv("GEMINI_API_KEY", "").strip()
    if not api_key:
        return "⚠️ `GEMINI_API_KEY` no configurada. No se puede generar el informe con IA."
    try:
        from google import genai

        client = genai.Client(api_key=api_key)
        model_name = getattr(settings, "MODEL_NAME", None) or "gemini-2.5-flash"
        response = client.models.generate_content(
            model=model_name,
            contents=prompt,
        )
        return response.text or "⚠️ Gemini API devolvió una respuesta vacía."
    except Exception as exc:
        return f"⚠️ Error al conectar con Gemini API: {exc}"


HIGH_RISK_PORTS: set[int] = {21, 22, 23, 445, 1433, 3389, 6379, 27017}
MEDIUM_RISK_PORTS: set[int] = {80, 443, 3000, 3001, 3306, 5432, 8000, 8080, 8443, 9443}
INFRASTRUCTURE_PORTS: set[int] = {53}
TOP_COMMON_PORTS = (
    "21,22,23,25,53,80,110,135,139,143,443,445,465,587,636,993,995,"
    "1433,1521,2049,2375,2376,3000,3001,3306,3389,5000,5432,5601,5900,"
    "6379,7001,8000,8008,8080,8081,8443,8888,9000,9090,9200,9443,27017"
)

_SESSION_KEYS_TO_RESET = (
    "scanner_last_results",
    "scanner_last_cbom",
    "scanner_last_tls_audits",
    "scanner_last_osint",
    "scanner_last_hygiene",
    "scanner_last_mitre_summary",
    "scanner_last_target",
    "scanner_last_elapsed",
    "scanner_last_ai_report",
)


def _clear_previous_scan_state() -> None:
    for key in _SESSION_KEYS_TO_RESET:
        st.session_state.pop(key, None)


def _safe_port_int(value: Any) -> int | None:
    if value is None or isinstance(value, bool):
        return None
    try:
        num = int(str(value).strip())
        return num if 1 <= num <= 65535 else None
    except (TypeError, ValueError):
        return None


def _classify_risk(port: int, vulns_text: str, banner_text: str = "") -> str:
    """Clasifica el riesgo combinando exposición por puerto, evidencia en capa 7, CVEs y TLS/PQC."""
    vulns_upper = vulns_text.upper()
    banner_clean = (banner_text or "").strip()

    high_tokens = (
        "CRÍTICO",
        "BACKDOOR",
        "SIN CIFRADO",
        "CVE-2011-",
        "CERT_EXPIRED",
        "DEPRECATED_TLS_VERSION",
        "WEAK_RSA_KEY",
        "WEAK_SIGNATURE_ALGORITHM",
        "INSECURE_NEGOTIATED_TLS",
        "LOW_SYMMETRIC_STRENGTH",
        "AXFR",
    )
    if port in HIGH_RISK_PORTS or any(token in vulns_upper for token in high_tokens):
        return "🔴 Alto"

    if port in INFRASTRUCTURE_PORTS:
        return "🟢 Bajo"

    if "POSIBLE FILTRO PERIMETRAL" in vulns_upper or (
        banner_clean in {"", "Desconocido"} and port not in HIGH_RISK_PORTS
    ):
        return "🟡 Medio"

    medium_tokens = (
        "CVE-",
        "VERIFICAR",
        "NO_PQC_KEY_EXCHANGE",
        "WEAK_CIPHER_SUITE",
        "SELF_SIGNED_CERT",
        "CERT_EXPIRING_SOON",
        "PQC:HIGH",
        "PQC:MEDIUM",
        "PROTEGIDO POR",
    )
    if port in MEDIUM_RISK_PORTS or any(token in vulns_upper for token in medium_tokens):
        return "🟡 Medio"
    return "🟢 Bajo"


def _infer_port_mitre_ids(port: int, vulns_text: str) -> list[str]:
    """Asocia técnicas MITRE ATT&CK en memoria a un hallazgo de puerto abierto."""
    vulns_upper = vulns_text.upper()
    ids: list[str] = [MitreTechnique.NETWORK_SERVICE_DISCOVERY.id]

    if "CVE-" in vulns_upper or port in {80, 443, 8080, 8443, 3000, 5000, 8000}:
        ids.append(MitreTechnique.EXPLOIT_PUBLIC_FACING_APPLICATION.id)
    if any(tok in vulns_upper for tok in ("CERT_EXPIRED", "SELF_SIGNED_CERT", "MITM", "WEAK_RSA")):
        ids.append(MitreTechnique.ADVERSARY_IN_THE_MIDDLE.id)
    if any(tok in vulns_upper for tok in ("DEPRECATED_TLS", "WEAK_TLS", "WEAK_CIPHER", "NO_PQC")):
        ids.append(MitreTechnique.WEAKEN_ENCRYPTION.id)

    deduped: list[str] = []
    for tech_id in ids:
        if tech_id not in deduped:
            deduped.append(tech_id)
    return deduped


def _clean_risk_label(risk_value: str) -> str:
    """Normaliza la etiqueta de riesgo eliminando emojis decorativos."""
    return (
        str(risk_value)
        .replace("🔴 ", "")
        .replace("🟡 ", "")
        .replace("🟢 ", "")
        .strip()
    )


def _format_pqc_badge(pqc_ready: bool, risk_level: str) -> str:
    """Genera una etiqueta visual uniforme para el estado Post-Cuántico."""
    if pqc_ready:
        return "🟢 Híbrido PQC Activo"
    if str(risk_level).upper() == "MEDIUM":
        return "🟡 TLS 1.3 Clásico (Migrar a PQC)"
    return "🔴 Riesgo Cuántico Alto"


def _safe_filename_part(value: str) -> str:
    """Genera un segmento seguro para nombres de archivos descargables."""
    cleaned = re.sub(r"[^A-Za-z0-9._-]+", "_", (value or "target").strip())
    return cleaned.strip("._") or "target"


def _normalize_report_line(line_text: str) -> str:
    """Limpia marcas básicas de Markdown y caracteres especiales para exportaciones."""
    cleaned = re.sub(r"[*#_`]", "", line_text)
    replacements = {
        "→": "->",
        "–": "-",
        "—": "-",
        "•": "-",
        "≥": ">=",
        "\u202f": " ",
        "\u00a0": " ",
    }
    for old, new in replacements.items():
        cleaned = cleaned.replace(old, new)
    return cleaned.strip()


def _extract_tls_common_name(
    tls_audits: list[dict[str, Any]], fallback_host: str
) -> str | None:
    """Extrae el Common Name (CN) del certificado TLS para usarlo como vhost alternativo."""
    for audit in tls_audits:
        if not isinstance(audit, dict):
            continue
        subject = str(audit.get("subject") or "")
        cn_match = re.search(r"CN=([^,/\s]+)", subject)
        if cn_match:
            candidate = cn_match.group(1).strip().lstrip("*.")
            if candidate and candidate.lower() != fallback_host.lower():
                return candidate
    return None


def _build_web_hygiene_rows(hygiene_items: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Convierte hallazgos de WebHygieneFinding en filas limpias para tablas y reportes."""
    rows: list[dict[str, Any]] = []
    for item in hygiene_items:
        if not isinstance(item, dict):
            continue
        scheme = str(item.get("scheme", "http")).upper()
        port = item.get("port", "")
        audited_host = item.get("audited_host") or item.get("target") or ""
        missing = item.get("missing_headers") or []
        present = list((item.get("present_headers") or {}).keys())
        notes = item.get("risk_notes") or []
        mitre_list = item.get("mitre_techniques") or []

        gov_flags: list[str] = []
        if item.get("security_txt_found"):
            gov_flags.append("security.txt OK")
        if item.get("robots_txt_found"):
            gov_flags.append("robots.txt OK")
        if str(item.get("scheme", "")).lower() == "http":
            gov_flags.append(
                "301/302->HTTPS OK" if item.get("redirects_to_https") else "Sin redirect HTTPS"
            )

        rows.append(
            {
                "Endpoint": f"{scheme} ({port})",
                "Host Auditado": audited_host,
                "HTTP": item.get("status_code") or "N/D",
                "Cabeceras OK": ", ".join(present) if present else "Ninguna clave",
                "Cabeceras Faltantes": ", ".join(missing) if missing else "Ninguna",
                "Gobernanza / Redir": " | ".join(gov_flags) if gov_flags else "N/A",
                "MITRE": ", ".join(mitre_list) if mitre_list else "T1046",
                "Observaciones": " | ".join(notes) if notes else "Sin observaciones",
            }
        )
    return rows


def _build_cbom_table_rows(cbom_assets: list[Any]) -> list[dict[str, Any]]:
    """Transforma objetos CBOMAsset (o dicts serializados) en filas legibles para UI y reportes."""
    rows: list[dict[str, Any]] = []
    for asset in cbom_assets:
        data = asset.model_dump(mode="json") if hasattr(asset, "model_dump") else dict(asset)
        key_algo = data.get("key_algorithm") or "N/D"
        key_bits = data.get("key_bits")
        key_label = f"{key_algo} ({key_bits}b)" if key_bits else key_algo
        hints = data.get("remediation_hints") or []
        flags = data.get("posture_flags") or []
        mitre_list = data.get("mitre_techniques") or []

        rows.append(
            {
                "Activo": data.get("asset_id", "N/D"),
                "Versión TLS": data.get("tls_version") or "N/D",
                "Cipher Suite": data.get("cipher_suite") or "N/D",
                "Clave Pública": key_label,
                "Grupo KEX / PQC": data.get("key_exchange_group") or "Clásico (Sin ML-KEM)",
                "Estado PQC": _format_pqc_badge(
                    bool(data.get("pqc_ready", False)),
                    str(data.get("quantum_risk_level", "HIGH")),
                ),
                "MITRE": ", ".join(mitre_list) if mitre_list else "T1600",
                "Hallazgos TLS": ", ".join(flags) if flags else "Sin anomalías críticas",
                "Remediación": " | ".join(hints) if hints else "Mantener monitoreo criptográfico",
                "SHA-256 CBOM": str(data.get("cbom_sha256", ""))[:16] + "...",
            }
        )
    return sorted(rows, key=lambda x: str(x["Activo"]))


def _build_mitre_and_mitigation_preview(
    target: str,
    port_results: list[dict[str, Any]],
    cbom_assets: list[dict[str, Any]],
    hygiene_items: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    """Construye en memoria el resumen MITRE y planes de mitigación sin archivos satélite."""
    analyzer = SecurityAnalyzer()
    engine = MitigationEngine()
    collected_techs: list[str] = []
    tech_context_map: dict[str, dict[str, Any]] = {}

    for row in port_results:
        parsed_p = _safe_port_int(row.get("Puerto"))
        if parsed_p is None:
            continue
        for tech_id in _infer_port_mitre_ids(parsed_p, str(row.get("CVEs / Riesgos", ""))):
            if tech_id not in collected_techs:
                collected_techs.append(tech_id)
                tech_context_map[tech_id] = {
                    "target": target,
                    "port": parsed_p,
                    "service": row.get("Servicio"),
                }

    for h_item in hygiene_items:
        if not isinstance(h_item, dict):
            continue
        for tech_id in h_item.get("mitre_techniques") or []:
            norm = str(tech_id).strip().upper()
            if norm and norm not in collected_techs:
                collected_techs.append(norm)
                tech_context_map[norm] = {
                    "target": h_item.get("audited_host") or target,
                    "port": h_item.get("port"),
                }

    for asset in cbom_assets:
        if not isinstance(asset, dict):
            continue
        for tech_id in asset.get("mitre_techniques") or []:
            norm = str(tech_id).strip().upper()
            if norm and norm not in collected_techs:
                collected_techs.append(norm)
                tech_context_map[norm] = {
                    "target": asset.get("target") or target,
                    "port": asset.get("port"),
                }

    rows: list[dict[str, Any]] = []
    for tech_id in collected_techs:
        analysis = analyzer.analyze_event(tech_id)
        plan = engine.build_plan(tech_id, context=tech_context_map.get(tech_id))
        rows.append(
            {
                "Técnica": f"{tech_id} - {analysis.get('technique_name') or 'Técnica Observada'}",
                "Tácticas": ", ".join(analysis.get("tactics") or []) or (plan.tactic or "N/D"),
                "Acción Sugerida": plan.action,
                "Verificación": plan.verification_step,
            }
        )
    return rows


def _build_docx_bytes(
    target: str,
    elapsed: float,
    results: list[dict[str, Any]],
    ai_report: str,
    cbom_rows: list[dict[str, Any]] | None = None,
    hygiene_rows: list[dict[str, Any]] | None = None,
    osint_data: dict[str, Any] | None = None,
    mitre_rows: list[dict[str, Any]] | None = None,
) -> bytes:
    from docx import Document

    cbom_rows = cbom_rows or []
    hygiene_rows = hygiene_rows or []
    mitre_rows = mitre_rows or []
    doc = Document()
    doc.add_heading(f"Reporte de Auditoría ATOMUM: {target}", 0)
    doc.add_paragraph(
        f"Fecha de ejecución: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}"
    )
    doc.add_paragraph(f"Tiempo de escaneo: {elapsed:.2f} segundos")

    if osint_data and (
        osint_data.get("subdomains") or osint_data.get("osint_notes") or osint_data.get("dns_records")
    ):
        doc.add_heading("Reconocimiento OSINT Pasivo (DNS & Certificate Transparency)", level=1)
        subs = osint_data.get("subdomains") or []
        if subs:
            doc.add_paragraph(f"Subdominios descubiertos (CT): {', '.join(subs[:25])}")
        for note in osint_data.get("osint_notes") or []:
            doc.add_paragraph(f"Nota OSINT: {note}", style="List Bullet")

    doc.add_heading("Hallazgos de Puertos Abiertos", level=1)
    for r in results:
        clean_risk = _clean_risk_label(str(r["Riesgo"])).upper()
        latency_str = f" | Latencia: {r['Latencia (ms)']}ms" if "Latencia (ms)" in r else ""
        doc.add_paragraph(
            f"Puerto: {r['Puerto']} | Estado: {r['Estado']} | Servicio: {r['Servicio']} | "
            f"SO: {r['SO Estimado']}{latency_str} | Riesgo: [{clean_risk}] | "
            f"Versión: {r['Banner / Versión']} | Riesgos/CVEs: {r['CVEs / Riesgos']}",
            style="List Bullet",
        )

    if hygiene_rows:
        doc.add_heading("Higiene Web y Cabeceras HTTP", level=1)
        for h_row in hygiene_rows:
            doc.add_paragraph(
                f"Endpoint: {h_row.get('Endpoint')} ({h_row.get('Host Auditado')}) | HTTP: {h_row.get('HTTP')} | "
                f"Faltantes: {h_row.get('Cabeceras Faltantes')} | "
                f"Gobernanza: {h_row.get('Gobernanza / Redir')} | "
                f"Observaciones: {h_row.get('Observaciones')}",
                style="List Bullet",
            )

    if cbom_rows:
        doc.add_heading("Inventario Criptográfico (CBOM) y Postura Post-Cuántica", level=1)
        for item in cbom_rows:
            pqc_clean = _clean_risk_label(str(item.get("Estado PQC", ""))).upper()
            doc.add_paragraph(
                f"Activo: {item.get('Activo')} | TLS: {item.get('Versión TLS')} | "
                f"Suite: {item.get('Cipher Suite')} | Clave Pública: {item.get('Clave Pública')} | "
                f"Intercambio PQC: {item.get('Grupo KEX / PQC')} | Estado: [{pqc_clean}] | "
                f"Remediación: {item.get('Remediación')}",
                style="List Bullet",
            )

    if mitre_rows:
        doc.add_heading("Correlación MITRE ATT&CK y Planes de Mitigación", level=1)
        for m_row in mitre_rows:
            doc.add_paragraph(
                f"Técnica: {m_row.get('Técnica')} | Tácticas: {m_row.get('Tácticas')} | "
                f"Acción: {m_row.get('Acción Sugerida')}",
                style="List Bullet",
            )

    if ai_report:
        doc.add_heading("Informe Ejecutivo y Hardening (Gemini AI)", level=1)
        for line_text in ai_report.split("\n"):
            stripped = line_text.strip()
            if not stripped:
                continue
            if stripped.startswith("|"):
                parts = [p.strip() for p in stripped.split("|") if p.strip()]
                if (
                    len(parts) >= 4
                    and "Prioridad" not in parts[0]
                    and "---" not in parts[0]
                ):
                    row_str = f"[{parts[0]}] {parts[1]} (Responsable: {parts[2]} | Plazo: {parts[3]})"
                    doc.add_paragraph(row_str, style="List Bullet")
                continue

            cleaned_text = _normalize_report_line(stripped)
            if not cleaned_text:
                continue
            if any(
                cleaned_text.startswith(prefix)
                for prefix in ("1.", "2.", "3.", "4.", "5.", "Conclusión")
            ):
                doc.add_heading(cleaned_text, level=2)
            elif cleaned_text.startswith(("-", "•")):
                doc.add_paragraph(cleaned_text.lstrip("- •"), style="List Bullet")
            else:
                doc.add_paragraph(cleaned_text)

    bio = io.BytesIO()
    doc.save(bio)
    bio.seek(0)
    return bio.getvalue()


def _build_pdf_bytes(
    target: str,
    elapsed: float,
    results: list[dict[str, Any]],
    ai_report: str,
    cbom_rows: list[dict[str, Any]] | None = None,
    hygiene_rows: list[dict[str, Any]] | None = None,
) -> bytes:
    from fpdf import FPDF

    cbom_rows = cbom_rows or []
    hygiene_rows = hygiene_rows or []
    pdf = FPDF()
    pdf.add_page()
    pdf.set_margins(left=10, top=10, right=10)

    def _pdf_safe(text: str) -> str:
        return _normalize_report_line(text).encode("latin-1", "replace").decode("latin-1")

    pdf.set_font("Arial", "B", 16)
    pdf.cell(
        190,
        10,
        _pdf_safe(f"ATOMUM Security Audit: {target}"),
        ln=True,
    )
    pdf.set_font("Arial", "", 10)
    pdf.cell(
        190,
        10,
        _pdf_safe(
            f"Timestamp: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')} | Elapsed: {elapsed:.2f}s"
        ),
        ln=True,
    )
    pdf.ln(5)

    pdf.set_font("Arial", "B", 12)
    pdf.cell(190, 10, "Open Ports & Findings:", ln=True)
    pdf.set_font("Arial", "", 9)
    for r in results:
        clean_risk = _clean_risk_label(str(r["Riesgo"])).upper()
        lat = f" | {r['Latencia (ms)']}ms" if "Latencia (ms)" in r else ""
        line = (
            f"Port: {r['Puerto']} | Serv: {r['Servicio']} | OS: {r['SO Estimado']}{lat} | "
            f"Risk: [{clean_risk}]"
        )
        pdf.cell(190, 6, _pdf_safe(line), ln=True)

    if hygiene_rows:
        pdf.ln(5)
        pdf.set_font("Arial", "B", 12)
        pdf.cell(190, 10, "Web Hygiene & HTTP Headers:", ln=True)
        pdf.set_font("Arial", "", 9)
        for h_row in hygiene_rows:
            line = (
                f"Endpoint: {h_row.get('Endpoint')} ({h_row.get('Host Auditado')}) | "
                f"HTTP: {h_row.get('HTTP')} | Gov: {h_row.get('Gobernanza / Redir')}"
            )
            pdf.cell(190, 6, _pdf_safe(line), ln=True)

    if cbom_rows:
        pdf.ln(5)
        pdf.set_font("Arial", "B", 12)
        pdf.cell(190, 10, "Cryptographic Inventory (CBOM) & PQC Readiness:", ln=True)
        pdf.set_font("Arial", "", 9)
        for item in cbom_rows:
            pqc_clean = _clean_risk_label(str(item.get("Estado PQC", ""))).upper()
            line = (
                f"Asset: {item.get('Activo')} | TLS: {item.get('Versión TLS')} | "
                f"Key: {item.get('Clave Pública')} | PQC: [{pqc_clean}]"
            )
            pdf.cell(190, 6, _pdf_safe(line), ln=True)

    if ai_report:
        pdf.ln(5)
        pdf.set_font("Arial", "B", 12)
        pdf.cell(190, 10, "AI Security Recommendations:", ln=True)
        pdf.set_font("Arial", "", 8)

        for line_text in ai_report.split("\n"):
            stripped = line_text.strip()
            if stripped.startswith("|"):
                parts = [p.strip() for p in stripped.split("|") if p.strip()]
                if (
                    len(parts) >= 4
                    and "Prioridad" not in parts[0]
                    and "---" not in parts[0]
                ):
                    raw_line = (
                        f"- [{parts[0]}] {parts[1]} (Resp: {parts[2]} | Plazo: {parts[3]})"
                    )
                else:
                    continue
            else:
                raw_line = _normalize_report_line(stripped)
                if not raw_line:
                    pdf.ln(3)
                    continue

            pdf.set_x(10)
            pdf.multi_cell(190, 5, _pdf_safe(raw_line), new_x="LMARGIN", new_y="NEXT")

    return bytes(pdf.output())


def _build_html_report(
    target: str,
    elapsed: float,
    results: list[dict[str, Any]],
    ai_report: str,
    cbom_rows: list[dict[str, Any]] | None = None,
    hygiene_rows: list[dict[str, Any]] | None = None,
    mitre_rows: list[dict[str, Any]] | None = None,
) -> str:
    cbom_rows = cbom_rows or []
    hygiene_rows = hygiene_rows or []
    mitre_rows = mitre_rows or []
    total_ports_count = len(results)
    high_risks_count = sum(
        1
        for r in results
        if "ALTO" in _clean_risk_label(str(r["Riesgo"])).upper()
    )
    med_low_count = total_ports_count - high_risks_count
    pqc_ready_count = sum(
        1
        for item in cbom_rows
        if "ACTIVO" in _clean_risk_label(str(item.get("Estado PQC", ""))).upper()
    )

    safe_target = html.escape(str(target), quote=True)
    safe_timestamp = html.escape(
        datetime.now().strftime("%Y-%m-%d %H:%M:%S"), quote=True
    )

    port_cards_html = ""
    for r in results:
        clean_risk_raw = _clean_risk_label(str(r["Riesgo"]))
        risk_upper = clean_risk_raw.upper()
        if "ALTO" in risk_upper:
            css_risk = "risk-high"
        elif "MEDIO" in risk_upper:
            css_risk = "risk-med"
        else:
            css_risk = "risk-low"

        clean_risk_text = html.escape(clean_risk_raw, quote=True)
        safe_port = html.escape(str(r["Puerto"]), quote=True)
        safe_service = html.escape(str(r["Servicio"]), quote=True)
        safe_os = html.escape(str(r["SO Estimado"]), quote=True)
        safe_banner = html.escape(str(r["Banner / Versión"]), quote=True)
        safe_vulns = html.escape(str(r["CVEs / Riesgos"]), quote=True)
        lat_val = r.get("Latencia (ms)")
        lat_html = (
            f" | Latencia: {html.escape(str(lat_val), quote=True)} ms"
            if lat_val is not None
            else ""
        )

        port_cards_html += (
            f'<div class="port-card">'
            f'<div class="card-body">'
            f'<span class="port-badge">Puerto {safe_port} ({safe_service})</span><br>'
            f'<span class="meta-line">'
            f"SO Estimado: {safe_os}{lat_html} | Versión: {safe_banner}"
            f"</span><br>"
            f'<span class="meta-sub">'
            f"CVEs / Riesgos: {safe_vulns}"
            f"</span>"
            f"</div>"
            f'<div><span class="risk-tag {css_risk}">{clean_risk_text}</span></div>'
            f"</div>\n"
        )

    hygiene_section_html = ""
    if hygiene_rows:
        h_cards = ""
        for h_row in hygiene_rows:
            missing_txt = str(h_row.get("Cabeceras Faltantes", ""))
            css_h = "risk-med" if missing_txt and missing_txt != "Ninguna" else "risk-low"
            h_cards += (
                f'<div class="port-card">'
                f'<div class="card-body">'
                f'<span class="port-badge">{html.escape(str(h_row.get("Endpoint", "")), quote=True)} '
                f'— {html.escape(str(h_row.get("Host Auditado", "")), quote=True)} '
                f'(HTTP {html.escape(str(h_row.get("HTTP", "")), quote=True)})</span><br>'
                f'<span class="meta-line">'
                f'Gobernanza: {html.escape(str(h_row.get("Gobernanza / Redir", "")), quote=True)} | '
                f'Faltantes: {html.escape(missing_txt, quote=True)}'
                f"</span><br>"
                f'<span class="meta-sub">'
                f'Observaciones: {html.escape(str(h_row.get("Observaciones", "")), quote=True)}'
                f"</span>"
                f"</div>"
                f'<div><span class="risk-tag {css_h}">{html.escape(str(h_row.get("Gobernanza / Redir", "Web")), quote=True)}</span></div>'
                f"</div>\n"
            )
        hygiene_section_html = (
            '<h2 onclick="toggleSection(\'hygieneSection\')" style="margin-top: 25px;">'
            "🌐 Higiene Web y Cabeceras HTTP <span>▼</span></h2>"
            '<div id="hygieneSection" class="collapsible-content" style="max-height: 1200px;">'
            '<div class="port-grid" style="margin-top: 15px;">'
            f"{h_cards}"
            "</div></div>\n"
        )

    cbom_section_html = ""
    if cbom_rows:
        cbom_cards_html = ""
        for item in cbom_rows:
            pqc_raw = _clean_risk_label(str(item.get("Estado PQC", "")))
            pqc_up = pqc_raw.upper()
            if "ALTO" in pqc_up:
                css_pqc = "risk-high"
            elif "MIGRAR" in pqc_up:
                css_pqc = "risk-med"
            else:
                css_pqc = "risk-low"

            cbom_cards_html += (
                f'<div class="port-card">'
                f'<div class="card-body">'
                f'<span class="port-badge">{html.escape(str(item.get("Activo", "")), quote=True)} '
                f'({html.escape(str(item.get("Versión TLS", "")), quote=True)})</span><br>'
                f'<span class="meta-line">'
                f'Suite: {html.escape(str(item.get("Cipher Suite", "")), quote=True)} | '
                f'Clave: {html.escape(str(item.get("Clave Pública", "")), quote=True)} | '
                f'KEX: {html.escape(str(item.get("Grupo KEX / PQC", "")), quote=True)}'
                f"</span><br>"
                f'<span class="meta-sub">'
                f'Remediación: {html.escape(str(item.get("Remediación", "")), quote=True)}'
                f"</span>"
                f"</div>"
                f'<div><span class="risk-tag {css_pqc}">{html.escape(pqc_raw, quote=True)}</span></div>'
                f"</div>\n"
            )

        cbom_section_html = (
            '<h2 onclick="toggleSection(\'cbomSection\')" style="margin-top: 25px;">'
            "🔐 Inventario Criptográfico (CBOM) y Postura Post-Cuántica <span>▼</span></h2>"
            '<div id="cbomSection" class="collapsible-content" style="max-height: 1200px;">'
            '<div class="port-grid" style="margin-top: 15px;">'
            f"{cbom_cards_html}"
            "</div></div>\n"
        )

    mitre_section_html = ""
    if mitre_rows:
        m_cards = ""
        for m_row in mitre_rows:
            m_cards += (
                f'<div class="port-card">'
                f'<div class="card-body">'
                f'<span class="port-badge">{html.escape(str(m_row.get("Técnica", "")), quote=True)}</span><br>'
                f'<span class="meta-line">'
                f'Tácticas: {html.escape(str(m_row.get("Tácticas", "")), quote=True)} | '
                f'Acción: {html.escape(str(m_row.get("Acción Sugerida", "")), quote=True)}'
                f"</span><br>"
                f'<span class="meta-sub">'
                f'Verificación: {html.escape(str(m_row.get("Verificación", "")), quote=True)}'
                f"</span>"
                f"</div>"
                f'<div><span class="risk-tag risk-med">MITRE</span></div>'
                f"</div>\n"
            )
        mitre_section_html = (
            '<h2 onclick="toggleSection(\'mitreSection\')" style="margin-top: 25px;">'
            "🎯 Correlación MITRE ATT&CK y Mitigación <span>▼</span></h2>"
            '<div id="mitreSection" class="collapsible-content" style="max-height: 1200px;">'
            '<div class="port-grid" style="margin-top: 15px;">'
            f"{m_cards}"
            "</div></div>\n"
        )

    ai_section_html = ""
    if ai_report:
        safe_ai_report = html.escape(ai_report, quote=True)
        ai_section_html = (
            '<h2 onclick="toggleSection(\'aiSection\')" style="margin-top: 25px;">'
            "🤖 Informe Ejecutivo y Hardening (Gemini AI) <span>▼</span></h2>"
            '<div id="aiSection" class="collapsible-content" style="max-height: 2000px;">'
            '<div class="ai-wrapper">'
            '<button id="copyBtn" class="copy-btn" onclick="copyAiReport()">📋 Copiar Informe</button>'
            f'<div id="aiReportText" class="ai-report">{safe_ai_report}</div>'
            "</div></div>\n"
        )

    return f"""<!DOCTYPE html>
<html lang="es">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>Reporte de Auditoría ATOMUM: {safe_target}</title>
<style>
:root {{
    --bg-main: #0d1117; --bg-card: #161b22; --bg-hover: #21262d;
    --border-color: #30363d; --text-main: #c9d1d9; --text-muted: #8b949e;
    --accent-blue: #58a6ff; --risk-high: #f85149; --risk-med: #d29922; --risk-low: #3fb950;
}}
body {{
    font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica, Arial, sans-serif;
    background-color: var(--bg-main); color: var(--text-main); margin: 0; padding: 30px; line-height: 1.6;
}}
.container {{
    max-width: 1050px; margin: auto; background: var(--bg-card); padding: 40px;
    border-radius: 12px; border: 1px solid var(--border-color); box-shadow: 0 8px 24px rgba(0,0,0,0.6);
}}
header {{
    border-bottom: 2px solid var(--border-color); padding-bottom: 20px;
    margin-bottom: 25px; display: flex; justify-content: space-between; align-items: center; flex-wrap: wrap; gap: 15px;
}}
h1 {{ color: var(--accent-blue); font-size: 26px; margin: 0; }}
.kpi-container {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(200px, 1fr)); gap: 15px; margin-bottom: 30px; }}
.kpi-card {{ background: var(--bg-hover); border: 1px solid var(--border-color); border-radius: 8px; padding: 15px; text-align: center; }}
.kpi-value {{ font-size: 24px; font-weight: bold; font-family: monospace; color: var(--accent-blue); margin-top: 5px; }}
.kpi-value.danger {{ color: var(--risk-high); }}
.kpi-title {{ font-size: 12px; color: var(--text-muted); text-transform: uppercase; letter-spacing: 0.5px; }}
h2 {{
    color: #7ee787; font-size: 18px; border-bottom: 1px solid var(--border-color); padding-bottom: 8px;
    margin-top: 35px; display: flex; justify-content: space-between; align-items: center; cursor: pointer; user-select: none;
}}
.port-grid {{ display: grid; grid-template-columns: 1fr; gap: 12px; margin-bottom: 25px; }}
.port-card {{
    background: var(--bg-hover); border: 1px solid var(--border-color); border-radius: 8px; padding: 15px 20px;
    display: flex; flex-wrap: wrap; justify-content: space-between; align-items: center; gap: 12px; transition: border-color 0.2s;
}}
.port-card:hover {{ border-color: var(--accent-blue); }}
.card-body {{ flex: 1 1 620px; min-width: 0; overflow-wrap: anywhere; word-break: break-word; }}
.meta-line {{ font-size: 13px; color: var(--text-muted); }}
.meta-sub {{ font-size: 12px; color: var(--text-muted); }}
.port-badge {{ font-weight: bold; font-family: monospace; font-size: 15px; color: var(--accent-blue); }}
.risk-tag {{ padding: 4px 10px; border-radius: 4px; font-size: 12px; font-weight: bold; text-transform: uppercase; }}
.risk-high {{ background: rgba(248, 81, 73, 0.15); color: var(--risk-high); border: 1px solid var(--risk-high); }}
.risk-med {{ background: rgba(210, 153, 34, 0.15); color: var(--risk-med); border: 1px solid var(--risk-med); }}
.risk-low {{ background: rgba(63, 185, 80, 0.15); color: var(--risk-low); border: 1px solid var(--risk-low); }}
.ai-wrapper {{ position: relative; margin-top: 15px; }}
.copy-btn {{
    position: absolute; top: 12px; right: 12px; background: #30363d; color: var(--text-main);
    border: 1px solid var(--border-color); padding: 6px 12px; border-radius: 6px; font-size: 12px; cursor: pointer; transition: background 0.2s;
}}
.copy-btn:hover {{ background: var(--accent-blue); color: #fff; }}
.ai-report {{
    background: var(--bg-main); border: 1px solid var(--border-color); border-radius: 8px; padding: 25px; padding-top: 45px;
    white-space: pre-wrap; overflow-wrap: anywhere; font-size: 13.5px; color: #d2d6dc;
    font-family: ui-monospace, SFMono-Regular, SF Mono, Menlo, Consolas, monospace; max-height: 600px; overflow-y: auto;
}}
.collapsible-content {{ overflow: hidden; transition: max-height 0.3s ease-out; }}
footer {{
    margin-top: 45px; text-align: center; font-size: 12px; color: var(--text-muted);
    border-top: 1px solid var(--border-color); padding-top: 20px;
}}
</style>
<script>
function toggleSection(id) {{
    var content = document.getElementById(id);
    if (content.style.maxHeight) {{
        content.style.maxHeight = null;
    }} else {{
        content.style.maxHeight = content.scrollHeight + "px";
    }}
}}
function copyAiReport() {{
    var text = document.getElementById("aiReportText").innerText;
    navigator.clipboard.writeText(text).then(function() {{
        var btn = document.getElementById("copyBtn");
        btn.innerText = "¡Copiado! ✅";
        setTimeout(function() {{
            btn.innerText = "📋 Copiar Informe";
        }}, 2000);
    }});
}}
</script>
</head>
<body>
<div class="container">
<header>
<div>
<h1>🛡️ Reporte de Auditoría ATOMUM</h1>
<div style="font-size: 14px; color: var(--text-muted); margin-top: 4px;">
Objetivo analizado: <strong style="color: var(--accent-blue);">{safe_target}</strong>
</div>
</div>
<div style="text-align: right; font-size: 13px; color: var(--text-muted);">
📅 {safe_timestamp}<br>
⏱️ Tiempo: {elapsed:.2f}s
</div>
</header>
<div class="kpi-container">
<div class="kpi-card">
<div class="kpi-title">Puertos Abiertos</div>
<div class="kpi-value">{total_ports_count}</div>
</div>
<div class="kpi-card">
<div class="kpi-title">Hallazgos Críticos (Alto)</div>
<div class="kpi-value danger">{high_risks_count}</div>
</div>
<div class="kpi-card">
<div class="kpi-title">Riesgo Moderado / Bajo</div>
<div class="kpi-value">{med_low_count}</div>
</div>
<div class="kpi-card">
<div class="kpi-title">Endpoints PQC Ready</div>
<div class="kpi-value">{pqc_ready_count}/{len(cbom_rows)}</div>
</div>
</div>
<h2 onclick="toggleSection('portsSection')">📊 Puertos Abiertos y Hallazgos <span>▼</span></h2>
<div id="portsSection" class="collapsible-content" style="max-height: 1000px;">
<div class="port-grid" style="margin-top: 15px;">
{port_cards_html}
</div>
</div>
{hygiene_section_html}
{cbom_section_html}
{mitre_section_html}
{ai_section_html}
<footer>
ATOMUM Modular Core v5.3 &bull; Motor Activo: Gemini AI Engine &bull; Auditoría Autónoma &amp; Post-Cuántica (CBOM)
</footer>
</div>
</body>
</html>"""


def _run_async_coro(coro: Any) -> Any:
    """Ejecuta una corrutina de forma aislada asegurando el cierre del event loop."""
    loop = asyncio.new_event_loop()
    try:
        return loop.run_until_complete(coro)
    finally:
        loop.close()


def render_port_scanner_tab() -> None:
    st.subheader(
        "🛡️ Escáner de Puertos, Banners & Auditoría Criptográfica Post-Cuántica (CBOM)"
    )
    st.markdown(
        "Auditoría asíncrona TCP con reconocimiento OSINT pasivo, sonda adaptativa HTTP/TLS, "
        "higiene web, inspección PQC (ML-KEM/Kyber), inventario CBOM, correlación MITRE en memoria "
        "y análisis ejecutivo con IA."
    )

    with st.form("port_scanner_form"):
        col1, col2 = st.columns([2, 1])
        with col1:
            target_input = st.text_input(
                "Objetivo (Dominio o IP pública)",
                placeholder="ej. scanme.nmap.org",
            )
        with col2:
            ports_input = st.text_input(
                "Puertos a escanear (Modo Estándar / Personalizado)",
                value="21,22,80,443,8080,8443,3000-3010",
            )

        scan_profile = st.radio(
            "Perfil de Ejecución",
            options=[
                "⚡ Estándar / Personalizado (Rango definido arriba)",
                "🎯 Top Puertos Críticos y Web (43 puertos esenciales en segundos)",
                "🚀 Full Scan (Todos los 65.535 puertos a alta concurrencia)",
                "🦁 Modo Animal / Sigiloso (Barrido completo de 65.535 puertos con baja concurrencia y mayor timeout)",
            ],
            index=0,
        )

        col_opt1, col_opt2, col_opt3 = st.columns(3)
        with col_opt1:
            concurrency = st.slider(
                "Concurrencia simultánea (Manual)",
                min_value=10,
                max_value=1000,
                value=150,
                step=10,
            )
        with col_opt2:
            timeout = st.slider(
                "Timeout por socket en segundos (Manual)",
                min_value=0.5,
                max_value=5.0,
                value=1.5,
                step=0.5,
            )
        with col_opt3:
            enable_osint_hygiene = st.checkbox(
                "Incluir OSINT Pasivo e Higiene Web",
                value=True,
            )

        submitted = st.form_submit_button("Iniciar Auditoría de Puertos 🚀")

    if submitted:
        raw_target = target_input.strip()
        if not raw_target:
            st.error("❌ Debes especificar un objetivo válido (IP o Dominio).")
            return

        is_valid, resolved_or_error = validate_target(raw_target)
        if not is_valid:
            st.error(f"❌ Objetivo bloqueado por seguridad: {resolved_or_error}")
            return

        if "Top Puertos" in scan_profile:
            ports_list = parse_port_range(TOP_COMMON_PORTS)
            effective_concurrency = max(concurrency, 100)
            effective_timeout = timeout
        elif "Full Scan" in scan_profile:
            ports_list = list(range(1, 65536))
            effective_concurrency = min(max(concurrency, 500), 600)
            effective_timeout = timeout
            est_sec = int((65535 / effective_concurrency) * effective_timeout)
            st.warning(
                f"🚀 Full Scan activado: auditando los 65.535 puertos (concurrencia={effective_concurrency}, "
                f"tiempo estimado máximo ~{est_sec}s si hay puertos filtrados)."
            )
        elif "Modo Animal" in scan_profile:
            ports_list = list(range(1, 65536))
            effective_concurrency = min(concurrency, 15)
            effective_timeout = max(timeout, 3.0)
            st.warning(
                f"🦁 Modo Animal activado: barrido completo de 65.535 puertos con concurrencia reducida "
                f"({effective_concurrency}) y timeout extendido ({effective_timeout}s). "
                "Este proceso demorará varios minutos."
            )
        else:
            effective_concurrency = concurrency
            effective_timeout = timeout
            ports_list = parse_port_range(ports_input)
            if not ports_list:
                st.error("❌ El formato de puertos especificado es inválido.")
                return

        _clear_previous_scan_state()

        with st.spinner("🌐 Resolviendo registros DNS y metadatos del objetivo..."):
            dns_info: dict[str, Any] = {}
            try:
                ip_info = socket.gethostbyname_ex(raw_target)
                dns_info["Canonical Name"] = ip_info[0]
                dns_info["Aliases"] = ip_info[1]
                dns_info["IPs Asociadas"] = ip_info[2]
            except Exception:
                dns_info["IPs Asociadas"] = [resolved_or_error]

        st.markdown("### 🌐 Reconocimiento Preliminar de Red (DNS)")
        col_dns1, col_dns2 = st.columns(2)
        with col_dns1:
            st.info(
                f"**Objetivo Ingresado:** `{raw_target}`\n\n**IP Principal Resuelta:** `{resolved_or_error}`"
            )
        with col_dns2:
            aliases_str = ", ".join(dns_info.get("Aliases", [])) or "Ninguno"
            ips_str = ", ".join(dns_info.get("IPs Asociadas", [resolved_or_error]))
            st.markdown(
                f"**Aliases / CNAME:** `{aliases_str}`\n\n**Todas las IPs:** `{ips_str}`"
            )

        total_ports = len(ports_list)
        st.info(
            f"Puertos totales configurados para auditar en `{resolved_or_error}`: **{total_ports}**"
        )
        progress_bar = st.progress(0)
        status_text = st.empty()

        open_ports_data: list[dict[str, Any]] = []
        scanned_count = 0

        def update_progress() -> None:
            nonlocal scanned_count
            scanned_count += 1
            if (
                scanned_count % max(1, total_ports // 100) == 0
                or scanned_count == total_ports
            ):
                progress_bar.progress(min(scanned_count / total_ports, 1.0))
                status_text.text(
                    f"Progreso: {scanned_count}/{total_ports} puertos evaluados..."
                )

        def handle_open(result: BannerResult) -> None:
            try:
                _host, port, _is_open, banner, service, os_guess, vulns = result
                vulns_str = vulns if isinstance(vulns, str) else ", ".join(vulns)
                banner_clean = banner or "Desconocido"
                risk = _classify_risk(port, vulns_str, banner_clean)
                mitre_ids = _infer_port_mitre_ids(port, vulns_str)
                open_ports_data.append(
                    {
                        "Puerto": port,
                        "Estado": "Abierto",
                        "Servicio": service,
                        "SO Estimado": os_guess,
                        "Riesgo": risk,
                        "MITRE": ", ".join(mitre_ids),
                        "Banner / Versión": banner_clean,
                        "CVEs / Riesgos": vulns_str,
                    }
                )
            finally:
                update_progress()

        def handle_close(_result: PortResult) -> None:
            update_progress()

        scanner = PortScanner(
            concurrency=effective_concurrency,
            timeout=effective_timeout,
            on_open=handle_open,
            on_close=handle_close,
        )

        osint_payload: dict[str, Any] = {}
        hygiene_payload: list[dict[str, Any]] = []

        start_time = datetime.now()
        with st.spinner(
            "🔍 Ejecutando reconocimiento OSINT, escaneo asíncrono, higiene web y auditoría PQC..."
        ):
            try:
                if enable_osint_hygiene:
                    osint_recon = PassiveOSINTRecon(timeout=4.0, include_ct=True)
                    osint_res = _run_async_coro(osint_recon.collect(raw_target))
                    osint_payload = osint_res.to_dict()

                _run_async_coro(scanner.scan_ports(resolved_or_error, ports_list))

                if enable_osint_hygiene and open_ports_data:
                    open_port_nums = [
                        p
                        for p in (_safe_port_int(r.get("Puerto")) for r in open_ports_data)
                        if p is not None
                    ]
                    tls_port_nums = [
                        p
                        for p in (
                            _safe_port_int(a.get("port"))
                            for a in scanner.last_tls_audits
                            if isinstance(a, dict)
                        )
                        if p is not None
                    ]
                    cert_cn_vhost = _extract_tls_common_name(
                        scanner.last_tls_audits, raw_target
                    )
                    hygiene_auditor = WebHygieneAuditor(timeout=3.5)
                    hygiene_res = _run_async_coro(
                        hygiene_auditor.audit_ports(
                            host=raw_target,
                            open_ports=open_port_nums,
                            tls_ports_detected=tls_port_nums,
                            fallback_vhost=cert_cn_vhost,
                        )
                    )
                    hygiene_payload = [h.to_dict() for h in hygiene_res]
            except Exception as ex:
                st.error(f"❌ Error crítico durante la ejecución del escáner: {ex}")
                return

        port_metrics = getattr(scanner, "last_port_metrics", {})
        for row in open_ports_data:
            m = port_metrics.get(row["Puerto"], {})
            if "latency_ms" in m:
                row["Latencia (ms)"] = m["latency_ms"]

        cbom_serialized = [
            asset.model_dump(mode="json") for asset in scanner.last_cbom_assets
        ]
        mitre_summary_rows = _build_mitre_and_mitigation_preview(
            target=raw_target,
            port_results=open_ports_data,
            cbom_assets=cbom_serialized,
            hygiene_items=hygiene_payload,
        )

        elapsed = (datetime.now() - start_time).total_seconds()
        st.session_state["scanner_last_results"] = sorted(
            open_ports_data, key=lambda x: _safe_port_int(x.get("Puerto")) or 0
        )
        st.session_state["scanner_last_cbom"] = cbom_serialized
        st.session_state["scanner_last_tls_audits"] = list(scanner.last_tls_audits)
        st.session_state["scanner_last_osint"] = osint_payload
        st.session_state["scanner_last_hygiene"] = hygiene_payload
        st.session_state["scanner_last_mitre_summary"] = mitre_summary_rows
        st.session_state["scanner_last_target"] = raw_target
        st.session_state["scanner_last_elapsed"] = elapsed

    if "scanner_last_results" in st.session_state:
        results: list[dict[str, Any]] = st.session_state["scanner_last_results"]
        cbom_raw: list[dict[str, Any]] = st.session_state.get("scanner_last_cbom", [])
        osint_data: dict[str, Any] = st.session_state.get("scanner_last_osint", {})
        hygiene_raw: list[dict[str, Any]] = st.session_state.get("scanner_last_hygiene", [])
        mitre_summary_rows: list[dict[str, Any]] = st.session_state.get(
            "scanner_last_mitre_summary", []
        )
        last_target: str = st.session_state.get("scanner_last_target", "")
        elapsed: float = st.session_state.get("scanner_last_elapsed", 0.0)
        safe_target_file = _safe_filename_part(last_target)

        st.success(
            f"✅ Auditoría sobre `{last_target}` completada en {elapsed:.2f} segundos."
        )

        if osint_data and (
            osint_data.get("subdomains")
            or osint_data.get("osint_notes")
            or osint_data.get("dns_records")
            or osint_data.get("ct_error")
        ):
            with st.expander(
                "🕵️ Reconocimiento OSINT Pasivo (DNS & Certificate Transparency)",
                expanded=False,
            ):
                subs = osint_data.get("subdomains") or []
                issuers = osint_data.get("recent_issuers") or []
                notes = osint_data.get("osint_notes") or []
                dns_rec = osint_data.get("dns_records") or {}
                ct_err = osint_data.get("ct_error")

                if notes:
                    for n in notes:
                        st.caption(f"⚠️ {n}")
                if issuers:
                    st.markdown(f"**Emisores TLS Observados (CT):** `{', '.join(issuers)}`")
                if ct_err:
                    st.caption(f"ℹ️ Consulta Certificate Transparency: {ct_err}")
                if subs:
                    st.markdown(
                        f"**Subdominios Observados ({len(subs)}):** `{', '.join(subs[:30])}`"
                    )
                if dns_rec:
                    st.json(dns_rec)

        if results:
            df = pd.DataFrame(results)
            st.markdown("### 📊 Puertos Abiertos y Hallazgos")
            st.dataframe(df, width="stretch")

            hygiene_rows = _build_web_hygiene_rows(hygiene_raw)
            if hygiene_rows:
                st.markdown("### 🌐 Higiene Web, Cabeceras HTTP y Gobernanza")
                st.dataframe(pd.DataFrame(hygiene_rows), width="stretch")
                for h_item in hygiene_raw:
                    if h_item.get("security_txt_found") and h_item.get("security_txt_preview"):
                        st.caption(
                            f"📄 `security.txt` detectado: {' | '.join(h_item['security_txt_preview'])}"
                        )
            else:
                hygiene_rows = []

            cbom_rows = _build_cbom_table_rows(cbom_raw)
            st.markdown("### 🔐 Inventario Criptográfico (CBOM) y Preparación Post-Cuántica")
            if cbom_rows:
                pqc_ready_total = sum(1 for c in cbom_raw if c.get("pqc_ready"))
                pqc_high_risk = sum(
                    1
                    for c in cbom_raw
                    if str(c.get("quantum_risk_level", "")).upper() == "HIGH"
                )
                kpi1, kpi2, kpi3 = st.columns(3)
                kpi1.metric("Endpoints TLS Auditados", len(cbom_rows))
                kpi2.metric("Listos para PQC (ML-KEM)", f"{pqc_ready_total}/{len(cbom_rows)}")
                kpi3.metric("Riesgo Cuántico Alto", pqc_high_risk)

                st.dataframe(pd.DataFrame(cbom_rows), width="stretch")
            else:
                st.info(
                    "ℹ️ Ninguno de los puertos abiertos respondió con protocolo TLS/SSL activo; "
                    "no se registraron activos criptográficos en el CBOM."
                )

            if mitre_summary_rows:
                st.markdown("### 🎯 Correlación MITRE ATT&CK y Planes de Mitigación en Memoria")
                st.dataframe(pd.DataFrame(mitre_summary_rows), width="stretch")

            ai_report_content: str = st.session_state.get("scanner_last_ai_report", "")

            if st.button("📝 Generar Informe Ejecutivo con IA (Gemini)"):
                with st.spinner(
                    "🤖 Analizando superficie de ataque y redactando informe técnico detallado..."
                ):
                    cbom_context = ""
                    if cbom_rows:
                        cbom_context = (
                            "\n\nInventario Criptográfico (CBOM) y Postura Post-Cuántica (PQC) detectada:\n"
                            f"{pd.DataFrame(cbom_rows).to_string(index=False)}\n"
                        )
                    hygiene_context = ""
                    if hygiene_rows:
                        hygiene_context = (
                            "\n\nHigiene Web y Cabeceras HTTP detectada:\n"
                            f"{pd.DataFrame(hygiene_rows).to_string(index=False)}\n"
                        )
                    osint_context = ""
                    if osint_data and (
                        osint_data.get("subdomains") or osint_data.get("osint_notes")
                    ):
                        osint_context = (
                            "\n\nHallazgos OSINT Pasivos:\n"
                            f"Subdominios: {', '.join((osint_data.get('subdomains') or [])[:20])}\n"
                            f"Notas: {' | '.join(osint_data.get('osint_notes') or [])}\n"
                        )
                    mitre_context = ""
                    if mitre_summary_rows:
                        mitre_context = (
                            "\n\nCorrelación MITRE ATT&CK y Mitigaciones:\n"
                            f"{pd.DataFrame(mitre_summary_rows).to_string(index=False)}\n"
                        )

                    prompt_ai = (
                        f"Actúa como un Arquitecto Senior de Ciberseguridad y Pentester. Analiza en profundidad los siguientes "
                        f"puertos abiertos, banners e higiene criptográfica detectados en el objetivo {last_target}:\n"
                        f"{df.to_string(index=False)}"
                        f"{hygiene_context}"
                        f"{cbom_context}"
                        f"{osint_context}"
                        f"{mitre_context}\n\n"
                        "Redacta un Informe Técnico y Ejecutivo de Auditoría EXHAUSTIVO y DETALLADO siguiendo estas reglas ESTRICTAS de formato y rigor técnico:\n"
                        "1. NO utilices tablas Markdown (nada de barras '|'), NO utilices delimitadores LaTeX ('$') ni emojis complejos.\n"
                        "2. Utiliza secciones numeradas claras y listas con viñetas simples ('-').\n"
                        "3. Rigor de severidad: distingue explícitamente entre vulnerabilidades críticas explotables y debilidades de hardening o cumplimiento (como falta de redirección HTTP a HTTPS, cabeceras ausentes, registros DMARC/CAA o adopción Post-Cuántica).\n"
                        "4. Distingue explícitamente entre hallazgos confirmados en capa 7 (banners/TLS) y puertos abiertos sin respuesta en capa 7 (posibles filtros perimetrales o TCP SYN Proxy).\n"
                        "5. Escribe todos los comandos, cabeceras HTTP y registros DNS en texto plano limpio y listo para copiar/pegar. Desarrolla:\n"
                        "   - 1. Resumen Ejecutivo e Impacto de Negocio (evaluación global de exposición, riesgo 'Harvest Now, Decrypt Later' y cumplimiento normativo ISO 27001 / PCI-DSS / NIST PQC).\n"
                        "   - 2. Análisis Técnico Profundo por Puerto, Banner, Cabeceras HTTP y Criptografía (versiones exactas, CVEs asociados, debilidades TLS/certificados y preparación Post-Cuántica).\n"
                        "   - 3. Guía Técnica de Hardening y Remediación (incluye parámetros exactos de configuración TLS 1.3, grupos híbridos X25519MLKEM768, cabeceras de seguridad HTTP, registros DNS SPF/DMARC/CAA, archivos a modificar y comandos específicos de mitigación).\n"
                        "   - 4. Estrategia de Detección y Monitoreo (qué logs revisar, reglas de alerta o indicadores de compromiso).\n"
                        "   - 5. Hoja de Ruta y Plan de Acción Priorizado (corto, mediano y largo plazo con responsables sugeridos)."
                    )
                    ai_report_content = call_gemini_api(prompt_ai)
                    st.session_state["scanner_last_ai_report"] = ai_report_content

            if ai_report_content:
                st.markdown("### 📋 Informe de Seguridad (Gemini AI)")
                st.markdown(ai_report_content)

            st.markdown("---")
            st.markdown("### 📥 Exportar Resultados de Auditoría")
            export_format = st.selectbox(
                "Selecciona el formato de exportación",
                options=[
                    "CSV",
                    "JSON",
                    "Word (.docx)",
                    "PDF",
                    "HTML Interactivo (.html)",
                ],
                index=0,
            )

            if export_format == "CSV":
                csv_data = df.to_csv(index=False).encode("utf-8")
                st.download_button(
                    label="⬇️ Descargar Reporte en CSV",
                    data=csv_data,
                    file_name=f"atomum_audit_{safe_target_file}.csv",
                    mime="text/csv",
                )
            elif export_format == "JSON":
                json_data = json.dumps(
                    {
                        "target": last_target,
                        "elapsed_seconds": elapsed,
                        "scan_mitre_techniques": get_scan_mitre_techniques(
                            [
                                p
                                for p in (
                                    _safe_port_int(r.get("Puerto")) for r in results
                                )
                                if p is not None
                            ]
                        ),
                        "results": results,
                        "web_hygiene": hygiene_raw,
                        "cbom_inventory": cbom_raw,
                        "osint_recon": osint_data,
                        "mitre_mitigation_preview": mitre_summary_rows,
                        "ai_report": ai_report_content,
                    },
                    indent=4,
                    ensure_ascii=False,
                ).encode("utf-8")
                st.download_button(
                    label="⬇️ Descargar Reporte en JSON",
                    data=json_data,
                    file_name=f"atomum_audit_{safe_target_file}.json",
                    mime="application/json",
                )
            elif export_format == "Word (.docx)":
                try:
                    docx_bytes = _build_docx_bytes(
                        last_target,
                        elapsed,
                        results,
                        ai_report_content,
                        cbom_rows,
                        hygiene_rows,
                        osint_data,
                        mitre_summary_rows,
                    )
                    st.download_button(
                        label="⬇️ Descargar Reporte en Word (.docx)",
                        data=docx_bytes,
                        file_name=f"atomum_audit_{safe_target_file}.docx",
                        mime="application/vnd.openxmlformats-officedocument.wordprocessingml.document",
                    )
                except ImportError:
                    st.warning(
                        "⚠️ La librería `python-docx` no está disponible en el entorno."
                    )
            elif export_format == "PDF":
                try:
                    pdf_bytes = _build_pdf_bytes(
                        last_target,
                        elapsed,
                        results,
                        ai_report_content,
                        cbom_rows,
                        hygiene_rows,
                    )
                    st.download_button(
                        label="⬇️ Descargar Reporte en PDF",
                        data=pdf_bytes,
                        file_name=f"atomum_audit_{safe_target_file}.pdf",
                        mime="application/pdf",
                    )
                except ImportError:
                    st.warning(
                        "⚠️ La librería `fpdf2` no está disponible en el entorno."
                    )
            elif export_format == "HTML Interactivo (.html)":
                try:
                    html_content = _build_html_report(
                        last_target,
                        elapsed,
                        results,
                        ai_report_content,
                        cbom_rows,
                        hygiene_rows,
                        mitre_summary_rows,
                    )
                    st.download_button(
                        label="⬇️ Descargar Reporte HTML Corporativo Avanzado (.html)",
                        data=html_content.encode("utf-8"),
                        file_name=f"atomum_audit_{safe_target_file}.html",
                        mime="text/html",
                    )
                except Exception as e:
                    st.error(
                        f"⚠️ Error generando el reporte HTML corporativo: {e}"
                    )

        else:
            st.info(
                "🛡️ No se detectaron puertos abiertos en el rango seleccionado para este objetivo."
            )
