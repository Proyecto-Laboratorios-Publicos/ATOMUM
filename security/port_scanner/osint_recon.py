"""Reconocimiento OSINT 100% pasivo para ATOMUM previo al escaneo activo.

- Resolución pasiva de registros DNS (A, AAAA, MX, NS, TXT/SPF/DMARC, CAA) vía DNS-over-HTTPS.
- Análisis de endurecimiento SPF (-all vs ~all / redirect=) y política DMARC.
- Consulta pasiva a Certificate Transparency (crt.sh con fallback a CertSpotter).
- Correlación en memoria a técnicas MITRE ATT&CK sin archivos satélite.
"""

from __future__ import annotations

import asyncio
from dataclasses import dataclass, field
import ipaddress
import json
import re
import socket
from typing import Any
from urllib import parse as url_parse
from urllib import request as url_request

from security.mitre import MitreTechnique

__all__ = [
    "OSINTReconResult",
    "PassiveOSINTRecon",
]

_DOMAIN_RE = re.compile(r"^(?:[a-zA-Z0-9-]+\.)+[a-zA-Z]{2,}$")


def _extract_host_or_ip(target: str) -> str:
    """Limpia esquemas, rutas y puertos para obtener un host o dirección IP."""
    if not isinstance(target, str):
        return ""
    cleaned = target.strip()
    if not cleaned:
        return ""

    if "://" in cleaned:
        parsed = url_parse.urlparse(cleaned)
        if parsed.hostname:
            cleaned = parsed.hostname.strip()

    if cleaned.startswith("[") and "]" in cleaned:
        cleaned = cleaned[1 : cleaned.index("]")].strip()

    if "/" in cleaned:
        cleaned = cleaned.split("/", 1)[0].strip()

    if cleaned.count(":") == 1 and not cleaned.endswith(":"):
        host_part, port_part = cleaned.rsplit(":", 1)
        if port_part.isdigit():
            cleaned = host_part.strip()

    return cleaned.rstrip(".").lower()


def _extract_root_domain(target: str) -> str | None:
    """Devuelve el nombre de dominio si el objetivo no es una IP literal."""
    cleaned = _extract_host_or_ip(target)
    if not cleaned:
        return None

    try:
        ipaddress.ip_address(cleaned)
        return None
    except ValueError:
        pass

    try:
        socket.inet_aton(cleaned)
        return None
    except OSError:
        pass
    try:
        socket.inet_pton(socket.AF_INET6, cleaned)
        return None
    except OSError:
        pass

    return cleaned if _DOMAIN_RE.match(cleaned) else None


@dataclass
class OSINTReconResult:
    target: str
    domain: str | None = None
    ipv4_addresses: list[str] = field(default_factory=list)
    ipv6_addresses: list[str] = field(default_factory=list)
    dns_records: dict[str, list[str]] = field(default_factory=dict)
    subdomains: list[str] = field(default_factory=list)
    recent_issuers: list[str] = field(default_factory=list)
    mitre_techniques: list[str] = field(default_factory=list)
    exposure_score: float = 0.0
    osint_notes: list[str] = field(default_factory=list)
    ct_error: str | None = None
    errors: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "target": self.target,
            "domain": self.domain,
            "ipv4_addresses": list(self.ipv4_addresses),
            "ipv6_addresses": list(self.ipv6_addresses),
            "dns_records": {k: list(v) for k, v in self.dns_records.items()},
            "subdomains": list(self.subdomains),
            "recent_issuers": list(self.recent_issuers),
            "mitre_techniques": list(self.mitre_techniques),
            "exposure_score": self.exposure_score,
            "osint_notes": list(self.osint_notes),
            "ct_error": self.ct_error,
            "errors": list(self.errors),
        }


def _query_dns_over_https_sync(domain: str, record_type: str, timeout: float = 4.0) -> list[str]:
    """Consulta pasiva de registros DNS usando Cloudflare DNS-over-HTTPS."""
    q_name = url_parse.quote(domain)
    q_type = url_parse.quote(record_type)
    url = f"https://cloudflare-dns.com/dns-query?name={q_name}&type={q_type}"

    req = url_request.Request(
        url=url,
        headers={
            "Accept": "application/dns-json",
            "User-Agent": "ATOMUM-OSINT/5.3",
        },
    )
    try:
        with url_request.urlopen(req, timeout=timeout) as resp:
            payload = json.loads(resp.read(65536).decode("utf-8", errors="replace"))
        if not isinstance(payload, dict):
            return []
        answers = payload.get("Answer") or []
        values: list[str] = []
        for ans in answers:
            if not isinstance(ans, dict):
                continue
            data = str(ans.get("data") or "").strip().strip('"')
            if data and data not in values:
                values.append(data)
        return values
    except Exception:
        return []


def _query_certspotter_fallback_sync(
    domain: str, timeout: float = 5.0
) -> tuple[list[str], list[str]]:
    """Fallback pasivo rápido vía CertSpotter cuando crt.sh sufre timeout."""
    encoded = url_parse.quote(domain)
    url = (
        f"https://api.certspotter.com/v1/issuances?domain={encoded}"
        "&include_subdomains=true&expand=dns_names&expand=issuer"
    )
    req = url_request.Request(
        url=url,
        headers={
            "User-Agent": "ATOMUM-OSINT/5.3",
            "Accept": "application/json",
        },
    )
    subdomains: set[str] = set()
    issuers: set[str] = set()

    try:
        with url_request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read(262144).decode("utf-8", errors="replace")
        entries = json.loads(raw) if raw.strip().startswith("[") else []
        for entry in entries[:60]:
            if not isinstance(entry, dict):
                continue
            for dns_name in entry.get("dns_names") or []:
                candidate = str(dns_name).strip().lower().lstrip("*.")
                if (candidate.endswith(f".{domain}") or candidate == domain) and _DOMAIN_RE.match(
                    candidate
                ):
                    subdomains.add(candidate)
            issuer_obj = entry.get("issuer") or {}
            issuer_name = str(issuer_obj.get("name") or "").strip()
            if issuer_name:
                cn_match = re.search(r"CN=([^,]+)", issuer_name)
                issuers.add((cn_match.group(1) if cn_match else issuer_name)[:80])
    except Exception:
        return [], []

    return sorted(subdomains)[:50], sorted(issuers)[:10]


def _query_crtsh_sync(
    domain: str,
    timeout: float = 6.0,
    limit: int = 80,
) -> tuple[list[str], list[str], str | None]:
    """Consulta logs públicos de Certificate Transparency en crt.sh con fallback a CertSpotter."""
    encoded = url_parse.quote(f"%.{domain}")
    url = f"https://crt.sh/?q={encoded}&output=json"
    req = url_request.Request(
        url=url,
        headers={
            "User-Agent": "ATOMUM-OSINT/5.3",
            "Accept": "application/json",
        },
    )
    subdomains: set[str] = set()
    issuers: set[str] = set()

    try:
        with url_request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read(262144).decode("utf-8", errors="replace")
        trimmed = raw.strip()
        if not trimmed.startswith("["):
            raise ValueError("Respuesta no-JSON de crt.sh")
        entries = json.loads(trimmed)
        for entry in entries[:limit]:
            if not isinstance(entry, dict):
                continue
            name_val = str(entry.get("name_value") or "")
            for line in name_val.splitlines():
                candidate = line.strip().lower().lstrip("*.")
                if (candidate.endswith(f".{domain}") or candidate == domain) and _DOMAIN_RE.match(
                    candidate
                ):
                    subdomains.add(candidate)

            issuer_name = str(entry.get("issuer_name") or "").strip()
            if issuer_name:
                cn_match = re.search(r"CN=([^,]+)", issuer_name)
                issuers.add((cn_match.group(1) if cn_match else issuer_name)[:80])
        return sorted(subdomains)[:50], sorted(issuers)[:10], None
    except Exception as exc:
        fb_subs, fb_issuers = _query_certspotter_fallback_sync(domain, timeout=min(timeout, 5.0))
        if fb_subs or fb_issuers:
            return fb_subs, fb_issuers, None
        return [], [], f"crt.sh no disponible o timeout ({exc})"


def _resolve_effective_spf(
    domain: str, txt_records: list[str], timeout: float = 3.0
) -> str | None:
    """Encuentra el registro SPF efectivo, siguiendo redirect= si existe y evita ciclos directos."""
    spf_entries = [t for t in txt_records if "v=spf1" in t.lower()]
    if not spf_entries:
        return None
    primary = spf_entries[0]
    redirect_match = re.search(r"\bredirect=([^\s]+)", primary, flags=re.IGNORECASE)
    if redirect_match:
        target_spf_domain = redirect_match.group(1).strip().rstrip(".").lower()
        if target_spf_domain and target_spf_domain != domain.lower():
            redirected_txts = _query_dns_over_https_sync(target_spf_domain, "TXT", timeout=timeout)
            for r_txt in redirected_txts:
                if "v=spf1" in r_txt.lower():
                    return r_txt
    return primary


def _compute_osint_mitre_and_score(res: OSINTReconResult) -> None:
    """Calcula técnicas MITRE y puntuación de exposición pasiva en memoria."""
    techniques: list[str] = [MitreTechnique.NETWORK_SERVICE_DISCOVERY.id]
    score = 0.0

    if res.subdomains:
        score += min(30.0, len(res.subdomains) * 1.5)
        techniques.append(MitreTechnique.SYSTEM_INFORMATION_DISCOVERY.id)

    for note in res.osint_notes:
        lowered = note.lower()
        if "spf" in lowered or "dmarc" in lowered:
            score += 15.0
            techniques.append(MitreTechnique.VALID_ACCOUNTS.id)
        elif "caa" in lowered:
            score += 15.0
            techniques.append(MitreTechnique.ADVERSARY_IN_THE_MIDDLE.id)

    deduped: list[str] = []
    for tech in techniques:
        if tech not in deduped:
            deduped.append(tech)

    res.mitre_techniques = deduped
    res.exposure_score = round(min(100.0, score), 1)


def _collect_osint_sync(
    target: str,
    timeout: float = 5.0,
    compute_score: bool = True,
) -> OSINTReconResult:
    lookup_host = _extract_host_or_ip(target) or target.strip()
    res = OSINTReconResult(target=target, domain=_extract_root_domain(target))

    try:
        addr_info = socket.getaddrinfo(lookup_host, None)
        v4: list[str] = []
        v6: list[str] = []
        for item in addr_info:
            ip_str = str(item[4][0])
            if "%" in ip_str:
                ip_str = ip_str.split("%", 1)[0]
            if ":" in ip_str:
                if ip_str not in v6:
                    v6.append(ip_str)
            else:
                if ip_str not in v4:
                    v4.append(ip_str)
        res.ipv4_addresses = v4
        res.ipv6_addresses = v6
    except Exception as exc:
        res.errors.append(f"Error resolviendo dirección del objetivo: {exc}")

    if not res.domain:
        if compute_score:
            _compute_osint_mitre_and_score(res)
        return res

    for rtype in ("MX", "NS", "TXT", "CAA"):
        records = _query_dns_over_https_sync(res.domain, rtype, timeout=min(timeout, 4.0))
        if records:
            res.dns_records[rtype] = records

    txt_records = res.dns_records.get("TXT", [])
    effective_spf = _resolve_effective_spf(res.domain, txt_records, timeout=min(timeout, 3.0))
    dmarc_records = _query_dns_over_https_sync(
        f"_dmarc.{res.domain}", "TXT", timeout=min(timeout, 3.0)
    )
    dmarc_txts = [d for d in dmarc_records if "v=dmarc1" in d.lower()]
    if dmarc_txts:
        res.dns_records["DMARC"] = dmarc_txts

    if not effective_spf:
        res.osint_notes.append("Dominio sin registro SPF explícito en TXT")
    elif "~all" in effective_spf.lower() or "?all" in effective_spf.lower():
        res.osint_notes.append(
            "Política SPF permisiva (~all / ?all) en lugar de rechazo estricto (-all)"
        )

    if not dmarc_txts:
        res.osint_notes.append("Dominio sin política DMARC detectada en _dmarc")
    elif any("p=none" in d.lower() for d in dmarc_txts):
        res.osint_notes.append(
            "Política DMARC en modo solo monitoreo (p=none) sin bloqueo activo"
        )

    if "CAA" not in res.dns_records:
        res.osint_notes.append(
            "Sin registros CAA para restringir autoridades certificadoras (CAs)"
        )

    if compute_score:
        _compute_osint_mitre_and_score(res)
    return res


class PassiveOSINTRecon:
    """Orquestador asíncrono de reconocimiento pasivo DNS + Certificate Transparency."""

    def __init__(self, timeout: float = 5.0, include_ct: bool = True) -> None:
        self.timeout = max(1.5, float(timeout))
        self.include_ct = bool(include_ct)

    async def collect(self, target: str) -> OSINTReconResult:
        base = await asyncio.to_thread(
            _collect_osint_sync,
            target,
            self.timeout,
            False,
        )
        if self.include_ct and base.domain:
            subs, issuers, ct_err = await asyncio.to_thread(
                _query_crtsh_sync,
                base.domain,
                max(self.timeout, 6.0),
                80,
            )
            base.subdomains = subs
            base.recent_issuers = issuers
            base.ct_error = ct_err
        _compute_osint_mitre_and_score(base)
        return base
