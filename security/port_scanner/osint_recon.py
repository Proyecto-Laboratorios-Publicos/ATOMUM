"""
Reconocimiento OSINT 100% pasivo para ATOMUM previo al escaneo activo:
- Resolución pasiva de registros DNS (A, AAAA, MX, NS, TXT/SPF/DMARC, CAA) vía DNS-over-HTTPS.
- Análisis de endurecimiento SPF (-all vs ~all / redirect=) y política DMARC.
- Consulta pasiva a Certificate Transparency (crt.sh con fallback a CertSpotter).
"""

from __future__ import annotations

import asyncio
from dataclasses import dataclass, field
import json
import re
import socket
from typing import Any, Dict, List, Optional, Set, Tuple
from urllib import parse as url_parse
from urllib import request as url_request


_DOMAIN_RE = re.compile(r"^(?:[a-zA-Z0-9-]+\.)+[a-zA-Z]{2,}$")


def _extract_root_domain(target: str) -> Optional[str]:
    """Devuelve el nombre de dominio si el objetivo no es una IP literal."""
    cleaned = (target or "").strip().lower()
    if not cleaned:
        return None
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

    cleaned = cleaned.split("/")[0].split(":")[0].rstrip(".")
    return cleaned if _DOMAIN_RE.match(cleaned) else None


@dataclass
class OSINTReconResult:
    target: str
    domain: Optional[str] = None
    ipv4_addresses: List[str] = field(default_factory=list)
    ipv6_addresses: List[str] = field(default_factory=list)
    dns_records: Dict[str, List[str]] = field(default_factory=dict)
    subdomains: List[str] = field(default_factory=list)
    recent_issuers: List[str] = field(default_factory=list)
    osint_notes: List[str] = field(default_factory=list)
    ct_error: Optional[str] = None
    errors: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "target": self.target,
            "domain": self.domain,
            "ipv4_addresses": self.ipv4_addresses,
            "ipv6_addresses": self.ipv6_addresses,
            "dns_records": self.dns_records,
            "subdomains": self.subdomains,
            "recent_issuers": self.recent_issuers,
            "osint_notes": self.osint_notes,
            "ct_error": self.ct_error,
            "errors": self.errors,
        }


def _query_dns_over_https_sync(domain: str, record_type: str, timeout: float = 4.0) -> List[str]:
    """Consulta pasiva de registros DNS usando Cloudflare DNS-over-HTTPS (sin librerías extra)."""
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
        answers = payload.get("Answer") or []
        values: List[str] = []
        for ans in answers:
            data = str(ans.get("data") or "").strip().strip('"')
            if data and data not in values:
                values.append(data)
        return values
    except Exception:
        return []


def _query_certspotter_fallback_sync(domain: str, timeout: float = 5.0) -> Tuple[List[str], List[str]]:
    """Fallback pasivo rápido vía CertSpotter cuando crt.sh sufre timeout."""
    encoded = url_parse.quote(domain)
    url = f"https://api.certspotter.com/v1/issuances?domain={encoded}&include_subdomains=true&expand=dns_names&expand=issuer"
    req = url_request.Request(
        url=url,
        headers={
            "User-Agent": "ATOMUM-OSINT/5.3",
            "Accept": "application/json",
        },
    )
    subdomains: Set[str] = set()
    issuers: Set[str] = set()

    try:
        with url_request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read(262144).decode("utf-8", errors="replace")
        entries = json.loads(raw) if raw.strip().startswith("[") else []
        for entry in entries[:60]:
            for dns_name in entry.get("dns_names") or []:
                candidate = str(dns_name).strip().lower().lstrip("*.")
                if (candidate.endswith(f".{domain}") or candidate == domain) and _DOMAIN_RE.match(candidate):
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
) -> Tuple[List[str], List[str], Optional[str]]:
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
    subdomains: Set[str] = set()
    issuers: Set[str] = set()

    try:
        with url_request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read(262144).decode("utf-8", errors="replace")
        entries = json.loads(raw) if raw.strip().startswith("[") else []
        for entry in entries[:limit]:
            name_val = str(entry.get("name_value") or "")
            for line in name_val.splitlines():
                candidate = line.strip().lower().lstrip("*.")
                if candidate.endswith(f".{domain}") or candidate == domain:
                    if _DOMAIN_RE.match(candidate):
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


def _resolve_effective_spf(domain: str, txt_records: List[str], timeout: float = 3.0) -> Optional[str]:
    """Encuentra el registro SPF efectivo, siguiendo redirect= si existe."""
    spf_entries = [t for t in txt_records if "v=spf1" in t.lower()]
    if not spf_entries:
        return None
    primary = spf_entries[0]
    redirect_match = re.search(r"\bredirect=([^\s]+)", primary, flags=re.IGNORECASE)
    if redirect_match:
        target_spf_domain = redirect_match.group(1).strip().rstrip(".")
        redirected_txts = _query_dns_over_https_sync(target_spf_domain, "TXT", timeout=timeout)
        for r_txt in redirected_txts:
            if "v=spf1" in r_txt.lower():
                return r_txt
    return primary


def _collect_osint_sync(target: str, timeout: float = 5.0) -> OSINTReconResult:
    res = OSINTReconResult(target=target, domain=_extract_root_domain(target))

    # 1. Resolución local A / AAAA
    try:
        addr_info = socket.getaddrinfo(target, None)
        v4: List[str] = []
        v6: List[str] = []
        for item in addr_info:
            ip_str = item[4][0]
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
        return res

    # 2. Registros DNS públicos (MX, NS, TXT, CAA) vía DoH
    for rtype in ("MX", "NS", "TXT", "CAA"):
        records = _query_dns_over_https_sync(res.domain, rtype, timeout=min(timeout, 4.0))
        if records:
            res.dns_records[rtype] = records

    txt_records = res.dns_records.get("TXT", [])
    effective_spf = _resolve_effective_spf(res.domain, txt_records, timeout=min(timeout, 3.0))
    dmarc_records = _query_dns_over_https_sync(f"_dmarc.{res.domain}", "TXT", timeout=min(timeout, 3.0))
    dmarc_txts = [d for d in dmarc_records if "v=dmarc1" in d.lower()]
    if dmarc_txts:
        res.dns_records["DMARC"] = dmarc_txts

    if not effective_spf:
        res.osint_notes.append("Dominio sin registro SPF explícito en TXT")
    elif "~all" in effective_spf.lower() or "?all" in effective_spf.lower():
        res.osint_notes.append("Política SPF permisiva (~all / ?all) en lugar de rechazo estricto (-all)")

    if not dmarc_txts:
        res.osint_notes.append("Dominio sin política DMARC detectada en _dmarc")
    elif any("p=none" in d.lower() for d in dmarc_txts):
        res.osint_notes.append("Política DMARC en modo solo monitoreo (p=none) sin bloqueo activo")

    if "CAA" not in res.dns_records:
        res.osint_notes.append("Sin registros CAA para restringir autoridades certificadoras (CAs)")

    return res


class PassiveOSINTRecon:
    """Orquestador asíncrono de reconocimiento pasivo DNS + Certificate Transparency."""

    def __init__(self, timeout: float = 5.0, include_ct: bool = True) -> None:
        self.timeout = max(1.5, timeout)
        self.include_ct = include_ct

    async def collect(self, target: str) -> OSINTReconResult:
        loop = asyncio.get_running_loop()
        base = await loop.run_in_executor(
            None,
            _collect_osint_sync,
            target,
            self.timeout,
        )
        if self.include_ct and base.domain:
            subs, issuers, ct_err = await loop.run_in_executor(
                None,
                _query_crtsh_sync,
                base.domain,
                max(self.timeout, 6.0),
                80,
            )
            base.subdomains = subs
            base.recent_issuers = issuers
            base.ct_error = ct_err
        return base
