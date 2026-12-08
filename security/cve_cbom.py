from __future__ import annotations

from collections import OrderedDict
from dataclasses import asdict, is_dataclass
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import re
import time
from typing import Any, Dict, List, Optional, Tuple

from pydantic import BaseModel, Field


class CPEMatch(BaseModel):
    cpe_uri: str
    vendor: str
    product: str
    version: Optional[str] = None
    cves: List[str] = Field(default_factory=list)
    max_cvss: Optional[float] = None
    matched_by: str = "banner_token"


class CBOMAsset(BaseModel):
    """Registro de inventario criptográfico (CBOM) derivado de evidencia observada."""

    asset_id: str
    target: str
    port: Optional[int] = None
    protocol: Optional[str] = None
    tls_version: Optional[str] = None
    cipher_suite: Optional[str] = None
    key_algorithm: Optional[str] = None
    key_bits: Optional[int] = None
    signature_algorithm: Optional[str] = None
    key_exchange_group: Optional[str] = None
    pqc_ready: bool = False
    quantum_risk_level: str = "HIGH"
    pqc_readiness: str = "needs_assessment"
    posture_flags: List[str] = Field(default_factory=list)
    remediation_hints: List[str] = Field(default_factory=list)
    cbom_sha256: str = ""
    observed_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))

    def model_post_init(self, __context: Any) -> None:
        if not self.cbom_sha256:
            canonical = json.dumps(
                {
                    "asset_id": self.asset_id,
                    "target": self.target,
                    "port": self.port,
                    "protocol": self.protocol,
                    "tls_version": self.tls_version,
                    "cipher_suite": self.cipher_suite,
                    "key_algorithm": self.key_algorithm,
                    "key_bits": self.key_bits,
                    "signature_algorithm": self.signature_algorithm,
                    "key_exchange_group": self.key_exchange_group,
                    "pqc_ready": self.pqc_ready,
                    "quantum_risk_level": self.quantum_risk_level,
                    "pqc_readiness": self.pqc_readiness,
                    "posture_flags": self.posture_flags,
                },
                sort_keys=True,
                separators=(",", ":"),
                default=str,
            )
            self.cbom_sha256 = hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _parse_cvss(raw_value: Any) -> Optional[float]:
    if raw_value is None or isinstance(raw_value, bool):
        return None
    try:
        val = float(str(raw_value).strip())
        if 0.0 <= val <= 10.0:
            return round(val, 1)
    except (TypeError, ValueError):
        return None
    return None


def _parse_int_safe(raw_value: Any) -> Optional[int]:
    if raw_value is None or isinstance(raw_value, bool):
        return None
    try:
        return int(str(raw_value).strip())
    except (TypeError, ValueError):
        return None


def _normalize_crypto_payload(raw_payload: Any) -> Dict[str, Any]:
    """Permite recibir tanto un dict como una instancia dataclass (ej. TLSAuditResult)."""
    if is_dataclass(raw_payload) and not isinstance(raw_payload, type):
        return asdict(raw_payload)
    if isinstance(raw_payload, BaseModel):
        return raw_payload.model_dump()
    if isinstance(raw_payload, dict):
        return raw_payload
    raise ValueError("observed_crypto debe ser un diccionario, BaseModel o dataclass válido.")


_BUILTIN_CPE_ENTRIES: List[Dict[str, Any]] = [
    {
        "vendor": "openbsd",
        "product": "openssh",
        "aliases": ["ssh", "openssh-server"],
        "cpe": "cpe:2.3:a:openbsd:openssh:*:*:*:*:*:*:*:*",
        "cves": ["CVE-2023-38408", "CVE-2024-6387"],
        "max_cvss": 9.8,
    },
    {
        "vendor": "nginx",
        "product": "nginx",
        "aliases": ["nginx-ingress"],
        "cpe": "cpe:2.3:a:nginx:nginx:*:*:*:*:*:*:*:*",
        "cves": ["CVE-2021-23017", "CVE-2022-41741"],
        "max_cvss": 7.7,
    },
    {
        "vendor": "apache",
        "product": "http_server",
        "aliases": ["apache", "httpd"],
        "cpe": "cpe:2.3:a:apache:http_server:*:*:*:*:*:*:*:*",
        "cves": ["CVE-2021-41773", "CVE-2023-25690"],
        "max_cvss": 9.8,
    },
    {
        "vendor": "openssl",
        "product": "openssl",
        "aliases": ["ssl", "tls"],
        "cpe": "cpe:2.3:a:openssl:openssl:*:*:*:*:*:*:*:*",
        "cves": ["CVE-2022-0778", "CVE-2023-0286"],
        "max_cvss": 7.5,
    },
]


class OfflineCPERepository:
    """Consulta determinista y offline sobre cpe_database.json con caché TTL."""

    def __init__(
        self,
        entries: Optional[List[Dict[str, Any]]] = None,
        *,
        ttl_seconds: float = 300.0,
        max_cache_entries: int = 1024,
    ) -> None:
        self.entries: List[Dict[str, Any]] = (
            list(entries) if entries is not None else list(_BUILTIN_CPE_ENTRIES)
        )
        self.ttl_seconds = max(0.0, float(ttl_seconds))
        self.max_cache_entries = max(16, int(max_cache_entries))
        self._cache: OrderedDict[str, Tuple[float, List[CPEMatch]]] = OrderedDict()

    @classmethod
    def from_json_file(
        cls,
        db_path: str | Path,
        *,
        ttl_seconds: float = 300.0,
        max_cache_entries: int = 1024,
    ) -> "OfflineCPERepository":
        path = Path(db_path)
        if not path.exists():
            raise FileNotFoundError(f"No se encontró la base CPE local en: {path}")
        payload = json.loads(path.read_text(encoding="utf-8"))
        if isinstance(payload, list):
            return cls(
                payload,
                ttl_seconds=ttl_seconds,
                max_cache_entries=max_cache_entries,
            )
        if isinstance(payload, dict) and isinstance(payload.get("entries"), list):
            return cls(
                payload["entries"],
                ttl_seconds=ttl_seconds,
                max_cache_entries=max_cache_entries,
            )
        raise ValueError(
            "Formato inválido en cpe_database.json: se esperaba lista o dict con 'entries'."
        )

    def clear_cache(self) -> None:
        """Limpia todas las entradas cacheadas de correlación CPE."""
        self._cache.clear()

    def _get_cached(self, cache_key: str) -> Optional[List[CPEMatch]]:
        if self.ttl_seconds <= 0.0:
            return None
        entry = self._cache.get(cache_key)
        if entry is None:
            return None
        expires_at, cached_matches = entry
        if time.monotonic() >= expires_at:
            self._cache.pop(cache_key, None)
            return None
        self._cache.move_to_end(cache_key)
        return [m.model_copy(deep=True) for m in cached_matches]

    def _put_cached(self, cache_key: str, matches: List[CPEMatch]) -> None:
        if self.ttl_seconds <= 0.0:
            return
        expires_at = time.monotonic() + self.ttl_seconds
        self._cache[cache_key] = (
            expires_at,
            [m.model_copy(deep=True) for m in matches],
        )
        self._cache.move_to_end(cache_key)
        while len(self._cache) > self.max_cache_entries:
            self._cache.popitem(last=False)

    @staticmethod
    def extract_service_tokens(banner_or_text: str) -> List[str]:
        """Extrae tokens de producto/versión desde un banner de red o cabecera."""
        if not banner_or_text:
            return []
        cleaned = banner_or_text.strip().lower()
        tokens: List[str] = []

        slash_matches = re.findall(
            r"([a-z0-9._-]{2,})[/\s_-]+v?(\d+(?:\.\d+){0,3}[a-z0-9]*)",
            cleaned,
        )
        for product, ver in slash_matches:
            ver_clean = ver.lstrip("v").lower()
            tokens.append(f"{product}:{ver_clean}")
            base_ver = re.match(r"^(\d+(?:\.\d+){0,2})", ver_clean)
            if base_ver and base_ver.group(1) != ver_clean:
                tokens.append(f"{product}:{base_ver.group(1)}")
            if product not in tokens:
                tokens.append(product)

        for word in re.findall(r"[a-z0-9][a-z0-9._-]{1,28}", cleaned):
            if word not in tokens:
                tokens.append(word)
        return tokens

    def correlate_banner(self, banner_or_text: str) -> List[CPEMatch]:
        """Correlaciona un banner o descripción de servicio contra la base CPE local con caché TTL."""
        tokens = self.extract_service_tokens(banner_or_text)
        if not tokens:
            return []

        cache_key = "|".join(sorted(set(tokens)))
        cached = self._get_cached(cache_key)
        if cached is not None:
            return cached

        token_set = set(tokens)
        matches: List[CPEMatch] = []

        for item in self.entries:
            if not isinstance(item, dict):
                continue
            vendor = str(item.get("vendor", "")).lower().strip()
            product = str(item.get("product", "")).lower().strip()
            raw_version = str(item.get("version", "")).strip()
            version = raw_version.lstrip("vV") or None
            cpe_uri = str(item.get("cpe", item.get("cpe_uri", ""))).strip()
            aliases = [
                str(a).lower().strip()
                for a in item.get("aliases", [])
                if str(a).strip()
            ]
            cves_raw = item.get("cves", [])
            cves = (
                [str(c).strip() for c in cves_raw if str(c).strip()]
                if isinstance(cves_raw, list)
                else []
            )
            max_cvss = _parse_cvss(item.get("max_cvss"))

            candidates = {c for c in [product, vendor, *aliases] if c}
            versioned_keys = (
                {f"{c}:{version.lower()}" for c in candidates} if version else set()
            )

            matched_by: Optional[str] = None
            if versioned_keys & token_set:
                matched_by = "product_and_version"
            elif candidates & token_set:
                matched_by = "product_or_alias"

            if matched_by:
                matches.append(
                    CPEMatch(
                        cpe_uri=cpe_uri
                        or f"cpe:2.3:a:{vendor or '*'}:{product or '*'}:{version or '*'}",
                        vendor=vendor or "unknown",
                        product=product or "unknown",
                        version=version,
                        cves=cves,
                        max_cvss=max_cvss,
                        matched_by=matched_by,
                    )
                )

        matches.sort(
            key=lambda m: (
                m.matched_by == "product_and_version",
                m.max_cvss is not None,
                m.max_cvss or 0.0,
            ),
            reverse=True,
        )
        self._put_cached(cache_key, matches)
        return matches


class CBOMAnalyzer:
    """Evalúa postura criptográfica observada (incluyendo sondas PQC) para construir entradas CBOM."""

    _WEAK_TLS = {"SSLV2", "SSLV3", "TLSV1", "TLSV1.0", "TLSV1.1", "TLS 1.0", "TLS 1.1"}
    _DEPRECATED_CIPHERS = ("RC4", "3DES", "DES", "NULL", "EXPORT", "ANON", "MD5")
    _WEAK_SIGS = ("MD2", "MD5", "SHA1", "SHA-1")

    _REMEDIATION_CATALOG = {
        "DEPRECATED_TLS_VERSION": (
            "Deshabilitar TLS 1.0/1.1 en el servidor o balanceador; exigir TLS 1.2+ y priorizar TLS 1.3."
        ),
        "WEAK_TLS_VERSION": (
            "Actualizar la configuración TLS para eliminar versiones obsoletas (SSLv3/TLS 1.0/TLS 1.1)."
        ),
        "WEAK_CIPHER_SUITE": (
            "Eliminar suites basadas en CBC, 3DES, RC4 o sin Forward Secrecy; usar AES-256-GCM o ChaCha20-Poly1305."
        ),
        "DEPRECATED_CIPHER_TOKEN": (
            "Sustituir primitivas simétricas heredadas por cifrados AEAD modernos."
        ),
        "WEAK_SIGNATURE_ALGORITHM": (
            "Reemplazar firmas basadas en MD5 o SHA-1 por SHA-256/SHA-384 o esquemas de firma aprobados."
        ),
        "WEAK_RSA_KEY": (
            "Rotar certificado X.509 hacia RSA >= 3072 bits o ECDSA P-384 como transición previa a ML-DSA."
        ),
        "CERT_EXPIRED": (
            "Renovar el certificado X.509 expirado y automatizar su ciclo de vida con ACME."
        ),
        "NO_PQC_KEY_EXCHANGE": (
            "Habilitar intercambio de claves híbrido Post-Cuántico (X25519MLKEM768) en OpenSSL 3.5+, Nginx o proxy perimetral."
        ),
    }

    def inspect_crypto_observation(
        self,
        target: str,
        observed_crypto: Any,
        port: Optional[int] = None,
        protocol: Optional[str] = None,
    ) -> CBOMAsset:
        data = _normalize_crypto_payload(observed_crypto)

        tls_ver_raw = data.get("tls_version") or data.get("negotiated_version")
        cipher_raw = data.get("cipher_suite")
        key_alg_raw = data.get("key_algorithm") or data.get("public_key_algo")
        key_bits = _parse_int_safe(
            data.get("key_bits") if data.get("key_bits") is not None else data.get("public_key_bits")
        )
        sig_alg_raw = data.get("signature_algorithm")
        kex_group_raw = data.get("key_exchange_group")
        pqc_ready = bool(data.get("pqc_ready", False))

        tls_ver = str(tls_ver_raw).strip() if tls_ver_raw else None
        cipher = str(cipher_raw).strip() if cipher_raw else None
        key_alg = str(key_alg_raw).strip() if key_alg_raw else None
        sig_alg = str(sig_alg_raw).strip() if sig_alg_raw else None
        kex_group = str(kex_group_raw).strip() if kex_group_raw else None

        flags: List[str] = []
        hints: List[str] = []

        def _add_flag(flag_str: str, rule_key: str) -> None:
            if flag_str not in flags:
                flags.append(flag_str)
            hint = self._REMEDIATION_CATALOG.get(rule_key)
            if hint and hint not in hints:
                hints.append(hint)

        for finding in data.get("findings", []):
            if not isinstance(finding, dict):
                continue
            code = str(finding.get("code", "")).strip()
            sev = str(finding.get("severity", "")).upper()
            if code and sev in {"CRITICAL", "HIGH", "MEDIUM"}:
                _add_flag(f"{code}:{sev}", code)

        if tls_ver and tls_ver.upper() in self._WEAK_TLS:
            _add_flag(f"WEAK_TLS_VERSION:{tls_ver}", "WEAK_TLS_VERSION")

        if cipher:
            cipher_upper = cipher.upper()
            for bad in self._DEPRECATED_CIPHERS:
                if bad in cipher_upper:
                    _add_flag(f"DEPRECATED_CIPHER_TOKEN:{bad}", "DEPRECATED_CIPHER_TOKEN")

        if sig_alg:
            sig_upper = sig_alg.upper()
            for weak_sig in self._WEAK_SIGS:
                if weak_sig in sig_upper:
                    _add_flag(f"WEAK_SIGNATURE_ALGORITHM:{sig_alg}", "WEAK_SIGNATURE_ALGORITHM")

        if key_alg and key_bits is not None:
            alg_upper = key_alg.upper()
            if "RSA" in alg_upper and key_bits < 2048:
                _add_flag(f"WEAK_RSA_KEY_SIZE:{key_bits}b", "WEAK_RSA_KEY")
            elif ("EC" in alg_upper or "ECDSA" in alg_upper) and key_bits < 256:
                _add_flag(f"WEAK_ECC_KEY_SIZE:{key_bits}b", "WEAK_RSA_KEY")

        if not pqc_ready and (tls_ver or cipher or key_alg):
            _add_flag("NO_PQC_KEY_EXCHANGE:MEDIUM", "NO_PQC_KEY_EXCHANGE")

        explicit_risk = str(data.get("quantum_risk_level", "")).upper().strip()
        if explicit_risk in {"LOW", "MEDIUM", "HIGH"}:
            quantum_risk_level = explicit_risk
        elif pqc_ready:
            quantum_risk_level = "LOW"
        elif tls_ver == "TLSv1.3" and not any("WEAK_" in f or "DEPRECATED_" in f for f in flags):
            quantum_risk_level = "MEDIUM"
        else:
            quantum_risk_level = "HIGH"

        if not tls_ver and not cipher and not key_alg and not sig_alg:
            pqc_readiness = "no_crypto_telemetry_observed"
        elif pqc_ready and not any("WEAK_" in f or "DEPRECATED_" in f or "CERT_EXPIRED" in f for f in flags):
            pqc_readiness = "pqc_hybrid_enabled"
        elif any("WEAK_" in f or "DEPRECATED_" in f or "CERT_EXPIRED" in f for f in flags):
            pqc_readiness = "quantum_vulnerable_or_legacy"
        else:
            pqc_readiness = "classical_tls_needs_pqc_migration"

        resolved_port = port if port is not None else _parse_int_safe(data.get("port"))
        asset_id = f"{target}:{resolved_port}" if (resolved_port is not None and resolved_port > 0) else target

        return CBOMAsset(
            asset_id=asset_id,
            target=target,
            port=resolved_port,
            protocol=protocol or "tls",
            tls_version=tls_ver,
            cipher_suite=cipher,
            key_algorithm=key_alg,
            key_bits=key_bits,
            signature_algorithm=sig_alg,
            key_exchange_group=kex_group,
            pqc_ready=pqc_ready,
            quantum_risk_level=quantum_risk_level,
            pqc_readiness=pqc_readiness,
            posture_flags=flags,
            remediation_hints=hints,
        )

    def from_tls_audit(self, tls_audit: Any) -> CBOMAsset:
        """Atajo directo para convertir un TLSAuditResult en un CBOMAsset."""
        data = _normalize_crypto_payload(tls_audit)
        target = str(data.get("host") or data.get("target") or "unknown")
        port = _parse_int_safe(data.get("port"))
        return self.inspect_crypto_observation(
            target=target,
            observed_crypto=data,
            port=port,
            protocol="tls",
        )


def enrich_service_finding(
    target: str,
    port: int,
    banner: str,
    repository: Optional[OfflineCPERepository] = None,
    crypto_analyzer: Optional[CBOMAnalyzer] = None,
    observed_crypto: Optional[Any] = None,
) -> Dict[str, Any]:
    """Correlaciona un banner con CPE/CVEs y construye un CBOMAsset si hay telemetría TLS/PQC."""
    cpe_matches: List[CPEMatch] = repository.correlate_banner(banner) if repository else []
    cves: List[str] = []
    for match in cpe_matches:
        for cve in match.cves:
            if cve not in cves:
                cves.append(cve)

    cbom_asset: Optional[CBOMAsset] = None
    if crypto_analyzer and observed_crypto:
        cbom_asset = crypto_analyzer.inspect_crypto_observation(
            target=target,
            observed_crypto=observed_crypto,
            port=port,
            protocol="tls",
        )

    return {
        "cpe_matches": cpe_matches,
        "cves": cves,
        "cbom_asset": cbom_asset,
        "pqc_ready": cbom_asset.pqc_ready if cbom_asset else False,
        "quantum_risk_level": cbom_asset.quantum_risk_level if cbom_asset else "UNKNOWN",
        "remediation_hints": cbom_asset.remediation_hints if cbom_asset else [],
    }
