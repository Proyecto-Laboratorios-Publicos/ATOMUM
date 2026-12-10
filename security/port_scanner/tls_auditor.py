from __future__ import annotations

import asyncio
from dataclasses import dataclass, field
import datetime
import socket
import ssl
from typing import Any

from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, ed448, rsa

from security.mitre import MitreTechnique
from security.mitigation import CRYPTO_FINDING_MITRE_MAP

__all__ = [
    "DEPRECATED_PROTOCOLS",
    "WEAK_CIPHER_TOKENS",
    "WEAK_SIGNATURE_HASHES",
    "PQC_HYBRID_GROUPS",
    "TLSAuditResult",
    "TLSAuditor",
]

# Protocolos obsoletos vulnerables
DEPRECATED_PROTOCOLS: set[str] = {"SSLv2", "SSLv3", "TLSv1", "TLSv1.1"}

# Patrones de cifrados débiles (sin Forward Secrecy, RC4, 3DES, CBC, NULL, EXPORT)
WEAK_CIPHER_TOKENS: tuple[str, ...] = (
    "NULL",
    "EXPORT",
    "DES",
    "3DES",
    "RC4",
    "RC2",
    "MD5",
    "ADH",
    "AECDH",
    "CBC",
    "ANON",
)

# Algoritmos de firma débiles en certificados X.509
WEAK_SIGNATURE_HASHES: set[str] = {"MD2", "MD5", "SHA1", "SHA-1"}

# Grupos híbridos Post-Cuánticos reconocidos por OpenSSL 3.2+ / 3.5+ y navegadores
PQC_HYBRID_GROUPS: tuple[str, ...] = (
    "X25519MLKEM768",
    "SecP256r1MLKEM768",
    "X25519Kyber768Draft00",
    "P256_KYBER_768",
)


@dataclass
class TLSAuditResult:
    host: str
    port: int
    tls_supported: bool = False
    negotiated_version: str | None = None
    cipher_suite: str | None = None
    cipher_bits: int | None = None
    key_exchange_group: str | None = None
    cert_subject: str | None = None
    cert_issuer: str | None = None
    cert_days_remaining: int | None = None
    public_key_algo: str | None = None
    public_key_bits: int | None = None
    signature_algorithm: str | None = None
    pqc_ready: bool = False
    quantum_risk_level: str = "HIGH"  # LOW (PQC híbrido), MEDIUM (TLS 1.3 clásico), HIGH (TLS <=1.2 o débil)
    mitre_techniques: list[str] = field(default_factory=list)
    findings: list[dict[str, str]] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "host": self.host,
            "port": self.port,
            "tls_supported": self.tls_supported,
            "negotiated_version": self.negotiated_version,
            "cipher_suite": self.cipher_suite,
            "cipher_bits": self.cipher_bits,
            "key_exchange_group": self.key_exchange_group,
            "cert_subject": self.cert_subject,
            "cert_issuer": self.cert_issuer,
            "cert_days_remaining": self.cert_days_remaining,
            "public_key_algo": self.public_key_algo,
            "public_key_bits": self.public_key_bits,
            "signature_algorithm": self.signature_algorithm,
            "pqc_ready": self.pqc_ready,
            "quantum_risk_level": self.quantum_risk_level,
            "mitre_techniques": list(self.mitre_techniques),
            "findings": [dict(f) for f in self.findings],
        }


class TLSAuditor:
    """Auditor TLS y Post-Cuántico (PQC) en memoria sin archivos satélite."""

    def __init__(self, timeout: float = 5.0) -> None:
        self.timeout = max(0.5, float(timeout))

    @staticmethod
    def _add_finding(
        result: TLSAuditResult,
        severity: str,
        code: str,
        detail: str,
    ) -> None:
        normalized_code = code.strip().upper()
        result.findings.append(
            {
                "severity": severity.strip().upper(),
                "code": normalized_code,
                "detail": detail,
            }
        )
        mapped_tech = CRYPTO_FINDING_MITRE_MAP.get(normalized_code)
        if mapped_tech and mapped_tech not in result.mitre_techniques:
            result.mitre_techniques.append(mapped_tech)

    async def audit_endpoint(self, host: str, port: int) -> TLSAuditResult:
        if isinstance(port, bool) or not (1 <= int(port) <= 65535):
            return TLSAuditResult(host=host, port=port)

        clean_port = int(port)
        result = TLSAuditResult(host=host, port=clean_port)

        primary = await asyncio.to_thread(self._inspect_primary_handshake, host, clean_port)
        if not primary:
            return result

        result.tls_supported = True
        result.negotiated_version = primary["version"]
        result.cipher_suite = primary["cipher_name"]
        result.cipher_bits = primary["cipher_bits"]
        result.key_exchange_group = primary.get("group")

        if primary.get("cert_der"):
            self._analyze_certificate(primary["cert_der"], result)

        self._evaluate_ciphers_and_protocol(result)

        legacy_task = asyncio.to_thread(self._probe_legacy_tls, host, clean_port)
        pqc_task = asyncio.to_thread(self._probe_pqc_groups, host, clean_port)
        legacy_versions, pqc_group = await asyncio.gather(legacy_task, pqc_task)

        for ver in legacy_versions:
            self._add_finding(
                result,
                severity="HIGH",
                code="DEPRECATED_TLS_VERSION",
                detail=f"El servidor aún acepta conexiones mediante {ver}.",
            )

        if pqc_group:
            result.pqc_ready = True
            result.key_exchange_group = pqc_group
            result.quantum_risk_level = "LOW"
            self._add_finding(
                result,
                severity="INFO",
                code="PQC_HYBRID_SUPPORTED",
                detail=f"Soporte activo de intercambio híbrido Post-Cuántico: {pqc_group}.",
            )
        else:
            result.pqc_ready = False
            has_legacy_or_weak = any(
                f["severity"] in {"CRITICAL", "HIGH"} for f in result.findings
            )
            result.quantum_risk_level = (
                "MEDIUM"
                if (result.negotiated_version == "TLSv1.3" and not has_legacy_or_weak)
                else "HIGH"
            )
            self._add_finding(
                result,
                severity="MEDIUM",
                code="NO_PQC_KEY_EXCHANGE",
                detail=(
                    "Sin intercambio de claves híbrido Post-Cuántico (ML-KEM/Kyber). "
                    "Vulnerable a recolección de tráfico 'Harvest Now, Decrypt Later'."
                ),
            )
            if MitreTechnique.NETWORK_SNIFFING.id not in result.mitre_techniques:
                result.mitre_techniques.append(MitreTechnique.NETWORK_SNIFFING.id)

        return result

    def _inspect_primary_handshake(self, host: str, port: int) -> dict[str, Any] | None:
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE

        try:
            with socket.create_connection((host, port), timeout=self.timeout) as sock:
                with ctx.wrap_socket(sock, server_hostname=host) as ssock:
                    cipher_info = ssock.cipher()
                    cipher_name = cipher_info[0] if cipher_info else None
                    version = cipher_info[1] if cipher_info else ssock.version()
                    cipher_bits = cipher_info[2] if cipher_info else None
                    cert_der = ssock.getpeercert(binary_form=True)
                    negotiated_group = (
                        ssock.group() if hasattr(ssock, "group") else None
                    )
                    return {
                        "version": version,
                        "cipher_name": cipher_name,
                        "cipher_bits": cipher_bits,
                        "cert_der": cert_der,
                        "group": negotiated_group,
                    }
        except (ssl.SSLError, socket.timeout, OSError):
            return None

    def _analyze_certificate(self, cert_der: bytes, result: TLSAuditResult) -> None:
        cert = x509.load_der_x509_certificate(cert_der)
        result.cert_subject = cert.subject.rfc4514_string()
        result.cert_issuer = cert.issuer.rfc4514_string()

        if result.cert_subject and result.cert_subject == result.cert_issuer:
            self._add_finding(
                result,
                severity="MEDIUM",
                code="SELF_SIGNED_CERT",
                detail="El certificado X.509 es autofirmado (Issuer == Subject).",
            )

        if cert.signature_hash_algorithm is not None:
            sig_name = cert.signature_hash_algorithm.name.upper()
            result.signature_algorithm = sig_name
            if sig_name in WEAK_SIGNATURE_HASHES:
                self._add_finding(
                    result,
                    severity="HIGH",
                    code="WEAK_SIGNATURE_ALGORITHM",
                    detail=f"Certificado firmado con algoritmo hash débil: {sig_name}.",
                )

        now = datetime.datetime.now(datetime.timezone.utc)
        delta = cert.not_valid_after_utc - now
        result.cert_days_remaining = delta.days

        if delta.days < 0:
            self._add_finding(
                result,
                severity="CRITICAL",
                code="CERT_EXPIRED",
                detail=f"Certificado expirado hace {abs(delta.days)} días.",
            )
        elif delta.days < 15:
            self._add_finding(
                result,
                severity="MEDIUM",
                code="CERT_EXPIRING_SOON",
                detail=f"El certificado expira en {delta.days} días.",
            )

        pub_key = cert.public_key()
        if isinstance(pub_key, rsa.RSAPublicKey):
            result.public_key_algo = "RSA"
            result.public_key_bits = pub_key.key_size
            if pub_key.key_size < 2048:
                self._add_finding(
                    result,
                    severity="HIGH",
                    code="WEAK_RSA_KEY",
                    detail=f"Clave RSA débil ({pub_key.key_size} bits; mínimo recomendado: 2048).",
                )
        elif isinstance(pub_key, ec.EllipticCurvePublicKey):
            result.public_key_algo = f"ECDSA ({pub_key.curve.name})"
            result.public_key_bits = pub_key.key_size
            if pub_key.key_size < 256:
                self._add_finding(
                    result,
                    severity="HIGH",
                    code="WEAK_ECC_CURVE",
                    detail=f"Curva elíptica insuficiente ({pub_key.curve.name}).",
                )
        elif isinstance(pub_key, (ed25519.Ed25519PublicKey, ed448.Ed448PublicKey)):
            result.public_key_algo = "EdDSA"
            result.public_key_bits = (
                256 if isinstance(pub_key, ed25519.Ed25519PublicKey) else 448
            )

    def _evaluate_ciphers_and_protocol(self, result: TLSAuditResult) -> None:
        if result.negotiated_version in DEPRECATED_PROTOCOLS:
            self._add_finding(
                result,
                severity="HIGH",
                code="INSECURE_NEGOTIATED_TLS",
                detail=f"Protocolo obsoleto negociado por defecto: {result.negotiated_version}.",
            )

        if result.cipher_suite:
            cipher_upper = result.cipher_suite.upper()
            for token in WEAK_CIPHER_TOKENS:
                if token in cipher_upper:
                    self._add_finding(
                        result,
                        severity="MEDIUM",
                        code="WEAK_CIPHER_SUITE",
                        detail=f"Suite con primitiva débil ({token}): {result.cipher_suite}.",
                    )
                    break

        if result.cipher_bits is not None and result.cipher_bits < 128:
            self._add_finding(
                result,
                severity="HIGH",
                code="LOW_SYMMETRIC_STRENGTH",
                detail=f"Longitud de clave simétrica inferior a 128 bits ({result.cipher_bits} bits).",
            )

    def _probe_legacy_tls(self, host: str, port: int) -> list[str]:
        accepted: list[str] = []
        legacy_map = {
            "TLSv1": ssl.TLSVersion.TLSv1,
            "TLSv1.1": ssl.TLSVersion.TLSv1_1,
        }
        for label, tls_ver in legacy_map.items():
            try:
                ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
                ctx.check_hostname = False
                ctx.verify_mode = ssl.CERT_NONE
                ctx.minimum_version = tls_ver
                ctx.maximum_version = tls_ver
                ctx.set_ciphers("ALL:@SECLEVEL=0")

                with socket.create_connection((host, port), timeout=self.timeout) as sock:
                    with ctx.wrap_socket(sock, server_hostname=host):
                        accepted.append(label)
            except (ssl.SSLError, ValueError, OSError):
                continue
        return accepted

    def _probe_pqc_groups(self, host: str, port: int) -> str | None:
        """Intenta negociar TLS 1.3 forzando grupos híbridos PQC (ML-KEM / Kyber)."""
        for group in PQC_HYBRID_GROUPS:
            try:
                ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
                ctx.check_hostname = False
                ctx.verify_mode = ssl.CERT_NONE
                ctx.minimum_version = ssl.TLSVersion.TLSv1_3

                if not hasattr(ctx, "set_ecdh_curve"):
                    return None
                ctx.set_ecdh_curve(group)

                with socket.create_connection((host, port), timeout=self.timeout) as sock:
                    with ctx.wrap_socket(sock, server_hostname=host) as ssock:
                        if hasattr(ssock, "group"):
                            negotiated = ssock.group()
                            if negotiated and negotiated != group:
                                continue
                        return group
            except (ssl.SSLError, ValueError, OSError):
                continue
        return None
