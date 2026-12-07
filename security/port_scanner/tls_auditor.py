from __future__ import annotations

import asyncio
import datetime
import socket
import ssl
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, ed448, rsa

# Protocolos obsoletos vulnerables
DEPRECATED_PROTOCOLS = {"SSLv2", "SSLv3", "TLSv1", "TLSv1.1"}

# Patrones de cifrados débiles (sin Forward Secrecy, RC4, 3DES, CBC, NULL, EXPORT)
WEAK_CIPHER_TOKENS = (
    "NULL", "EXPORT", "DES", "3DES", "RC4", "RC2",
    "MD5", "ADH", "AECDH", "CBC", "ANON",
)

# Algoritmos de firma débiles en certificados X.509
WEAK_SIGNATURE_HASHES = {"MD2", "MD5", "SHA1", "SHA-1"}

# Grupos híbridos Post-Cuánticos reconocidos por OpenSSL 3.2+ / 3.5+ y navegadores
PQC_HYBRID_GROUPS = (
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
    negotiated_version: Optional[str] = None
    cipher_suite: Optional[str] = None
    cipher_bits: Optional[int] = None
    key_exchange_group: Optional[str] = None
    cert_subject: Optional[str] = None
    cert_issuer: Optional[str] = None
    cert_days_remaining: Optional[int] = None
    public_key_algo: Optional[str] = None
    public_key_bits: Optional[int] = None
    signature_algorithm: Optional[str] = None
    pqc_ready: bool = False
    quantum_risk_level: str = "HIGH"  # LOW (PQC híbrido), MEDIUM (TLS 1.3 clásico), HIGH (TLS <=1.2 o débil)
    findings: List[Dict[str, str]] = field(default_factory=list)


class TLSAuditor:
    def __init__(self, timeout: float = 5.0):
        self.timeout = max(0.5, float(timeout))

    async def audit_endpoint(self, host: str, port: int) -> TLSAuditResult:
        result = TLSAuditResult(host=host, port=port)

        # 1. Handshake principal e inspección de certificado
        primary = await asyncio.to_thread(self._inspect_primary_handshake, host, port)
        if not primary:
            return result

        result.tls_supported = True
        result.negotiated_version = primary["version"]
        result.cipher_suite = primary["cipher_name"]
        result.cipher_bits = primary["cipher_bits"]
        result.key_exchange_group = primary.get("group")

        # Analizar certificado X.509
        if primary.get("cert_der"):
            self._analyze_certificate(primary["cert_der"], result)

        # Evaluar debilidades en la negociación principal
        self._evaluate_ciphers_and_protocol(result)

        # 2 y 3. Ejecutar sondas legadas (TLS 1.0/1.1) y Post-Cuánticas (PQC) en paralelo
        legacy_task = asyncio.to_thread(self._probe_legacy_tls, host, port)
        pqc_task = asyncio.to_thread(self._probe_pqc_groups, host, port)
        legacy_versions, pqc_group = await asyncio.gather(legacy_task, pqc_task)

        for ver in legacy_versions:
            result.findings.append({
                "severity": "HIGH",
                "code": "DEPRECATED_TLS_VERSION",
                "detail": f"El servidor aún acepta conexiones mediante {ver}.",
            })

        if pqc_group:
            result.pqc_ready = True
            result.key_exchange_group = pqc_group
            result.quantum_risk_level = "LOW"
            result.findings.append({
                "severity": "INFO",
                "code": "PQC_HYBRID_SUPPORTED",
                "detail": f"Soporte activo de intercambio híbrido Post-Cuántico: {pqc_group}.",
            })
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
            result.findings.append({
                "severity": "MEDIUM",
                "code": "NO_PQC_KEY_EXCHANGE",
                "detail": (
                    "Sin intercambio de claves híbrido Post-Cuántico (ML-KEM/Kyber). "
                    "Vulnerable a recolección de tráfico 'Harvest Now, Decrypt Later'."
                ),
            })

        return result

    def _inspect_primary_handshake(self, host: str, port: int) -> Optional[Dict[str, Any]]:
        ctx = ssl.create_default_context()
        # Permitimos auditar certificados autofirmados o expirados sin abortar la conexión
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
            result.findings.append({
                "severity": "MEDIUM",
                "code": "SELF_SIGNED_CERT",
                "detail": "El certificado X.509 es autofirmado (Issuer == Subject).",
            })

        # Algoritmo de firma del certificado (ej. sha256WithRSAEncryption -> sha256)
        if cert.signature_hash_algorithm is not None:
            sig_name = cert.signature_hash_algorithm.name.upper()
            result.signature_algorithm = sig_name
            if sig_name in WEAK_SIGNATURE_HASHES:
                result.findings.append({
                    "severity": "HIGH",
                    "code": "WEAK_SIGNATURE_ALGORITHM",
                    "detail": f"Certificado firmado con algoritmo hash débil: {sig_name}.",
                })

        now = datetime.datetime.now(datetime.timezone.utc)
        delta = cert.not_valid_after_utc - now
        result.cert_days_remaining = delta.days

        if delta.days < 0:
            result.findings.append({
                "severity": "CRITICAL",
                "code": "CERT_EXPIRED",
                "detail": f"Certificado expirado hace {abs(delta.days)} días.",
            })
        elif delta.days < 15:
            result.findings.append({
                "severity": "MEDIUM",
                "code": "CERT_EXPIRING_SOON",
                "detail": f"El certificado expira en {delta.days} días.",
            })

        # Evaluar clave pública (vulnerable a algoritmo de Shor en computación cuántica)
        pub_key = cert.public_key()
        if isinstance(pub_key, rsa.RSAPublicKey):
            result.public_key_algo = "RSA"
            result.public_key_bits = pub_key.key_size
            if pub_key.key_size < 2048:
                result.findings.append({
                    "severity": "HIGH",
                    "code": "WEAK_RSA_KEY",
                    "detail": f"Clave RSA débil ({pub_key.key_size} bits; mínimo recomendado: 2048).",
                })
        elif isinstance(pub_key, ec.EllipticCurvePublicKey):
            result.public_key_algo = f"ECDSA ({pub_key.curve.name})"
            result.public_key_bits = pub_key.key_size
            if pub_key.key_size < 256:
                result.findings.append({
                    "severity": "HIGH",
                    "code": "WEAK_ECC_CURVE",
                    "detail": f"Curva elíptica insuficiente ({pub_key.curve.name}).",
                })
        elif isinstance(pub_key, (ed25519.Ed25519PublicKey, ed448.Ed448PublicKey)):
            result.public_key_algo = "EdDSA"
            result.public_key_bits = 256 if isinstance(pub_key, ed25519.Ed25519PublicKey) else 448

    def _evaluate_ciphers_and_protocol(self, result: TLSAuditResult) -> None:
        if result.negotiated_version in DEPRECATED_PROTOCOLS:
            result.findings.append({
                "severity": "HIGH",
                "code": "INSECURE_NEGOTIATED_TLS",
                "detail": f"Protocolo obsoleto negociado por defecto: {result.negotiated_version}.",
            })

        if result.cipher_suite:
            cipher_upper = result.cipher_suite.upper()
            for token in WEAK_CIPHER_TOKENS:
                if token in cipher_upper:
                    result.findings.append({
                        "severity": "MEDIUM",
                        "code": "WEAK_CIPHER_SUITE",
                        "detail": f"Suite con primitiva débil ({token}): {result.cipher_suite}.",
                    })
                    break

        if result.cipher_bits is not None and result.cipher_bits < 128:
            result.findings.append({
                "severity": "HIGH",
                "code": "LOW_SYMMETRIC_STRENGTH",
                "detail": f"Longitud de clave simétrica inferior a 128 bits ({result.cipher_bits} bits).",
            })

    def _probe_legacy_tls(self, host: str, port: int) -> List[str]:
        accepted: List[str] = []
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
                # En sistemas modernos con OpenSSL SECLEVEL=2, bajamos SECLEVEL para probar el servidor remoto
                ctx.set_ciphers("ALL:@SECLEVEL=0")

                with socket.create_connection((host, port), timeout=self.timeout) as sock:
                    with ctx.wrap_socket(sock, server_hostname=host):
                        accepted.append(label)
            except (ssl.SSLError, ValueError, OSError):
                continue
        return accepted

    def _probe_pqc_groups(self, host: str, port: int) -> Optional[str]:
        """
        Intenta negociar TLS 1.3 forzando grupos híbridos PQC (ML-KEM / Kyber).
        Requiere que el entorno donde corre ATOMUM tenga OpenSSL 3.2+ / 3.5+ o liboqs-provider.
        """
        for group in PQC_HYBRID_GROUPS:
            try:
                ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
                ctx.check_hostname = False
                ctx.verify_mode = ssl.CERT_NONE
                ctx.minimum_version = ssl.TLSVersion.TLSv1_3

                if not hasattr(ctx, "set_ecdh_curve"):
                    return None
                # set_ecdh_curve lanza ValueError si OpenSSL local no conoce el grupo PQC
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
