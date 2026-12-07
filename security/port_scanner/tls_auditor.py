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
    "MD5", "ADH", "AECDH", "CBC", "anon"
)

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
    pqc_ready: bool = False
    quantum_risk_level: str = "HIGH"  # LOW (PQC híbrido), MEDIUM (TLS 1.3 clásico), HIGH (TLS <=1.2 o débil)
    findings: List[Dict[str, str]] = field(default_factory=list)
