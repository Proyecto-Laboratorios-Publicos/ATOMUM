"""Utilidades y validaciones de seguridad para el escáner de puertos.

- Incluye validación anti-SSRF endurecida para prohibir objetivos en redes locales,
  loopback (127.0.0.1 / ::1), IPv4-mapped IPv6, CGNAT (100.64.0.0/10),
  metadatos cloud (169.254.169.254), multicast o rangos privados/reservados.
- Opera íntegramente en memoria sin requerir archivos satélite externos.
"""

from __future__ import annotations

import ipaddress
import socket
from urllib.parse import urlparse

from security.mitre import MitreTechnique

__all__ = [
    "DEFAULT_TLS_PORTS",
    "validate_target",
    "parse_port_range",
    "is_tls_candidate_port",
    "get_scan_mitre_techniques",
]

# Redes adicionales sensibles que deben bloquearse en auditorías externas
_EXTRA_FORBIDDEN_NETWORKS = (
    ipaddress.ip_network("100.64.0.0/10"),      # Carrier-Grade NAT (RFC 6598)
    ipaddress.ip_network("169.254.0.0/16"),     # Link-Local / Cloud Instance Metadata (AWS/GCP/Azure)
    ipaddress.ip_network("192.0.0.0/24"),       # IETF Protocol Assignments
    ipaddress.ip_network("198.18.0.0/15"),      # Network Interconnect Device Benchmark
    ipaddress.ip_network("fe80::/10"),          # IPv6 Link-Local
    ipaddress.ip_network("fc00::/7"),           # IPv6 Unique Local Address (ULA)
)

# Puertos estándar con TLS implícito compartidos por core.py, detector.py y ui.py
DEFAULT_TLS_PORTS: set[int] = {443, 465, 636, 853, 993, 995, 3389, 5432, 6379, 8443, 9443}


def _normalize_target_input(target: str) -> str:
    """Limpia espacios y extrae el hostname si el usuario pegó una URL, ruta o host:puerto."""
    if not isinstance(target, str):
        return ""
    cleaned = target.strip()
    if not cleaned:
        return ""

    if "://" in cleaned:
        parsed = urlparse(cleaned)
        if parsed.hostname:
            return parsed.hostname.strip().rstrip(".")

    if cleaned.startswith("[") and "]" in cleaned:
        return cleaned[1 : cleaned.index("]")].strip()

    if "/" in cleaned:
        try:
            ipaddress.ip_network(cleaned, strict=False)
            return cleaned
        except ValueError:
            cleaned = cleaned.split("/", 1)[0].strip()

    if cleaned.count(":") == 1 and not cleaned.endswith(":"):
        host_part, port_part = cleaned.rsplit(":", 1)
        if port_part.isdigit():
            cleaned = host_part.strip()

    return cleaned.rstrip(".")


def _is_forbidden_ip(ip_obj: ipaddress._BaseAddress) -> bool:
    """Indica si una dirección IP (o su equivalente IPv4 mapeada) viola la política anti-SSRF."""
    if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped is not None:
        if _is_forbidden_ip(ip_obj.ipv4_mapped):
            return True

    if (
        ip_obj.is_private
        or ip_obj.is_loopback
        or ip_obj.is_reserved
        or ip_obj.is_link_local
        or ip_obj.is_unspecified
        or ip_obj.is_multicast
    ):
        return True

    for blocked_net in _EXTRA_FORBIDDEN_NETWORKS:
        if ip_obj.version == blocked_net.version and ip_obj in blocked_net:
            return True

    return False


def validate_target(target: str) -> tuple[bool, str]:
    """Valida que el objetivo ingresado (IP o dominio) sea seguro y no viole anti-SSRF.

    Retorna:
        (is_valid: bool, resolved_ip_or_error: str)
    """
    if not isinstance(target, str) or not target.strip():
        return False, "El objetivo no puede estar vacío."

    normalized = _normalize_target_input(target)
    if not normalized:
        return False, "El objetivo ingresado no contiene un host válido."

    lowered = normalized.lower()
    if lowered in {"localhost", "localhost.localdomain"} or lowered.endswith(
        (".local", ".internal", ".localhost", ".lan", ".home")
    ):
        return (
            False,
            f"Objetivo bloqueado por seguridad (SSRF Shield): el dominio '{normalized}' pertenece a un espacio local/interno.",
        )

    if "/" in normalized:
        try:
            network = ipaddress.ip_network(normalized, strict=False)
            if _is_forbidden_ip(network.network_address) or _is_forbidden_ip(network.broadcast_address):
                return (
                    False,
                    f"Objetivo bloqueado por seguridad (SSRF Shield): el rango {normalized} "
                    "incluye direcciones privadas, loopback o reservadas.",
                )
            return False, f"El escaneo directo sobre rangos CIDR ({normalized}) no está habilitado aquí."
        except ValueError:
            return False, f"Notación de red o destino inválido: {normalized}"

    # Si ya es una dirección IP literal, validar directamente sin requerir DNS
    try:
        literal_ip = ipaddress.ip_address(normalized)
        if _is_forbidden_ip(literal_ip):
            return (
                False,
                f"Objetivo bloqueado por seguridad (SSRF Shield): {normalized} es una IP "
                "privada, loopback o reservada.",
            )
        return True, str(literal_ip)
    except ValueError:
        pass

    resolved_ips: list[str] = []
    try:
        addr_info = socket.getaddrinfo(normalized, None, type=socket.SOCK_STREAM)
        for item in addr_info:
            ip_str = item[4][0]
            if "%" in ip_str:
                ip_str = ip_str.split("%", 1)[0]
            if ip_str not in resolved_ips:
                resolved_ips.append(ip_str)
    except (socket.gaierror, UnicodeError):
        return False, f"No se pudo resolver el hostname o IP: {normalized}"

    if not resolved_ips:
        return False, f"No se obtuvieron direcciones IP válidas para: {normalized}"

    ipv4_candidates: list[str] = []
    ipv6_candidates: list[str] = []

    for ip_str in resolved_ips:
        try:
            ip_obj = ipaddress.ip_address(ip_str)
            if _is_forbidden_ip(ip_obj):
                return (
                    False,
                    f"Objetivo bloqueado por seguridad (SSRF Shield): {normalized} resuelve a "
                    f"{ip_str} (rango privado/reservado/no permitido).",
                )
            if ip_obj.version == 4:
                ipv4_candidates.append(ip_str)
            else:
                ipv6_candidates.append(ip_str)
        except ValueError:
            return False, f"Dirección IP inválida resultante: {ip_str}"

    preferred_ip = ipv4_candidates[0] if ipv4_candidates else ipv6_candidates[0]
    return True, preferred_ip


def parse_port_range(port_input: str) -> list[int]:
    """Parsea un string de puertos (ej: '80,443,8000-8010') a enteros únicos (1-65535)."""
    if not isinstance(port_input, str) or not port_input.strip():
        return []

    ports: set[int] = set()
    for part in port_input.split(","):
        token = part.strip()
        if not token:
            continue

        if "-" in token:
            subparts = [p.strip() for p in token.split("-")]
            if len(subparts) == 2:
                try:
                    start = int(subparts[0])
                    end = int(subparts[1])
                except ValueError:
                    continue
                low, high = min(start, end), max(start, end)
                clamped_start = max(1, low)
                clamped_end = min(65535, high)
                if clamped_start <= clamped_end and len(ports) < 65535:
                    ports.update(range(clamped_start, clamped_end + 1))
        else:
            try:
                port_num = int(token)
            except ValueError:
                continue
            if 1 <= port_num <= 65535:
                ports.add(port_num)

    return sorted(ports)


def is_tls_candidate_port(port: int) -> bool:
    """Indica si un puerto TCP es candidato estándar para auditoría TLS / Post-Cuántica."""
    return not isinstance(port, bool) and port in DEFAULT_TLS_PORTS


def get_scan_mitre_techniques(ports: list[int] | None = None) -> list[str]:
    """Devuelve técnicas MITRE ATT&CK asociadas al escaneo de puertos y TLS en memoria."""
    techniques: list[str] = [MitreTechnique.NETWORK_SERVICE_DISCOVERY.id]
    if ports and any(is_tls_candidate_port(p) for p in ports):
        techniques.append(MitreTechnique.ADVERSARY_IN_THE_MIDDLE.id)
        techniques.append(MitreTechnique.NETWORK_SNIFFING.id)
    return techniques
