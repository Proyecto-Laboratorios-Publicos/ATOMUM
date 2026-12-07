"""
Utilidades y validaciones de seguridad para el escáner de puertos.
- Incluye validación anti-SSRF endurecida para prohibir objetivos en redes locales,
  loopback (127.0.0.1 / ::1), IPv4-mapped IPv6, CGNAT (100.64.0.0/10),
  metadatos cloud (169.254.169.254), multicast o rangos privados/reservados.
"""

from __future__ import annotations

import ipaddress
import socket
from typing import List, Set, Tuple
from urllib.parse import urlparse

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
DEFAULT_TLS_PORTS: Set[int] = {443, 465, 636, 853, 993, 995, 3389, 5432, 6379, 8443, 9443}


def _normalize_target_input(target: str) -> str:
    """Limpia espacios y extrae el hostname si el usuario pegó una URL, ruta o host:puerto."""
    cleaned = target.strip()
    if not cleaned:
        return ""

    # Si incluye esquema (http://, https://, etc.)
    if "://" in cleaned:
        parsed = urlparse(cleaned)
        if parsed.hostname:
            return parsed.hostname.strip().rstrip(".")

    # Evita confundir IPv6 entre corchetes (ej. [2606:4700::1]:443) con host:puerto
    if cleaned.startswith("[") and "]" in cleaned:
        return cleaned[1 : cleaned.index("]")].strip()

    # Si pegaron dominio/ruta sin esquema (ej. example.com/login), pero sin ser CIDR válido
    if "/" in cleaned:
        try:
            ipaddress.ip_network(cleaned, strict=False)
            return cleaned  # Es un CIDR real; se evaluará en validate_target
        except ValueError:
            cleaned = cleaned.split("/", 1)[0].strip()

    # Si viene con puerto explícito (host:puerto)
    if cleaned.count(":") == 1 and not cleaned.endswith(":"):
        host_part, port_part = cleaned.rsplit(":", 1)
        if port_part.isdigit():
            cleaned = host_part.strip()

    return cleaned.rstrip(".")


def _is_forbidden_ip(ip_obj: ipaddress._BaseAddress) -> bool:
    """Indica si una dirección IP (o su equivalente IPv4 mapeada) viola la política anti-SSRF."""
    # Desempaquetar IPv4 mapeada dentro de IPv6 (ej. ::ffff:127.0.0.1)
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


def validate_target(target: str) -> Tuple[bool, str]:
    """
    Valida que el objetivo ingresado (IP o dominio) sea seguro y no viole
    las políticas anti-SSRF de la plataforma.

    Retorna:
        (is_valid: bool, resolved_ip_or_error: str)
    """
    if not target or not target.strip():
        return False, "El objetivo no puede estar vacío."

    normalized = _normalize_target_input(target)
    if not normalized:
        return False, "El objetivo ingresado no contiene un host válido."

    # Bloquear nombres locales explícitos antes de consultar DNS
    lowered = normalized.lower()
    if lowered in {"localhost", "localhost.localdomain"} or lowered.endswith(
        (".local", ".internal", ".localhost", ".lan", ".home")
    ):
        return (
            False,
            f"Objetivo bloqueado por seguridad (SSRF Shield): el dominio '{normalized}' pertenece a un espacio local/interno.",
        )

    # Si ingresan notación CIDR (ej. 192.168.1.0/24), rechazar explícitamente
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

    # 1. Resolver el hostname a direcciones IP para validar TODOS los destinos resultantes
    resolved_ips: List[str] = []
    try:
        addr_info = socket.getaddrinfo(normalized, None, type=socket.SOCK_STREAM)
        for item in addr_info:
            ip_str = item[4][0]
            # Limpiar scope ID en IPv6 link-local si existiera (ej. fe80::1%eth0)
            if "%" in ip_str:
                ip_str = ip_str.split("%", 1)[0]
            if ip_str not in resolved_ips:
                resolved_ips.append(ip_str)
    except (socket.gaierror, UnicodeError):
        return False, f"No se pudo resolver el hostname o IP: {normalized}"

    if not resolved_ips:
        return False, f"No se obtuvieron direcciones IP válidas para: {normalized}"

    # 2. Evaluar si alguna IP resultante pertenece a rangos bloqueados
    ipv4_candidates: List[str] = []
    ipv6_candidates: List[str] = []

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

    # Priorizar IPv4 público si está disponible para máxima compatibilidad en contenedores Docker/Cloud
    preferred_ip = ipv4_candidates[0] if ipv4_candidates else ipv6_candidates[0]
    return True, preferred_ip


def parse_port_range(port_input: str) -> List[int]:
    """
    Parsea un string de puertos (ej: '80,443,8000-8010') a una lista plana de
    enteros únicos, asegurando que estén dentro del rango válido de puertos TCP (1-65535).
    """
    if not port_input or not port_input.strip():
        return []

    ports: Set[int] = set()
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
                if clamped_start <= clamped_end:
                    # Evita re-iterar si el rango completo ya está cubierto
                    if len(ports) < 65535:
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
    return port in DEFAULT_TLS_PORTS
