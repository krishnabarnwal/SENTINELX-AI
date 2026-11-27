import ipaddress
import re
from dataclasses import dataclass
from app.models.schemas import ScanProfileId

# Strictly prohibit shell metacharacters, whitespace, or flag injection
UNSAFE_TARGET_RE = re.compile(r"[;&|`$<>\\!\s'\"]")
HOSTNAME_RE = re.compile(
    r"^(?=.{1,253}$)(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)*[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?$"
)

PROFILE_CONFIG: dict[ScanProfileId, dict] = {
    "quick_discovery": {
        "label": "Quick Host Discovery",
        "args": ["-sn", "-T3"],
    },
    "port_audit_top1000": {
        "label": "Top 1000 Port Audit",
        "args": ["-sT", "--top-ports", "1000", "-T3"],
    },
    "standard_service": {
        "label": "Standard Service Enumeration",
        "args": ["-sV", "--top-ports", "1000", "-T3"],
    },
    "deep_version_os": {
        "label": "Deep Service & OS Detection",
        "args": ["-sV", "-O", "--top-ports", "1000", "-T3"],
    },
}


@dataclass
class TargetValidationResult:
    valid: bool
    authorized: bool
    normalized_target: str
    estimated_hosts: int
    reason: str
    command_preview: str


def _is_private_or_lab_ip(ip_obj: ipaddress.IPv4Address) -> bool:
    return (
        ip_obj.is_private
        or ip_obj.is_loopback
        or ip_obj.is_link_local
    )


def _is_private_or_lab_network(net: ipaddress.IPv4Network) -> bool:
    return (
        net.is_private
        or net.is_loopback
        or net.is_link_local
    )


def validate_and_authorize_target(
    raw_target: str,
    profile: ScanProfileId,
    allowlist: list[str],
) -> TargetValidationResult:
    target = raw_target.strip()
    flags = PROFILE_CONFIG[profile]["args"]
    preview = f"nmap {' '.join(flags)} -oX - {target or '<invalid>'}"

    if not target:
        return TargetValidationResult(False, False, "", 0, "Target cannot be empty.", preview)

    if target.startswith("-") or UNSAFE_TARGET_RE.search(target):
        return TargetValidationResult(
            False,
            False,
            target,
            0,
            "Target rejected: unsafe characters, leading hyphen, or whitespace detected.",
            preview,
        )

    # Parse target as IPv4, CIDR, or allowed lab hostname
    estimated_hosts = 1
    parsed_net: ipaddress.IPv4Network | None = None
    is_hostname = False

    try:
        if "/" in target:
            parsed_net = ipaddress.ip_network(target, strict=False)
            if not isinstance(parsed_net, ipaddress.IPv4Network):
                return TargetValidationResult(False, False, target, 0, "Only IPv4 lab targets are supported.", preview)
            if parsed_net.prefixlen < 22:
                return TargetValidationResult(
                    False,
                    False,
                    str(parsed_net),
                    parsed_net.num_addresses,
                    "CIDR prefix too broad (minimum /22 / 1024 addresses allowed).",
                    preview,
                )
            if not _is_private_or_lab_network(parsed_net):
                return TargetValidationResult(
                    False,
                    False,
                    str(parsed_net),
                    parsed_net.num_addresses,
                    "Public internet CIDR ranges are prohibited. Only RFC1918/loopback lab ranges are allowed.",
                    preview,
                )
            estimated_hosts = max(1, parsed_net.num_addresses - (2 if parsed_net.prefixlen < 31 else 0))
            normalized = str(parsed_net)
        else:
            ip_obj = ipaddress.ip_address(target)
            if not isinstance(ip_obj, ipaddress.IPv4Address):
                return TargetValidationResult(False, False, target, 0, "Only IPv4 addresses are supported.", preview)
            if not _is_private_or_lab_ip(ip_obj):
                return TargetValidationResult(
                    False,
                    False,
                    str(ip_obj),
                    1,
                    "Public internet IP addresses are prohibited. Only private/loopback lab IPs are permitted.",
                    preview,
                )
            parsed_net = ipaddress.ip_network(f"{ip_obj}/32")
            normalized = str(ip_obj)
    except ValueError:
        # Hostname check: only local/lab hostnames explicitly in allowlist
        if not HOSTNAME_RE.match(target):
            return TargetValidationResult(
                False,
                False,
                target,
                0,
                "Invalid IPv4 address, CIDR range, or hostname format.",
                preview,
            )
        is_hostname = True
        normalized = target.lower()

    # Enforce configured allowlist
    authorized = False
    for entry in allowlist:
        entry_clean = entry.strip().lower()
        if not entry_clean:
            continue
        if is_hostname:
            if normalized == entry_clean:
                authorized = True
                break
        else:
            assert parsed_net is not None
            try:
                allowed_net = (
                    ipaddress.ip_network(entry_clean, strict=False)
                    if "/" in entry_clean
                    else ipaddress.ip_network(f"{ipaddress.ip_address(entry_clean)}/32")
                )
                if isinstance(allowed_net, ipaddress.IPv4Network) and parsed_net.subnet_of(allowed_net):
                    authorized = True
                    break
            except ValueError:
                continue

    if not authorized:
        return TargetValidationResult(
            True,
            False,
            normalized,
            estimated_hosts,
            f"Target '{normalized}' is outside the configured AUTHORIZED_TARGETS allowlist.",
            f"nmap {' '.join(flags)} -oX - {normalized}",
        )

    return TargetValidationResult(
        True,
        True,
        normalized,
        estimated_hosts,
        "Target validated and permitted by lab allowlist.",
        f"nmap {' '.join(flags)} -oX - {normalized}",
    )


def build_nmap_argv(nmap_binary: str, profile: ScanProfileId, normalized_target: str) -> list[str]:
    """Construct an explicit argument vector with no shell interpolation."""
    flags = PROFILE_CONFIG[profile]["args"]
    return [nmap_binary, *flags, "-oX", "-", normalized_target]
