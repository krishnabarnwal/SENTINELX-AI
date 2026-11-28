import hashlib
import ipaddress
import xml.etree.ElementTree as ET
from datetime import datetime, timezone
from app.models.schemas import Asset, AssetCategory, AssetScanSnapshot, ServiceRecord

MAX_XML_BYTES = 5 * 1024 * 1024  # 5 MB safety limit


def _infer_subnet(ip: str) -> str:
    try:
        net = ipaddress.ip_network(f"{ip}/24", strict=False)
        return str(net)
    except ValueError:
        return "unknown"


def _infer_category(ip: str, os_name: str | None, services: list[ServiceRecord]) -> AssetCategory:
    ports = {s.port for s in services}
    svc_names = {s.service.lower() for s in services}
    os_lower = (os_name or "").lower()

    if ip.endswith(".1") or (53 in ports and 443 in ports and len(ports) <= 3):
        return "gateway"
    if 3306 in ports or 5432 in ports or 6379 in ports or 27017 in ports or "mysql" in svc_names or "redis" in svc_names:
        return "database"
    if 2375 in ports or 2376 in ports or 10250 in ports:
        return "container_host"
    if 2049 in ports or (21 in ports and 445 in ports):
        return "storage"
    if 1883 in ports or "busybox" in " ".join((s.product or "").lower() for s in services):
        return "iot"
    if "windows 10" in os_lower or "windows 11" in os_lower:
        return "workstation"
    if 3000 in ports or 9090 in ports:
        return "security_appliance"
    return "server"


def parse_nmap_xml(xml_content: str, scan_id: str, timestamp: str | None = None) -> list[Asset]:
    if len(xml_content.encode("utf-8")) > MAX_XML_BYTES:
        raise ValueError("Nmap XML exceeds maximum allowed size (5 MB).")

    # Guard against XML entity expansion (billion laughs)
    if "<!ENTITY" in xml_content.upper():
        raise ValueError("XML entity declarations are not permitted.")

    try:
        root = ET.fromstring(xml_content)
    except ET.ParseError as exc:
        raise ValueError(f"Malformed Nmap XML: {exc}") from exc

    if root.tag != "nmaprun":
        raise ValueError("Invalid Nmap XML: root element must be <nmaprun>.")

    now_iso = timestamp or datetime.now(timezone.utc).isoformat()
    assets: list[Asset] = []

    for host_el in root.findall("host"):
        status_el = host_el.find("status")
        host_state = status_el.attrib.get("state", "up") if status_el is not None else "up"
        if host_state != "up":
            continue

        ip_addr: str | None = None
        mac_addr: str | None = None
        vendor: str | None = None
        for addr_el in host_el.findall("address"):
            atype = addr_el.attrib.get("addrtype", "")
            if atype in ("ipv4", "ipv6") and not ip_addr:
                ip_addr = addr_el.attrib.get("addr")
            elif atype == "mac":
                mac_addr = addr_el.attrib.get("addr")
                vendor = addr_el.attrib.get("vendor")

        if not ip_addr:
            continue

        hostname: str | None = None
        hostnames_el = host_el.find("hostnames")
        if hostnames_el is not None:
            hn_el = hostnames_el.find("hostname")
            if hn_el is not None:
                hostname = hn_el.attrib.get("name")

        os_name: str | None = None
        os_accuracy: int | None = None
        os_el = host_el.find("os")
        if os_el is not None:
            osmatch = os_el.find("osmatch")
            if osmatch is not None:
                os_name = osmatch.attrib.get("name")
                acc_raw = osmatch.attrib.get("accuracy")
                if acc_raw and acc_raw.isdigit():
                    os_accuracy = int(acc_raw)

        services: list[ServiceRecord] = []
        ports_el = host_el.find("ports")
        if ports_el is not None:
            for port_el in ports_el.findall("port"):
                state_el = port_el.find("state")
                state_val = state_el.attrib.get("state", "") if state_el is not None else ""
                if state_val not in ("open", "open|filtered"):
                    continue

                port_str = port_el.attrib.get("portid", "0")
                if not port_str.isdigit():
                    continue
                proto = port_el.attrib.get("protocol", "tcp")
                if proto not in ("tcp", "udp"):
                    proto = "tcp"

                svc_el = port_el.find("service")
                svc_name = "unknown"
                product = None
                version = None
                extrainfo = None
                cpe = None
                if svc_el is not None:
                    svc_name = svc_el.attrib.get("name") or "unknown"
                    product = svc_el.attrib.get("product")
                    version = svc_el.attrib.get("version")
                    extrainfo = svc_el.attrib.get("extrainfo")
                    cpe_el = svc_el.find("cpe")
                    if cpe_el is not None and cpe_el.text:
                        cpe = cpe_el.text.strip()

                services.append(
                    ServiceRecord(
                        port=int(port_str),
                        protocol=proto,  # type: ignore[arg-type]
                        state=state_val,  # type: ignore[arg-type]
                        service=svc_name,
                        product=product,
                        version=version,
                        extrainfo=extrainfo,
                        cpe=cpe,
                    )
                )

        # Canonical asset ID: stable per IP within workspace scope, even if MAC is
        # discovered or omitted in subsequent scans.
        asset_id = "asset-" + hashlib.sha1(ip_addr.encode()).hexdigest()[:12]
        category = _infer_category(ip_addr, os_name, services)
        assets.append(
            Asset(
                id=asset_id,
                ip=ip_addr,
                hostname=hostname,
                macAddress=mac_addr,
                vendor=vendor,
                osName=os_name,
                osAccuracy=os_accuracy,
                category=category,
                subnet=_infer_subnet(ip_addr),
                riskLevel="low",
                riskScore=10,
                status="online",
                services=services,
                firstDiscovered=now_iso,
                lastSeen=now_iso,
                scanHistory=[
                    AssetScanSnapshot(
                        scanId=scan_id,
                        timestamp=now_iso,
                        openPorts=[s.port for s in services],
                        riskLevel="low",
                    )
                ],
                tags=[category],
            )
        )

    return assets
