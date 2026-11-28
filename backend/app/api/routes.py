from fastapi import APIRouter, HTTPException
from app.config import settings
from app.models.schemas import (
    AnalystQueryRequest,
    AnalystQueryResponse,
    ImportXmlRequest,
    StartScanRequest,
    UpdateAuthorizedTargetsRequest,
    UpdateFindingStatusRequest,
    ValidateTargetRequest,
)
from app.services.ai_analyst import analyze_security_question, test_gemini_connection
from app.services.scanner_service import scanner_service
from app.services.security_controls import validate_and_authorize_target
from app.services.storage import storage

router = APIRouter(prefix="/api/v1")


@router.get("/health")
def health_check():
    nmap_ok, nmap_ver = scanner_service.detect_nmap()
    return {
        "status": "ok",
        "nmapAvailable": nmap_ok,
        "nmapVersion": nmap_ver,
        "aiAvailable": bool(settings.gemini_api_key.strip()),
        "aiModel": settings.gemini_model,
        "databaseConnected": storage.database_connected,
        "databaseType": storage.database_type,
        "authorizedTargets": storage.get_authorized_targets(),
    }


@router.get("/dashboard/live")
def get_live_snapshot():
    assets, findings, scans = storage.get_snapshot()
    return {
        "assets": [a.model_dump() for a in assets],
        "findings": [f.model_dump() for f in findings],
        "scans": [s.model_dump() for s in scans],
    }


@router.post("/scans/validate")
def validate_scan_target(req: ValidateTargetRequest):
    allowlist = storage.get_authorized_targets()
    res = validate_and_authorize_target(req.target, req.profile, allowlist)
    return {
        "valid": res.valid,
        "authorized": res.authorized,
        "normalizedTarget": res.normalized_target,
        "estimatedHosts": res.estimated_hosts,
        "reason": res.reason,
        "commandPreview": res.command_preview,
    }


@router.post("/scans")
async def start_scan(req: StartScanRequest):
    try:
        record = await scanner_service.start_scan(
            target=req.target,
            profile=req.profile,
            name=req.name,
            authorized_confirmed=req.authorizedConfirmed,
        )
        return record.model_dump()
    except PermissionError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except RuntimeError as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc


@router.get("/scans/{scan_id}")
def get_scan(scan_id: str):
    scan, assets, findings = storage.get_scan_bundle(scan_id)
    if not scan:
        raise HTTPException(status_code=404, detail="Scan not found.")
    return {
        "scan": scan.model_dump(),
        "assets": [a.model_dump() for a in assets],
        "findings": [f.model_dump() for f in findings],
    }


@router.post("/scans/{scan_id}/cancel")
async def cancel_scan(scan_id: str):
    scan = await scanner_service.cancel_scan(scan_id)
    if not scan:
        raise HTTPException(status_code=404, detail="Scan not found.")
    return scan.model_dump()


@router.post("/scans/import-xml")
def import_nmap_xml(req: ImportXmlRequest):
    try:
        scan, assets, findings = scanner_service.import_xml(
            xml_content=req.xmlContent,
            scan_name=req.scanName,
        )
        return {
            "scan": scan.model_dump(),
            "assets": [a.model_dump() for a in assets],
            "findings": [f.model_dump() for f in findings],
        }
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.patch("/findings/{finding_id}/status")
def update_finding_status(finding_id: str, req: UpdateFindingStatusRequest):
    updated = storage.update_finding_status(
        finding_id=finding_id,
        status=req.status,
        analyst_notes=req.analystNotes,
        verification_evidence=req.verificationEvidence,
    )
    if not updated:
        raise HTTPException(status_code=404, detail="Finding not found.")
    return updated.model_dump()


@router.post("/diagnostics/verify")
def verify_live_integrations():
    """On-demand diagnostic check for Nmap, MongoDB, Gemini API, and NVD API."""
    from app.services.nvd_provider import check_nvd_connectivity

    nmap_ok, nmap_ver = scanner_service.detect_nmap()
    nvd_ok = check_nvd_connectivity()
    gemini_diag = test_gemini_connection()

    return {
        "fastapi": {"status": "operational", "detail": "FastAPI backend responding on 127.0.0.1:8000"},
        "nmap": {
            "status": "operational" if nmap_ok else "unavailable",
            "detail": nmap_ver or "Nmap binary not detected on PATH",
        },
        "mongodb": {
            "status": "operational" if storage.database_connected else "degraded",
            "detail": storage.database_type,
        },
        "gemini": gemini_diag,
        "nvd": {
            "status": "operational" if nvd_ok else "unavailable",
            "detail": "NIST NVD API v2 reachable" if nvd_ok else "NIST NVD API unreachable (offline/cached mode)",
        },
    }


@router.put("/settings/authorized-targets")
def update_authorized_targets(req: UpdateAuthorizedTargetsRequest):
    if not req.targets:
        raise HTTPException(status_code=400, detail="At least one authorized lab target must remain configured.")
    # Validate each target: reject public IPs, unsafe characters, and excessively broad CIDRs
    import ipaddress as _ipa
    from app.services.security_controls import UNSAFE_TARGET_RE, HOSTNAME_RE
    cleaned: list[str] = []
    for t in req.targets:
        entry = t.strip()
        if not entry:
            continue
        if UNSAFE_TARGET_RE.search(entry):
            raise HTTPException(status_code=400, detail=f"Target '{entry}' contains disallowed characters.")
        try:
            if "/" in entry:
                net = _ipa.ip_network(entry, strict=False)
                if not (net.is_private or net.is_loopback or net.is_link_local):
                    raise HTTPException(status_code=400, detail=f"Public CIDR '{entry}' is not allowed in the allowlist.")
                if net.prefixlen < 22:
                    raise HTTPException(status_code=400, detail=f"CIDR '{entry}' is too broad (minimum /22).")
            else:
                ip_obj = _ipa.ip_address(entry)
                if not (ip_obj.is_private or ip_obj.is_loopback or ip_obj.is_link_local):
                    raise HTTPException(status_code=400, detail=f"Public IP '{entry}' is not allowed in the allowlist.")
        except ValueError:
            # Hostname — must match safe hostname pattern
            if not HOSTNAME_RE.match(entry):
                raise HTTPException(status_code=400, detail=f"Invalid target format: '{entry}'.")
        cleaned.append(entry)
    if not cleaned:
        raise HTTPException(status_code=400, detail="At least one authorized lab target must remain configured.")
    updated = storage.set_authorized_targets(cleaned)
    return {"authorizedTargets": updated}


@router.post("/analyst/query", response_model=AnalystQueryResponse)
def query_ai_analyst(req: AnalystQueryRequest):
    if not req.question.strip():
        raise HTTPException(status_code=400, detail="Question cannot be empty.")
    return analyze_security_question(req)
