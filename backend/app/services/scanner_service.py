import asyncio
import shutil
import subprocess
import uuid
from datetime import datetime, timezone
from typing import Optional
from app.config import settings
from app.models.schemas import Asset, Finding, ScanProfileId, ScanRecord
from app.services.findings_engine import compute_posture_score, evaluate_assets
from app.services.security_controls import (
    PROFILE_CONFIG,
    build_nmap_argv,
    validate_and_authorize_target,
)
from app.services.storage import storage
from app.services.xml_parser import parse_nmap_xml


class ScannerService:
    def __init__(self) -> None:
        self._active_processes: dict[str, asyncio.subprocess.Process] = {}
        self._tasks: set[asyncio.Task] = set()

    def detect_nmap(self) -> tuple[bool, Optional[str]]:
        binary = shutil.which(settings.nmap_binary_path)
        if not binary:
            return False, None
        try:
            proc = subprocess.run(
                [binary, "--version"],
                capture_output=True,
                text=True,
                timeout=5,
                shell=False,
            )
            if proc.returncode == 0 and proc.stdout:
                first_line = proc.stdout.strip().splitlines()[0]
                return True, first_line
        except Exception:
            pass
        return True, "installed"

    def active_scan_count(self) -> int:
        return len(self._active_processes)

    async def start_scan(
        self,
        target: str,
        profile: ScanProfileId,
        name: Optional[str],
        authorized_confirmed: bool,
    ) -> ScanRecord:
        if not authorized_confirmed:
            raise PermissionError("Explicit authorization confirmation is required before scanning.")

        nmap_ok, _ = self.detect_nmap()
        if not nmap_ok:
            raise RuntimeError(
                "Nmap binary is not installed or not found on PATH. Install Nmap or use XML import."
            )

        if self.active_scan_count() >= settings.max_concurrent_scans:
            raise RuntimeError(
                f"Maximum concurrent scan limit ({settings.max_concurrent_scans}) reached. Wait for an active scan to finish."
            )

        allowlist = storage.get_authorized_targets()
        validation = validate_and_authorize_target(target, profile, allowlist)
        if not validation.valid:
            raise ValueError(validation.reason)
        if not validation.authorized:
            raise PermissionError(validation.reason)

        scan_id = f"scan-{datetime.now(timezone.utc).strftime('%Y%m%d%H%M%S')}-{uuid.uuid4().hex[:6]}"
        now_iso = datetime.now(timezone.utc).isoformat()
        record = ScanRecord(
            id=scan_id,
            name=(name or f"Authorized Scan ({validation.normalized_target})").strip(),
            target=validation.normalized_target,
            profile=profile,
            profileLabel=PROFILE_CONFIG[profile]["label"],
            status="running",
            startedAt=now_iso,
            progress=10,
            commandPreview=validation.command_preview,
            hostsTotal=validation.estimated_hosts,
            isDemo=False,
            source="nmap_live",
        )
        storage.save_scan(record)

        task = asyncio.create_task(self._run_nmap_subprocess(record))
        self._tasks.add(task)
        task.add_done_callback(self._tasks.discard)
        return record

    async def _run_nmap_subprocess(self, record: ScanRecord) -> None:
        started_dt = datetime.fromisoformat(record.startedAt)
        binary = shutil.which(settings.nmap_binary_path) or settings.nmap_binary_path
        argv = build_nmap_argv(binary, record.profile, record.target)

        try:
            proc = await asyncio.create_subprocess_exec(
                *argv,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
            self._active_processes[record.id] = proc
            stdout_bytes, stderr_bytes = await asyncio.wait_for(
                proc.communicate(),
                timeout=settings.scan_timeout_seconds,
            )
            self._active_processes.pop(record.id, None)

            # Check if cancelled externally
            current, _, _ = storage.get_scan_bundle(record.id)
            if current and current.status == "cancelled":
                return

            completed_dt = datetime.now(timezone.utc)
            duration = max(1, int((completed_dt - started_dt).total_seconds()))

            if proc.returncode != 0:
                err_text = stderr_bytes.decode("utf-8", errors="replace").strip()
                record.status = "failed"
                record.completedAt = completed_dt.isoformat()
                record.durationSeconds = duration
                record.errorMessage = err_text or f"Nmap exited with code {proc.returncode}"
                storage.save_scan(record)
                return

            xml_text = stdout_bytes.decode("utf-8", errors="replace")
            self._finalize_xml_into_scan(record, xml_text, completed_dt, duration)

        except asyncio.TimeoutError:
            proc = self._active_processes.pop(record.id, None)
            if proc:
                proc.kill()
            record.status = "failed"
            record.completedAt = datetime.now(timezone.utc).isoformat()
            record.errorMessage = f"Scan timed out after {settings.scan_timeout_seconds}s."
            storage.save_scan(record)
        except Exception as exc:
            self._active_processes.pop(record.id, None)
            record.status = "failed"
            record.completedAt = datetime.now(timezone.utc).isoformat()
            record.errorMessage = str(exc)
            storage.save_scan(record)

    def _finalize_xml_into_scan(
        self,
        record: ScanRecord,
        xml_text: str,
        completed_dt: datetime,
        duration: int,
    ) -> tuple[ScanRecord, list[Asset], list[Finding]]:
        parsed_assets = parse_nmap_xml(xml_text, record.id, completed_dt.isoformat())
        evaluated_assets, findings = evaluate_assets(parsed_assets, record.id)

        record.status = "completed"
        record.completedAt = completed_dt.isoformat()
        record.durationSeconds = duration
        record.progress = 100
        record.hostsUp = len(evaluated_assets)
        record.openPortsTotal = sum(len(a.services) for a in evaluated_assets)
        record.findingsTotal = len(findings)
        record.criticalCount = sum(1 for f in findings if f.severity == "critical")
        record.highCount = sum(1 for f in findings if f.severity == "high")
        record.mediumCount = sum(1 for f in findings if f.severity == "medium")
        record.lowCount = sum(1 for f in findings if f.severity == "low")
        record.postureScore = compute_posture_score(findings, len(evaluated_assets))
        record.discoveredAssetIds = [a.id for a in evaluated_assets]

        storage.save_scan_results(record, evaluated_assets, findings)
        return record, evaluated_assets, findings

    def import_xml(self, xml_content: str, scan_name: Optional[str]) -> tuple[ScanRecord, list[Asset], list[Finding]]:
        now_dt = datetime.now(timezone.utc)
        scan_id = f"scan-xml-{now_dt.strftime('%Y%m%d%H%M%S')}-{uuid.uuid4().hex[:5]}"
        record = ScanRecord(
            id=scan_id,
            name=(scan_name or "Imported Nmap XML Scan").strip(),
            target="xml-import",
            profile="standard_service",
            profileLabel="Imported Nmap XML (-oX)",
            status="running",
            startedAt=now_dt.isoformat(),
            progress=50,
            commandPreview="Imported from external Nmap XML (-oX)",
            hostsTotal=0,
            isDemo=False,
            source="xml_import",
        )
        return self._finalize_xml_into_scan(record, xml_content, now_dt, 1)

    async def cancel_scan(self, scan_id: str) -> Optional[ScanRecord]:
        scan, _, _ = storage.get_scan_bundle(scan_id)
        if not scan:
            return None
        proc = self._active_processes.pop(scan_id, None)
        if proc and proc.returncode is None:
            proc.terminate()
        scan.status = "cancelled"
        scan.completedAt = datetime.now(timezone.utc).isoformat()
        scan.errorMessage = "Cancelled by operator."
        storage.save_scan(scan)
        return scan


scanner_service = ScannerService()
