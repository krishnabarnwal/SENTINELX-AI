import asyncio
import logging
import shutil
import subprocess
import uuid
from datetime import datetime, timezone
from typing import Optional

from app.config import settings
from app.models.schemas import Asset, Finding, ScanProfileId, ScanRecord
from app.services.findings_engine import compute_posture_score, evaluate_assets
from app.services.nvd_provider import get_advisory_provider
from app.services.security_controls import (
    PROFILE_CONFIG,
    build_nmap_argv,
    validate_and_authorize_target,
)
from app.services.storage import storage
from app.services.xml_parser import parse_nmap_xml

logger = logging.getLogger("sentinelx.scanner")


class ScannerService:
    def __init__(self) -> None:
        self._active_processes: dict[str, subprocess.Popen[bytes]] = {}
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
        except Exception as exc:
            logger.warning("Nmap version probe failed: %s", exc)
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

    def _run_nmap_blocking(
        self,
        scan_id: str,
        argv: list[str],
        timeout_seconds: int,
    ) -> tuple[int, bytes, bytes]:
        """Run controlled Nmap subprocess in a worker thread (Windows Uvicorn SelectorEventLoop safe)."""
        proc = subprocess.Popen(
            argv,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            shell=False,
        )
        self._active_processes[scan_id] = proc
        try:
            stdout_bytes, stderr_bytes = proc.communicate(timeout=timeout_seconds)
            return proc.returncode or 0, stdout_bytes, stderr_bytes
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.communicate()
            raise
        finally:
            self._active_processes.pop(scan_id, None)

    async def _run_nmap_subprocess(self, record: ScanRecord) -> None:
        started_dt = datetime.fromisoformat(record.startedAt)
        binary = shutil.which(settings.nmap_binary_path) or settings.nmap_binary_path
        argv = build_nmap_argv(binary, record.profile, record.target)
        stage = "subprocess_launch"

        try:
            logger.info("Scan %s starting: target=%s profile=%s", record.id, record.target, record.profile)
            returncode, stdout_bytes, stderr_bytes = await asyncio.to_thread(
                self._run_nmap_blocking,
                record.id,
                argv,
                settings.scan_timeout_seconds,
            )

            # Check if cancelled externally
            current, _, _ = storage.get_scan_bundle(record.id)
            if current and current.status == "cancelled":
                logger.info("Scan %s was cancelled by operator.", record.id)
                return

            completed_dt = datetime.now(timezone.utc)
            duration = max(1, int((completed_dt - started_dt).total_seconds()))

            if returncode != 0:
                stage = "nmap_exit"
                err_text = stderr_bytes.decode("utf-8", errors="replace").strip()[:400]
                logger.error("Scan %s failed at %s (code=%s): %s", record.id, stage, returncode, err_text)
                record.status = "failed"
                record.completedAt = completed_dt.isoformat()
                record.durationSeconds = duration
                record.errorMessage = (
                    f"[{stage}] Nmap exited with code {returncode}: {err_text}"
                    if err_text
                    else f"[{stage}] Nmap exited with code {returncode}."
                )
                storage.save_scan(record)
                return

            stage = "xml_parse_and_finalize"
            xml_text = stdout_bytes.decode("utf-8", errors="replace")
            await asyncio.to_thread(self._finalize_xml_into_scan, record, xml_text, completed_dt, duration)
            logger.info(
                "Scan %s completed in %ss: hosts=%s ports=%s findings=%s",
                record.id,
                duration,
                record.hostsUp,
                record.openPortsTotal,
                record.findingsTotal,
            )

        except subprocess.TimeoutExpired:
            logger.error("Scan %s timed out after %ss.", record.id, settings.scan_timeout_seconds)
            record.status = "failed"
            record.completedAt = datetime.now(timezone.utc).isoformat()
            record.errorMessage = f"[timeout] Scan timed out after {settings.scan_timeout_seconds}s."
            storage.save_scan(record)
        except Exception as exc:
            logger.exception("Scan %s failed at stage=%s", record.id, stage)
            detail = str(exc).strip()
            msg = f"{type(exc).__name__}: {detail}" if detail else type(exc).__name__
            record.status = "failed"
            record.completedAt = datetime.now(timezone.utc).isoformat()
            record.errorMessage = f"[{stage}] {msg[:350]}"
            storage.save_scan(record)

    def _finalize_xml_into_scan(
        self,
        record: ScanRecord,
        xml_text: str,
        completed_dt: datetime,
        duration: int,
    ) -> tuple[ScanRecord, list[Asset], list[Finding]]:
        parsed_assets = parse_nmap_xml(xml_text, record.id, completed_dt.isoformat())
        advisory_provider = get_advisory_provider()
        evaluated_assets, findings = evaluate_assets(
            parsed_assets,
            record.id,
            advisory_provider=advisory_provider,
        )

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
        if proc and proc.poll() is None:
            proc.terminate()
        scan.status = "cancelled"
        scan.completedAt = datetime.now(timezone.utc).isoformat()
        scan.errorMessage = "Cancelled by operator."
        storage.save_scan(scan)
        return scan


scanner_service = ScannerService()
