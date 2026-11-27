import json
import threading
from pathlib import Path
from typing import Optional
from pymongo import MongoClient
from pymongo.errors import PyMongoError
from app.config import settings
from app.models.schemas import Asset, Finding, FindingStatus, ScanRecord


class StorageRepository:
    """Stores live scans, assets, findings, and allowlist in MongoDB or local JSON fallback."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._data_dir = settings.data_dir
        self._data_dir.mkdir(parents=True, exist_ok=True)
        self._store_file: Path = self._data_dir / "live_store.json"

        self._client: Optional[MongoClient] = None
        self._db = None
        self.database_connected = False
        self.database_type = "Local JSON Store (Fallback)"
        self._init_mongo()
        self._ensure_local_file()

    def _init_mongo(self) -> None:
        try:
            client = MongoClient(settings.mongodb_uri, serverSelectionTimeoutMS=1200)
            client.admin.command("ping")
            self._client = client
            self._db = client[settings.mongodb_db_name]
            self.database_connected = True
            self.database_type = f"MongoDB ({settings.mongodb_db_name})"
        except PyMongoError:
            self._client = None
            self._db = None
            self.database_connected = False
            self.database_type = "Local JSON Store (MongoDB unreachable)"

    def _ensure_local_file(self) -> None:
        if not self._store_file.exists():
            initial = {
                "authorized_targets": settings.default_authorized_target_list,
                "scans": [],
                "assets": [],
                "findings": [],
            }
            self._store_file.write_text(json.dumps(initial, indent=2), encoding="utf-8")

    def _read_local(self) -> dict:
        with self._lock:
            return json.loads(self._store_file.read_text(encoding="utf-8"))

    def _write_local(self, data: dict) -> None:
        with self._lock:
            self._store_file.write_text(json.dumps(data, indent=2), encoding="utf-8")

    def get_authorized_targets(self) -> list[str]:
        if self.database_connected and self._db is not None:
            doc = self._db["settings"].find_one({"_id": "allowlist"})
            if doc and isinstance(doc.get("targets"), list):
                return doc["targets"]
            return settings.default_authorized_target_list
        data = self._read_local()
        return data.get("authorized_targets", settings.default_authorized_target_list)

    def set_authorized_targets(self, targets: list[str]) -> list[str]:
        cleaned = [t.strip() for t in targets if t.strip()]
        if self.database_connected and self._db is not None:
            self._db["settings"].update_one(
                {"_id": "allowlist"},
                {"$set": {"targets": cleaned}},
                upsert=True,
            )
            return cleaned
        data = self._read_local()
        data["authorized_targets"] = cleaned
        self._write_local(data)
        return cleaned

    def save_scan(self, scan: ScanRecord) -> None:
        payload = scan.model_dump()
        if self.database_connected and self._db is not None:
            self._db["scans"].update_one({"id": scan.id}, {"$set": payload}, upsert=True)
            return
        data = self._read_local()
        scans = [s for s in data.get("scans", []) if s.get("id") != scan.id]
        scans.append(payload)
        data["scans"] = scans
        self._write_local(data)

    def save_scan_results(
        self, scan: ScanRecord, assets: list[Asset], findings: list[Finding]
    ) -> None:
        """Persist scan results, preserving firstDiscovered/firstSeen across repeated scans."""
        self.save_scan(scan)
        now_iso = scan.completedAt or scan.startedAt

        if self.database_connected and self._db is not None:
            for a in assets:
                existing = self._db["assets"].find_one({"ip": a.ip})
                payload = a.model_dump()
                if existing:
                    # Preserve the original firstDiscovered timestamp
                    payload["firstDiscovered"] = existing.get("firstDiscovered", payload["firstDiscovered"])
                self._db["assets"].update_one({"ip": a.ip}, {"$set": payload}, upsert=True)

            self._db["findings"].delete_many({"scanId": scan.id})
            if findings:
                enriched = []
                for f in findings:
                    fd = f.model_dump()
                    # Carry forward firstSeen from an existing finding with same ruleId+assetId
                    prev = self._db["findings"].find_one(
                        {"assetId": f.assetId, "ruleId": f.ruleId},
                        sort=[("detectedAt", 1)],
                    )
                    fd["firstSeen"] = prev["detectedAt"] if prev else fd["detectedAt"]
                    fd["lastSeen"] = now_iso
                    enriched.append(fd)
                self._db["findings"].insert_many(enriched)
            return

        data = self._read_local()

        # Preserve firstDiscovered for existing assets (local JSON path)
        existing_assets = {a["ip"]: a for a in data.get("assets", [])}
        for a in assets:
            payload = a.model_dump()
            if a.ip in existing_assets:
                payload["firstDiscovered"] = existing_assets[a.ip].get(
                    "firstDiscovered", payload["firstDiscovered"]
                )
            existing_assets[a.ip] = payload
        data["assets"] = list(existing_assets.values())

        # Build lookup of earliest detectedAt per (assetId, ruleId) from previous findings
        previous_findings = {
            (f["assetId"], f["ruleId"]): f["detectedAt"]
            for f in data.get("findings", [])
            if f.get("scanId") != scan.id
        }

        kept_findings = [f for f in data.get("findings", []) if f.get("scanId") != scan.id]
        for f in findings:
            fd = f.model_dump()
            key = (f.assetId, f.ruleId)
            fd["firstSeen"] = previous_findings.get(key, fd["detectedAt"])
            fd["lastSeen"] = now_iso
            kept_findings.append(fd)
        data["findings"] = kept_findings
        self._write_local(data)

    def get_snapshot(self) -> tuple[list[Asset], list[Finding], list[ScanRecord]]:
        if self.database_connected and self._db is not None:
            assets = [Asset(**{k: v for k, v in d.items() if k != "_id"}) for d in self._db["assets"].find()]
            findings = [Finding(**{k: v for k, v in d.items() if k != "_id"}) for d in self._db["findings"].find()]
            scans = [ScanRecord(**{k: v for k, v in d.items() if k != "_id"}) for d in self._db["scans"].find()]
            return assets, findings, scans

        data = self._read_local()
        assets = [Asset(**a) for a in data.get("assets", [])]
        findings = [Finding(**f) for f in data.get("findings", [])]
        scans = [ScanRecord(**s) for s in data.get("scans", [])]
        return assets, findings, scans

    def get_scan_bundle(self, scan_id: str) -> tuple[Optional[ScanRecord], list[Asset], list[Finding]]:
        assets, findings, scans = self.get_snapshot()
        scan = next((s for s in scans if s.id == scan_id), None)
        if not scan:
            return None, [], []
        scan_assets = [a for a in assets if a.id in scan.discoveredAssetIds]
        scan_findings = [f for f in findings if f.scanId == scan_id]
        return scan, scan_assets, scan_findings

    def update_finding_status(self, finding_id: str, status: FindingStatus) -> Optional[Finding]:
        if self.database_connected and self._db is not None:
            res = self._db["findings"].find_one_and_update(
                {"id": finding_id},
                {"$set": {"status": status}},
                return_document=True,
            )
            if not res:
                return None
            return Finding(**{k: v for k, v in res.items() if k != "_id"})

        data = self._read_local()
        updated: Optional[Finding] = None
        for f in data.get("findings", []):
            if f.get("id") == finding_id:
                f["status"] = status
                updated = Finding(**f)
                break
        if updated:
            self._write_local(data)
        return updated


storage = StorageRepository()
