import json
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional
from pymongo import MongoClient
from pymongo.errors import PyMongoError
from app.config import settings
from app.models.schemas import Asset, Finding, FindingStatus, ScanRecord

MAX_NVD_CACHE_ENTRIES = 500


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
                "nvd_cache": {},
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
                    payload["id"] = existing.get("id", payload["id"])
                    payload["firstDiscovered"] = existing.get("firstDiscovered", payload["firstDiscovered"])
                    if not payload.get("macAddress") and existing.get("macAddress"):
                        payload["macAddress"] = existing["macAddress"]
                    if not payload.get("hostname") and existing.get("hostname"):
                        payload["hostname"] = existing["hostname"]
                    # Merge scanHistory without duplicating scanId
                    prev_hist = existing.get("scanHistory", [])
                    seen_sids = {h.get("scanId") for h in prev_hist}
                    merged_hist = list(prev_hist) + [
                        h for h in payload.get("scanHistory", []) if h.get("scanId") not in seen_sids
                    ]
                    payload["scanHistory"] = merged_hist
                self._db["assets"].update_one({"ip": a.ip}, {"$set": payload}, upsert=True)

            # Upsert findings by deterministic id — never delete+insert.
            # Idempotent for the same scanId; increments occurrenceCount on new scans.
            for f in findings:
                existing_f = self._db["findings"].find_one({"id": f.id})
                fd = f.model_dump()
                if existing_f:
                    fd["firstSeen"] = existing_f.get("firstSeen") or existing_f.get("detectedAt") or fd["detectedAt"]
                    for preserve_key in ("analystNotes", "verificationEvidence", "statusUpdatedAt"):
                        if existing_f.get(preserve_key):
                            fd[preserve_key] = existing_f[preserve_key]
                    if existing_f.get("status") in ("remediated", "false_positive", "accepted_risk"):
                        fd["status"] = "open"
                    else:
                        fd["status"] = existing_f.get("status", f.status)
                    prev_occ = existing_f.get("occurrenceCount", 1)
                    fd["occurrenceCount"] = prev_occ if existing_f.get("scanId") == scan.id else prev_occ + 1
                else:
                    fd["firstSeen"] = fd["detectedAt"]
                    fd["occurrenceCount"] = 1
                fd["lastSeen"] = now_iso
                self._db["findings"].update_one({"id": f.id}, {"$set": fd}, upsert=True)

            # Persist immutable per-scan snapshot so historical assessments are never mutated by later scans
            self._db["scan_snapshots"].update_one(
                {"scanId": scan.id},
                {
                    "$set": {
                        "scanId": scan.id,
                        "assets": [a.model_dump() for a in assets],
                        "findings": [f.model_dump() for f in findings],
                    }
                },
                upsert=True,
            )
            return

        data = self._read_local()

        # Preserve firstDiscovered, canonical id, macAddress, hostname, and scanHistory (local JSON path)
        existing_assets = {a["ip"]: a for a in data.get("assets", [])}
        for a in assets:
            payload = a.model_dump()
            if a.ip in existing_assets:
                prev_a = existing_assets[a.ip]
                payload["id"] = prev_a.get("id", payload["id"])
                payload["firstDiscovered"] = prev_a.get("firstDiscovered", payload["firstDiscovered"])
                if not payload.get("macAddress") and prev_a.get("macAddress"):
                    payload["macAddress"] = prev_a["macAddress"]
                if not payload.get("hostname") and prev_a.get("hostname"):
                    payload["hostname"] = prev_a["hostname"]
                prev_hist = prev_a.get("scanHistory", [])
                seen_sids = {h.get("scanId") for h in prev_hist}
                payload["scanHistory"] = list(prev_hist) + [
                    h for h in payload.get("scanHistory", []) if h.get("scanId") not in seen_sids
                ]
            existing_assets[a.ip] = payload
        data["assets"] = list(existing_assets.values())

        # Upsert findings by deterministic id — no delete+insert.
        # Idempotent for the same scanId; increments occurrenceCount on new scans.
        existing_findings = {f["id"]: f for f in data.get("findings", [])}
        for f in findings:
            fd = f.model_dump()
            prev = existing_findings.get(f.id)
            if prev:
                fd["firstSeen"] = prev.get("firstSeen") or prev.get("detectedAt") or fd["detectedAt"]
                for preserve_key in ("analystNotes", "verificationEvidence", "statusUpdatedAt"):
                    if prev.get(preserve_key):
                        fd[preserve_key] = prev[preserve_key]
                if prev.get("status") in ("remediated", "false_positive", "accepted_risk"):
                    fd["status"] = "open"
                else:
                    fd["status"] = prev.get("status", f.status)
                prev_occ = prev.get("occurrenceCount", 1)
                fd["occurrenceCount"] = prev_occ if prev.get("scanId") == scan.id else prev_occ + 1
            else:
                fd["firstSeen"] = fd["detectedAt"]
                fd["occurrenceCount"] = 1
            fd["lastSeen"] = now_iso
            existing_findings[f.id] = fd
        data["findings"] = list(existing_findings.values())
        snapshots = data.get("scan_snapshots", {})
        snapshots[scan.id] = {
            "scanId": scan.id,
            "assets": [a.model_dump() for a in assets],
            "findings": [f.model_dump() for f in findings],
        }
        data["scan_snapshots"] = snapshots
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
        if self.database_connected and self._db is not None:
            s_doc = self._db["scans"].find_one({"id": scan_id})
            if not s_doc:
                return None, [], []
            scan = ScanRecord(**{k: v for k, v in s_doc.items() if k != "_id"})
            snap = self._db["scan_snapshots"].find_one({"scanId": scan_id})
            if snap:
                return (
                    scan,
                    [Asset(**a) for a in snap.get("assets", [])],
                    [Finding(**f) for f in snap.get("findings", [])],
                )

        assets, findings, scans = self.get_snapshot()
        scan = next((s for s in scans if s.id == scan_id), None)
        if not scan:
            return None, [], []
        if not self.database_connected:
            data = self._read_local()
            snap = data.get("scan_snapshots", {}).get(scan_id)
            if snap:
                return (
                    scan,
                    [Asset(**a) for a in snap.get("assets", [])],
                    [Finding(**f) for f in snap.get("findings", [])],
                )
        scan_assets = [a for a in assets if a.id in scan.discoveredAssetIds]
        scan_findings = [f for f in findings if f.scanId == scan_id]
        return scan, scan_assets, scan_findings

    def update_finding_status(
        self,
        finding_id: str,
        status: FindingStatus,
        analyst_notes: Optional[str] = None,
        verification_evidence: Optional[str] = None,
    ) -> Optional[Finding]:
        now_iso = datetime.now(timezone.utc).isoformat()
        updates: dict = {"status": status, "statusUpdatedAt": now_iso}
        if analyst_notes is not None:
            updates["analystNotes"] = analyst_notes
        if verification_evidence is not None:
            updates["verificationEvidence"] = verification_evidence

        if self.database_connected and self._db is not None:
            res = self._db["findings"].find_one_and_update(
                {"id": finding_id},
                {"$set": updates},
                return_document=True,
            )
            if not res:
                return None
            return Finding(**{k: v for k, v in res.items() if k != "_id"})

        data = self._read_local()
        updated: Optional[Finding] = None
        for f in data.get("findings", []):
            if f.get("id") == finding_id:
                f.update(updates)
                updated = Finding(**f)
                break
        if updated:
            self._write_local(data)
        return updated

    def get_nvd_cache(self, cache_key: str) -> Optional[dict]:
        """Return a valid (non-expired) NVD cache entry from MongoDB or local JSON."""
        now_ts = datetime.now(timezone.utc).timestamp()
        if self.database_connected and self._db is not None:
            try:
                doc = self._db["nvd_cache"].find_one({"cacheKey": cache_key})
                if doc and float(doc.get("expiresAtTs", 0)) > now_ts:
                    return {k: v for k, v in doc.items() if k != "_id"}
                return None
            except PyMongoError:
                return None

        data = self._read_local()
        entry = data.get("nvd_cache", {}).get(cache_key)
        if entry and float(entry.get("expiresAtTs", 0)) > now_ts:
            return entry
        return None

    def set_nvd_cache(
        self,
        cache_key: str,
        context: dict,
        advisories: list[dict],
        status: str,
        ttl_seconds: int,
    ) -> None:
        """Persist NVD advisory lookup results with TTL and bounded cache size."""
        now_dt = datetime.now(timezone.utc)
        now_ts = now_dt.timestamp()
        entry = {
            "cacheKey": cache_key,
            "context": context,
            "advisories": advisories,
            "source": "NIST NVD API v2",
            "status": status,
            "retrievedAt": now_dt.isoformat(),
            "expiresAt": datetime.fromtimestamp(now_ts + ttl_seconds, tz=timezone.utc).isoformat(),
            "expiresAtTs": now_ts + ttl_seconds,
        }

        if self.database_connected and self._db is not None:
            try:
                self._db["nvd_cache"].update_one(
                    {"cacheKey": cache_key},
                    {"$set": entry},
                    upsert=True,
                )
                # Prune expired entries and enforce bounded size
                self._db["nvd_cache"].delete_many({"expiresAtTs": {"$lte": now_ts}})
                count = self._db["nvd_cache"].count_documents({})
                if count > MAX_NVD_CACHE_ENTRIES:
                    overflow = count - MAX_NVD_CACHE_ENTRIES
                    oldest = list(
                        self._db["nvd_cache"]
                        .find({}, {"_id": 1})
                        .sort("expiresAtTs", 1)
                        .limit(overflow)
                    )
                    if oldest:
                        self._db["nvd_cache"].delete_many({"_id": {"$in": [d["_id"] for d in oldest]}})
                return
            except PyMongoError:
                pass

        data = self._read_local()
        cache = data.get("nvd_cache", {})
        # Remove expired entries before inserting
        cache = {k: v for k, v in cache.items() if float(v.get("expiresAtTs", 0)) > now_ts}
        cache[cache_key] = entry
        if len(cache) > MAX_NVD_CACHE_ENTRIES:
            sorted_keys = sorted(cache.keys(), key=lambda k: float(cache[k].get("expiresAtTs", 0)))
            for k in sorted_keys[: len(cache) - MAX_NVD_CACHE_ENTRIES]:
                cache.pop(k, None)
        data["nvd_cache"] = cache
        self._write_local(data)


storage = StorageRepository()
