#!/usr/bin/env python3
"""
SentinelX AI — Database Migration and Deduplication Utility
============================================================
Diagnoses and optionally repairs data integrity issues in the `sentinelx_ai`
MongoDB database:

  - Duplicate asset records for the same IP address
  - Duplicate finding records for the same (assetId, ruleId, port) group
  - Finding records that reference asset IDs absent from the asset inventory
  - Suspected test/import records that may be polluting the live database

Default mode: DRY RUN — prints a report with no changes.
Pass --apply to merge duplicates and fix references (requires confirmation).

NEVER silently deletes data. Superseded records are moved to the
`sentinelx_ai_archive` collection before any modification.

Usage:
    python backend/scripts/db_migrate_dryrun.py [--apply] [--yes]
"""

import argparse
import sys
from collections import defaultdict
from datetime import datetime, timezone

try:
    from pymongo import MongoClient
    from pymongo.errors import PyMongoError
except ImportError:
    print("ERROR: pymongo not installed. Run: pip install pymongo")
    sys.exit(1)

MONGO_URI = "mongodb://localhost:27017"
DB_NAME = "sentinelx_ai"
ARCHIVE_COLLECTION = "sentinelx_archive"

# Names and sources that suggest test/import records
SUSPECT_SCAN_NAMES = {"workflow test", "pytest xml", "phase 4 test", "xml import test"}
SUSPECT_SOURCES = {"xml_import"}


def connect():
    client = MongoClient(MONGO_URI, serverSelectionTimeoutMS=3000)
    client.admin.command("ping")
    return client, client[DB_NAME]


def audit(db) -> dict:
    report = {}

    # 1. Asset duplicates by IP
    assets = list(db["assets"].find())
    by_ip = defaultdict(list)
    for a in assets:
        by_ip[a["ip"]].append(a)
    dup_ips = {ip: docs for ip, docs in by_ip.items() if len(docs) > 1}
    report["total_assets"] = len(assets)
    report["duplicate_ip_groups"] = len(dup_ips)
    report["duplicate_ip_detail"] = {
        ip: [str(d.get("id", d["_id"])) for d in docs] for ip, docs in dup_ips.items()
    }

    # 2. Finding duplicates by (assetId, ruleId, port)
    findings = list(db["findings"].find())
    by_key = defaultdict(list)
    for f in findings:
        key = (f.get("assetId", ""), f.get("ruleId", ""), f.get("port", ""))
        by_key[key].append(f)
    dup_keys = {k: docs for k, docs in by_key.items() if len(docs) > 1}
    report["total_findings"] = len(findings)
    report["duplicate_finding_groups"] = len(dup_keys)
    report["duplicate_finding_detail"] = {
        f"{k[0]}|{k[1]}|{k[2]}": [str(d.get("id", d["_id"])) for d in docs]
        for k, docs in dup_keys.items()
    }

    # 3. Orphaned findings (reference an asset ID not in inventory)
    asset_ids = {a.get("id") for a in assets}
    orphaned = [
        {"id": f.get("id"), "assetId": f.get("assetId"), "ruleId": f.get("ruleId")}
        for f in findings
        if f.get("assetId") not in asset_ids
    ]
    report["orphaned_finding_count"] = len(orphaned)
    report["orphaned_findings"] = orphaned[:20]  # limit display

    # 4. Suspected test records
    scans = list(db["scans"].find())
    suspect_scans = [
        {"id": s.get("id"), "name": s.get("name"), "source": s.get("source")}
        for s in scans
        if (s.get("name", "").lower() in SUSPECT_SCAN_NAMES
            or s.get("source", "").lower() in SUSPECT_SOURCES)
    ]
    report["total_scans"] = len(scans)
    report["suspect_scan_count"] = len(suspect_scans)
    report["suspect_scans"] = suspect_scans

    # Count findings from suspect scan IDs
    suspect_scan_ids = {s["id"] for s in scans if s.get("name", "").lower() in SUSPECT_SCAN_NAMES}
    suspect_findings = [f for f in findings if f.get("scanId") in suspect_scan_ids]
    report["findings_from_suspect_scans"] = len(suspect_findings)

    return report


def print_report(report: dict):
    sep = "─" * 70
    print(sep)
    print("SentinelX AI — Database Integrity Report")
    print(f"Generated: {datetime.now(timezone.utc).isoformat()}")
    print(sep)

    print(f"\n📦 Assets: {report['total_assets']} total")
    if report["duplicate_ip_groups"] > 0:
        print(f"  ⚠️  {report['duplicate_ip_groups']} IPs have multiple asset records (duplicates):")
        for ip, ids in list(report["duplicate_ip_detail"].items())[:10]:
            print(f"      {ip}: {ids}")
    else:
        print("  ✅ No duplicate IP records found.")

    print(f"\n🔍 Findings: {report['total_findings']} total")
    if report["duplicate_finding_groups"] > 0:
        print(f"  ⚠️  {report['duplicate_finding_groups']} (assetId, ruleId, port) groups have duplicates:")
        for key, ids in list(report["duplicate_finding_detail"].items())[:10]:
            asset_id, rule_id, port = key.split("|")
            count = len(ids)
            print(f"      {rule_id} port={port or 'N/A'}: {count} records")
    else:
        print("  ✅ No duplicate finding groups found.")

    if report["orphaned_finding_count"] > 0:
        print(f"\n  ⚠️  {report['orphaned_finding_count']} findings reference asset IDs not in inventory:")
        for o in report["orphaned_findings"][:5]:
            print(f"      findingId={o['id']} assetId={o['assetId']} rule={o['ruleId']}")
    else:
        print("  ✅ All findings reference valid asset IDs.")

    print(f"\n📋 Scans: {report['total_scans']} total")
    if report["suspect_scan_count"] > 0:
        print(f"  ⚠️  {report['suspect_scan_count']} suspect/test scans detected:")
        for s in report["suspect_scans"][:10]:
            print(f"      [{s['source']}] \"{s['name']}\" id={s['id']}")
        print(f"  ⚠️  {report['findings_from_suspect_scans']} findings linked to suspect scans.")
    else:
        print("  ✅ No obvious test/import-only scans found.")

    print(f"\n{sep}")
    total_issues = (
        report["duplicate_ip_groups"]
        + report["duplicate_finding_groups"]
        + report["orphaned_finding_count"]
        + report["suspect_scan_count"]
    )
    if total_issues == 0:
        print("✅ Database appears clean. No action needed.")
    else:
        print(f"⚠️  {total_issues} issue group(s) found.")
        print("   Re-run with --apply to merge duplicates and archive orphaned records.")
    print(sep)


def archive_docs(db, collection: str, docs: list[dict], reason: str):
    """Move documents to the archive collection before modifying them."""
    if not docs:
        return
    now = datetime.now(timezone.utc).isoformat()
    archive_entries = [
        {**doc, "_archived_at": now, "_archived_from": collection, "_archive_reason": reason}
        for doc in docs
    ]
    db[ARCHIVE_COLLECTION].insert_many(archive_entries)
    print(f"  → Archived {len(docs)} docs from '{collection}' to '{ARCHIVE_COLLECTION}'")


def apply_fixes(db):
    print("\n🔧 Applying fixes...")
    now = datetime.now(timezone.utc).isoformat()

    # Fix 1: Merge duplicate assets by IP — keep the oldest firstDiscovered,
    # merge scanHistory, then delete extras.
    assets = list(db["assets"].find())
    by_ip = defaultdict(list)
    for a in assets:
        by_ip[a["ip"]].append(a)

    merged_assets = 0
    for ip, docs in by_ip.items():
        if len(docs) <= 1:
            continue
        # Sort by firstDiscovered ascending — keep the oldest as canonical
        docs.sort(key=lambda d: d.get("firstDiscovered", ""))
        canonical = docs[0]
        duplicates = docs[1:]

        # Merge scanHistory from all duplicates into canonical
        all_history = canonical.get("scanHistory", [])
        for dup in duplicates:
            for entry in dup.get("scanHistory", []):
                if not any(e.get("scanId") == entry.get("scanId") for e in all_history):
                    all_history.append(entry)

        # Archive the duplicate records
        archive_docs(db, "assets", duplicates, f"duplicate_ip_{ip}")

        # Delete duplicates
        dup_ids = [d["_id"] for d in duplicates]
        db["assets"].delete_many({"_id": {"$in": dup_ids}})

        # Update canonical with merged history and lastSeen
        db["assets"].update_one(
            {"_id": canonical["_id"]},
            {"$set": {"scanHistory": all_history, "lastSeen": now}},
        )
        merged_assets += len(duplicates)
        print(f"  Merged {len(duplicates)} duplicate(s) for IP {ip}")

    if merged_assets == 0:
        print("  ✅ No duplicate assets to merge.")

    # Fix 2: Merge duplicate findings by (assetId, ruleId, port)
    findings = list(db["findings"].find())
    by_key = defaultdict(list)
    for f in findings:
        key = (f.get("assetId", ""), f.get("ruleId", ""), str(f.get("port", "")))
        by_key[key].append(f)

    merged_findings = 0
    for key, docs in by_key.items():
        if len(docs) <= 1:
            continue
        # Sort by detectedAt ascending — keep oldest
        docs.sort(key=lambda d: d.get("detectedAt", ""))
        canonical = docs[0]
        duplicates = docs[1:]

        # Carry forward analyst notes from any record that has them
        for dup in duplicates:
            for field in ("analystNotes", "verificationEvidence", "statusUpdatedAt"):
                if dup.get(field) and not canonical.get(field):
                    canonical[field] = dup[field]

        archive_docs(db, "findings", duplicates, f"duplicate_finding_{key[1]}")
        dup_ids = [d["_id"] for d in duplicates]
        db["findings"].delete_many({"_id": {"$in": dup_ids}})

        db["findings"].update_one(
            {"_id": canonical["_id"]},
            {"$set": {
                "firstSeen": canonical.get("firstSeen") or canonical.get("detectedAt"),
                "lastSeen": now,
                "occurrenceCount": len(docs),
                "analystNotes": canonical.get("analystNotes"),
                "verificationEvidence": canonical.get("verificationEvidence"),
                "statusUpdatedAt": canonical.get("statusUpdatedAt"),
            }},
        )
        merged_findings += len(duplicates)

    if merged_findings == 0:
        print("  ✅ No duplicate findings to merge.")
    else:
        print(f"  Merged {merged_findings} duplicate finding record(s).")

    # Fix 3: Archive orphaned findings (asset ID no longer in inventory)
    asset_ids = {a.get("id") for a in db["assets"].find({}, {"id": 1})}
    orphaned = [f for f in db["findings"].find() if f.get("assetId") not in asset_ids]
    if orphaned:
        archive_docs(db, "findings", orphaned, "orphaned_asset_reference")
        orphan_ids = [f["_id"] for f in orphaned]
        db["findings"].delete_many({"_id": {"$in": orphan_ids}})
        print(f"  Archived and removed {len(orphaned)} orphaned finding(s).")
    else:
        print("  ✅ No orphaned findings.")

    print("\n✅ All fixes applied. Run the report again to verify.")


def main():
    parser = argparse.ArgumentParser(description="SentinelX AI — DB integrity tool")
    parser.add_argument("--apply", action="store_true", help="Apply fixes (default: dry-run report only)")
    parser.add_argument("--yes", action="store_true", help="Skip confirmation prompt when using --apply")
    args = parser.parse_args()

    try:
        client, db = connect()
        print(f"Connected to MongoDB: {MONGO_URI} / {DB_NAME}")
    except PyMongoError as exc:
        print(f"ERROR: Cannot connect to MongoDB: {exc}")
        sys.exit(1)

    report = audit(db)
    print_report(report)

    if not args.apply:
        print("\n(Dry-run mode. Use --apply to make changes.)")
        return

    total_issues = (
        report["duplicate_ip_groups"]
        + report["duplicate_finding_groups"]
        + report["orphaned_finding_count"]
    )
    if total_issues == 0:
        print("\nNothing to fix.")
        return

    if not args.yes:
        confirm = input("\nApply fixes to the live database? This will archive superseded records. [y/N] ")
        if confirm.strip().lower() != "y":
            print("Aborted.")
            return

    apply_fixes(db)
    client.close()


if __name__ == "__main__":
    main()
