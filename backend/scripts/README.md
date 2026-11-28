# SentinelX AI — Backend Utility Scripts

This directory contains utility and verification scripts used for testing and database maintenance in private local installations.

### 1. `db_migrate_dryrun.py`
- **Purpose**: Diagnostics and repair tool for the `sentinelx_ai` MongoDB database.
- **Safety**: Defaults to **DRY RUN** mode. It inspects duplicate asset/finding groups, orphaned findings, and historical test imports without modifying data.
- **Usage**:
  ```bash
  python backend/scripts/db_migrate_dryrun.py           # Safe dry-run audit
  python backend/scripts/db_migrate_dryrun.py --apply   # Requires explicit confirmation prompt
  ```
- **Archive Policy**: Any superseded documents are safely copied to `sentinelx_archive` before modification.

### 2. `verify_deterministic.py`
- **Purpose**: Verifies that asset IDs and finding IDs are generated deterministically across repeated scans of identical targets.
- **Usage**:
  ```bash
  python backend/scripts/verify_deterministic.py
  ```

### 3. `verify_pipeline.py`
- **Purpose**: Verifies end-to-end execution of Nmap, XML parsing, findings engine, and storage against an authorized local target.
- **Usage**:
  ```bash
  python backend/scripts/verify_pipeline.py
  ```

### 4. `fix_finding_ids.py`
- **Purpose**: One-time developer migration utility used during Phase 5 to convert findings engine rules to deterministic hashing. Retained for provenance and auditability.
