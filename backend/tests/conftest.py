"""
SentinelX AI — pytest conftest.py
Provides strict test isolation so the test suite NEVER mutates the
developer's real `sentinelx_ai` MongoDB database.

Environment variables are configured BEFORE any `app.*` module is imported,
redirecting StorageRepository to `sentinelx_ai_test` (and a temporary data_dir).
A session-scoped guard verifies that `sentinelx_ai` document counts remain
identical before and after the test session, failing fast on any mutation.
"""

import os
import tempfile
from pathlib import Path
from unittest.mock import patch

import pytest
from pymongo import MongoClient
from pymongo.errors import PyMongoError

# Configure isolated test environment BEFORE importing any app.* modules
_TEST_DATA_DIR = tempfile.mkdtemp(prefix="sentinelx_test_data_")
os.environ["MONGODB_DB_NAME"] = "sentinelx_ai_test"
os.environ["DATA_DIR"] = _TEST_DATA_DIR

from app.services.storage import StorageRepository  # noqa: E402


@pytest.fixture(scope="session", autouse=True)
def _guard_live_db():
    """
    Session-scoped fail-fast guard:
    1. Records document counts in the real `sentinelx_ai` database before tests.
    2. Drops `sentinelx_ai_test` before and after the session for a clean slate.
    3. Asserts `sentinelx_ai` document counts are unchanged after all tests.
    """
    mongo_uri = os.environ.get("MONGODB_URI", "mongodb://localhost:27017")
    live_client = None
    live_db = None
    before = {}

    try:
        live_client = MongoClient(mongo_uri, serverSelectionTimeoutMS=1200)
        live_client.admin.command("ping")
        live_db = live_client["sentinelx_ai"]
        # Clean test DB before session
        live_client.drop_database("sentinelx_ai_test")
        before = {
            col: live_db[col].count_documents({})
            for col in ("assets", "findings", "scans", "settings", "nvd_cache")
        }
    except PyMongoError:
        live_client = None
        live_db = None

    yield

    if live_client is not None and live_db is not None:
        try:
            after = {
                col: live_db[col].count_documents({})
                for col in ("assets", "findings", "scans", "settings", "nvd_cache")
            }
            drift = {col: after[col] - before[col] for col in before if after[col] != before[col]}
            if drift:
                raise AssertionError(
                    f"CRITICAL: Test session mutated the live `sentinelx_ai` MongoDB database! "
                    f"Document count changes: {drift}"
                )
        finally:
            live_client.drop_database("sentinelx_ai_test")
            live_client.close()


@pytest.fixture()
def isolated_storage(tmp_path: Path) -> StorageRepository:
    """
    Returns a StorageRepository backed by a temporary JSON file on disk.
    """
    repo = StorageRepository()
    repo.database_connected = False
    repo._db = None
    repo._store_file = tmp_path / "test_live_store.json"
    repo._ensure_local_file()
    return repo


@pytest.fixture()
def patched_storage(tmp_path: Path):
    """
    Monkeypatches the global `storage` singleton to use an isolated temp-file store.
    """
    repo = StorageRepository()
    repo.database_connected = False
    repo._db = None
    repo._store_file = tmp_path / "patched_live_store.json"
    repo._ensure_local_file()

    targets = [
        "app.services.storage.storage",
        "app.api.routes.storage",
        "app.services.scanner_service.storage",
        "app.services.nvd_provider.storage",
    ]
    patches = [patch(t, repo) for t in targets]
    for p in patches:
        p.start()
    yield repo
    for p in patches:
        p.stop()
