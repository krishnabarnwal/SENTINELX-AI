"""
NVD Advisory Provider — queries NVD API v2 for CVE data matched by CPE or keyword (product+version).

Supports optional NVD_API_KEY for higher rate limits. Results are persisted in MongoDB
(or local JSON fallback) via StorageRepository with configurable TTL, bounded retries,
and graceful offline/rate-limit handling. Never fabricates CVEs or CVSS scores.
"""

from datetime import datetime, timezone
import hashlib
import logging
import time
from typing import Optional

import httpx

from app.config import settings
from app.services.findings_engine import AdvisoryProvider
from app.services.storage import storage

logger = logging.getLogger("sentinelx.nvd")

NVD_API_BASE = "https://services.nvd.nist.gov/rest/json/cves/2.0"
CACHE_TTL_SECONDS = 24 * 60 * 60  # 24 hours
MAX_RESULTS = 5
MAX_RETRIES = 1


def _cache_key(product: str | None, version: str | None, cpe: str | None) -> str:
    raw = f"{(product or '').strip().lower()}|{(version or '').strip().lower()}|{(cpe or '').strip().lower()}"
    return hashlib.md5(raw.encode()).hexdigest()


class NvdAdvisoryProvider:
    """Live NVD API v2 advisory provider with persistent TTL cache and bounded retry."""

    def __init__(self, ttl_seconds: int = CACHE_TTL_SECONDS) -> None:
        self._api_key: str = getattr(settings, "nvd_api_key", "") or ""
        self._timeout = 10.0
        self._ttl_seconds = ttl_seconds

    def lookup(self, product: str | None, version: str | None, cpe: str | None) -> list[dict]:
        if not product or product.lower() in ("unknown", ""):
            return []

        key = _cache_key(product, version, cpe)
        cached = storage.get_nvd_cache(key)
        if cached is not None:
            return cached.get("advisories", [])

        advisories, status = self._query_nvd_with_retry(product, version, cpe)
        # Only persist successful or authoritative empty responses (don't poison cache on transient errors)
        if status in ("ok", "rate_limited"):
            ttl = self._ttl_seconds if status == "ok" else 300  # 5m backoff cache on 403
            storage.set_nvd_cache(
                cache_key=key,
                context={"product": product, "version": version, "cpe": cpe},
                advisories=advisories,
                status=status,
                ttl_seconds=ttl,
            )
        return advisories

    def _query_nvd_with_retry(
        self, product: str | None, version: str | None, cpe: str | None
    ) -> tuple[list[dict], str]:
        for attempt in range(MAX_RETRIES + 1):
            advisories, status = self._query_nvd_once(product, version, cpe)
            if status in ("ok", "rate_limited"):
                return advisories, status
            if attempt < MAX_RETRIES:
                time.sleep(0.5)
        return [], "error"

    def _query_nvd_once(
        self, product: str | None, version: str | None, cpe: str | None
    ) -> tuple[list[dict], str]:
        headers: dict[str, str] = {}
        if self._api_key:
            headers["apiKey"] = self._api_key

        params: dict[str, str] = {"resultsPerPage": str(MAX_RESULTS)}
        if cpe:
            params["cpeName"] = cpe
        else:
            keyword = product or ""
            if version:
                keyword = f"{keyword} {version}"
            keyword = keyword.strip()
            if not keyword:
                return [], "ok"
            params["keywordSearch"] = keyword

        try:
            with httpx.Client(timeout=self._timeout) as client:
                resp = client.get(NVD_API_BASE, params=params, headers=headers)
                if resp.status_code == 403:
                    logger.warning("NVD API rate-limited (403). Returning empty.")
                    return [], "rate_limited"
                resp.raise_for_status()
                data = resp.json()
        except (httpx.HTTPError, httpx.TimeoutException, Exception) as exc:
            logger.warning("NVD API query failed: %s", exc)
            return [], "error"

        retrieved_at = datetime.now(timezone.utc).isoformat()
        advisories: list[dict] = []
        for vuln in data.get("vulnerabilities", [])[:MAX_RESULTS]:
            cve_item = vuln.get("cve", {})
            cve_id = cve_item.get("id", "")
            descriptions = cve_item.get("descriptions", [])
            desc_en = next((d["value"] for d in descriptions if d.get("lang") == "en"), "")

            cvss_score: Optional[float] = None
            cvss_source: Optional[str] = None
            metrics = cve_item.get("metrics", {})
            for version_key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
                metric_list = metrics.get(version_key, [])
                if metric_list:
                    cvss_data = metric_list[0].get("cvssData", {})
                    cvss_score = cvss_data.get("baseScore")
                    cvss_source = version_key.replace("cvssMetric", "CVSS ")
                    break

            references = [
                ref.get("url", "")
                for ref in cve_item.get("references", [])[:3]
                if ref.get("url")
            ]

            advisories.append({
                "cveId": cve_id,
                "description": desc_en[:300],
                "cvssScore": cvss_score,
                "cvssSource": cvss_source,
                "published": cve_item.get("published"),
                "lastModified": cve_item.get("lastModified"),
                "retrievedAt": retrieved_at,
                "references": references,
                "matchConfidence": "exact_cpe" if cpe else "keyword",
            })

        return advisories, "ok"


class NullAdvisoryProvider:
    """Offline advisory provider that never fabricates CVEs."""

    def lookup(self, product: str | None, version: str | None, cpe: str | None) -> list[dict]:
        return []


def check_nvd_connectivity() -> bool:
    """Quick connectivity check to NIST NVD API."""
    try:
        with httpx.Client(timeout=3.0) as client:
            resp = client.head("https://services.nvd.nist.gov", follow_redirects=True)
            return resp.status_code < 500
    except Exception:
        return False


def get_advisory_provider() -> AdvisoryProvider:
    """Return live NVD provider if reachable, else NullAdvisoryProvider."""
    if check_nvd_connectivity():
        return NvdAdvisoryProvider()  # type: ignore[return-value]
    logger.info("NVD API unreachable — using NullAdvisoryProvider.")
    return NullAdvisoryProvider()  # type: ignore[return-value]
