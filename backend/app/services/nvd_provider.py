"""
NVD Advisory Provider — queries NVD API v2 for CVE data matched by keyword (product+version).

Supports optional NVD_API_KEY for higher rate limits.  Results are cached in-memory with TTL.
Falls back to empty list on timeout or HTTP errors — never fabricates CVEs.
"""

import hashlib
import logging
import time
from typing import Optional

import httpx

from app.config import settings
from app.services.findings_engine import AdvisoryProvider

logger = logging.getLogger("sentinelx.nvd")

NVD_API_BASE = "https://services.nvd.nist.gov/rest/json/cves/2.0"
CACHE_TTL_SECONDS = 24 * 60 * 60  # 24 hours
MAX_RESULTS = 5

_cache: dict[str, tuple[float, list[dict]]] = {}


def _cache_key(product: str | None, version: str | None, cpe: str | None) -> str:
    raw = f"{product or ''}|{version or ''}|{cpe or ''}"
    return hashlib.md5(raw.encode()).hexdigest()


class NvdAdvisoryProvider:
    """Live NVD API v2 advisory provider with in-memory TTL cache."""

    def __init__(self) -> None:
        self._api_key: str = getattr(settings, "nvd_api_key", "") or ""
        self._timeout = 12.0

    def lookup(self, product: str | None, version: str | None, cpe: str | None) -> list[dict]:
        # Skip lookups for generic/unknown services
        if not product or product.lower() in ("unknown", ""):
            return []

        key = _cache_key(product, version, cpe)
        cached = _cache.get(key)
        if cached and (time.time() - cached[0]) < CACHE_TTL_SECONDS:
            return cached[1]

        results = self._query_nvd(product, version, cpe)
        _cache[key] = (time.time(), results)
        return results

    def _query_nvd(self, product: str | None, version: str | None, cpe: str | None) -> list[dict]:
        """Query NVD API v2 by CPE match or keyword search."""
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
                return []
            params["keywordSearch"] = keyword
            params["keywordExactMatch"] = ""

        try:
            with httpx.Client(timeout=self._timeout) as client:
                resp = client.get(NVD_API_BASE, params=params, headers=headers)
                if resp.status_code == 403:
                    logger.warning("NVD API rate-limited (403). Returning empty.")
                    return []
                resp.raise_for_status()
                data = resp.json()
        except (httpx.HTTPError, httpx.TimeoutException, Exception) as exc:
            logger.warning("NVD API query failed: %s", exc)
            return []

        advisories: list[dict] = []
        for vuln in data.get("vulnerabilities", [])[:MAX_RESULTS]:
            cve_item = vuln.get("cve", {})
            cve_id = cve_item.get("id", "")
            descriptions = cve_item.get("descriptions", [])
            desc_en = next((d["value"] for d in descriptions if d.get("lang") == "en"), "")

            # Extract CVSS score (prefer v3.1, fallback to v3.0, then v2.0)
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
                "references": references,
                "matchConfidence": "exact_cpe" if cpe else "keyword",
            })

        return advisories


class NullAdvisoryProvider:
    """Offline advisory provider that never fabricates CVEs."""

    def lookup(self, product: str | None, version: str | None, cpe: str | None) -> list[dict]:
        return []


def get_advisory_provider() -> AdvisoryProvider:
    """Factory: return live NVD provider if network is available, else null."""
    try:
        # Quick connectivity check
        with httpx.Client(timeout=3.0) as client:
            client.head("https://services.nvd.nist.gov", follow_redirects=True)
        return NvdAdvisoryProvider()  # type: ignore[return-value]
    except Exception:
        logger.info("NVD API unreachable — using NullAdvisoryProvider.")
        return NullAdvisoryProvider()  # type: ignore[return-value]
