# Copyright (C) 2026 Vasudev Kamath <kamathvasudev@gmail.com>
#
# This program is free software; you can redistribute it and/or modify
# it under the terms of the GNU General Public License as published by
# the Free Software Foundation; either version 2 of the License, or
# (at your option) any later version.
#
# This program is distributed in the hope that it will be useful,
# but WITHOUT ANY WARRANTY; without even the implied warranty of
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
# GNU General Public License for more details.
#
# You should have received a copy of the GNU General Public License along
# with this program; if not, write to the Free Software Foundation, Inc.,
# 51 Franklin Street, Fifth Floor, Boston, MA 02110-1301 USA.

"""Background cache-refresh thread for the Prometheus exporter.

The RefreshThread runs the full scan pipeline once at startup, writes
results into the shared Cache, then sleeps and repeats.

Retry / sleep policy
--------------------
* **Boot phase** (before the first successful scan): exponential backoff
  starting at BACKOFF_BASE seconds, doubling each attempt, capped at
  BACKOFF_MAX, with ±BACKOFF_JITTER relative noise to spread retries.
* **Steady state** (after the first success): fixed ``refresh_interval``
  sleep between scans.

Disk caching (optional)
-----------------------
If ``cache_dir`` is provided, downloads are written to ``<name>.tmp``
first and then atomically renamed to ``<name>`` via ``os.replace``.
This prevents the HTTP server from ever reading a partially-written file.
The in-memory Cache is always the primary source; disk files are only
used as a warm-start to skip the network download when they are fresh.

Cache freshness thresholds
--------------------------
* EPSS + Debian vulnerability data: ``refresh_interval`` seconds (default 24 h).
* OSV results (non-Debian packages): ``osv_cache_max_age`` seconds (default 7 days).
  OSV data for a given installed package version changes infrequently, so a
  longer TTL avoids unnecessary API traffic to OSV.dev.
"""

from __future__ import annotations

import asyncio
import json
import logging
import os
import random
import threading
import time

from . import epss, needrestart, osv, package, scanner, vulnerability
from .cache import Cache, ScanResult

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Backoff constants (boot phase only)
# ---------------------------------------------------------------------------
BACKOFF_BASE: float = 30.0  # first retry delay in seconds
BACKOFF_MAX: float = 1800.0  # hard cap (30 min)
BACKOFF_JITTER: float = 0.10  # ± fraction applied to computed delay


def _backoff_delay(attempt: int) -> float:
    """Return a jittered exponential delay for the given attempt number (0-based)."""
    delay = min(BACKOFF_BASE * (2**attempt), BACKOFF_MAX)
    jitter = delay * BACKOFF_JITTER
    return delay + random.uniform(-jitter, jitter)


# ---------------------------------------------------------------------------
# Async scan pipeline
# ---------------------------------------------------------------------------


async def _run_scan(
    suite: str,
    vuln_url: str | None,
    epss_url: str | None,
    cache_dir: str | None,
    refresh_interval: float,
    osv_cache_max_age: float = 604800.0,
) -> ScanResult:
    """Run the full scan pipeline and return a populated ScanResult."""
    t0 = time.monotonic()

    # --- 1. Vulnerability data -------------------------------------------
    vuln_cache_path = (
        os.path.join(cache_dir, f"vulnerabilities_{suite}.json") if cache_dir else None
    )
    vuln_feed: dict[str, list[vulnerability.Vulnerability]] | None = None

    if vuln_cache_path and scanner.is_cache_valid(vuln_cache_path, refresh_interval):
        logger.debug("Loading vulnerability data from disk cache: %s", vuln_cache_path)
        try:
            with open(vuln_cache_path) as fh:
                vuln_feed = scanner.deserialize_vulnerabilities(json.load(fh))
        except Exception as exc:
            logger.warning("Failed to read vulnerability cache: %s", exc)

    if vuln_feed is None:
        logger.info("Fetching vulnerability data for suite %s", suite)
        vuln_feed = await vulnerability.fetch_data(suite, vuln_url)
        if vuln_cache_path and cache_dir:
            try:
                scanner.atomic_write_json(
                    scanner.serialize_vulnerabilities(vuln_feed),
                    vuln_cache_path,
                )
                logger.debug("Saved vulnerability data to %s", vuln_cache_path)
            except Exception as exc:
                logger.warning("Failed to write vulnerability cache: %s", exc)

    # --- 2. EPSS data -------------------------------------------------------
    epss_cache_path = os.path.join(cache_dir, "epss.json") if cache_dir else None
    epss_data: dict[str, dict[str, float]] | None = None
    epss_ok = True

    if epss_cache_path and scanner.is_cache_valid(epss_cache_path, refresh_interval):
        logger.debug("Loading EPSS data from disk cache: %s", epss_cache_path)
        try:
            with open(epss_cache_path) as fh:
                epss_data = json.load(fh)
        except Exception as exc:
            logger.warning("Failed to read EPSS cache: %s", exc)

    if epss_data is None:
        logger.info("Downloading EPSS data")
        try:
            epss_data = await epss.download_epss(epss_url)
            if epss_cache_path and cache_dir:
                try:
                    scanner.atomic_write_json(epss_data, epss_cache_path)
                    logger.debug("Saved EPSS data to %s", epss_cache_path)
                except Exception as exc:
                    logger.warning("Failed to write EPSS cache: %s", exc)
        except Exception as exc:
            # Partial failure: EPSS unavailable, continue without scores.
            # scan_ok will be False to signal degraded state.
            logger.warning(
                "EPSS download failed, proceeding without EPSS scores: %s",
                exc,
            )
            epss_data = {}
            epss_ok = False

    # --- 3. Installed packages ----------------------------------------------
    logger.info("Reading installed packages")
    installed_packages = package.get_installed_packages()
    debian_pkgs, non_debian_pkgs = scanner.split_packages_by_origin(installed_packages)

    # --- 4-5. Match & deduplicate Debian vulnerabilities --------------------
    unique = scanner.match_debian_vulnerabilities(debian_pkgs, vuln_feed, epss_data)

    # --- 5b. OSV cross-check for non-Debian packages ------------------------
    if non_debian_pkgs:
        osv_cache_path = (
            os.path.join(cache_dir, "osv_results.json") if cache_dir else None
        )
        osv_results: list[dict] | None = None

        if osv_cache_path:
            osv_results = scanner.load_osv_cache(
                osv_cache_path, osv_cache_max_age, non_debian_pkgs
            )
            if osv_results is not None:
                logger.debug("Loading OSV results from disk cache: %s", osv_cache_path)

        if osv_results is None:
            osv_results = []
            try:
                osv_results = await osv.check_non_debian_packages(
                    non_debian_pkgs, vuln_feed, epss_data
                )
                if osv_cache_path and cache_dir:
                    try:
                        scanner.save_osv_cache(
                            osv_cache_path, non_debian_pkgs, osv_results
                        )
                        logger.debug("Saved OSV results to %s", osv_cache_path)
                    except Exception as exc:
                        logger.warning("Failed to write OSV cache: %s", exc)
            except Exception as exc:
                logger.error("OSV cross-check failed in refresh pipeline: %s", exc)

        scanner.merge_osv_results(unique, osv_results)

    # --- 6. Categorise -------------------------------------------------------
    categorized = scanner.categorise(unique)

    # --- 7. Restart / reboot detection (best-effort, non-fatal) -------------
    restart_info: needrestart.RestartInfo | None = None
    try:
        restart_info = needrestart.collect()
        logger.info(
            "Restart check: %d service(s) need restart, reboot_required=%s, "
            "running_kernel=%s, expected_kernel=%s",
            len(restart_info.services_needing_restart),
            restart_info.reboot_required,
            restart_info.running_kernel,
            restart_info.expected_kernel,
        )
    except Exception as exc:
        logger.warning("Restart/reboot detection failed (non-fatal): %s", exc)

    duration = time.monotonic() - t0
    logger.info(
        "Scan complete in %.2f s — %d unique (cve, pkg) pairs "
        "across %d installed packages",
        duration,
        len(unique),
        len(installed_packages),
    )

    return ScanResult(
        categorized=categorized,
        installed_packages=installed_packages,
        scan_timestamp=time.time(),
        scan_duration=duration,
        scan_ok=epss_ok,
        restart_info=restart_info,
    )


# ---------------------------------------------------------------------------
# Refresh thread
# ---------------------------------------------------------------------------


class RefreshThread(threading.Thread):
    """Daemon thread that periodically refreshes the vulnerability cache.

    On the first run uses exponential backoff on failure.  After the first
    successful scan it switches to a fixed ``refresh_interval`` sleep.
    """

    def __init__(
        self,
        cache: Cache,
        suite: str,
        refresh_interval: float,
        vuln_url: str | None = None,
        epss_url: str | None = None,
        cache_dir: str | None = None,
        osv_cache_max_age: float = 604800.0,
    ) -> None:
        super().__init__(daemon=True, name="cache-refresher")
        self._cache = cache
        self._suite = suite
        self._interval = refresh_interval
        self._vuln_url = vuln_url
        self._epss_url = epss_url
        self._cache_dir = cache_dir
        self._osv_cache_max_age = osv_cache_max_age
        self._first_success = False

    def _next_sleep(self, attempt: int) -> float:
        """Return the sleep duration for the next cycle."""
        if self._first_success:
            return self._interval
        return _backoff_delay(attempt)

    def run(self) -> None:  # noqa: C901
        attempt = 0
        while True:
            t_start = time.monotonic()
            result: ScanResult | None = None
            try:
                result = asyncio.run(
                    _run_scan(
                        suite=self._suite,
                        vuln_url=self._vuln_url,
                        epss_url=self._epss_url,
                        cache_dir=self._cache_dir,
                        refresh_interval=self._interval,
                        osv_cache_max_age=self._osv_cache_max_age,
                    )
                )
                self._first_success = True
                attempt = 0  # reset backoff counter after any success
                self._cache.update(result)
            except Exception:
                logger.exception("Scan pipeline failed (attempt %d)", attempt + 1)
                attempt += 1
                # On failure: update cache with a failed ScanResult so the
                # exporter can flip debsecan_scan_status → 0 while keeping
                # the previous good metrics intact (cache.get() still returns
                # the last good ScanResult; we only push a failure marker if
                # the cache is still empty — first boot failure).
                if self._cache.get() is None:
                    # Nothing in cache yet — push a failure marker so
                    # /-/ready returns 503 but scan_status is still visible.
                    self._cache.update(
                        ScanResult(
                            scan_timestamp=time.time(),
                            scan_ok=False,
                        )
                    )

            elapsed = time.monotonic() - t_start
            sleep_for = max(0.0, self._next_sleep(attempt) - elapsed)
            logger.info(
                "Next refresh in %.0f s (attempt=%d, first_success=%s)",
                sleep_for,
                attempt,
                self._first_success,
            )
            time.sleep(sleep_for)
