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

"""Shared suite detection, disk cache helpers, and vulnerability scan pipeline.

Used by the CLI (``cli.py``), Prometheus exporter (``refresher.py``), and
MCP server (``main.py``) so all entrypoints share one scan implementation.
"""

from __future__ import annotations

import copy
import json
import logging
import os
import tempfile
import time

from . import package, vulnerability
from .package import Package, Version
from .vulnerability import Vulnerability

logger = logging.getLogger("debvulns")


def detect_suite() -> str:
    """Detect the current Debian suite codename from env or /etc/os-release.

    Raises RuntimeError if suite cannot be determined.
    """
    suite = os.getenv("DEBSECAN_SUITE")
    if suite:
        return suite

    try:
        if os.path.exists("/etc/os-release"):
            with open("/etc/os-release") as f:
                os_info: dict[str, str] = {}
                for line in f:
                    if "=" in line:
                        k, v = line.split("=", 1)
                        os_info[k.strip()] = v.strip().strip('"')

                suite = os_info.get("VERSION_CODENAME")
                if not suite:
                    pretty_name = os_info.get("PRETTY_NAME", "").lower()
                    version_str = os_info.get("VERSION", "").lower()
                    if "sid" in pretty_name or "sid" in version_str:
                        suite = "sid"
    except Exception as e:
        logger.error("Error reading /etc/os-release: %s", e)

    if not suite:
        raise RuntimeError(
            "Debian suite could not be detected. "
            "Please set DEBSECAN_SUITE environment variable."
        )

    return suite


# ---------------------------------------------------------------------------
# Disk cache helpers
# ---------------------------------------------------------------------------


def get_cache_dir(configured_dir: str) -> str | None:
    """Return a writable cache directory, falling back to ~/.cache/debvulns."""
    for path in (configured_dir, os.path.expanduser("~/.cache/debvulns")):
        try:
            os.makedirs(path, exist_ok=True)
            test_file = os.path.join(path, ".write_test")
            with open(test_file, "w") as f:
                f.write("test")
            os.remove(test_file)
            return path
        except (PermissionError, OSError) as e:
            logger.debug("Cache path %s not writable: %s", path, e)
    return None


def is_cache_valid(cache_file: str, max_age: float = 86400.0) -> bool:
    """Return True if *cache_file* exists and is younger than *max_age* seconds."""
    if not os.path.exists(cache_file):
        return False
    return (time.time() - os.path.getmtime(cache_file)) < max_age


def atomic_write_json(data: object, dest_path: str) -> None:
    """Write *data* as JSON to *dest_path* atomically via a temp file."""
    dir_name = os.path.dirname(dest_path) or "."
    os.makedirs(dir_name, exist_ok=True)
    fd, tmp_path = tempfile.mkstemp(dir=dir_name, suffix=".tmp")
    try:
        with os.fdopen(fd, "w") as fh:
            json.dump(data, fh)
        os.replace(tmp_path, dest_path)
    except Exception:
        try:
            os.unlink(tmp_path)
        except OSError:
            pass
        raise


def serialize_vulnerabilities(feed: dict[str, list[Vulnerability]]) -> dict:
    """Serialize a vulnerability feed mapping to a JSON-compatible dict."""
    return {
        pkg: [
            {
                "bug_id": v.bug_id,
                "package": v.package,
                "description": v.description,
                "unstable_version": (
                    str(v.unstable_version) if v.unstable_version else ""
                ),
                "other_versions": [str(ov) for ov in v.other_versions],
                "is_binary": v.is_binary,
                "urgency": v.urgency,
                "remote": v.remote,
                "fix_available": v.fix_available,
            }
            for v in vulns
        ]
        for pkg, vulns in feed.items()
    }


def deserialize_vulnerabilities(data: dict) -> dict[str, list[Vulnerability]]:
    """Deserialize a JSON dict back into a vulnerability feed mapping."""
    feed: dict[str, list[Vulnerability]] = {}
    for pkg, vulns in data.items():
        feed[pkg] = [
            Vulnerability(
                bug_id=v["bug_id"],
                package=v["package"],
                description=v["description"],
                unstable_version=v["unstable_version"],
                other_versions=v["other_versions"],
                is_binary=v["is_binary"],
                urgency=v["urgency"],
                remote=v["remote"],
                fix_available=v["fix_available"],
            )
            for v in vulns
        ]
    return feed


def non_debian_package_map(pkgs: list[Package]) -> dict[str, str]:
    """Return {name: version} for keying OSV cache entries on installed versions."""
    return {p.name: str(p.version) for p in sorted(pkgs, key=lambda p: p.name)}


def load_osv_cache(
    cache_path: str, max_age: float, non_debian_pkgs: list[Package]
) -> list[dict] | None:
    """Load cached OSV results if fresh and matching *non_debian_pkgs* versions."""
    if not is_cache_valid(cache_path, max_age):
        return None
    try:
        with open(cache_path) as fh:
            payload = json.load(fh)
        if not isinstance(payload, dict):
            return None
        if payload.get("packages") != non_debian_package_map(non_debian_pkgs):
            logger.debug("OSV cache invalidated: non-Debian package set changed")
            return None
        results = payload.get("results")
        return results if isinstance(results, list) else None
    except Exception as exc:
        logger.warning("Failed to read OSV cache: %s", exc)
        return None


def save_osv_cache(
    cache_path: str, non_debian_pkgs: list[Package], results: list[dict]
) -> None:
    """Atomically write OSV results keyed by installed non-Debian package versions."""
    payload = {
        "packages": non_debian_package_map(non_debian_pkgs),
        "results": results,
    }
    atomic_write_json(payload, cache_path)


# ---------------------------------------------------------------------------
# Shared vulnerability scan pipeline
# ---------------------------------------------------------------------------


def split_packages_by_origin(
    installed_packages: list[Package],
) -> tuple[list[Package], list[Package]]:
    """Split installed packages into (debian_pkgs, non_debian_pkgs)."""
    debian_pkgs = [p for p in installed_packages if p.is_debian_origin]
    non_debian_pkgs = [p for p in installed_packages if not p.is_debian_origin]
    if non_debian_pkgs:
        logger.info(
            "Skipping %d non-Debian package(s) from Debian feed scan: %s",
            len(non_debian_pkgs),
            [p.name for p in non_debian_pkgs],
        )
    return debian_pkgs, non_debian_pkgs


def match_debian_vulnerabilities(
    debian_pkgs: list[Package],
    vuln_feed: dict[str, list[Vulnerability]],
    epss_data: dict[str, dict[str, float]],
) -> dict[tuple[str, str | None], Vulnerability]:
    """Match Debian-origin packages against *vuln_feed* and enrich with EPSS."""
    detected: list[Vulnerability] = []
    running_kernel_ver = package.get_running_kernel_version()

    for pkg in debian_pkgs:
        src_name = "linux" if pkg.source.startswith("linux-signed-") else pkg.source
        relevant = vuln_feed.get(src_name)
        if relevant is None:
            relevant = vuln_feed.get(pkg.name, [])

        for v in relevant:
            if v.is_vulnerable(pkg, running_kernel_version=running_kernel_ver):
                epss_info = epss_data.get(v.bug_id, {"score": 0.0, "percentile": 0.0})
                v_copy = copy.copy(v)
                v_copy.epss_score = epss_info["score"]
                v_copy.epss_percentile = epss_info["percentile"]
                v_copy.installed_package = pkg.name
                if v.is_kernel and running_kernel_ver is not None:
                    v_copy.installed_version = running_kernel_ver
                else:
                    v_copy.installed_version = pkg.version
                detected.append(v_copy)

    unique: dict[tuple[str, str | None], Vulnerability] = {}
    for v in detected:
        key = (v.bug_id, v.installed_package)
        if key not in unique:
            unique[key] = v
    return unique


def merge_osv_results(
    unique: dict[tuple[str, str | None], Vulnerability],
    osv_results: list[dict],
) -> None:
    """Merge OSV.dev result dicts into *unique*, preserving installed_version."""
    for entry in osv_results:
        cve_id = entry["cve"]
        pkg_name = entry["package"]
        key = (cve_id, pkg_name)
        if key not in unique:
            inst_ver_str = entry.get("installed_version")
            inst_ver = Version(inst_ver_str) if inst_ver_str else None
            v_osv = Vulnerability(
                bug_id=cve_id,
                package=pkg_name,
                description=entry["description"],
                unstable_version="",
                other_versions=[],
                is_binary=False,
                urgency=entry["urgency"],
                remote=None,
                fix_available=True,
                source=entry.get("source", "osv.dev"),
            )
            v_osv.epss_score = entry["epss_score"]
            v_osv.epss_percentile = entry["epss_percentile"]
            v_osv.installed_package = pkg_name
            v_osv.installed_version = inst_ver
            unique[key] = v_osv


def categorise(
    unique: dict[tuple[str, str | None], Vulnerability],
) -> dict[str, list[Vulnerability]]:
    """Categorise deduplicated vulnerabilities by severity."""
    return vulnerability.categorise_vulnerabilities(list(unique.values()))
