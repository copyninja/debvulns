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

import argparse
import asyncio
import csv
import json
import logging
import os
import sys

from . import epss, osv, package, scanner, vulnerability
from .scanner import (
    deserialize_vulnerabilities,
    detect_suite,
    get_cache_dir,
    is_cache_valid,
    serialize_vulnerabilities,
)
from .vulnerability import Vulnerability

logger = logging.getLogger("debvulns")

__all__ = [
    "deserialize_vulnerabilities",
    "get_cache_dir",
    "is_cache_valid",
    "serialize_vulnerabilities",
]


def format_vuln_dict(v: Vulnerability, severity: str) -> dict:
    fixed_ver = "None"
    if v.unstable_version:
        fixed_ver = str(v.unstable_version)
    elif v.other_versions:
        fixed_ver = ", ".join(str(ov) for ov in v.other_versions)

    return {
        "cve": v.bug_id,
        "package": getattr(v, "installed_package", None) or v.package,
        "severity": severity,
        "installed_version": str(getattr(v, "installed_version", None) or ""),
        "fixed_version": fixed_ver,
        "epss_score": v.epss_score,
        "epss_percentile": v.epss_percentile,
        "fix_available": "Yes" if v.fix_available else "No",
        "remote": "Yes" if v.remote else "No",
        "description": v.description,
        "source": getattr(v, "source", "debian"),
    }


def sort_vulnerabilities(vuln_list: list[dict], sort_by: str | None) -> list[dict]:
    if not sort_by:
        return vuln_list
    if sort_by == "package":
        return sorted(vuln_list, key=lambda x: (x["package"], x["cve"]))
    elif sort_by == "cve":
        return sorted(vuln_list, key=lambda x: (x["cve"], x["package"]))
    return vuln_list


def write_csv(vuln_list: list[dict]) -> None:
    headers = [
        "CVE",
        "Package",
        "Severity",
        "Installed Version",
        "Fixed Version",
        "EPSS Score",
        "EPSS Percentile",
        "Fix Available",
        "Remote",
        "Description",
        "Source",
    ]
    writer = csv.writer(sys.stdout)
    writer.writerow(headers)
    for v in vuln_list:
        writer.writerow(
            [
                v["cve"],
                v["package"],
                v["severity"],
                v["installed_version"],
                v["fixed_version"],
                f"{v['epss_score']:.4f}",
                f"{v['epss_percentile'] * 100:.2f}%",
                v["fix_available"],
                v["remote"],
                v["description"],
                v.get("source", "debian"),
            ]
        )


async def async_main() -> None:
    parser = argparse.ArgumentParser(
        description="debvulns - CLI Debian Vulnerabilities Tracker"
    )
    parser.add_argument(
        "-s",
        "--severity",
        choices=["critical", "high", "medium", "low", "negligible"],
        help="Filter vulnerabilities by severity",
    )
    parser.add_argument(
        "-f",
        "--format",
        choices=["json", "csv"],
        default="json",
        help="Output format (default: json)",
    )
    parser.add_argument(
        "--sort-by",
        choices=["package", "cve"],
        help="Sort vulnerabilities by 'package' or 'cve'",
    )
    parser.add_argument(
        "--vuln-url",
        help="Custom URL or local path for Debian Security Tracker data",
    )
    parser.add_argument(
        "--epss-url",
        help="Custom URL or local path for EPSS scores data",
    )
    parser.add_argument(
        "--suite",
        help="Debian suite name (e.g. bookworm, sid). Auto-detected by default.",
    )
    parser.add_argument(
        "--cache-dir",
        default="/var/cache/debvulns",
        help=(
            "Directory to cache fetched and parsed data (default: /var/cache/debvulns)"
        ),
    )
    parser.add_argument(
        "--cache-max-age",
        type=int,
        default=86400,
        dest="cache_max_age",
        metavar="SECS",
        help=(
            "Maximum age in seconds for EPSS and Debian vulnerability cache "
            "before re-downloading (default: 86400 = 24 h). "
            "Ignored when --no-cache is set."
        ),
    )
    parser.add_argument(
        "--osv-cache-max-age",
        type=int,
        default=604800,
        dest="osv_cache_max_age",
        metavar="SECS",
        help=(
            "Maximum age in seconds for the OSV results cache before "
            "re-querying OSV.dev (default: 604800 = 7 days). "
            "Ignored when --no-cache is set."
        ),
    )
    parser.add_argument(
        "--no-cache",
        action="store_true",
        help="Do not use cached data, force downloading and parsing",
    )
    parser.add_argument(
        "-v",
        "--verbose",
        action="store_true",
        help="Enable verbose debug logging (sent to stderr)",
    )

    args = parser.parse_args()

    log_level = logging.DEBUG if args.verbose else logging.WARNING
    logging.basicConfig(
        level=log_level,
        format="%(asctime)s - %(name)s - %(levelname)s - %(message)s",
        stream=sys.stderr,
        force=True,
    )

    try:
        suite = args.suite or detect_suite()
    except Exception as e:
        logger.error(f"Failed to detect Debian suite: {e}")
        sys.exit(1)

    use_cache = not args.no_cache
    cache_max_age = float(args.cache_max_age)
    osv_cache_max_age = float(args.osv_cache_max_age)
    cache_dir: str = ""
    if use_cache:
        cache_dir = get_cache_dir(args.cache_dir) or ""
        if not cache_dir:
            logger.warning("No writable cache directory found. Caching is disabled.")
            use_cache = False

    epss_cache_path = os.path.join(cache_dir, "epss.json") if cache_dir else None
    vuln_cache_path = (
        os.path.join(cache_dir, f"vulnerabilities_{suite}.json") if cache_dir else None
    )
    osv_cache_path = os.path.join(cache_dir, "osv_results.json") if cache_dir else None

    # Load EPSS
    epss_data = None
    if use_cache and epss_cache_path and is_cache_valid(epss_cache_path, cache_max_age):
        logger.debug(f"Loading EPSS from cache: {epss_cache_path}")
        try:
            with open(epss_cache_path) as f:
                epss_data = json.load(f)
        except Exception as e:
            logger.warning(f"Failed to read cached EPSS: {e}")

    if epss_data is None:
        try:
            epss_data = await epss.download_epss(args.epss_url)
            if use_cache and epss_cache_path:
                logger.debug(f"Saving EPSS to cache: {epss_cache_path}")
                try:
                    scanner.atomic_write_json(epss_data, epss_cache_path)
                except Exception as e:
                    logger.warning(f"Failed to write EPSS to cache: {e}")
        except Exception as e:
            logger.error(f"Failed to download EPSS data: {e}")
            sys.exit(1)

    # Load Vulnerabilities
    vuln_feed = None
    if use_cache and vuln_cache_path and is_cache_valid(vuln_cache_path, cache_max_age):
        logger.debug(f"Loading vulnerabilities from cache: {vuln_cache_path}")
        try:
            with open(vuln_cache_path) as f:
                vuln_feed = deserialize_vulnerabilities(json.load(f))
        except Exception as e:
            logger.warning(f"Failed to read cached vulnerabilities: {e}")

    if vuln_feed is None:
        try:
            vuln_feed = await vulnerability.fetch_data(suite, args.vuln_url)
            if use_cache and vuln_cache_path:
                logger.debug(f"Saving vulnerabilities to cache: {vuln_cache_path}")
                try:
                    scanner.atomic_write_json(
                        serialize_vulnerabilities(vuln_feed), vuln_cache_path
                    )
                except Exception as e:
                    logger.warning(f"Failed to write vulnerabilities to cache: {e}")
        except Exception as e:
            logger.error(
                f"Failed to download vulnerability data for suite {suite}: {e}"
            )
            sys.exit(1)

    try:
        installed_packages = package.get_installed_packages()
    except Exception as e:
        logger.error(f"Failed to get installed packages: {e}")
        sys.exit(1)

    debian_pkgs, non_debian_pkgs = scanner.split_packages_by_origin(installed_packages)
    unique_vulns = scanner.match_debian_vulnerabilities(
        debian_pkgs, vuln_feed, epss_data
    )

    # --- Phase 2: OSV.dev cross-check for non-Debian packages ---
    if non_debian_pkgs:
        osv_results: list[dict] | None = None

        if use_cache and osv_cache_path:
            osv_results = scanner.load_osv_cache(
                osv_cache_path, osv_cache_max_age, non_debian_pkgs
            )
            if osv_results is not None:
                logger.debug(f"Loading OSV results from cache: {osv_cache_path}")

        if osv_results is None:
            osv_results = []
            try:
                osv_results = await osv.check_non_debian_packages(
                    non_debian_pkgs, vuln_feed, epss_data
                )
                if use_cache and osv_cache_path:
                    logger.debug(f"Saving OSV results to cache: {osv_cache_path}")
                    try:
                        scanner.save_osv_cache(
                            osv_cache_path, non_debian_pkgs, osv_results
                        )
                    except Exception as e:
                        logger.warning(f"Failed to write OSV results to cache: {e}")
            except Exception as e:
                logger.warning(f"OSV cross-check failed, skipping: {e}")

        scanner.merge_osv_results(unique_vulns, osv_results)

    categorized = scanner.categorise(unique_vulns)

    if args.severity:
        target_severity = args.severity.lower()
        vulns_list = categorized.get(target_severity, [])
        formatted_list = [format_vuln_dict(v, target_severity) for v in vulns_list]
        formatted_list = sort_vulnerabilities(formatted_list, args.sort_by)
        if args.format == "json":
            print(json.dumps(formatted_list, indent=2))
        else:
            write_csv(formatted_list)
    else:
        if args.format == "json":
            output = {}
            for sev, vulns in categorized.items():
                formatted_list = [format_vuln_dict(v, sev) for v in vulns]
                output[sev] = sort_vulnerabilities(formatted_list, args.sort_by)
            print(json.dumps(output, indent=2))
        else:
            all_vulns = []
            for sev, vulns in categorized.items():
                all_vulns.extend([format_vuln_dict(v, sev) for v in vulns])
            all_vulns = sort_vulnerabilities(all_vulns, args.sort_by)
            write_csv(all_vulns)


def main() -> None:
    asyncio.run(async_main())
