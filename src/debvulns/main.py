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
import logging

from . import epss, osv, package, scanner, vulnerability
from .scanner import detect_suite


def create_mcp(transport: str, host: str, port: int, mount_path: str):
    """Create FastMCP instance based on transport type."""
    from mcp.server.fastmcp import FastMCP  # lazy import — not needed by exporter

    if transport == "stdio":
        return FastMCP("DebSecCan")
    elif transport == "sse":
        return FastMCP("DebSecCan", host=host, port=port, sse_path=mount_path)
    else:
        return FastMCP(
            "DebSecCan", host=host, port=port, streamable_http_path=mount_path
        )


logger = logging.getLogger("debsecan-mcp")

# Global data stores
epss_data: dict[str, dict[str, float]] = {}
installed_packages: list[package.Package] = []
vulnerability_feed: dict[str, list[vulnerability.Vulnerability]] = {}

__all__ = ["detect_suite", "list_vulnerabilities", "research_cves", "main"]


async def list_vulnerabilities(suite: str | None = None):
    """
    Lists all vulnerabilities affecting the currently installed packages on the system.
    Categorises them by severity and EPSS score.

    Packages that do not originate from the Debian archive are excluded from
    the Debian Security Tracker scan (which would produce false positives for
    them) and are instead cross-checked against the OSV.dev database using the
    CVE IDs discovered in the Debian feed.
    """
    logger.info("Listing vulnerabilities...")

    # Refresh vulnerability feed if a specific suite is requested
    if suite:
        vulns_by_pkg = await vulnerability.fetch_data(suite)
    else:
        vulns_by_pkg = vulnerability_feed

    debian_pkgs, non_debian_pkgs = scanner.split_packages_by_origin(installed_packages)
    unique_vulns = scanner.match_debian_vulnerabilities(
        debian_pkgs, vulns_by_pkg, epss_data
    )

    # --- Phase 2: OSV.dev cross-check for non-Debian packages ---
    if non_debian_pkgs:
        try:
            osv_results = await osv.check_non_debian_packages(
                non_debian_pkgs, vulns_by_pkg, epss_data
            )
            scanner.merge_osv_results(unique_vulns, osv_results)
        except Exception as exc:
            logger.error("OSV cross-check failed: %s", exc)

    categorized = scanner.categorise(unique_vulns)

    # Format output for the LLM
    output = {}
    for cat, vulns in categorized.items():
        output[cat] = {v.bug_id for v in vulns}

    if not output:
        return "No vulnerabilities detected on the system."

    return output


async def research_cves(cves: list[str]):
    """
    Provides detailed information for a list of CVE IDs.
    """
    logger.info("Researching CVEs: %s", cves)

    results = []
    installed_pkg_names = {pkg.name for pkg in installed_packages}
    installed_source_names = {pkg.source for pkg in installed_packages}

    for cve in cves:
        cve = cve.strip().upper()
        # Search for this CVE in our vulnerability feed across all packages
        found_vulns = []
        for pkg_name, pkg_vulns in vulnerability_feed.items():
            for v in pkg_vulns:
                if v.bug_id == cve:
                    found_vulns.append(v)
                    break

        if not found_vulns:
            results.append(f"### {cve}\nNo detailed information found in current feed.")
            continue

        # Prioritize vulns affecting installed packages (binary or source)
        # Sort so installed ones come first
        found_vulns.sort(
            key=lambda x: (
                x.package in installed_pkg_names or x.package in installed_source_names
            ),
            reverse=True,
        )

        v = found_vulns[0]
        epss_info = epss_data.get(v.bug_id, {"score": 0.0, "percentile": 0.0})
        percentile_str = f"{epss_info['percentile'] * 100:.2f}%"

        is_installed = (
            v.package in installed_pkg_names or v.package in installed_source_names
        )
        status_str = " (INSTALLED)" if is_installed else ""

        res = (
            f"### {v.bug_id}{status_str}\n"
            f"- **Package**: {v.package}\n"
            f"- **Urgency**: {v.urgency}\n"
            f"- **EPSS Score**: {epss_info['score']:.4f}\n"
            f"- **EPSS Percentile**: {percentile_str}\n"
            f"- **Fix Available**: {'Yes' if v.fix_available else 'No'}\n"
            f"- **Remote**: {v.remote}\n"
            f"- **Description**: {v.description}\n"
        )
        results.append(res)

    return "\n---\n".join(results)


async def initialize():
    """
    Global initialization of data.
    """
    global epss_data, installed_packages, vulnerability_feed

    logger.info("Initializing DebSecCan MCP Server...")

    # 1. EPSS Data
    try:
        epss_data = await epss.download_epss()
    except Exception as e:
        logger.error("Failed to initialize EPSS data: %s", e)

    # 2. Installed Packages
    try:
        installed_packages = package.get_installed_packages()
    except Exception as e:
        logger.error("Failed to initialize installed packages: %s", e)

    # 3. Vulnerability Feed
    # Strict suite detection as requested by user
    try:
        current_suite = detect_suite()
        logger.info("Detected suite: %s", current_suite)
        vulnerability_feed = await vulnerability.fetch_data(current_suite)
    except RuntimeError as e:
        logger.critical("Initialization failed: %s", e)
        raise
    except Exception as e:
        logger.error("Failed to initialize vulnerability feed for suite: %s", e)
        # Fallback to GENERIC if specific suite fails
        logger.info("Retrying with GENERIC suite...")
        try:
            vulnerability_feed = await vulnerability.fetch_data("GENERIC")
        except Exception as e2:
            logger.error("Failed to fetch GENERIC data: %s", e2)
            raise RuntimeError("Could not fetch any vulnerability data.") from e2

    logger.info("Initialization complete.")


def main():
    # Setup logging
    logging.basicConfig(level=logging.INFO)
    logger = logging.getLogger("debsecan-mcp")

    parser = argparse.ArgumentParser(description="DebSecCan MCP Server")
    parser.add_argument(
        "--transport",
        choices=["stdio", "sse", "streamable-http"],
        default="stdio",
        help="Transport mode (default: stdio)",
    )
    parser.add_argument(
        "--mount-path",
        default="/mcp",
        help="Mount path for HTTP transports (default: /mcp)",
    )
    parser.add_argument(
        "--host",
        default="0.0.0.0",
        help="Host to bind to for HTTP transport (default: 0.0.0.0)",
    )
    parser.add_argument(
        "--port",
        type=int,
        default=8000,
        help="Port to bind to for HTTP transport (default: 8000)",
    )
    parsed = parser.parse_args()
    mcp = create_mcp(parsed.transport, parsed.host, parsed.port, parsed.mount_path)

    # Add the tools
    mcp.add_tool(list_vulnerabilities)
    mcp.add_tool(research_cves)

    try:
        asyncio.run(initialize())
    except Exception as e:
        logger.critical("Server failed to initialize and will not start: %s", e)
        return

    logger.info(
        f"Starting {parsed.transport} server on "
        f"{parsed.host}:{parsed.port}{parsed.mount_path}"
    )

    if parsed.transport == "stdio":
        mcp.run(transport="stdio")
    elif parsed.transport == "sse":
        mcp.run(transport="sse")
    else:
        mcp.run(transport="streamable-http")


if __name__ == "__main__":
    main()
