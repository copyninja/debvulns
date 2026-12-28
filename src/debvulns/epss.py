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

import csv
import gzip
import logging
from io import StringIO

import httpx

logger = logging.getLogger(__name__)

EPSS_URL = "https://epss.empiricalsecurity.com/epss_scores-current.csv.gz"


async def download_epss(url: str | None = None) -> dict[str, dict[str, float]]:
    """
    Downloads the latest EPSS data and returns a map of CVE to EPSS score
    and percentile.
    """
    if not url:
        url = EPSS_URL
    logger.info("Downloading EPSS data from %s", url)

    if url.startswith(("http://", "https://")):
        async with httpx.AsyncClient(follow_redirects=True, timeout=30.0) as client:
            response = await client.get(url)
            response.raise_for_status()
            raw_content = response.content
    else:
        with open(url, "rb") as f:
            raw_content = f.read()

    # Decompress the gzipped data, fallback to plain CSV if decompressed/plain
    try:
        content = gzip.decompress(raw_content).decode("utf-8")
    except Exception:
        content = raw_content.decode("utf-8")

    # Parse CSV
    lines = content.splitlines()
    # The EPSS CSV usually starts with # or metadata
    data_lines = [line for line in lines if not line.startswith("#")]

    epss_map = {}
    reader = csv.DictReader(StringIO("\n".join(data_lines)))
    for row in reader:
        try:
            cve = row["cve"]
            score = float(row["epss"])
            percentile = float(row["percentile"])
            epss_map[cve] = {"score": score, "percentile": percentile}
        except (KeyError, ValueError) as e:
            logger.warning("Error parsing EPSS row %s: %s", row, e)
            continue

    logger.info("Loaded %d EPSS scores", len(epss_map))
    return epss_map
