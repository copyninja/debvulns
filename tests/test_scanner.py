"""Tests for scanner.py, exporter.py, and needrestart.py fixes."""

import json
import tempfile
from unittest.mock import patch

from debvulns import needrestart, scanner
from debvulns.osv import OsvVulnerability
from debvulns.package import Package, Version


def test_osv_cvss_v3_vector_parsing():
    v_crit = OsvVulnerability(
        id="CVE-2024-0001",
        summary="",
        details="",
        severity=[
            {
                "type": "CVSS_V3",
                "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
            }
        ],
    )
    assert v_crit.cvss_base_score() == 9.8
    assert v_crit.urgency_from_cvss() == "high"

    v_low = OsvVulnerability(
        id="CVE-2024-0002",
        summary="",
        details="",
        severity=[
            {
                "type": "CVSS_V3",
                "score": "CVSS:3.1/AV:L/AC:H/PR:H/UI:R/S:U/C:L/I:N/A:N",
            }
        ],
    )
    assert v_low.cvss_base_score() < 4.0
    assert v_low.urgency_from_cvss() == "low"


def test_osv_cache_invalidates_on_package_version_change():
    pkgs_v1 = [Package("grafana", Version("10.0.0"), origin="Grafana")]
    pkgs_v2 = [Package("grafana", Version("10.1.0"), origin="Grafana")]
    sample = [{"cve": "CVE-2024-1111", "package": "grafana"}]

    with tempfile.NamedTemporaryFile(suffix=".json", delete=False) as tmp:
        path = tmp.name

    scanner.save_osv_cache(path, pkgs_v1, sample)
    assert scanner.load_osv_cache(path, 3600.0, pkgs_v1) == sample
    assert scanner.load_osv_cache(path, 3600.0, pkgs_v2) is None

    # Legacy list format without package map should also invalidate
    with open(path, "w") as fh:
        json.dump(sample, fh)
    assert scanner.load_osv_cache(path, 3600.0, pkgs_v1) is None


def test_merge_osv_results_preserves_installed_version():
    unique = {}
    scanner.merge_osv_results(
        unique,
        [
            {
                "cve": "CVE-2024-1111",
                "package": "grafana",
                "installed_version": "10.0.0",
                "description": "desc",
                "urgency": "high",
                "epss_score": 0.5,
                "epss_percentile": 0.9,
                "source": "osv.dev",
            }
        ],
    )
    v = unique[("CVE-2024-1111", "grafana")]
    assert str(v.installed_version) == "10.0.0"
    assert v.source == "osv.dev"


def test_detect_kernel_reboot_no_false_positive():
    dpkg_out = "linux-image-6.1.0-27-amd64\t6.1.119-1\tinstall ok installed\n"
    with (
        patch("platform.release", return_value="6.1.0-27-amd64"),
        patch("subprocess.run") as mock_run,
        patch(
            "debvulns.needrestart.get_running_kernel_version",
            return_value=Version("6.1.119-1"),
        ),
    ):
        mock_run.return_value.stdout = dpkg_out
        reboot, running, expected = needrestart.detect_kernel_reboot()
        assert reboot is False
        assert running == "6.1.0-27-amd64"
        assert expected == "6.1.119-1"
