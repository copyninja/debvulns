# Code Review & Remediation Summary

This document records the codebase review of `debvulns` (CLI, Prometheus exporter, and MCP server) and the fixes applied across `src/debvulns/`, `tests/`, `pyproject.toml`, and `README.md`.

---

## Key Issues Identified & Fixed

### 1. Exporter Concurrency, Scrape Overhead, & Shutdown
* **Issue:** `_MetricsHandler.do_GET()` in [`src/debvulns/exporter.py`](../src/debvulns/exporter.py) cleared and rebuilt all Prometheus gauges on every `/metrics` scrape without synchronization, used a single-threaded `TCPServer`, and [`src/debvulns/exporter_cli.py`](../src/debvulns/exporter_cli.py) did not handle `SIGTERM`.
* **Fix:**
  * Added `_get_metrics_payload()` guarded by `_METRICS_LOCK` so Prometheus exposition bytes are rebuilt only when `ScanResult` changes.
  * Switched to `_ReusableThreadingTCPServer` (`ThreadingTCPServer` with `allow_reuse_address = True` and `daemon_threads = True`).
  * Registered a `SIGTERM` handler in `exporter_cli.py` to call `server.shutdown()`.

### 2. Kernel Reboot Detection False Positives
* **Issue:** `detect_kernel_reboot()` in [`src/debvulns/needrestart.py`](../src/debvulns/needrestart.py) compared `dpkg-query` Debian package versions (e.g. `6.1.119-1`) against `platform.release()` (e.g. `6.1.0-27-amd64`), which could report `reboot_required = True` even when running the latest installed kernel.
* **Fix:** When the expected kernel version comes from `dpkg-query`, `detect_kernel_reboot()` now compares it against `get_running_kernel_version()` (Debian package version) before falling back to `platform.release()`.

### 3. OSV.dev CVSS Scoring & Cache Invalidation
* **Issue:**
  * `OsvVulnerability.cvss_base_score()` in [`src/debvulns/osv.py`](../src/debvulns/osv.py) only checked `entry.get("base_score")`, falling back to `5.0` (`medium`) for standard OSV.dev responses that provide a CVSS vector string in `entry["score"]`.
  * `osv_results.json` was cached for 7 days without keying on installed non-Debian packages or versions.
  * `v_osv.installed_version` was discarded (`None`), producing `"None"` in CLI output and `""` in `debvulns_package_info`.
* **Fix:**
  * Added `_cvss_v3_base_score()` to parse `CVSS:3.0` / `CVSS:3.1` vector strings.
  * Keyed `osv_results.json` on `{package: version}` via `load_osv_cache()` / `save_osv_cache()` in [`src/debvulns/scanner.py`](../src/debvulns/scanner.py).
  * Preserved `installed_version` and `source` on merged OSV `Vulnerability` objects, and guarded `None` in `format_vuln_dict()` in [`src/debvulns/cli.py`](../src/debvulns/cli.py).

### 4. Shared Scan Pipeline & Decoupling
* **Issue:** The Debian + OSV scan pipeline and disk-cache helpers were duplicated across `cli.py`, `main.py`, and `refresher.py` with subtle drift; `cli.py` and `exporter_cli.py` imported `detect_suite` from `main.py` (which ran `logging.basicConfig` at import time); `refresher.py` marked failed EPSS downloads as `scan_ok=True`; and `main.py` used deprecated `asyncio.get_event_loop()`.
* **Fix:**
  * Extracted [`src/debvulns/scanner.py`](../src/debvulns/scanner.py) with `detect_suite()`, atomic JSON cache helpers, and shared scan functions used by `cli.py`, `main.py`, and `refresher.py`.
  * Set `scan_ok=False` in `refresher.py` when EPSS download fails.
  * Removed import-time `logging.basicConfig` from `main.py` and switched to `asyncio.run(initialize())`.
  * Added explicit `timeout=30.0` to `httpx.AsyncClient` in [`src/debvulns/epss.py`](../src/debvulns/epss.py) and [`src/debvulns/vulnerability.py`](../src/debvulns/vulnerability.py).

### 5. Packaging, Documentation, & Lint Cleanup
* Moved `ruff>=0.15.4` from runtime `dependencies` to `[project.optional-dependencies] dev` in [`pyproject.toml`](../pyproject.toml).
* Updated [`README.md`](../README.md) to reflect `/var/cache/debvulns` (matching `exporter_cli.py` and `contrib/systemd/debvulns-exporter.service`).
* Added `-> None` annotations to `async_main()` and `main()` in `cli.py`, added `Source` column to `write_csv()`, and resolved all `ruff` lint/formatting issues in `tests/`.

---

## Atomic Commits

| Commit    | Summary                                                                               |
|-----------|---------------------------------------------------------------------------------------|
| `ca9745f` | `fix(osv): parse CVSS v3 vectors for severity scoring`                                |
| `3c67f18` | `fix(needrestart): compare kernel package versions instead of uname release`          |
| `52f6bad` | `refactor(scanner): extract shared scan pipeline, cache helpers, and suite detection` |
| `d630f0e` | `fix(exporter): cache rendered metrics, use ThreadingTCPServer, and handle SIGTERM`   |
| `c82da31` | `chore(packaging): move ruff to dev dependencies and fix exporter cache dir docs`     |
| `ae2a8cd` | `style(tests): resolve ruff lint and formatting issues across test suite`             |

---

## Verification

* `uv run ruff check src/ tests/` — `All checks passed!`
* `uv run ruff format --check src/ tests/` — `22 files already formatted`
* `.tox/typing/bin/mypy src/` — `Success: no issues found in 13 source files`
* `uv run tox -e py314 -- -q` — `134 passed in 43.40s`
