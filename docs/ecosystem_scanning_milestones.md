# Ecosystem Vulnerability Scanning & Offline OSV Mirroring — Milestone Plan

## Overview

This document outlines the phased implementation plan for extending `debvulns` beyond Debian `dpkg` packages to detect and report vulnerabilities in:

1. **Python virtualenvs** (`PyPI`)
2. **Node.js `node_modules`** (`npm`)
3. **Java / Maven JARs** (`Maven`)
4. **Offline / air-gapped OSV.dev mirroring**

All ecosystem scanners are **opt-in** (disabled by default) and controlled by an admin-managed TOML configuration file, with CLI flags and environment variable overrides for automation.

---

## Configuration Design (Shared Across Milestones)

Using Python 3.11+ stdlib `tomllib` (no new runtime dependencies):

* **Config discovery order:**
  1. Explicit `--config /path/to/config.toml` (CLI / exporter / MCP server) or `DEBVULNS_CONFIG` env var
  2. `/etc/debvulns/config.toml` (system-wide)
  3. `~/.config/debvulns/config.toml` (per-user)
* **Default posture:** Every ecosystem scanner defaults to `enabled = false` so existing Debian-only scans remain unchanged.

Example `/etc/debvulns/config.toml`:

```toml
[osv]
# "online" (api.osv.dev) | "offline" (local mirrored DB) | "disabled"
mode = "online"
cache_max_age = 604800

# Offline mirror settings (Milestone 4)
# local_db_path = "/var/cache/debvulns/osv.db"
# mirror_dir = "/var/lib/debvulns/osv-mirror"

[ecosystems.python_venv]
enabled = false
search_paths = ["/opt", "/srv", "/var/www"]
exclude_paths = ["**/.cache/**", "**/.tox/**", "**/.git/**"]
max_depth = 6
follow_symlinks = false

[ecosystems.npm]
enabled = false
include_global = true
search_paths = ["/opt", "/srv", "/var/www"]
exclude_paths = ["**/.cache/**", "**/.git/**"]
max_depth = 6
follow_symlinks = false

[ecosystems.maven]
enabled = false
search_paths = ["/opt", "/srv", "/var/lib/tomcat10"]
exclude_paths = ["**/.cache/**", "**/.git/**"]
scan_nested_jars = true   # inspect BOOT-INF/lib, WEB-INF/lib inside fat JARs/WARs
max_depth = 6
follow_symlinks = false
```

---

## Milestone Ordering (Easiest → Hardest)

| Milestone | Scope                                              | Relative Complexity | Key Reason                                                              |
|:----------|:---------------------------------------------------|:--------------------|:------------------------------------------------------------------------|
| **M0**    | Config loader, data model, OSV `querybatch` client | Low–Medium          | Shared foundation; reuses `osv.py` & `scanner.py`                       |
| **M1**    | Python virtualenvs (`PyPI`)                        | **Easiest**         | Unambiguous `pyvenv.cfg` marker & standardized `METADATA` files         |
| **M2**    | Node.js `node_modules` (`npm`)                     | Medium              | Nested trees, scoped `@org/pkg` layout, symlinks, high package volume   |
| **M3**    | Java / Maven JARs (`Maven`)                        | Medium–High         | ZIP inspection (`pom.properties`), nested/shaded JARs, scattered paths  |
| **M4**    | Offline OSV.dev mirror & local range matching      | **Hardest**         | Requires local SQLite index + PEP 440 / SemVer / Maven range evaluation |

---

## Milestone 0: Foundation — Config, Data Model, & OSV Batch Client

**Goal:** Establish the opt-in configuration system, ecosystem-aware vulnerability representation, and OSV `querybatch` lookup without changing default behavior.

### Deliverables
1. **Config module (`src/debvulns/config.py`)**
   * Load TOML via `tomllib` with typed dataclasses and safe defaults (`enabled = false` for all ecosystems).
   * Wire `--config` into `cli.py`, `exporter_cli.py`, and `main.py` (MCP server).
   * Support env var overrides (e.g., `DEBVULNS_CONFIG`).
2. **Ecosystem-aware version & location handling (`package.py`, `vulnerability.py`, `scanner.py`)**
   * Avoid passing PyPI/npm/Maven version strings through `apt_pkg.version_compare` / `NativeVersion` (which expects Debian version syntax).
   * Add optional `ecosystem` (default `"debian"`) and `location` (e.g., `/opt/app/.venv`) metadata on `Vulnerability` and scan output dicts.
   * Update deduplication key in `scanner.py` from `(bug_id, installed_package)` to `(bug_id, installed_package, ecosystem, location)` so identical packages in different virtualenvs/projects do not overwrite each other.
3. **OSV `querybatch` client (`src/debvulns/osv.py`)**
   * Add `query_osv_batch(artifacts)` using `POST https://api.osv.dev/v1/querybatch` (chunked at 1,000 queries/request) for `(ecosystem, name, version)`.
   * Fetch full `OsvVulnerability` details (`GET /v1/vulns/{id}`) only for matched IDs, deduplicated across the scan.
   * Resolve `CVE-*` IDs from `OsvVulnerability.aliases` so EPSS enrichment works for `GHSA-*` / `PYSEC-*` / `RUSTSEC-*` advisories.
   * Extend disk cache in `scanner.py` to key OSV batch results by `(ecosystem, name, version)`.
4. **Output & Prometheus exporter updates (`cli.py`, `main.py`, `exporter.py`)**
   * Include `ecosystem` and `location` in CLI JSON/CSV output and MCP tool responses.
   * Add `ecosystem` label (or keep Debian-only by default unless enabled) to `debvulns_vulnerability_info`, with configurable cardinality guardrails for `location`.

### Exit Criteria
* Unit tests for TOML config parsing, defaults, and `querybatch` + alias resolution (mocked HTTP).
* Existing `uv run tox` suite passes with zero regressions when no config is present.

---

## Milestone 1: Python Virtualenvs (`PyPI`) — *Easiest*

**Goal:** Detect Python virtualenvs under configured `search_paths` and mark vulnerable installed distributions.

### Why First
* Virtualenvs have a reliable marker (`pyvenv.cfg`).
* Installed packages have standardized RFC-822 `*.dist-info/METADATA` files (`Name:` and `Version:`), parseable with stdlib `email.parser`—no need to invoke the venv's Python binary.

### Deliverables
1. **Venv discovery (`src/debvulns/ecosystems/python_venv.py`)**
   * Walk configured `search_paths` respecting `max_depth`, `exclude_paths`, `follow_symlinks`, and unreadable-directory warnings (non-fatal).
   * Identify directories containing `pyvenv.cfg` (skip descending further into `site-packages` once a venv root is found).
   * Parse `lib/python*/site-packages/*.dist-info/METADATA` for `Name` and `Version`.
2. **Pipeline integration**
   * When `ecosystems.python_venv.enabled = true`, run discovery, query OSV (`ecosystem="PyPI"`), and merge results with `location=<venv_root>`.
3. **Tests**
   * Fixture-based unit tests with mock `pyvenv.cfg` and `.dist-info/METADATA` trees, exclusion globs, and permission-error handling.

### Exit Criteria
* `debvulns` CLI, MCP server, and exporter detect vulnerabilities in a test virtualenv when enabled in config, and skip scanning completely when disabled.

---

## Milestone 2: Node.js `node_modules` (`npm`)

**Goal:** Detect npm packages in global installations and configured project trees.

### Deliverables
1. **npm discovery (`src/debvulns/ecosystems/npm.py`)**
   * **Global packages** (when `include_global = true`): check standard global prefixes (`/usr/local/lib/node_modules`, `/usr/lib/node_modules`, or `npm root -g` if `npm` is on `PATH`).
   * **Local `node_modules`:** Walk `search_paths` for `node_modules` directories (skipping `node_modules/.bin` and workspace symlinks when `follow_symlinks = false`).
   * Read `package.json` in `node_modules/<pkg>/package.json` and scoped `node_modules/@<scope>/<pkg>/package.json` for `name` and `version` (handling nested `node_modules` inside packages).
   * Deduplicate identical `(name, version)` pairs within the same project root before querying `querybatch` (`ecosystem="npm"`).
2. **Cardinality & performance controls**
   * Batch queries efficiently (1,000 per `querybatch` call) and ensure cache deduplication across shared `(name, version)` pairs.
3. **Tests**
   * Fixture tests covering scoped packages, nested `node_modules`, invalid/missing `package.json`, and symlink skipping.

### Exit Criteria
* Configured `node_modules` trees are scanned and reported with `ecosystem="npm"` and project `location`.

---

## Milestone 3: Java / Maven JARs (`Maven`)

**Goal:** Detect Maven artifacts from `.jar`, `.war`, and `.ear` archives under configured paths.

### Deliverables
1. **JAR discovery & metadata extraction (`src/debvulns/ecosystems/maven.py`)**
   * Walk `search_paths` (e.g., `/opt`, `/srv`, `/var/lib/tomcat*`, or `~/.m2/repository` if explicitly configured) for `.jar`, `.war`, `.ear` files.
   * Open archives using stdlib `zipfile` (no JVM required):
     * **Primary:** Parse `META-INF/maven/<groupId>/<artifactId>/pom.properties` → `groupId:artifactId` + `version`.
     * **Nested archives** (when `scan_nested_jars = true`): inspect `BOOT-INF/lib/*.jar` and `WEB-INF/lib/*.jar` in memory.
     * **Optional fallback** (configurable, off or flagged low-confidence): `META-INF/MANIFEST.MF` when `pom.properties` is absent.
   * Query OSV with `ecosystem="Maven"` and package name `"<groupId>:<artifactId>"`.
2. **Deduplication with Debian packages**
   * Avoid double-reporting if an admin explicitly scans `/usr/share/java` (document that Debian-packaged JARs are already covered by the Debian Security Tracker).
3. **Tests**
   * Programmatically generated `.jar` / `.war` fixtures in `pytest` (`tmp_path` + `zipfile.ZipFile`) covering standard JARs, Spring Boot fat JARs, and missing `pom.properties`.

### Exit Criteria
* Configured JAR/WAR directories are scanned safely (handling corrupt/unreadable archives gracefully) and mapped to Maven OSV advisories.

---

## Milestone 4: Offline OSV.dev Mirroring & Air-Gapped Mode

**Goal:** Enable full ecosystem vulnerability scanning without internet access using locally mirrored OSV.dev bulk dumps.

### Why Last
Online `api.osv.dev/v1/querybatch` evaluates PEP 440, SemVer, and Maven version ranges server-side. Offline mode requires indexing raw OSV JSON records and evaluating version ranges locally.

### Deliverables
1. **Mirror sync command / helper (`debvulns osv-sync` or standalone script)**
   * Download per-ecosystem archives from `https://osv-vulnerabilities.storage.googleapis.com/<Ecosystem>/all.zip` (e.g., `PyPI`, `npm`, `Maven`) on a connected host or internal mirror.
   * Build/update a compact local **SQLite database** (`osv.db`) indexed by `(ecosystem, package_name)` storing affected versions, ranges, severity, summary, and aliases.
2. **Local range evaluation (`src/debvulns/osv_offline.py`)**
   * Evaluate `affected[].versions` (exact match) and `affected[].ranges` (`introduced` / `fixed` / `last_affected` events):
     * **PyPI (`ECOSYSTEM`):** PEP 440 comparison (using `packaging.version.Version` as an optional `[offline]` extra or lightweight comparator).
     * **npm (`SEMVER`):** SemVer 2.0.0 comparison.
     * **Maven (`ECOSYSTEM`):** Maven `ComparableVersion` ordering.
3. **Air-gapped pipeline integration**
   * When `[osv] mode = "offline"`, `scanner.py` queries `osv.db` instead of `api.osv.dev`.
   * Document end-to-end air-gapped setup combining:
     * Mirrored Debian Security Tracker feed (`--vuln-url`)
     * Local EPSS CSV (`--epss-url /path/to/epss_scores-current.csv.gz`, already supported by `epss.py`)
     * Local OSV SQLite DB (`[osv] local_db_path`)
4. **Tests**
   * Unit tests building a temporary SQLite DB from sample OSV JSON records and verifying `SEMVER`, `ECOSYSTEM` (PyPI/Maven), and alias resolution offline.

### Exit Criteria
* Full scan succeeds with network disabled (`mode = "offline"`), producing parity with online `querybatch` results for test fixtures.
