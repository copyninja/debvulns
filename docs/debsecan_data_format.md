# Debsecan Data Format & Parsing Guide

This document explains the structure of the Debian Security Tracker `debsecan` feed and how [`src/debvulns/vulnerability.py`](../src/debvulns/vulnerability.py) fetches, parses, and evaluates it.

---

## 1. Where the Data Comes From

`fetch_data(suite, url)` downloads the feed from the Debian Security Tracker (or reads a local copy if `url` is a file path):

```text
https://security-tracker.debian.org/tracker/debsecan/release/1/<suite>
```

* `<suite>` is a Debian release codename such as `bookworm`, `trixie`, `sid`, or `GENERIC`.
* If a custom `url` ends with `/` (or is a local directory), `suite` is appended automatically.
* The response is normally **`zlib`-compressed** UTF-8 text. If decompression fails (`zlib.error`), `fetch_data()` falls back to decoding it as plain UTF-8 text.

---

## 2. File Layout at a Glance

The decompressed file is plain text divided into **a header** and **two sections separated by a single blank line**:

```text
VERSION 1
<bug_id>,<reserved>,<description>        ← Section 1: Vulnerability table (0-indexed)
...

<package>,<vnum>,<flags>,<unstable_version>,<other_versions>   ← Section 2: Package mapping
...
```

### Example Raw Feed

```text
VERSION 1
CVE-2024-1234,,Buffer overflow in example parser
CVE-2024-5678,,Privilege escalation via crafted config

bash,0,BHRF,5.2-3,
openssl,1, M? ,3.0.17-1,3.0.11-1~deb12u2 3.0.15-1~deb12u1
```

---

## 3. Section-by-Section Walkthrough

### Header (Line 0)

The first line must be exactly:

```text
VERSION 1
```

If the file is empty or line 0 is anything else, `fetch_data()` raises `ValueError("Invalid debsecan data format")`.

---

### Section 1: Vulnerability List (`vuln_info`)

Starting at line 1 until the first empty line, each line describes one vulnerability. `fetch_data()` splits each line with `split(",", 2)` (at most 2 splits, so commas inside the description stay intact):

| Index | Field | Example | Meaning |
|-------|-------|---------|---------|
| `parts[0]` | `bug_id` | `CVE-2024-1234` | CVE or Debian bug identifier |
| `parts[1]` | *(unused)* | *(empty)* | Reserved/unused field in the feed |
| `parts[2]` | `description` | `Buffer overflow in example parser` | Human-readable summary |

Each entry is appended in order to `vuln_info` as `(bug_id, description)`. Its **0-based position** in `vuln_info` (`0`, `1`, `2`, ...) is how Section 2 references it.

---

### Blank Line Separator

After Section 1, there is one empty line (`lines[idx] == ""`). `fetch_data()` skips it (`idx += 1`) and begins reading Section 2.

---

### Section 2: Package-to-Vulnerability Mapping

Each line up to the next empty line maps a vulnerability from Section 1 to a Debian package. `fetch_data()` splits each line with `split(",", 4)` (5 fields):

| Index | Field | Example | Meaning |
|-------|-------|---------|---------|
| `parts[0]` | `pkg_name` | `openssl` | Package name (source or binary, depending on `flags[0]`) |
| `parts[1]` | `vnum` | `1` | 0-based integer index into `vuln_info` (`CVE-2024-5678`) |
| `parts[2]` | `flags` | ` M? ` | 4-character flag string (see below) |
| `parts[3]` | `unstable_version` | `3.0.17-1` | First fixed version in Debian `unstable` (`sid`), or empty if unfixed |
| `parts[4]` | `other_versions` | `3.0.11-1~deb12u2 3.0.15-1~deb12u1` | Space-separated list of fixed versions in other branches/releases (stable, oldstable, etc.) |

`fetch_data()` builds a `Vulnerability` object for each row and groups them into a dictionary keyed by `pkg_name`: `dict[str, list[Vulnerability]]`.

---

## 4. Decoding the 4-Character `flags` Field

`flags` is always 4 characters long (spaces are significant, not stripped):

| Position | Attribute | Character | Parsed Value | Meaning |
|----------|-----------|-----------|--------------|---------|
| `flags[0]` | `is_binary` | `'B'` | `True` | Entry applies to a **binary** package name (`pkg.name`) |
| | | anything else (e.g. `' '`) | `False` | Entry applies to a **source** package name (`pkg.source`) |
| `flags[1]` | `urgency` | `' '` | `""` | Unspecified urgency |
| | | `'L'` | `"low"` | Low urgency |
| | | `'M'` | `"medium"` | Medium urgency |
| | | `'H'` | `"high"` | High urgency |
| `flags[2]` | `remote` | `'R'` | `True` | Remotely exploitable |
| | | `' '` | `False` | Not remotely exploitable |
| | | `'?'` | `None` | Unknown whether remotely exploitable |
| `flags[3]` | `fix_available` | `'F'` | `True` | A fixed package version is available for this suite |
| | | anything else (e.g. `' '`) | `False` | No fix available yet |

### Quick Examples

* `BHRF` → Binary package (`B`), High urgency (`H`), Remote (`R`), Fix available (`F`).
* ` M? ` → Source package (` `), Medium urgency (`M`), Remote unknown (`?`), No fix available (` `).

---

## 5. How Version Matching Works (`is_vulnerable`)

Once parsed, `Vulnerability.is_vulnerable(installed_pkg, running_kernel_version)` decides whether an installed package is affected:

1. **Binary entry (`is_binary == True`):**
   * Matches only if `installed_pkg.name == self.package`.
   * Uses `installed_pkg.version` (or `running_kernel_version` for kernel packages).
   * Vulnerable if `unstable_version` is set and `v < unstable_version`; if `unstable_version` is empty, it is always vulnerable (`True`).
   * `other_versions` is ignored for binary entries.

2. **Source entry (`is_binary == False`):**
   * Maps `linux-signed-*` source packages to `"linux"`, then matches `pkg_source == self.package`.
   * Uses `installed_pkg.source_version` (or `running_kernel_version` for kernel packages).
   * Vulnerable if:
     * `unstable_version` is set: `v < unstable_version` **and** `v not in other_versions`
     * `unstable_version` is empty: `v not in other_versions`

   *Why `not in other_versions`?* Debian backports security fixes to stable releases (e.g., `3.0.11-1~deb12u2`) without bumping to the `unstable` version (`3.0.17-1`). Checking exact membership in `other_versions` avoids false positives on patched stable packages.

3. **Linux kernel special case (`package` is `"linux"` or `"linux-2.6"`):**
   * Installing a patched `linux-image-*` package on disk does not protect the host until it reboots into that kernel.
   * When `running_kernel_version` is known, `is_vulnerable()` evaluates the vulnerability against the **running** kernel version rather than the on-disk package version.
