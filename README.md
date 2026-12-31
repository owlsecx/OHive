<h1 align="center">🦉 OHive</h1>

<p align="center"><b>Windows Registry Hive Parser</b><br/>
regf · key tree · value decode · persistence hunting · offline</p>

<p align="center">
  <img src="https://img.shields.io/badge/Platform-Linux-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Category-OForensics-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/License-GPL--3.0--only-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Go-1.22%2B-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/OwlSec-Toolkit-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Version-2.0.0-0a0a0a?style=flat-square&labelColor=b30000"/>
</p>

<p align="center">
  <a href="https://github.com/owlsecx/OHive/releases/tag/v2.0.0"><b>⬇️ Download v2.0.0</b></a> ·
  <a href="https://owlsec.org"><b>owlsec.org</b></a>
</p>

---

> ⚠️ **AUTHORISED USE ONLY** — Parse only registry hives from systems you own or have authorisation to examine. Unauthorised use is illegal.

---

## 📌 Overview

> 🔓 **OHive is fully open source.** The complete source code is published in
> this repository under the GNU GPL-3.0. Nothing is hidden: read it, build it, audit it.

OHive is an offline windows registry hive parser written in Go. Registry persistence is still the first place I look on a Windows image, and I was tired of waiting on heavy forensic suites just to walk a hive and flag Run keys, services and IFEO. I wanted a single offline Go binary that understands regf, dumps the tree, and hunts the usual persistence spots with ATT&CK tags. Reports export as txt, Markdown, JSON, CSV or SARIF where applicable, and everything runs as one static binary with no third-party modules.

---

## 💭 Why I built this

Registry persistence is still the first place I look on a Windows image, and I was tired of waiting on heavy forensic suites just to walk a hive and flag Run keys, services and IFEO. I wanted a single offline Go binary that understands regf, dumps the tree, and hunts the usual persistence spots with ATT&CK tags. That is OHive.

— Khaled.s.Haddad

---

## ✨ Features

- **regf hive parser** — header, cells, key tree and value decode
- **Persistence hunting** across the usual Run / services / IFEO locations
- MITRE ATT&CK technique tags
- Key-tree dump and graded findings report (txt / md / json / csv / SARIF / HTML)
- Synthetic hive demo and self-test — no real hive required
- Standard library only — one static binary, fully offline
- **Reads the values**: a normal Windows start-up entry or service is listed as a note,
  script hosts, temporary folders and changed Winlogon values are findings
- A file that is no hive, or a damaged one, gets no grade

---

## ⚙️ Requirements

- **Linux**
- From source: Go 1.22 or newer (standard library only)

---

## 📥 Install / Download

**Prebuilt Linux x86-64 binary** — download `OHive` from the
[v2.0.0 release](https://github.com/owlsecx/OHive/releases/tag/v2.0.0):

```bash
chmod +x OHive
./OHive
```

**From source:**

```bash
git clone https://github.com/owlsecx/OHive.git
cd OHive
go build -o OHive .
./OHive
# or install it into your Go bin directory:
go install github.com/owlsecx/OHive@latest
```

---

## 🚀 Usage

```bash
# parse a hive and get the full findings report
OHive --input SOFTWARE

# dump the key tree
OHive --input SYSTEM --tree

# SARIF for a dashboard
OHive --input NTUSER.DAT --format sarif --output hive.sarif

# synthetic walkthrough, no hive needed
OHive --demo

# one self-contained page
OHive --input SOFTWARE --output report.html
```

Run `OHive` with no flags for the interactive menu. `--help` lists every flag.

---

## 🗂️ Project layout

```
main.go      flags, CLI / TUI dispatch and the demo
ui.go        colours, banner, prompts and tables
report.go    finding model, grading and TXT/MD/JSON/CSV/SARIF export
hive.go      the regf parser: header, cells, key tree and value decoding
synth.go     synthetic hive builder (used by the demo and self-tests)
analyze.go   persistence detectors and key-tree rendering
mitre.go     ATT&CK technique reference
util.go      hashing, entropy, little-endian readers and FILETIME helpers
help.go      in-app help pages
selftest.go  round-trip and parser self-tests
html.go      parts of the HTML page
report_html.go  HTML report, output format and input
```

---

## 🔍 Transparency

OHive is fully open source: the complete code is in this repository, so you can
read exactly what it does. **No telemetry, no analytics, no licence check-in.**
It uses only the Go standard library. Verify it yourself — read the source.

Release signing, GPL compliance and vulnerability reporting:
[**TRUST.md**](https://github.com/owlsecx/owl-os/blob/main/TRUST.md)

---

## 🤝 Feedback and security

Report suspected vulnerabilities privately to **team@owlsec.org**. See the [security policy](https://github.com/owlsecx/owl-os/blob/main/SECURITY.md).

For non-security bugs and suggestions, [open an issue](https://github.com/owlsecx/OHive/issues). Pull requests are welcome.

---

## 📦 Part of OwlSec Toolkit

This tool is part of the [OwlSec collection](https://github.com/owlsecx/owl-os#tools) of 313 open-source tools. [Owl OS 1.0 Security Core](https://owlsec.org) includes 275+ original tools and 100+ industry-standard tools.

🔗 [owlsec.org](https://owlsec.org)

---

## ©️ License

© 2026 Khaled.s.Haddad / Owlsec LLC

Released under the [GNU General Public License v3.0 only](LICENSE) (SPDX: `GPL-3.0-only`).
