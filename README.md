# ForensicGap

Evidence-aware cross-artifact verification of malware behavior using sandbox reports and Windows endpoint forensic evidence.

## Project Overview

ForensicGap compares sandbox-reported execution behavior against Windows endpoint forensic artifacts to identify verified activities, evidence gaps, and differences across forensic sources.

## Experimental Cases

### Case 1 — Controlled Behavior Emulator

- Custom C++ executable (`v1.7.0`) with 25 defined experimental features (`Case1_FG_CUSTOM_001_Export`).
- Sandbox analysis across ANY.RUN and Triage with 107 normalized sandbox observations and 38 ground truth records.
- Endpoint evidence collection and normalization supporting cross-artifact verification.

### Case 2 — SysInternals Malware Investigation

- Historical SysInternals forensic investigation (`FG_SYSINTERNALS_001` / `SYS_ENDPOINT_001`) using public sandbox data and endpoint forensic artifacts.
- 113 normalized sandbox observations and 38 extracted IOC records.
- Endpoint triage and parsing covering Prefetch, Amcache, Event Logs (`EVTX`), and Registry artifacts.

## Project Modules & Team

| Module | Responsibility | Assigned Member |
| :--- | :--- | :--- |
| Module 1 | Custom executable, sandbox analysis, and evidence normalization | Momina |
| Module 2 | Endpoint forensic acquisition, parsing, and integrity verification | Adeen |
| Module 3 | Correlation, verification, MITRE mapping, and timeline | Mahnoor & Abeeha |
| Module 4 | Interactive dashboard and final integration | Mahnoor & Abeeha |

## Key Capabilities & Artifacts

### Module 1 — Sandbox Analysis

- Controlled behavior emulation and multi-sandbox evidence extraction.
- JSON normalization, schema validation, ground truth separation, and duplicate checks.
- Key outputs in `module_1_sandbox/sandbox_parser/output/`:
  - `custom_sandbox_evidence.json`
  - `sysinternals_sandbox_evidence.json`
  - `ground_truth_reference.json`
  - `custom_visibility_summary.json`
  - `sysinternals_iocs.json`
  - `sysinternals_evidence_summary.json`

### Module 2 — Endpoint Forensics — Branch `Adeen`

- Endpoint artifact inventory and SHA-256 hash integrity verification using `Evidence_SHA256_Inventory.csv` and `evidence_integrity_results.json`.
- Multi-source endpoint parsers for registry, Prefetch/Amcache, EVTX, memory, persistence, browser, MFT/USN, and process-monitoring artifacts.
- Normalized endpoint outputs containing 6,148 observations in `module_2_endpoint/output/`:
  - `artifact_inventory.json`
  - `custom_endpoint_evidence.json`
  - `sysinternals_endpoint_evidence.json`
  - `endpoint_evidence_summary.json`
  - `evidence_integrity_results.json`

## Tools and Technologies

- **Languages & Build:** C++17, Python, CMake
- **Parsing & Validation:** BeautifulSoup, PyPDF, JSON Schema, `unittest`
- **Sandbox & Forensics:** ANY.RUN, Triage, PECmd, AmcacheParser, EvtxECmd, RECmd
- **Version Control:** Git and GitHub

## Running Tests

### Module 1 Regression Suite

    cd module_1_sandbox
    python -m unittest discover -s sandbox_parser/tests -v

### Module 2 Endpoint Parser & Verification Suite

    cd module_2_endpoint
    python -m unittest discover -s endpoint_parser/tests -v

> Full verification against restricted raw evidence files requires those datasets to be present in their expected local directories.

## Branch Strategy

- `main` — Final integrated project branch.
- `Momina` — Module 1 development and sandbox artifacts.
- `Adeen` — Module 2 endpoint forensics development, artifacts, and verification.
- `Mahnoor` — Correlation, verification, and integration work.
- `Abeeha` — Correlation, verification, and dashboard work.

## Ethical and Safety Considerations

This repository is maintained strictly for academic digital-forensic research. Controlled experiments rely on a benign custom emulator in an isolated setup, while historical case analysis uses existing sandbox outputs and forensic exports. Sensitive or restricted raw artifacts are handled according to project safety and repository-size guidelines.
