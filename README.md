<<<<<<< HEAD
\# ForensicGap



\## Project Overview



ForensicGap is a digital forensics research project that compares sandbox-reported behavior with Windows endpoint forensic evidence to identify verified activities, evidence gaps and differences in artifact visibility.



\## Experimental Cases



\### Case 1 — Controlled Behavior Emulator



\- Custom C++ executable with 25 defined experimental features.

\- Final executable version: 1.7.0.

\- Sandbox platforms: ANY.RUN and Triage.

\- 107 normalized sandbox observations.

\- 38 self-reported ground truth records.

\- Preliminary feature visibility assessment.



\### Case 2 — SysInternals Malware Investigation



\- Historical SysInternals forensic case.

\- Public ANY.RUN sandbox report.

\- SysInternalsCase.E01 endpoint forensic image.

\- 113 normalized sandbox observations.

\- 38 separately extracted IOC records.

\- No live malware execution required.



\## Project Modules



| Module | Responsibility | Assigned Member |

|---|---|---|

| Module 1 | Custom executable, sandbox analysis and evidence extraction | Momina |

| Module 2 | Endpoint forensic acquisition and extraction | Adeen |

| Module 3 | Correlation, verification, MITRE mapping and timeline | Mahnoor \& Abeeha |

| Module 4 | Interactive dashboard and integration | Mahnoor \& Abeeha |



\## Module 1 Features



\- Controlled behavior emulation

\- Multi-sandbox evidence extraction

\- Filesystem, registry, process and network analysis

\- Memory evidence analysis

\- SHA-256 evidence integrity verification

\- JSON normalization and schema validation

\- Ground truth separation

\- Duplicate evidence examination

\- Preliminary sandbox visibility assessment

\- Automated regression testing



\## Main Output Files



Located in `module\_1\_sandbox/sandbox\_parser/output/`:



\- `custom\_sandbox\_evidence.json`

\- `sysinternals\_sandbox\_evidence.json`

\- `ground\_truth\_reference.json`

\- `custom\_visibility\_summary.json`

\- `sysinternals\_iocs.json`

\- `sysinternals\_evidence\_summary.json`



The common JSON schema is located in `module\_1\_sandbox/sandbox\_parser/schemas/`.



\## Tools and Technologies



\- C++17

\- Python

\- CMake

\- BeautifulSoup

\- PyPDF

\- JSON Schema

\- ANY.RUN

\- Triage

\- Git and GitHub



\## Testing



Module 1 regression testing results:



\- Case 1: 19 tests passed.

\- Case 2: 20 tests passed.

\- Total: 39/39 tests passed.

\- Total normalized sandbox observations: 220.

\- Original evidence files verified through SHA-256 inventories: 24.



To run the regression tests from the repository root:



```powershell

cd module\_1\_sandbox

python -m unittest discover -s sandbox\_parser/tests -v

```



Install the Python dependencies before running:



```powershell

python -m pip install beautifulsoup4 pypdf jsonschema

```



Full regression testing requires the original evidence files in their expected directories. These files are retained separately in restricted storage and are not included in the Git repository.



\## Branch Strategy



\- `main` — Final integrated project.

\- `Momina` — Module 1.

\- `Adeen` — Module 2.

\- `Mahnoor` — Correlation and verification.

\- `Abeeha` — Correlation, verification and dashboard.



\## Ethical and Safety Considerations



The project is intended for academic digital forensic research. Controlled experiments use a benign custom executable in an isolated environment. Historical malware investigations rely on existing sandbox reports and forensic images.



Malware binaries, memory dumps, executables, forensic disk images and sensitive original evidence are excluded from GitHub.



\## Current Status



Module 1 implementation and regression testing are complete. Endpoint acquisition, cross-artifact verification, dashboard development and final integration are pending.



Sandbox observations do not independently establish that the same behavior occurred on the endpoint. Final verification will be performed during subsequent project modules.

=======
# ForensicGap
Evidence-aware cross-artifact verification of malware behavior using sandbox reports and Windows endpoint forensic evidence.
>>>>>>> ebf71c5e39a6fb1aa8e88cd7b33f0600b3dfe022
