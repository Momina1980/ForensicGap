# ForensicGap 

Endpoint forensic acquisition, artifact parsing, SHA-256 integrity verification, and dashboard UI work on branch `Adeen`.

## Scope on Branch `Adeen`
- Endpoint artifact inventory and hash integrity verification (`Evidence_SHA256_Inventory.csv`, `evidence_integrity_results.json`).
- Endpoint forensic parsers and outputs in `module_2_endpoint/output/` (6,148 normalized endpoint observations across registry, Prefetch/Amcache, EVTX, memory, persistence, browser, MFT/USN, and process monitoring).
- Streamlit dashboard UI updates in `module_3_correlation/dashboard_app.py` over the read-only JSON reports and `dashboard_data.py`.

## Run Tests & Dashboard
```bash
cd module_2_endpoint && python -m unittest discover -s endpoint_parser/tests -v
