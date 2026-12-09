# Case 1 Collection Notes — FG_CUSTOM_001

## Scope and handling

- **Case ID:** FG_CUSTOM_001
- **Analysis ID:** CUSTOM_ENDPOINT_001
- **Source export:** `D:\ForensicGap_Work\ForensicGap\Case1_FG_CUSTOM_001_Export`
- **Environment:** Approved benign executable `ForensicGap_Test.exe comprehensive`,
  run in an isolated Windows VM.
- **Handling:** The original export was not modified. Real artifacts were copied
  into this case folder and hashed after staging.

## Staged artifacts

| Location | Count | Notes |
|---|---:|---|
| `raw/evtx/` | 3 | `Application.evtx`, `Security.evtx`, `System.evtx` |
| `raw/registry/` | 5 | `HKCU_Run.reg`, `HKLM_Run.reg`, `HKCU.hiv`, `HKLM_SOFTWARE.hiv`, `HKLM_SYSTEM.hiv` |
| `raw/filesystem/experiments/FG_Run_1796841894113513700_5940/` | 13 | Experiment profile/summary, `FG_ArtifactVault` files, and `ground_truth.jsonl` |
| `raw/procmon/` | 0 | Export folder is empty |
| `raw/memory/`, `raw/browser/`, `raw/persistence/` | 0 | No artifacts were exported |
| `exports/`, `screenshots/`, `reference/` | 0 | Only `.gitkeep` placeholders |

The staged evidence total is **21 files**. `ground_truth.jsonl` is retained as a
separate reference file and is not merged into endpoint events.

## SHA-256 verification

- `cases/custom/Evidence_SHA256_Inventory.csv` contains **21 entries**.
- `python -m endpoint_parser.verify_evidence` reports **21/21 VERIFIED**.
- Staged files were independently compared with the source export:
  **21/21 hashes matched**.
- No hashes were synthesized or altered.

## UTC and timezone handling

- No `collection_metadata.json` timezone declaration is present for Case 1.
- `AI_Prompt_Trace.json` contains the real timestamp
  `2026-12-09T18:44:54Z`; this timestamp is parsed into the event.
- `Experiment_Summary.json` contains the real values
  `summary_timestamp_utc = 2026-12-09T18:46:01.921Z` and `process_id = 5940`.
  The current artifact parser does not map these fields to event timestamps or
  process IDs, so they remain `null` rather than being guessed.
- `.reg` values contain no timestamps; their event timestamps remain `null`.
- Native EVTX files were not parsed, so no timestamps or PIDs were inferred from
  them.

## Current parsed result

- Output: `output/custom_endpoint_evidence.json`
- Event count: **15**
- Analysis run ID: `FG_Run_1796841894113513700_5940`
- Schema validation: **PASSED**
- Categories: 5 registry, 5 integrity, 3 AI simulation, 2 other
- Feature candidates observed: `F03`, `F15`, `F21`, `F24`, `F25`

Recognized Case 1 artifacts produced 10 events. The `.reg` exports produced 5
registry-value events.

## Sample identity status

- Reference sample SHA-256:
  `d7b75e23eae7a78c0141ad179b79ff2eca28b0ca750f1abf5cb1ed06314d7f8a`
- Status: `approved_reference_hash`
- No sample-identity export or independent in-VM executable hash was available,
  so the status is not `verified_in_vm_hash`.

## Limitations and parser/path gaps

- `raw/procmon/` and the source `filesystem/` export are empty: no Procmon,
  MFT/USN, or Prefetch/Amcache observations.
- Native `.evtx` files are staged, but `evtx_parser` reads only CSV/JSON/JSONL.
  EvtxECmd/Hayabusa CSV exports or binary EVTX support are required.
- Native `.hiv` hives are staged, but `registry_parser` reads only `.reg`/CSV.
  No hive events were parsed.
- The duplicate `registry/` export folder contained zero-byte hive files and
  duplicated `.reg` files; `reg/` was used as the source.
- `FG_ArtifactVault/Operation_BlueTrace.txt`, `BlueTrace_Archived.txt`,
  `Project_Nebula_Report.txt`, and `Nebula_Evidence_Archive.txt.gz` are present
  but are not listed in `case1_artifacts_parser.ARTIFACTS`, so they were not
  emitted as events.
- Integrity manifest lines are label/hash pairs without file paths. Three
  manifest entries were emitted with `path_exists = false` and label targets.
- No browser history, memory marker, scheduled task, service, or sample identity
  artifacts were exported.
- Feature IDs are candidate associations, not verified behavior.
