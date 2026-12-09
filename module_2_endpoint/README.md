# ForensicGap — Module 2: Endpoint Forensic Acquisition and Extraction

This module normalizes independently collected Windows endpoint evidence for
the two ForensicGap cases into the shared Module 1 evidence schema
(`sandbox_evidence.schema.json`, version `1.0.0`).

Module 2 is strictly limited to endpoint evidence collection, parsing,
normalization, validation and handover. It does **not** implement correlation,
verification verdicts, evidence-gap classification, MITRE mapping or the
dashboard. Those belong to Modules 3 and 4.

## Host vs. VM / environment split

- **Host Windows machine** (`D:\ForensicGap_Work\ForensicGap`): all Python
  parsing, normalization, schema validation, integrity verification and
  automated tests run here. Exported CSV/JSON/log artifacts are placed under
  `module_2_endpoint/cases/` for this code to process.
- **Case 1 — isolated Windows VM**: the approved benign executable
  (`ForensicGap_Test.exe comprehensive`) is executed only inside a clean,
  isolated Windows VM. Procmon, Sysmon/Event Viewer, filesystem, registry and
  optional benign memory artifacts are collected there, then exported and
  copied to `module_2_endpoint/cases/custom/`.
- **Case 2 — read-only host analysis**: the Challenge 7 `SysInternalsCase.E01`
  image is analyzed read-only on the host (never booted, never executed).
  Tool exports (MFT/USN, Prefetch/Amcache, registry hives, EVTX, browser/hosts)
  are placed under `module_2_endpoint/cases/sysinternals/`.

Raw evidence, the E01 image and reference documents are excluded from Git.

## Confirmed conventions

- Case IDs: `FG_CUSTOM_001`, `FG_SYSINTERNALS_001`.
- Analysis IDs: `CUSTOM_ENDPOINT_001`, `SYS_ENDPOINT_001`.
- `evidence_source` is `endpoint` for every event.
- Every event emits all 16 schema keys, using `null` where a value is absent.
- Event IDs: `EP_CUSTOM_0001`, `EP_SYSINTERNALS_0001`, etc.
- Case 1 `analyses[0].run_id` is the actual endpoint
  `FG_Run_<timestamp>_<PID>` when a single run is analyzed; otherwise `null`.
- `relative_time_basis` is `endpoint_reported_time` when run-relative time
  exists, otherwise `unknown`.
- Procmon `Time of Day` values are normalized to UTC only when
  `collection_metadata.json` declares a UTC clock (`timezone`, `time_zone`,
  `assume_utc`, or `timestamps_are_utc`). Otherwise `timestamp_utc` remains
  `null` and the original time is retained in `details.original_time`.
- Case 2 retains the reference `sample.sha256`. The status is
  `verified_in_image_hash` when a sample-identity export records a matching
  SHA-256; otherwise it remains `unverified_reference_hash`.
- Autoruns is intentionally omitted to stay aligned with the three project
  reference documents.

## Folder layout

```
module_2_endpoint/
├── endpoint_parser/
│   ├── schemas/sandbox_evidence.schema.json   # byte-identical Module 1 copy
│   ├── utils/evidence_utils.py                # mirror of Momina's utilities
│   ├── parsers/                               # source parsers
│   ├── tests/                                 # automated unit tests
│   ├── generate_inventory.py                  # SHA-256 artifact inventory
│   └── verify_evidence.py                     # integrity + schema verification
├── cases/
│   ├── custom/
│   │   ├── raw/{procmon,evtx,registry,filesystem,memory}/
│   │   ├── {exports,screenshots,reference}/
│   │   ├── Evidence_SHA256_Inventory.csv
│   │   └── collection_notes.md
│   └── sysinternals/
│       ├── raw/{evtx,registry,filesystem,browser}/
│       ├── {exports,screenshots}/
│       ├── Evidence_SHA256_Inventory.csv
│       └── collection_notes.md
├── output/                                    # evidence JSON, summary, inventory
└── README.md
```

`source_file` values inside the evidence JSON are relative to the matching
case folder (for example `raw/procmon/events.csv`).

## Phase status

- **Phase 1 complete**: directory scaffolding, byte-identical schema copy,
  shared utility mirror, integrity/schema verification utility, Git ignore
  rules and this README.
- **Phase 2 complete**: modular source parsers, Case 1 and Case 2 evidence
  builders, endpoint summary builder, schema validation and empty-case behavior
  are implemented and compile cleanly.
- **Phase 3 complete**: automated unit tests cover both cases, summary states,
  integrity status, schema validity and synthetic artifact families; the
  SHA-256 artifact inventory helper is implemented.
- **Real artifact handover staged**: Case 1 VM output and Case 2 image exports
  are staged and built. Remaining format/coverage gaps are documented in each
  case's `collection_notes.md`.

## Running the builders

From `module_2_endpoint/`:

```powershell
python -m endpoint_parser.build_custom_endpoint_evidence
python -m endpoint_parser.build_sysinternals_endpoint_evidence
python -m endpoint_parser.build_endpoint_evidence_summary
```

The builders tolerate missing or empty case folders, emit schema-valid evidence
with zero events, and record collection gaps rather than inferring absent
behavior. Outputs are written to `output/`.

## Running the verifier

From `module_2_endpoint/`:

```powershell
python -m endpoint_parser.verify_evidence
```

The verifier checks `Evidence_SHA256_Inventory.csv` for each case and
validates any completed endpoint evidence JSON against the copied schema.
Both current handover inventories are present and verify successfully. Missing
inventories or evidence files are still reported and skipped rather than treated
as failures, so the verifier remains usable during scaffolding.

## Running the tests

From `module_2_endpoint/`:

```powershell
python -m unittest discover -s endpoint_parser/tests -v
```

The tests generate synthetic Case 1 and Case 2 trees in temporary directories,
run the real builders and summary builder, validate schema and event-contract
rules, and exercise ready, empty, unreadable, and integrity-mismatch summary
states.

## Generating the artifact inventory

From `module_2_endpoint/`:

```powershell
python -m endpoint_parser.generate_inventory
```

This hashes every file under `cases/custom/`, `cases/sysinternals/`, and each
`output/*.json`, then writes `output/artifact_inventory.json` with relative
paths, SHA-256 digests, byte sizes, and file counts. The inventory excludes
itself to avoid a self-referential hash.
