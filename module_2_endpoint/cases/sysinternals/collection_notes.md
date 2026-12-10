# Case 2 Collection Notes — FG_SYSINTERNALS_001

## Scope and handling

- **Case ID:** FG_SYSINTERNALS_001
- **Analysis ID:** SYS_ENDPOINT_001
- **Dataset:** Ali Hadi DFIR Challenge 7 historical forensic disk image
  (`SysInternalsCase.E01`).
- **Environment:** Read-only inspection and export using forensic tooling
  (EvtxECmd, AmcacheParser, PECmd, and RECmd). The image was never booted, and
  suspicious executables were not executed or extracted into the repository.
- **Handling:** Raw artifacts and exported tool output were staged under this
  case folder; the source image was not modified.

## Staged artifacts

| Location | Count | Notes |
|---|---:|---|
| `raw/evtx/` | 3 | `Application.evtx`, `Security.evtx`, `System.evtx` |
| `raw/filesystem/` | 6 | Five Prefetch `.pf` files and `Amcache.hve` |
| `raw/registry/` | 5 | `NTUSER.DAT`, `SAM`, `SECURITY`, `SOFTWARE`, `SYSTEM` |
| `exports/amcache/` | 14 | Two AmcacheParser runs plus console logs |
| `exports/evtx/` | 3 | `evtx_export.csv` plus EvtxECmd console logs |
| `exports/prefetch/` | 4 | PECmd CSV, timeline CSV, and console logs |
| `exports/registry/` | 12 | Two RECmd batch runs plus console logs |

The case contains **14 raw artifacts** and **33 export files**. The per-case
SHA-256 inventory covers the raw artifacts; the global
`output/artifact_inventory.json` covers all case files.

## SHA-256 verification

- `cases/sysinternals/Evidence_SHA256_Inventory.csv` was audited and updated to
  include the previously omitted `raw/registry/NTUSER.DAT`.
- The inventory now contains **14 raw-artifact entries**.
- `python -m endpoint_parser.verify_evidence` reports **14/14 VERIFIED**.
- Export files are not listed in the per-case inventory; they are covered by
  the global artifact inventory. This distinction should be preserved unless
  the inventory scope is intentionally widened.

## UTC and timezone handling

- No `collection_metadata.json` timezone declaration is present for Case 2.
- Parsers treat tool-exported timestamps as source UTC where a timestamp field
  exists (`source-utc-assumed`); no timezone offset is applied and no timestamp
  is fabricated.
- EVTX, Prefetch, Amcache, and registry timestamps come from the exported tool
  data, not from synthetic values.

## Current parsed result

- Output: `output/sysinternals_endpoint_evidence.json`
- Normalized event count: **6,148 observations**
- Grouped/distinct artifact count: **5,965**
- Schema validation: **PASSED**
- Categories: 5,841 system, 157 process, 150 registry
- Feature IDs are intentionally empty for Case 2.

The 6,148 normalized rows retain repeated Amcache and RECmd export observations.
The summary separately reports 5,965 grouped/distinct artifact observations so
the repeated exports are not mistaken for unique activity.

Main parsed sources include `exports/evtx/evtx_export.csv`, the two RECmd batch
outputs, the two Amcache unassociated-file-entry outputs, and
`exports/prefetch/prefetch_export.csv`.

## Sample identity status

- Reference sample SHA-256:
  `72e6d1728a546c2f3ee32c063ed09fa6ba8c46ac33b0dd2e354087c1ad26ef48`
- Status: `unverified_reference_hash`
- Verification basis: `unverified_reference`
- Amcache SHA-1:
  `fa1002b02fc5551e075ec44bb4ff9cc13d563dcf`
- The Amcache SHA-1 matches the reference sample SHA-1 in both Amcache export
  runs. This supports identity but is not an independent in-image SHA-256
  verification, so the SHA-256 remains unverified.

## Limitations and parser/path gaps

- The image was analyzed read-only and was never booted. No memory dump or live
  telemetry was assumed available.
- AmCache proves presence, not execution.
- Prefetch parsing reported invalid SCCA signatures for `7Z.EXE`,
  `AM_DELTA.EXE`, and `DLLHOST.EXE`; `BGINFO.EXE` and `INSTALL.EXE` parsed
  cleanly.
- Native EVTX, registry hives, Prefetch files, and `Amcache.hve` are staged, but
  the current parsers consume the CSV exports rather than the native binaries.
- Two Amcache export runs and two RECmd export runs are present and both are
  parsed. The output preserves the repeated rows; the summary groups them to
  5,965 distinct observations.
- `exports/prefetch/prefetch_export_Timeline.csv` is not parsed; the pipeline
  uses `prefetch_export.csv`.
- The registry parser consumes the RECmd batch output. The per-hive CSVs and
  BamDam/UserAssist/RunMRU/LastVisitedPidlMRU tables are not separately mapped.
- Missing telemetry: browser history, hosts file, scheduled tasks, services,
  Autopsy/FTK export, and sample-identity export were not available for Case 2.
  These gaps mean the activity is not represented in the parsed output; they are
  not evidence that the activity did not occur.
- Timestamps are treated as `source-utc-assumed` because no timezone declaration
  is present; no offset is applied and no timestamp is fabricated.
- Feature IDs are intentionally empty; published findings remain hypotheses
  until independently recovered from the image.
