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
- Event count: **6,148**
- Schema validation: **PASSED**
- Categories: 5,653 system, 197 process, 195 registry, 91 filesystem, 12 network
- Feature IDs are intentionally empty for Case 2.

Main parsed sources include `exports/evtx/evtx_export.csv`, the two RECmd batch
outputs, the two Amcache unassociated-file-entry outputs, and
`exports/prefetch/prefetch_export.csv`.

## Sample identity status

- Reference sample SHA-256:
  `72e6d1728a546c2f3ee32c063ed09fa6ba8c46ac33b0dd2e354087c1ad26ef48`
- Status: `unverified_reference_hash`
- No sample-identity export or independent in-image hash verification was
  available in this run. The reference hash is retained and verification is
  still pending.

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
  parsed. The current pipeline does not deduplicate across export runs, so
  repeated observations may be present.
- `exports/prefetch/prefetch_export_Timeline.csv` is not parsed; the pipeline
  uses `prefetch_export.csv`.
- The registry parser consumes the RECmd batch output. The per-hive CSVs and
  BamDam/UserAssist/RunMRU/LastVisitedPidlMRU tables are not separately mapped.
- No browser history, hosts file, scheduled task, service, or sample-identity
  export was available.
- No Autopsy/FTK export is staged for the Case 2 exports parser.
- Feature IDs are intentionally empty; published findings remain hypotheses
  until independently recovered from the image.
