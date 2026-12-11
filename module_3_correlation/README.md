# Reproduce the correlation reports

Use Python 3.14. Run these commands from a clean checkout of the correlation
branch, or from a local integration branch based on it. The restore commands
populate the evidence paths for this checkout. The revisions pin the inputs
used for the December 2026 report refresh.

```powershell
git fetch origin Momina Adeen
git restore --source=42ff6415fc4bc92ee49c355f0336d29c0483e79a --worktree -- module_1_sandbox/sandbox_parser/schemas/sandbox_evidence.schema.json module_1_sandbox/sandbox_parser/output/custom_sandbox_evidence.json module_1_sandbox/sandbox_parser/output/sysinternals_sandbox_evidence.json
git restore --source=cf821a01d1d7688deacb14030a01830d69ec9e03 --worktree -- module_2_endpoint/output/custom_endpoint_evidence.json module_2_endpoint/output/sysinternals_endpoint_evidence.json module_2_endpoint/output/endpoint_evidence_summary.json
py -m pip install -r .\module_3_correlation\requirements.txt
py .\module_3_correlation\run_correlation.py
```

The runner tests the rules before regenerating both reports. Their status
counts cover sandbox observations. Case 2 reports endpoint-only observations
in a separate list. Historical time values marked source-utc-assumed still
require confirmation of the collection timezone. Amcache SHA-1 corroboration
does not establish independent SHA-256 verification.

The write rule requires a documented verified sample hash and a direct
endpoint event carrying the matching process SHA-256. A contradiction also
requires the same explicit correlation ID. A network destination or DNS
overlap is a candidate. Endpoint-only network rows require process attribution
and a comparable identifier type in the sandbox export.
