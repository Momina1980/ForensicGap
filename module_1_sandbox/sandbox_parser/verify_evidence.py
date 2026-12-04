
from pathlib import Path

from sandbox_parser.utils.evidence_utils import (
    verify_inventory,
    write_json
)


BASE = (
    Path(__file__).resolve().parent.parent
    / "sandbox_reports"
    / "custom_executable"
)

sources = [
    "anyrun_windows10",
    "triage_windows10"
]

all_results = {}

print("=" * 65)
print("ForensicGap - Evidence Integrity Verification")
print("=" * 65)

for source in sources:
    print(f"\nSource: {source}")
    print("-" * 65)

    results = verify_inventory(BASE / source)

    all_results[source] = results

    for result in results:
        print(
            f"[{result['status']}] "
            f"{result['file']}"
        )

    verified = sum(
        r["status"] == "VERIFIED"
        for r in results
    )

    print(f"\nTotal files: {len(results)}")
    print(f"Verified: {verified}")
    print(f"Failed: {len(results) - verified}")


output = (
    Path(__file__).resolve().parent
    / "output"
    / "evidence_integrity_results.json"
)

write_json(output, all_results)

print("\nResults saved to:")
print(output)

print("=" * 65)
