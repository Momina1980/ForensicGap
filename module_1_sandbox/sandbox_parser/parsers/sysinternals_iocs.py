import json
from pathlib import Path
from collections import Counter

from sandbox_parser.utils.evidence_utils import read_json


EXPECTED_SHA256 = (
    "72e6d1728a546c2f3ee32c063ed09fa6"
    "ba8c46ac33b0dd2e354087c1ad26ef48"
)


def parse_iocs(path):
    raw = read_json(path)

    indicators = []
    counter = 0

    for category, records in raw.items():
        for index, record in enumerate(records):
            counter += 1

            indicators.append({
                "indicator_id": f"SYS_IOC_{counter:03d}",
                "analysis_id": "SYS_ANYRUN_001",
                "evidence_source": "anyrun",
                "category": category,
                "indicator_type": record.get("type"),
                "value": record.get("ioc"),
                "name": record.get("name"),
                "reported_reputation": record.get("reputation"),
                "discovering_entry_id": record.get(
                    "discoveringEntryId"
                ),
                "source_file": "anyrun/metadata/iocs.json",
                "source_locator": f"{category}[{index}]",
                "process_attribution": "unknown",
                "observation_type": "artifact_metadata",
                "raw_record": record
            })

    identities = [
        item["value"].lower()
        for item in indicators
        if item["category"] == "Main object"
        and item["indicator_type"] == "sha256"
        and isinstance(item["value"], str)
    ]

    if EXPECTED_SHA256 not in identities:
        raise ValueError("Sample SHA-256 mismatch")

    return indicators


if __name__ == "__main__":
    path = Path(
        "sandbox_reports/sysinternals/anyrun/metadata/iocs.json"
    )

    indicators = parse_iocs(path)

    output = Path(
        "sandbox_parser/output/sysinternals_iocs.json"
    )

    output.parent.mkdir(parents=True, exist_ok=True)

    output.write_text(
        json.dumps(indicators, indent=2),
        encoding="utf-8"
    )

    counts = Counter(
        item["indicator_type"] for item in indicators
    )

    print("Sample identity: VERIFIED")
    print(f"Total indicators: {len(indicators)}")

    for kind, count in counts.items():
        print(f"{kind}: {count}")

    print(f"Output: {output}")