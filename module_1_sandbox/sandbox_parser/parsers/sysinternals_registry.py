import re
from pathlib import Path

from sandbox_parser.utils.evidence_utils import read_text


def parse_registry(path):
    lines = read_text(path).splitlines()

    events = []
    positions = [
        i for i, line in enumerate(lines)
        if re.fullmatch(r"\+\d+\s*ms", line.strip())
    ]

    for index, start in enumerate(positions):
        end = (
            positions[index + 1]
            if index + 1 < len(positions)
            else len(lines)
        )

        record = lines[start:end]

        if len(record) < 5:
            raise ValueError(
                f"Incomplete registry record at line {start + 1}"
            )

        events.append({
            "event_id": f"SYS_REG_{index + 1:03d}",
            "analysis_id": "SYS_ANYRUN_001",
            "evidence_source": "anyrun",
            "category": "registry",
            "action": record[1].strip().lower(),
            "target": record[3].strip(),
            "relative_time_ms": int(
                re.search(r"\d+", record[0]).group()
            ),
            "process_name": None,
            "process_id": None,
            "observation_type": "direct_event",
            "source_file": "anyrun/logs/ANYRUN_Registry_Events.txt",
            "source_locator": f"lines {start + 1}-{end}",
            "details": {
                "value_name": record[2].strip(),
                "value_data": "\n".join(record[4:]).strip(),
                "raw_record": "\n".join(record),
                "process_attribution": "unknown"
            },
            "feature_ids": []
        })

    return events


if __name__ == "__main__":
    import json

    path = Path(
        "sandbox_reports/sysinternals/anyrun/logs/"
        "ANYRUN_Registry_Events.txt"
    )

    events = parse_registry(path)

    output = Path(
        "sandbox_parser/output/sysinternals_registry_events.json"
    )

    output.parent.mkdir(parents=True, exist_ok=True)

    output.write_text(
        json.dumps(events, indent=2),
        encoding="utf-8"
    )

    print(f"Registry events extracted: {len(events)}")
    print(f"Output: {output}")