from pathlib import Path, PureWindowsPath
import re

from sandbox_parser.utils.evidence_utils import (
    read_text,
    write_json
)

ANALYSIS_ID = "SYS_ANYRUN_001"

SOURCE_FILE = (
    "anyrun/logs/ANYRUN_Modified_Files.txt"
)


def parse_filesystem(file_path):

    raw_text = read_text(file_path)
    text = raw_text.replace("**", "")

    timestamp_pattern = re.compile(
        r"(?m)^\s*\+?([\d,]+)\s*ms\s*$"
    )

    matches = list(timestamp_pattern.finditer(text))

    events = []
    unparsed_records = []

    for index, match in enumerate(matches):

        start = match.end()

        end = (
            matches[index + 1].start()
            if index + 1 < len(matches)
            else len(text)
        )

        block = text[start:end]

        lines = [
            line.strip()
            for line in block.splitlines()
            if line.strip()
        ]

        if len(lines) != 4:
            unparsed_records.append(index + 1)
            continue

        relative_time = int(
            match.group(1).replace(",", "")
        )

        file_type = lines[0]
        reported_size = lines[1]
        file_path_value = lines[2]
        file_hash = lines[3].lower()

        if not re.fullmatch(
            r"[a-f0-9]{32}", file_hash
        ):
            unparsed_records.append(index + 1)
            continue

        file_name = PureWindowsPath(
            file_path_value
        ).name

        size_match = re.fullmatch(
            r"(\d+)\s*(?:b|bytes?)",
            reported_size,
            re.IGNORECASE
        )

        size_bytes = (
            int(size_match.group(1))
            if size_match
            else None
        )

        event = {
            "event_id": f"SYS_FS_{index + 1:03d}",
            "analysis_id": ANALYSIS_ID,
            "evidence_source": "anyrun",
            "category": "filesystem",
            "action": "modified_file_observed",
            "timestamp_utc": None,
            "relative_time_ms": relative_time,
            "process_name": None,
            "process_id": None,
            "parent_process_id": None,
            "target": file_path_value,
            "observation_type": "artifact_metadata",
            "source_file": SOURCE_FILE,
            "source_locator": (
                f"Modified files record {index + 1}"
            ),
            "details": {
                "file_name": file_name,
                "file_type": file_type,
                "size_bytes": size_bytes,
                "reported_size": reported_size,
                "hash": file_hash,
                "hash_algorithm": "MD5",
                "process_attribution": "unknown",
                "raw_record": text[
                    match.start():end
                ].strip()
            },
            "feature_ids": []
        }

        events.append(event)

    if unparsed_records:
        raise ValueError(
            f"Unparsed filesystem records: "
            f"{unparsed_records}"
        )

    if not events:
        raise ValueError(
            "No filesystem records extracted"
        )

    return events


def main():

    base = (
        Path(__file__).resolve().parents[2]
        / "sandbox_reports"
        / "sysinternals"
    )

    events = parse_filesystem(base / SOURCE_FILE)

    output_file = (
        Path(__file__).resolve().parents[1]
        / "output"
        / "sysinternals_filesystem_events.json"
    )

    write_json(output_file, events)

    print("=" * 65)
    print("ForensicGap - SysInternals Filesystem Parser")
    print("=" * 65)

    for event in events:

        details = event["details"]

        print(
            f"[{event['event_id']}] "
            f"{details['file_name']} | "
            f"{details['reported_size']}"
        )

    print("-" * 65)
    print(f"Total extracted records: {len(events)}")
    print(f"Output saved to: {output_file}")


if __name__ == "__main__":
    main()