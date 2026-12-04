
from pathlib import Path, PureWindowsPath
import re

from sandbox_parser.utils.evidence_utils import (
    read_text,
    write_json
)


ANALYSIS_ID = "ANYRUN_WIN10_001"

SOURCE_FILE = (
    "anyrun_windows10/logs/"
    "ANYRUN_Modified_Files.txt"
)


FEATURE_MAPPING = {
    "Experiment_Profile.json": ["F15"],
    "Operation_BlueTrace.txt": ["F04", "F06"],
    "BlueTrace_Replica.txt": ["F07"],
    "BlueTrace_Archived.txt": ["F08"],
    "FG_TemporaryTrace.txt": ["F09"],
    "Project_Nebula_Report.txt": ["F18"],
    "Integrity_Before.txt": ["F21"],
    "Integrity_After.txt": ["F21"],
    "Integrity_Manifest.txt": ["F21"],
    "Nebula_Evidence_Archive.txt.gz": ["F18"],
    "Experiment_Summary.json": ["F15"],
    "ground_truth.jsonl": ["F15"],
    "AI_Prompt_Trace.json": ["F24"],
    "AI_Generated_Analysis.txt": ["F25"],
    "AI_Decision_Provenance.txt": ["F25"]
}


def parse_filesystem(file_path):

    raw_text = read_text(file_path)

    # Remove Markdown formatting from copied records
    text = raw_text.replace("**", "")

    # Locate individual timestamp-based records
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

        if len(lines) < 4:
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

        # Convert exact byte sizes only.
        # Rounded KB values are preserved as reported.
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

        run_match = re.search(
            r"FG_Run_\d+_\d+",
            file_path_value
        )

        run_id = (
            run_match.group(0)
            if run_match
            else None
        )

        event = {
            "event_id": f"AR-FS-{index + 1:03d}",

            "analysis_id": ANALYSIS_ID,

            "evidence_source": "anyrun",

            "category": "filesystem",

            "action": "modified_file_observed",

            "timestamp_utc": None,

            "relative_time_ms": relative_time,

            "process_name": "ForensicGap_Test.exe",

            "process_id": 2932,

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

                "run_id": run_id
            },

            "feature_ids": FEATURE_MAPPING.get(
                file_name, []
            )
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
        / "custom_executable"
    )

    input_file = base / SOURCE_FILE

    events = parse_filesystem(input_file)

    output_file = (
        Path(__file__).resolve().parents[1]
        / "output"
        / "anyrun_filesystem_events.json"
    )

    write_json(output_file, events)

    print("=" * 65)
    print("ForensicGap - ANY.RUN Filesystem Parser")
    print("=" * 65)

    for event in events:

        details = event["details"]

        features = ", ".join(
            event["feature_ids"]
        )

        print(
            f"[{event['event_id']}] "
            f"{details['file_name']} | "
            f"{details['reported_size']} | "
            f"{features}"
        )

    print("-" * 65)

    print(f"Total extracted records: {len(events)}")

    print(f"Output saved to: {output_file}")


if __name__ == "__main__":
    main()
