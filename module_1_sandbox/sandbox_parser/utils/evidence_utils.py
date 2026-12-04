
from pathlib import Path
import hashlib
import json
import csv


# Calculate SHA-256 of an evidence file
def calculate_sha256(file_path):
    file_path = Path(file_path)
    sha256 = hashlib.sha256()

    with file_path.open("rb") as file:
        for block in iter(lambda: file.read(65536), b""):
            sha256.update(block)

    return sha256.hexdigest()


# Read text evidence
def read_text(file_path):
    file_path = Path(file_path)

    return file_path.read_text(
        encoding="utf-8-sig"
    )


# Read JSON evidence
def read_json(file_path):
    return json.loads(read_text(file_path))


# Read JSONL evidence
def read_jsonl(file_path):
    records = []

    for line_number, line in enumerate(
        read_text(file_path).splitlines(), start=1
    ):
        if line.strip():
            try:
                records.append(json.loads(line))
            except json.JSONDecodeError as error:
                raise ValueError(
                    f"Invalid JSON at line {line_number}"
                ) from error

    return records


# Write normalized JSON
def write_json(file_path, data):
    file_path = Path(file_path)

    file_path.parent.mkdir(
        parents=True,
        exist_ok=True
    )

    with file_path.open(
        "w", encoding="utf-8"
    ) as file:
        json.dump(
            data,
            file,
            indent=4,
            ensure_ascii=False
        )


# Verify collected evidence against its inventory
def verify_inventory(evidence_directory):
    root = Path(evidence_directory).resolve()

    inventory_path = (
        root / "Evidence_SHA256_Inventory.csv"
    )

    results = []

    with inventory_path.open(
        "r", encoding="utf-8-sig", newline=""
    ) as file:

        reader = csv.DictReader(file)

        for row in reader:
            relative_path = row["File"]
            evidence_file = (root / relative_path).resolve()

            expected_hash = row["SHA256"].lower()
            expected_size = int(row["SizeBytes"])

            result = {
                "file": relative_path,
                "expected_sha256": expected_hash,
                "actual_sha256": None,
                "status": None
            }

            if not evidence_file.is_relative_to(root):
                result["status"] = "INVALID_PATH"

            elif not evidence_file.is_file():
                result["status"] = "MISSING"

            else:
                actual_hash = calculate_sha256(
                    evidence_file
                )

                result["actual_sha256"] = actual_hash

                if (
                    actual_hash == expected_hash
                    and evidence_file.stat().st_size
                    == expected_size
                ):
                    result["status"] = "VERIFIED"
                else:
                    result["status"] = "MISMATCH"

            results.append(result)

    return results
