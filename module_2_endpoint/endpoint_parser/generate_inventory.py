
from datetime import datetime, timezone
from pathlib import Path

from endpoint_parser.utils.evidence_utils import (
    calculate_sha256,
    write_json
)


BASE = Path(__file__).resolve().parent

ROOT = BASE.parent

CASES_ROOT = ROOT / "cases"

OUTPUT = ROOT / "output"

ARTIFACT_INVENTORY = OUTPUT / "artifact_inventory.json"

CASE_NAMES = ["custom", "sysinternals"]


def relative_to_root(file_path):
    return Path(file_path).resolve().relative_to(
        ROOT.resolve()
    ).as_posix()


def file_group(file_path):
    file_path = Path(file_path).resolve()
    case_root = CASES_ROOT.resolve()

    if file_path.is_relative_to(case_root):
        parts = file_path.relative_to(
            case_root
        ).parts

        if parts:
            return f"case:{parts[0]}"

    if file_path.is_relative_to(OUTPUT.resolve()):
        return "output"

    return "other"


def collect_files():
    files = set()

    for case_name in CASE_NAMES:
        case_root = CASES_ROOT / case_name

        if not case_root.is_dir():
            continue

        files.update(
            path
            for path in case_root.rglob("*")
            if path.is_file()
            and path.name != ".gitkeep"
        )

    if OUTPUT.is_dir():
        files.update(
            path
            for path in OUTPUT.glob("*.json")
            if path.is_file()
            and path.resolve() != ARTIFACT_INVENTORY.resolve()
        )

    return sorted(
        files,
        key=lambda path: relative_to_root(path)
    )


def build_inventory():
    records = []

    for file_path in collect_files():
        records.append({
            "path": relative_to_root(file_path),
            "group": file_group(file_path),
            "size_bytes": file_path.stat().st_size,
            "sha256": calculate_sha256(file_path)
        })

    return {
        "schema_version": "1.0.0",
        "module": "module_2_endpoint",
        "generated_utc": datetime.now(
            timezone.utc
        ).isoformat().replace("+00:00", "Z"),
        "algorithm": "SHA-256",
        "root": ROOT.name,
        "file_count": len(records),
        "total_size_bytes": sum(
            record["size_bytes"]
            for record in records
        ),
        "files": records
    }


def main():
    print("=" * 65)
    print("ForensicGap - Module 2 Artifact Inventory")
    print("=" * 65)

    inventory = build_inventory()

    write_json(ARTIFACT_INVENTORY, inventory)

    print("Algorithm:", inventory["algorithm"])
    print("Files hashed:", inventory["file_count"])
    print(
        "Total bytes:",
        inventory["total_size_bytes"]
    )

    for group in [
        "case:custom",
        "case:sysinternals",
        "output"
    ]:
        count = sum(
            1
            for record in inventory["files"]
            if record["group"] == group
        )

        print(f"{group}: {count}")

    print("\nFinal output:")
    print(ARTIFACT_INVENTORY)
    print("=" * 65)


if __name__ == "__main__":
    main()
