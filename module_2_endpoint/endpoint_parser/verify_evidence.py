
from pathlib import Path

from jsonschema import Draft202012Validator, FormatChecker

from endpoint_parser.utils.evidence_utils import (
    read_json,
    verify_inventory,
    write_json
)


BASE = Path(__file__).resolve().parent

ROOT = BASE.parent

OUTPUT = ROOT / "output"

SCHEMA = (
    BASE
    / "schemas"
    / "sandbox_evidence.schema.json"
)

CASES = {
    "custom": ROOT / "cases" / "custom",
    "sysinternals": ROOT / "cases" / "sysinternals"
}

EVIDENCE_FILES = {
    "custom": (
        OUTPUT / "custom_endpoint_evidence.json"
    ),
    "sysinternals": (
        OUTPUT / "sysinternals_endpoint_evidence.json"
    )
}


def validate_document(document, schema):

    Draft202012Validator.check_schema(schema)

    validator = Draft202012Validator(
        schema,
        format_checker=FormatChecker()
    )

    errors = list(validator.iter_errors(document))

    if errors:

        print("\n--- VALIDATION ERRORS ---")

        for error in errors:

            location = "/".join(
                str(part)
                for part in error.absolute_path
            )

            print(
                f"{location}: {error.message}"
            )

        raise ValueError(
            f"Schema validation failed: "
            f"{len(errors)} errors"
        )

    print("JSON schema validation: PASSED")


def verify_case(case_name, case_root):
    case_root = Path(case_root).resolve()

    inventory = (
        case_root / "Evidence_SHA256_Inventory.csv"
    )

    if not inventory.is_file():

        return {
            "case_name": case_name,
            "inventory": str(inventory),
            "status": "INVENTORY_MISSING",
            "files": [],
            "total_files": 0,
            "verified_files": 0,
            "failed_files": 0
        }

    results = verify_inventory(case_root)

    verified = sum(
        result["status"] == "VERIFIED"
        for result in results
    )

    if len(results) == 0:
        status = "EMPTY"
    elif verified == len(results):
        status = "VERIFIED"
    else:
        status = "FAILED"

    return {
        "case_name": case_name,
        "inventory": str(inventory),
        "status": status,
        "files": results,
        "total_files": len(results),
        "verified_files": verified,
        "failed_files": len(results) - verified
    }


def main():

    print("=" * 65)

    print(
        "ForensicGap - Module 2 Evidence Integrity "
        "Verification"
    )

    print("=" * 65)

    schema = read_json(SCHEMA)

    all_results = {}

    for case_name, case_root in CASES.items():

        print(f"\nCase: {case_name}")
        print("-" * 65)

        result = verify_case(case_name, case_root)

        all_results[case_name] = result

        for file_result in result["files"]:

            print(
                f"[{file_result['status']}] "
                f"{file_result['file']}"
            )

        print(f"\nTotal files: {result['total_files']}")
        print(f"Verified: {result['verified_files']}")
        print(f"Failed: {result['failed_files']}")
        print(f"Case status: {result['status']}")

    for case_name, evidence_file in EVIDENCE_FILES.items():

        print(f"\nEvidence document: {case_name}")
        print("-" * 65)

        if not evidence_file.is_file():

            print(
                "[SKIP] Evidence file not found:",
                evidence_file
            )

            continue

        validate_document(
            read_json(evidence_file),
            schema
        )

    output_file = (
        OUTPUT / "evidence_integrity_results.json"
    )

    write_json(output_file, all_results)

    print("\nResults saved to:")
    print(output_file)

    print("=" * 65)


if __name__ == "__main__":
    main()
