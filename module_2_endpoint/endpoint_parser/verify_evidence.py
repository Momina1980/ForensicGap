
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

        inventory = (
            case_root / "Evidence_SHA256_Inventory.csv"
        )

        if not inventory.is_file():

            print(
                "[SKIP] Inventory not found:",
                inventory
            )

            all_results[case_name] = {
                "inventory": str(inventory),
                "status": "INVENTORY_MISSING",
                "files": []
            }

            continue

        results = verify_inventory(case_root)

        all_results[case_name] = {
            "inventory": str(inventory),
            "status": "CHECKED",
            "files": results
        }

        for result in results:

            print(
                f"[{result['status']}] "
                f"{result['file']}"
            )

        verified = sum(
            result["status"] == "VERIFIED"
            for result in results
        )

        print(f"\nTotal files: {len(results)}")
        print(f"Verified: {verified}")
        print(
            f"Failed: {len(results) - verified}"
        )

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
