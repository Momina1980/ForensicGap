import json
import re
from functools import cache
from pathlib import Path

from jsonschema import Draft202012Validator, ValidationError


ROOT = Path(__file__).resolve().parents[1]
SANDBOX = ROOT / "module_1_sandbox/sandbox_parser/output/custom_sandbox_evidence.json"
ENDPOINT = ROOT / "module_2_endpoint/output/custom_endpoint_evidence.json"
ENDPOINT_SUMMARY = ROOT / "module_2_endpoint/output/endpoint_evidence_summary.json"


SCHEMA = ROOT / "module_1_sandbox/sandbox_parser/schemas/sandbox_evidence.schema.json"


@cache
def evidence_validator():
    with SCHEMA.open(encoding="utf-8-sig") as file:
        schema = json.load(file)
    Draft202012Validator.check_schema(schema)
    return Draft202012Validator(
        schema, format_checker=Draft202012Validator.FORMAT_CHECKER
    )


def unique_ids(records, field, filename):
    seen = set()
    for index, record in enumerate(records):
        value = record[field]
        if not value.strip():
            raise ValueError(f"{filename}: empty {field} at record {index}.")
        if value in seen:
            raise ValueError(f"{filename}: duplicate {field} {value!r}.")
        seen.add(value)
    return seen


def validate_references(evidence, filename):
    analysis_ids = unique_ids(evidence["analyses"], "analysis_id", filename)
    unique_ids(evidence["events"], "event_id", filename)
    for event in evidence["events"]:
        if event["analysis_id"] not in analysis_ids:
            raise ValueError(
                f"{filename}: event {event['event_id']!r} references "
                f"unknown analysis_id {event['analysis_id']!r}."
            )


def load_evidence(path):
    with path.open(encoding="utf-8-sig") as file:
        evidence = json.load(file)

    try:
        evidence_validator().validate(evidence)
    except ValidationError as error:
        raise ValueError(f"{path.name} {error.json_path}: {error.message}") from error
    validate_references(evidence, path.name)

    return evidence


def require_matching_recorded_hashes(sandbox, endpoint):
    """Reject incompatible Case 1 inputs before calculating results."""
    hashes = []
    for label, evidence in (("Sandbox", sandbox), ("Endpoint", endpoint)):
        value = evidence["sample"].get("sha256")
        if not isinstance(value, str) or not re.fullmatch(r"[0-9a-fA-F]{64}", value):
            raise ValueError(f"{label} evidence lacks a valid recorded sample SHA-256.")
        hashes.append(value.lower())
    if hashes[0] != hashes[1]:
        raise ValueError("Case 1 recorded sample SHA-256 values differ.")


def endpoint_identity_metadata(case_name, endpoint):
    """Read documented provenance for this case and recorded sample hash."""
    with ENDPOINT_SUMMARY.open(encoding="utf-8-sig") as file:
        case = json.load(file)["cases"][case_name]

    if case["case_id"] != endpoint["case_id"]:
        raise ValueError("Endpoint summary and evidence case IDs differ.")

    identity = case.get("identity_verification") or {}
    summary_hash = identity.get("sha256")
    endpoint_hash = endpoint["sample"].get("sha256")
    if summary_hash and summary_hash.lower() != (endpoint_hash or "").lower():
        raise ValueError("Endpoint summary and evidence SHA-256 values differ.")
    return {
        "status": identity.get("status") or "undocumented",
        "source": identity.get("source"),
        "verification_basis": identity.get("verification_basis"),
        "recorded_sha256": endpoint_hash,
        "reference_sha256": identity.get("reference_sha256"),
        "identity_evidence": case.get("identity_evidence"),
        "time_basis": case.get("time_basis"),
    }


def main():
    sandbox = load_evidence(SANDBOX)
    endpoint = load_evidence(ENDPOINT)

    if sandbox["case_id"] != endpoint["case_id"]:
        raise ValueError("The sandbox and endpoint case IDs differ.")

    sandbox_hash = sandbox["sample"].get("sha256") or ""
    endpoint_hash = endpoint["sample"].get("sha256") or ""

    if any(re.fullmatch(r"[0-9a-fA-F]{64}", value) is None
           for value in (sandbox_hash, endpoint_hash)):
        hash_status = "missing or invalid SHA-256"
    elif sandbox_hash.lower() == endpoint_hash.lower():
        hash_status = "match"
    else:
        hash_status = "mismatch"

    print(f"Case ID: {sandbox['case_id']}")
    print(f"Sandbox observations: {len(sandbox['events'])}")
    print(f"Endpoint observations: {len(endpoint['events'])}")
    print(f"Recorded sample hashes: {hash_status}")


if __name__ == "__main__":
    main()