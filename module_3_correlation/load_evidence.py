import json
import re
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
SANDBOX = ROOT / "module_1_sandbox/sandbox_parser/output/custom_sandbox_evidence.json"
ENDPOINT = ROOT / "module_2_endpoint/output/custom_endpoint_evidence.json"


def load_evidence(path):
    with path.open(encoding="utf-8-sig") as file:
        evidence = json.load(file)

    required = {"schema_version", "case_id", "sample", "analyses", "events"}
    missing = required.difference(evidence)
    if missing:
        raise ValueError(f"{path.name} is missing fields: {', '.join(sorted(missing))}")

    if evidence["schema_version"] != "1.0.0":
        raise ValueError(f"{path.name} uses an unsupported schema version.")
    if not isinstance(evidence["sample"], dict) or not isinstance(evidence["events"], list):
        raise ValueError(f"{path.name} must contain a sample object and an events list.")

    return evidence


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