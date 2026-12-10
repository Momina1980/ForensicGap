from collections import Counter, defaultdict

from load_evidence import ENDPOINT, SANDBOX, load_evidence


HIVE_ALIASES = {
    "hkcu": "hkey_current_user",
    "hklm": "hkey_local_machine",
}


def registry_value_id(event, key_field):
    details = event.get("details") or {}
    key = details.get(key_field)
    value_name = details.get("value_name")

    if not isinstance(key, str) or not key or not isinstance(value_name, str):
        return None

    hive, _, subkey = key.replace("/", "\\").casefold().partition("\\")
    return HIVE_ALIASES.get(hive, hive), subkey, value_name.casefold()


def main():
    sandbox = load_evidence(SANDBOX)
    endpoint = load_evidence(ENDPOINT)

    if sandbox["case_id"] != endpoint["case_id"]:
        raise ValueError("The sandbox and endpoint case IDs differ.")

    endpoint_values = defaultdict(list)
    for event in endpoint["events"]:
        if event["category"] == "registry":
            value_id = registry_value_id(event, "key_path")
            if value_id is not None:
                endpoint_values[value_id].append(event)

    counts = Counter()
    for event in sandbox["events"]:
        if event["category"] != "registry":
            continue

        value_id = registry_value_id(event, "registry_key")
        if value_id is None:
            counts["missing_fields"] += 1
            continue

        candidates = endpoint_values.get(value_id, [])
        if not candidates:
            counts["no_candidate"] += 1
            continue

        counts["candidate_found"] += 1
        for candidate in candidates:
            sandbox_data = (event.get("details") or {}).get("registry_data")
            endpoint_data = (candidate.get("details") or {}).get("value_data")
            if sandbox_data is None or endpoint_data is None:
                data_result = "unavailable"
            else:
                data_result = "same" if sandbox_data == endpoint_data else "different"

            print(
                f"{event['event_id']} -> {candidate['event_id']} "
                f"| recorded data: {data_result} "
                f"| endpoint observation: {candidate.get('observation_type')}"
            )

    print(f"Sandbox records with a candidate: {counts['candidate_found']}")
    print(f"Sandbox records without a candidate: {counts['no_candidate']}")
    print(f"Sandbox records missing a key or value name: {counts['missing_fields']}")


if __name__ == "__main__":
    main()