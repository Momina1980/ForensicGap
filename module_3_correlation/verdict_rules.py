"""Evidence rules shared by the correlation reports."""

from ipaddress import ip_address

from match_files import evidence_reference


VERIFIED_STATUS_BY_CASE = {
    "FG_CUSTOM_001": "verified_in_vm_hash",
    "FG_SYSINTERNALS_001": "verified_in_image_hash",
}


def verified_sample_hash(sandbox, endpoint, identity):
    sandbox_hash = sandbox["sample"]["sha256"].lower()
    if (
        sandbox["case_id"] == endpoint["case_id"]
        and identity["status"] == VERIFIED_STATUS_BY_CASE.get(sandbox["case_id"])
        and isinstance(identity["source"], str)
        and identity["source"].strip()
        and sandbox_hash == endpoint["sample"]["sha256"].lower()
    ):
        return sandbox_hash
    return None


def attributed_direct_event(event, sample_hash):
    details = event.get("details") or {}
    return bool(
        sample_hash
        and event.get("observation_type") == "direct_event"
        and str(details.get("process_sha256") or "").lower() == sample_hash
    )


def evaluate_registry_write(sandbox, matches, sample_hash):
    """Verify matching writes and require an explicit operation link for conflicts."""
    details = sandbox.get("details") or {}
    value = details.get("value_data", details.get("registry_data"))
    operation_id = details.get("correlation_id")
    supporting = []
    conflicting = []
    for event in matches:
        endpoint_details = event.get("details") or {}
        recorded = endpoint_details.get("value_data")
        if (
            event.get("action") != "registry_value_written"
            or not attributed_direct_event(event, sample_hash)
            or recorded is None
            or value is None
        ):
            continue
        if type(recorded) is type(value) and recorded == value:
            supporting.append(evidence_reference(event))
        elif operation_id and operation_id == endpoint_details.get("correlation_id"):
            conflicting.append(evidence_reference(event))

    if conflicting and not supporting:
        return "Contradicted", "A linked, sample-attributed write recorded different value data.", conflicting
    if supporting and not conflicting:
        return "Verified", "A sample-attributed registry write recorded matching value data.", supporting
    if conflicting:
        return "Unverified", "Linked records contain conflicting accounts of the write.", []
    return "Unverified", "Comparable sample-attributed write evidence is unavailable.", []


def normalized_host(value):
    return str(value or "").strip().rstrip(".").casefold()


def network_keys(event):
    details = event.get("details") or {}
    action = event.get("action")
    if action in {"dns_request", "dns_query_observed"}:
        hostname = normalized_host(details.get("query_name") or (
            event.get("target") if action == "dns_request" else None
        ))
        return {("dns_query", hostname)} if hostname else set()

    if action not in {"network_connection", "network_connection_observed", "http_request"}:
        return set()
    keys = set()
    ip = details.get("destination_ip")
    if ip:
        try:
            keys.add(("destination_ip", str(ip_address(ip))))
        except ValueError:
            pass
    host = normalized_host(details.get("destination_hostname") or details.get("domain"))
    if host:
        keys.add(("destination_hostname", host))
    return keys


def endpoint_only_rows(sandbox_events, endpoint_events, sample_hash):
    """Report attributed operations absent from comparable sandbox coverage."""
    sandbox_keys = {key for event in sandbox_events for key in network_keys(event)}
    comparable_types = {kind for kind, _ in sandbox_keys}
    rows = []
    for event in endpoint_events:
        if not attributed_direct_event(event, sample_hash):
            continue
        keys = {key for key in network_keys(event) if key[0] in comparable_types}
        if keys and keys.isdisjoint(sandbox_keys):
            rows.append({
                "category": "network",
                "status": "Endpoint-only",
                "reason": "An attributed endpoint network observation has no matching key in the comparable sandbox export.",
                "endpoint_evidence": [evidence_reference(event)],
            })
    return rows
