import re
import ipaddress

from decimal import Decimal
from pathlib import Path
from collections import Counter
from urllib.parse import urlsplit

from sandbox_parser.utils.evidence_utils import (
    read_text,
    write_json
)


ANALYSIS_ID = "SYS_ANYRUN_001"

SAMPLE_NAME = "SysInternals[1].exe"
SAMPLE_PID = 320

TIME_PATTERN = re.compile(
    r"^(?:BEFORE|\+?[\d,.]+\s*(?:ms|s))$",
    re.IGNORECASE
)


def normalize_time(value):

    if value.upper() == "BEFORE":
        return None

    match = re.fullmatch(
        r"\+?([\d,.]+)\s*(ms|s)",
        value,
        re.IGNORECASE
    )

    if not match:
        raise ValueError(
            f"Invalid timestamp: {value}"
        )

    number = Decimal(
        match.group(1).replace(",", "")
    )

    if match.group(2).lower() == "s":
        number *= 1000

    return int(number)


def split_records(path):

    lines = read_text(path).splitlines()

    records = []
    current = None

    for line_number, line in enumerate(lines, 1):

        cleaned = line.strip().replace("**", "")

        if TIME_PATTERN.fullmatch(cleaned):

            if current is not None:
                records.append(current)

            current = {
                "time": cleaned,
                "start_line": line_number,
                "end_line": line_number,
                "lines": []
            }

        elif current is not None:

            current["end_line"] = line_number

            if cleaned:
                current["lines"].append(cleaned)

    if current is not None:
        records.append(current)

    if not records:
        raise ValueError(
            f"No records found in {path}"
        )

    return records


def attribution(pid, process_name):

    if pid is None or process_name is None:
        return "unknown"

    if (
        pid == SAMPLE_PID
        and process_name.casefold()
        == SAMPLE_NAME.casefold()
    ):
        return "sample_process"

    return "other_process"


def make_event(
    event_id,
    source_file,
    record,
    action,
    target,
    details,
    pid=None,
    process_name=None,
    observation_type="direct_event"
):

    details.update({
        "reported_time": record["time"],
        "before_analysis": (
            record["time"].upper() == "BEFORE"
        ),
        "process_attribution": attribution(
            pid, process_name
        ),
        "raw_record": "\n".join(
            [record["time"]] + record["lines"]
        )
    })

    return {
        "event_id": event_id,
        "analysis_id": ANALYSIS_ID,
        "evidence_source": "anyrun",
        "category": "network",
        "action": action,
        "target": target,
        "timestamp_utc": None,
        "relative_time_ms": normalize_time(
            record["time"]
        ),
        "process_name": process_name,
        "process_id": pid,
        "parent_process_id": None,
        "observation_type": observation_type,
        "source_file": source_file,
        "source_locator": (
            f"Lines {record['start_line']}-"
            f"{record['end_line']}"
        ),
        "details": details,
        "feature_ids": []
    }


def parse_http(base):

    source = "anyrun/logs/ANYRUN_HTTP_Requests.txt"

    events = []

    for index, record in enumerate(
        split_records(base / source), 1
    ):

        lines = record["lines"]

        if len(lines) < 7:
            raise ValueError(
                f"Incomplete HTTP record {index}"
            )

        pid = int(lines[3])
        process_name = lines[4]
        url = lines[5]

        details = {
            "protocol": lines[0],
            "method": lines[1],
            "response_status": lines[2],
            "domain": urlsplit(url).hostname,
            "reported_content_fields": lines[6:]
        }

        events.append(make_event(
            f"SYS_HTTP_{index:03d}",
            source,
            record,
            "http_request",
            url,
            details,
            pid,
            process_name
        ))

    return events


def parse_connections(base):

    source = "anyrun/logs/ANYRUN_Connections.txt"

    events = []

    for index, record in enumerate(
        split_records(base / source), 1
    ):

        lines = record["lines"]

        if len(lines) < 5:
            raise ValueError(
                f"Incomplete connection {index}"
            )

        protocol = lines[0]
        pid = int(lines[1])
        process_name = lines[2]
        ip = lines[3]
        port = int(lines[4])

        ipaddress.ip_address(ip)

        remaining = lines[5:]

        traffic = []
        metadata = []

        for value in remaining:

            if (
                value == "No Data"
                or re.fullmatch(
                    r"[\d.]+\s*[KMGT]?b",
                    value,
                    re.IGNORECASE
                )
            ):
                traffic.append(value)

            else:
                metadata.append(value)

        details = {
            "protocol": protocol,
            "destination_ip": ip,
            "destination_port": port,
            "domain": (
                metadata[0] if metadata else None
            ),
            "asn_label": (
                metadata[1]
                if len(metadata) > 1
                else None
            ),
            "reported_traffic_fields": traffic
        }

        events.append(make_event(
            f"SYS_CONN_{index:03d}",
            source,
            record,
            "network_connection",
            f"{ip}:{port}",
            details,
            pid,
            process_name
        ))

    return events


def parse_dns(base):

    source = "anyrun/logs/ANYRUN_DNS_Requests.txt"

    events = []

    for index, record in enumerate(
        split_records(base / source), 1
    ):

        lines = record["lines"]

        if len(lines) < 3:
            raise ValueError(
                f"Incomplete DNS record {index}"
            )

        status = lines[0]
        domain = lines[1]

        addresses = []
        other_fields = []

        for value in lines[2:]:

            try:
                ipaddress.ip_address(value)
                addresses.append(value)

            except ValueError:
                other_fields.append(value)

        details = {
            "request_status": status,
            "resolved_ips": addresses,
            "reported_response_fields": other_fields
        }

        events.append(make_event(
            f"SYS_DNS_{index:03d}",
            source,
            record,
            "dns_request",
            domain,
            details
        ))

    return events


def parse_threats(base):

    source = "anyrun/logs/ANYRUN_Network_Threats.txt"

    events = []

    for index, record in enumerate(
        split_records(base / source), 1
    ):

        lines = record["lines"]

        if len(lines) < 4:
            raise ValueError(
                f"Incomplete threat record {index}"
            )

        threat_class = lines[0]
        pid = int(lines[1])
        process_name = lines[2]
        message = "\n".join(lines[3:])

        details = {
            "reported_threat_class": threat_class,
            "detection_message": message,
            "independent_confirmation": False
        }

        events.append(make_event(
            f"SYS_NETTHREAT_{index:03d}",
            source,
            record,
            "network_threat_reported",
            message,
            details,
            pid,
            process_name,
            observation_type="behavioral_indicator"
        ))

    return events


def main():

    base = (
        Path(__file__).resolve().parents[2]
        / "sandbox_reports"
        / "sysinternals"
    )

    http = parse_http(base)
    connections = parse_connections(base)
    dns = parse_dns(base)
    threats = parse_threats(base)

    events = http + connections + dns + threats

    output = (
        Path(__file__).resolve().parents[1]
        / "output"
        / "sysinternals_network_events.json"
    )

    write_json(output, events)

    counts = Counter(
        event["details"]["process_attribution"]
        for event in events
    )

    before_count = sum(
        event["details"]["before_analysis"]
        for event in events
    )

    print("=" * 60)
    print("ForensicGap - SysInternals Network Parser")
    print("=" * 60)

    print(f"HTTP requests: {len(http)}")
    print(f"Connections: {len(connections)}")
    print(f"DNS requests: {len(dns)}")
    print(f"Network threats: {len(threats)}")

    print("-" * 60)
    print(f"Total network observations: {len(events)}")

    print("\nProcess attribution:")

    for category, count in counts.items():
        print(f"{category}: {count}")

    print(f"\nPre-analysis records: {before_count}")
    print(f"Output: {output}")


if __name__ == "__main__":
    main()