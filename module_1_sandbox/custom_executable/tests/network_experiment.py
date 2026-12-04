
import json
import threading
import urllib.request

from datetime import datetime, timezone
from http.server import HTTPServer, BaseHTTPRequestHandler
from pathlib import Path

HOST = "127.0.0.1"

PROMPT = "Summarize the synthetic Nebula document."

RESPONSE = (
    "The Nebula document contains "
    "synthetic forensic test data."
)

PROJECT = Path(__file__).resolve().parent.parent

run_id = datetime.now(timezone.utc).strftime(
    "FG_MOCK_AI_%Y%m%d_%H%M%S_%f"
)

request_id = "NEBULA_" + run_id

output = PROJECT / "network_experiments" / run_id
output.mkdir(parents=True)

events = []


def utc_now():
    return datetime.now(timezone.utc).isoformat()


def log_event(feature, action, **details):
    events.append({
        "run_id": run_id,
        "sequence": len(events) + 1,
        "feature_id": feature,
        "timestamp_utc": utc_now(),
        "evidence_source": "controlled_mock_experiment",
        "action": action,
        **details
    })


class MockAIHandler(BaseHTTPRequestHandler):

    def do_GET(self):

        if self.path != "/nebula-test":
            self.send_error(404)
            return

        log_event(
            "F13",
            "local_request_received",
            source_address=self.client_address[0],
            source_port=self.client_address[1],
            protocol="HTTP/TCP"
        )

        result = {
            "simulation": True,
            "request_id": request_id,
            "model": "ForensicGap-MockAI",
            "prompt": PROMPT,
            "response": RESPONSE,
            "selected_action": "generate_summary",
            "external_api_called": False
        }

        body = json.dumps(result).encode("utf-8")

        self.send_response(200)
        self.send_header(
            "Content-Type", "application/json"
        )
        self.send_header(
            "Content-Length", str(len(body))
        )
        self.end_headers()

        self.wfile.write(body)

        log_event(
            "F24",
            "mock_ai_response_sent",
            request_id=request_id,
            response_source="predefined_test_response"
        )


server = HTTPServer((HOST, 0), MockAIHandler)
server.timeout = 5

port = server.server_address[1]

worker = threading.Thread(
    target=server.handle_request
)

try:

    log_event(
        "F13",
        "local_service_initialized",
        address=HOST,
        port=port
    )

    worker.start()

    opener = urllib.request.build_opener(
        urllib.request.ProxyHandler({})
    )

    with opener.open(
        f"http://{HOST}:{port}/nebula-test",
        timeout=5
    ) as response:

        result = json.loads(
            response.read().decode("utf-8")
        )

        status = response.status

    success = (
        status == 200
        and result["request_id"] == request_id
        and result["response"] == RESPONSE
    )

    log_event(
        "F13",
        "local_response_verified",
        destination_address=HOST,
        destination_port=port,
        http_status=status,
        success=success
    )

    log_event(
        "F24",
        "mock_ai_interaction_verified",
        request_id=request_id,
        success=success
    )

    (output / "AI_API_Trace.json").write_text(
        json.dumps(result, indent=2),
        encoding="utf-8"
    )

    print("[INFO] Run ID:", run_id)
    print("[INFO] Local address:", HOST)
    print("[INFO] Local port:", port)
    print("[INFO] Request ID:", request_id)
    print("[INFO] Prompt:", PROMPT)
    print("[INFO] Response:", result["response"])
    print("[INFO] Verification:", success)

finally:

    worker.join(timeout=6)
    server.server_close()

    with (
        output / "Nebula_API_Network_Trace.jsonl"
    ).open("w", encoding="utf-8") as file:

        for event in events:
            file.write(json.dumps(event) + "\n")

    print("[INFO] Evidence saved:", output)
