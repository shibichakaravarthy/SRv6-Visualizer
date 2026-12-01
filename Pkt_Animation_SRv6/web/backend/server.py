"""Loopback-only web server and serialized live lab capture jobs."""

import ipaddress
import json
import signal
import subprocess
import sys
import threading
import uuid
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

from main import ROOT, build_studio, latest_phase4, make_view

DIST = ROOT / "web/frontend/dist"
PYTHON = (
    str(ROOT / ".venv/bin/python")
    if (ROOT / ".venv/bin/python").exists()
    else sys.executable
)
CLEANUP_SECONDS = 120
lock = threading.Lock()
job: dict | None = None
worker = None
process = None
stopping = threading.Event()


def update(**values):
    with lock:
        if job is not None:
            job.update(values)


def command(args, timeout=600):
    global process
    if stopping.is_set():
        raise RuntimeError("Server stopping; job cancelled.")
    process = subprocess.Popen(
        [str(a) for a in args],
        cwd=ROOT,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
    )
    try:
        output, _ = process.communicate(timeout=timeout)
    except subprocess.TimeoutExpired:
        # SIGINT lets Phase 2's finally block stop its capture helpers; give it a bounded
        # time, then kill (Phase 2 also removes leftovers on its next start).
        process.send_signal(signal.SIGINT)
        try:
            output, _ = process.communicate(timeout=CLEANUP_SECONDS)
        except subprocess.TimeoutExpired:
            process.kill()
            output, _ = process.communicate()
        raise RuntimeError("Command timed out: " + output[-3000:])
    finally:
        completed = process
        process = None
    if stopping.is_set():
        raise RuntimeError("Server stopping; job cancelled.")
    return completed.returncode, output


def phase(number, *args, accept_incomplete=False):
    code, output = command([PYTHON, ROOT / f"lab/src/phase{number}.py", *args])
    if code not in ([0, 2] if accept_incomplete else [0]):
        raise RuntimeError(f"Phase {number} failed: {output[-4000:]}")
    return code


def routing_evidence(view):
    """Compare actual LSP versions and selected routes, never fabricated exchanges."""
    checks, signatures = [], {}
    routers = {
        n["id"]
        for n in view["nodes"]
        if n["results"].get("frr_isis_database", {}).get("status") == "ok"
    }
    for node in view["nodes"]:
        results = node["results"]
        if results.get("frr_isis_database", {}).get("status") != "ok":
            if node["role"] == "router":
                checks.append(
                    {
                        "node": node["id"],
                        "ready": False,
                        "detail": "IS-IS database unavailable",
                    }
                )
            continue
        database = results["frr_isis_database"].get("data") or {}
        lsps = [
            lsp
            for area in database.get("areas", [])
            for level in area.get("levels", [])
            for lsp in level.get("lsps", [])
        ]
        neighbors = results.get("frr_isis_neighbors", {})
        circuits = [
            c
            for a in (neighbors.get("data") or {}).get("areas", [])
            for c in a.get("circuits", [])
            if c.get("adj")
        ]
        routes = results.get("frr_ipv6_routes", {})
        installed = [
            (prefix, r)
            for prefix, entries in (routes.get("data") or {}).items()
            for r in entries
            if r.get("installed") and r.get("selected")
        ]
        expected_ports = {
            l["source_interface"]
            if l["source"] == node["id"]
            else l["target_interface"]
            for l in view["links"]
            if node["id"] in (l["source"], l["target"])
            and l["source"] in routers
            and l["target"] in routers
        }
        missing = sorted(
            expected_ports
            - {c.get("interface") for c in circuits if c.get("state") == "Up"}
        )
        ready = not missing and bool(
            lsps
            and circuits
            and installed
            and neighbors.get("status") == "ok"
            and routes.get("status") == "ok"
            and all(c.get("state") == "Up" for c in circuits)
        )
        checks.append(
            {
                "node": node["id"],
                "ready": ready,
                "advertisements": len(lsps),
                "neighbors": len(circuits),
                "routes": len(installed),
                "detail": ("Missing Up adjacencies: " + ", ".join(missing))
                if missing
                else "IS-IS database, adjacencies and installed routes",
            }
        )
        signatures[node["id"]] = {
            "lsps": sorted(
                (
                    l.get("lsp", {}).get("id", ""),
                    l.get("seqNumber", ""),
                    l.get("chksum", ""),
                )
                for l in lsps
            ),
            "routes": sorted(
                (
                    p,
                    str(r.get("metric")),
                    json.dumps(r.get("nexthops", []), sort_keys=True),
                )
                for p, r in installed
            ),
        }
    return checks, signatures


def job_snapshot(full=False):
    """The job state for polling. The finished dataset (hundreds of KB) is sent only on
    request (?full=1), so the 1.5 s poll stays small; dataset_ready tells the page to ask."""
    with lock:
        if job is None:
            return {"stage": "idle", "busy": False}
        if full or "dataset" not in job:
            return dict(job)
        return {
            **{k: v for k, v in job.items() if k != "dataset"},
            "dataset_ready": True,
        }


def evidence_problems(p2, p3):
    """Short, specific reasons why a capture gave limited or no journeys."""
    reasons = []
    try:
        manifest = json.loads((p2 / "capture_manifest.json").read_text())
    except (OSError, ValueError):
        return ["The capture manifest could not be read."]
    errors = manifest.get("errors") or []
    if manifest.get("status") != "captured_unverified":
        reasons.append(
            "The capture is incomplete"
            + (": " + "; ".join(errors[:3]) if errors else ".")
        )
    probe = manifest.get("probe") or {}
    if probe.get("status") == "command_failed":
        reasons.append(
            "The ping command reported failure (no reply or destination unreachable)."
        )
    try:
        report = json.loads((p3 / "phase3_report.json").read_text())
    except (OSError, ValueError):
        return reasons + ["The packet-reader report could not be read."]
    if report.get("input_integrity") is False:
        kinds = sorted({i.get("kind", "?") for i in report.get("issues", [])})
        reasons.append(
            "Because the capture inputs did not pass every check ("
            + ", ".join(kinds[:5])
            + "), no observation was used to build journeys."
        )
    elif report.get("issues"):
        reasons.append(
            f"The packet readers reported {len(report['issues'])} issue(s); affected frames were not used."
        )
    return reasons


def lab_nodes():
    """Node names declared in the deployed Containerlab topology (Phase 1 parser)."""
    lab_src = str(ROOT / "lab/src")
    if lab_src not in sys.path:
        sys.path.insert(0, lab_src)
    try:
        from phase1 import TOPOLOGY_PATH, read_topology
    except (ImportError, SystemExit) as exc:  # phase1 exits when PyYAML is missing
        raise ValueError(
            "The web server needs PyYAML: start it with .venv/bin/python "
            "(npm run serve does this when .venv exists)."
        ) from exc
    return {n["id"] for n in read_topology(TOPOLOGY_PATH)["nodes"]}


def validate_request(body, nodes):
    if not isinstance(body, dict):
        raise ValueError("Expected a JSON object.")
    source = body.get("source")
    if not isinstance(source, str) or source not in nodes:
        raise ValueError("Select a known lab source node.")
    raw = body.get("destination")
    try:
        if not isinstance(raw, str):  # IPv6Address(42) would silently mean ::2a
            raise ValueError
        address = ipaddress.IPv6Address(raw)
    except ValueError:
        raise ValueError("Enter a valid IPv6 destination address.") from None
    destination = str(address)
    if (
        address.is_multicast
        or address.is_unspecified
        or address.is_loopback
        or address.is_link_local
    ):
        raise ValueError("Use a unicast data-plane IPv6 destination.")
    count = body.get("count", 1)
    if type(count) is not int or not 1 <= count <= 5:
        raise ValueError("Ping count must be between 1 and 5.")
    return source, destination, count


def run_job(source, destination, count, identifier):
    folder = ROOT / "data/sessions" / ("live-" + identifier)
    p1, p2, p3, p4 = (
        folder / name for name in ("phase1", "phase2", "phase3", "phase4")
    )
    try:
        for module in ("yaml", "scapy"):
            code, output = command([PYTHON, "-c", f"import {module}"])
            if code:
                raise RuntimeError(
                    f"Install the root requirements.txt in .venv first. {output[-1000:]}"
                )
        code, output = command(["tshark", "--version"], 15)
        if code:
            raise RuntimeError("Host TShark is required: " + output[-1000:])
        previous = None
        stable = False
        view = {}
        for attempt in range(3):
            p1 = folder / f"phase1-check-{attempt + 1}"
            update(
                stage="routing",
                message=f"Reading IS-IS advertisements and installed routes ({attempt + 1}/3)…",
            )
            phase(1, "--output", p1)
            topology = json.loads((p1 / "topology.json").read_text())
            state = json.loads((p1 / "network_state.json").read_text())
            view = make_view(topology, state)
            checks, signature = routing_evidence(view)
            update(checks=checks)
            if checks and all(c["ready"] for c in checks) and signature == previous:
                stable = True
                break
            previous = signature
            if stopping.wait(2):
                raise RuntimeError("Server stopping.")
        if not stable:
            raise RuntimeError(
                "Routing snapshots are missing, not ready, or still changing. No ping was sent. Check the node details and retry after IS-IS settles."
            )
        node = next(n for n in view["nodes"] if n["id"] == source)
        container = node.get("mapping", {}).get("container")
        # Mapping structure is resolved from the freshly collected state only.
        container = container or node.get("mapping", {}).get("name")
        if not container:
            raise RuntimeError("Source container mapping is unavailable.")
        code, output = command(
            [
                "docker",
                "exec",
                container,
                "ip",
                "-j",
                "-6",
                "route",
                "get",
                destination,
            ],
            30,
        )
        if code:
            raise RuntimeError(
                "Source has no usable route to the destination: " + output[-1000:]
            )
        route = json.loads(output)
        if (
            not route
            or route[0].get("dev") in (None, "eth0", "lo")
            or route[0].get("type") in ("unreachable", "blackhole", "prohibit")
        ):
            raise RuntimeError(
                "The source route does not use a lab data interface. No ping was sent."
            )
        update(
            stage="capture",
            message="Routing snapshots stable. Starting capture listeners, then sending the ping.",
            route=route,
        )
        capture_code = phase(
            2,
            "--phase1",
            p1,
            "--output",
            p2,
            "--source",
            source,
            "--destination-ipv6",
            destination,
            "--count",
            count,
            accept_incomplete=True,
        )
        manifest = json.loads((p2 / "capture_manifest.json").read_text())
        update(
            stage="parse",
            message="Capture finished. Comparing packet readers and correlating observed links.",
            probe=manifest.get("probe"),
            capture_errors=manifest.get("errors", []),
        )
        parse_code = phase(
            3,
            "--phase2",
            p2,
            "--output",
            p3,
            "--allow-unverified",
            accept_incomplete=True,
        )
        update(
            stage="journeys",
            message="Reconstructing each packet journey from the captured frames.",
        )
        phase(4, "--phase3", p3, "--output", p4)
        result = build_studio(p4)
        journeys = result["journeys"].get("journeys", [])
        problems = evidence_problems(p2, p3)
        if not journeys:
            raise RuntimeError(
                "No packet journey could be reconstructed. "
                + (" ".join(problems) or "No probe packet was captured on any link.")
                + f" Saved artifacts: data/sessions/live-{identifier}/"
            )
        limited = (
            capture_code
            or parse_code
            or result["issues"]
            or any(not j["complete"] for j in journeys)
        )
        update(
            stage="complete",
            message="Ping captured and journeys reconstructed."
            if not limited
            else "Journeys reconstructed with evidence limitations. "
            + " ".join(problems or ["Check the step statuses."]),
            dataset=result,
            busy=False,
        )
    except Exception as exc:
        update(stage="error", message=str(exc), busy=False)


class Handler(SimpleHTTPRequestHandler):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, directory=str(DIST), **kwargs)

    def valid_host(self):
        return self.headers.get("Host") in ("127.0.0.1:4173", "localhost:4173")

    def reply(self, code, value):
        raw = json.dumps(value).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(raw)

    def do_GET(self):
        if not self.valid_host():
            return self.reply(403, {"error": "Local access only."})
        url = urlsplit(self.path)
        path = url.path
        if path == "/api/job":
            full = parse_qs(url.query).get("full") == ["1"]
            return self.reply(200, job_snapshot(full))
        if path == "/api/health":
            return self.reply(200, {"live": True})
        if path == "/api/studio":
            folder = latest_phase4(ROOT / "data")
            if folder is None:
                return self.reply(
                    404, {"error": "No reconstructed journeys saved yet."}
                )
            try:
                return self.reply(200, build_studio(folder))
            except (OSError, ValueError) as exc:
                return self.reply(500, {"error": str(exc)})
        if path.startswith("/api/"):
            return self.reply(404, {"error": "Unknown endpoint."})
        return super().do_GET()

    def do_POST(self):
        global job, worker
        if not self.valid_host() or self.headers.get("Origin") not in (
            "http://127.0.0.1:4173",
            "http://localhost:4173",
            "http://127.0.0.1:5173",
            "http://localhost:5173",
        ):
            return self.reply(403, {"error": "Open the app from its local server URL."})
        if self.path != "/api/ping":
            return self.reply(404, {"error": "Unknown endpoint."})
        try:
            length = int(self.headers.get("Content-Length", "0"))
            if (
                not 0 < length <= 2048
                or self.headers.get("Content-Type") != "application/json"
            ):
                raise ValueError("Expected a small JSON request.")
            nodes = lab_nodes()
            source, destination, count = validate_request(
                json.loads(self.rfile.read(length)), nodes
            )
        except (OSError, ValueError, TypeError) as exc:
            return self.reply(400, {"error": str(exc)})
        with lock:
            if job and job.get("busy"):
                return self.reply(409, {"error": "A live capture is already running."})
            identifier = uuid.uuid4().hex[:12]
            job = {
                "id": identifier,
                "stage": "routing",
                "busy": True,
                "source": source,
                "destination": destination,
                "message": "Checking live lab prerequisites…",
                "checks": [],
            }
            worker = threading.Thread(
                target=run_job, args=(source, destination, count, identifier)
            )
            worker.start()
            return self.reply(202, job)


if __name__ == "__main__":
    server = ThreadingHTTPServer(("127.0.0.1", 4173), Handler)
    print("SRv6 Packet Studio: http://127.0.0.1:4173/ — Ctrl+C to stop", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        stopping.set()
        if process and process.poll() is None:
            process.send_signal(signal.SIGINT)
        if worker:
            print("Waiting for capture cleanup…", flush=True)
            worker.join()
    finally:
        server.server_close()
