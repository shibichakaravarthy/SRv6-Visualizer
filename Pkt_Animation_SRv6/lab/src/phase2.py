from __future__ import annotations

import argparse
import hashlib
import ipaddress
import json
import math
import os
import re
import signal
import struct
import subprocess
import sys
import time
import uuid
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

if __package__:
    from .output_files import replace_bytes
else:
    from output_files import replace_bytes

PROJECT_ROOT = Path(__file__).resolve().parents[2]

PHASE1_OUTPUT_DIR = PROJECT_ROOT / "data" / "sessions" / "phase1"

# Every capture helper is named srv6cap-<session>-<n> and labelled with the PID of the
# Phase 2 process that owns it, so leftovers can be found without touching other containers.
SIDECAR_PREFIX = "srv6cap-"
CAPTURE_LABEL = "io.srv6-packet-studio.capture"
OWNER_LABEL = "io.srv6-packet-studio.owner-pid"


# Generate current UTC timestamp
def utc() -> str:
    return datetime.now(UTC).isoformat()


# Calculate the SHA256 digest of a file at the given path.
def digest(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for b in iter(lambda: f.read(1024 * 1024), b""):
            h.update(b)
    return h.hexdigest()


# Write a JSON object to a file at the given path, replacing its contents.
def write_json(path: Path, value: Any) -> None:
    replace_bytes(
        path, (json.dumps(value, indent=2, ensure_ascii=False) + "\n").encode("utf-8")
    )


# Run a command in a subprocess, capturing its output and return code, with an optional timeout.
def call(command: list[str], timeout: int = 20) -> dict[str, Any]:
    try:
        p = subprocess.run(
            command, capture_output=True, text=True, timeout=timeout, check=False
        )
        return {
            "ok": p.returncode == 0,
            "code": p.returncode,
            "stdout": p.stdout.strip(),
            "stderr": p.stderr.strip(),
        }
    except (subprocess.TimeoutExpired, OSError) as e:
        return {"ok": False, "code": None, "stdout": "", "stderr": str(e)}


# Check container and interface names for safety, allowing only alphanumeric characters, underscores, hyphens, and periods.
def validate_identifier(value: str) -> str:
    if not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_.-]*", value):
        raise ValueError(f"Unsafe container/interface identifier: {value!r}")
    return value


# Load Phase 1 topology and network state from JSON files in the given directory, optionally updating a snapshot dictionary.
def load_phase1(directory: Path, snapshot: dict | None = None) -> tuple[dict, dict]:
    top_file = directory / "topology.json"
    state_file = directory / "network_state.json"
    if not top_file.is_file() or not state_file.is_file():
        missing = [str(p) for p in (top_file, state_file) if not p.is_file()]
        raise FileNotFoundError(
            "Required Phase 1 JSON file(s) missing: "
            + ", ".join(missing)
            + ". Run phase1.py first, or override --phase1."
        )
    raw = {p.name: p.read_bytes() for p in (top_file, state_file)}
    manifest_path = directory / "manifest.json"
    if manifest_path.exists():
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        for name, data in raw.items():
            expected = manifest.get("files", {}).get(name, {})
            if (
                not isinstance(expected, dict)
                or expected.get("sha256") != hashlib.sha256(data).hexdigest()
            ):
                raise ValueError(f"Phase 1 integrity check failed: {name}")
    if snapshot is not None:
        snapshot.update(raw)
    topology = json.loads(raw["topology.json"])
    state = json.loads(raw["network_state.json"])
    if not isinstance(topology, dict) or not isinstance(state, dict):
        raise ValueError("Phase 1 documents must be JSON objects")
    if not isinstance(topology.get("links"), list) or not isinstance(
        topology.get("nodes"), list
    ):
        raise ValueError("Phase 1 topology.json has no valid nodes/links")
    if not isinstance(state.get("nodes"), dict):
        raise ValueError("Phase 1 network_state.json has no nodes mapping")
    if (
        not isinstance(topology.get("lab_name"), str)
        or not topology["lab_name"].strip()
    ):
        raise ValueError("Phase 1 topology missing lab name")
    return topology, state


# Create a capture plan based on the given topology and network state, returning a dictionary with capture points and unresolved mappings.
def create_plan(topology: dict, state: dict, scope: str = "all-links") -> dict:
    """All declared data-link endpoints; exclude mgmt interfaces by design.

    Reject any unresolved node mappings rather than guessing container identity.
    """
    allowed = {str(n["id"]) for n in topology["nodes"]}
    locations: dict[tuple[str, str], dict] = {}
    failures = []
    for link in topology["links"]:
        endpoints = link.get("endpoints", [])
        if len(endpoints) != 2:
            raise ValueError(f"Invalid link {link.get('id')}")
        for ep in endpoints:
            node, iface = (
                validate_identifier(str(ep["node"])),
                validate_identifier(str(ep["interface"])),
            )
            if node not in allowed:
                raise ValueError(f"Undeclared node in link: {node}")
            mapping = state["nodes"].get(node, {}).get("mapping", {})
            if mapping.get("status") != "matched":
                failures.append(
                    {
                        "node": node,
                        "interface": iface,
                        "reason": f"node mapping {mapping.get('status', 'missing')}",
                    }
                )
                continue
            container = validate_identifier(str(mapping["container"]))
            key = (node, iface)
            locations[key] = {
                "node": node,
                "interface": iface,
                "container": container,
                "links": sorted(
                    set(locations.get(key, {}).get("links", []) + [link.get("id")])
                ),
            }
    if scope != "all-links":
        raise ValueError(
            "Only all-links scope is supported in the initial safe implementation"
        )
    return {
        "phase": 2,
        "created_at": utc(),
        "scope": scope,
        "capture_points": sorted(
            locations.values(), key=lambda a: (a["node"], a["interface"])
        ),
        "unresolved": failures,
        "note": "These are declared data-link endpoints, not verified packet processing points.",
    }


# Ensure that all containers referenced in the capture plan are running, raising a RuntimeError if any are not.
def ensure_containers(plan: dict, runner: Callable = call) -> None:
    for container in sorted({x["container"] for x in plan["capture_points"]}):
        result = runner(
            ["docker", "inspect", "--format", "{{.State.Running}}", container]
        )
        if not result["ok"] or result["stdout"] != "true":
            raise RuntimeError(
                f"Container is not running: {container}: {result['stderr']}"
            )


# Verify interfaces exist in the live namespace for each node in the capture plan, returning a list of dictionaries with check results.
def check_interfaces(plan: dict, runner: Callable = call) -> list[dict]:
    """Check the live namespace once per node before creating any capture containers."""
    nodes = {}
    for point in plan["capture_points"]:
        nodes.setdefault(point["node"], []).append(point)
    checks = []
    for node, points in sorted(nodes.items()):
        container = points[0].get("container_id", points[0]["container"])
        response = runner(["docker", "exec", container, "ip", "-j", "link", "show"])
        check = {
            "node": node,
            "container": container,
            "checked_at": utc(),
            "required": sorted({p["interface"] for p in points}),
            "ok": False,
        }
        try:
            if not response["ok"]:
                raise ValueError(response["stderr"] or "ip link inspection failed")
            links = json.loads(response["stdout"])
            if not isinstance(links, list) or any(
                not isinstance(x, dict) or not isinstance(x.get("ifname"), str)
                for x in links
            ):
                raise ValueError("Invalid ip link JSON")
            check["available"] = sorted({x["ifname"] for x in links})
            check["missing"] = sorted(set(check["required"]) - set(check["available"]))
            check["ok"] = not check["missing"]
        except (ValueError, TypeError) as exc:
            check["error"] = str(exc)
        checks.append(check)
    return checks


# Start a tcpdump sidecar container for the given capture point, returning a dictionary with the start result and metadata.
def start_sidecar(
    name: str,
    point: dict,
    out_dir: Path,
    image: str,
    max_packets: int,
    runner: Callable = call,
) -> dict:
    filename = f"{name}.pcap"
    command = [
        "docker",
        "run",
        "-d",
        "--pull=never",
        "--name",
        name,
        "--label",
        f"{CAPTURE_LABEL}=1",
        "--label",
        f"{OWNER_LABEL}={os.getpid()}",
        "--network",
        f"container:{point.get('container_id', point['container'])}",
        "--cap-add",
        "NET_RAW",
        "--cap-add",
        "NET_ADMIN",
        "--mount",
        f"type=bind,src={out_dir.resolve()},dst=/captures",
        "--entrypoint",
        "tcpdump",
        image,
        "-Z",
        "root",
        "-i",
        point["interface"],
        "-s",
        "0",
        "-U",
        "-n",
        "-c",
        str(max_packets),
        "-w",
        f"/captures/{filename}",
        "ip6",
    ]
    result = runner(command, timeout=30)
    return {
        "name": name,
        "filename": filename,
        "started_at": utc(),
        "command": command,
        "status": "started" if result["ok"] else "start_failed",
        "error": result["stderr"],
    }


# Confirm that all sidecar containers are ready by checking their logs for the tcpdump listening message, returning a dictionary of readiness statuses.
def wait_ready(
    names: list[str], runner: Callable = call, seconds: float = 12
) -> dict[str, str]:
    """Look for tcpdump's listening message; a merely running container isn't ready."""
    pending = set(names)
    status = {}
    until = time.monotonic() + seconds
    while pending and time.monotonic() < until:
        for name in list(pending):
            logs = runner(["docker", "logs", name], timeout=5)
            text = logs["stdout"] + "\n" + logs["stderr"]
            if "listening on " in text:
                status[name] = "ready"
                pending.remove(name)
            elif "No such device" in text or "permission denied" in text.lower():
                status[name] = "error: " + text[-300:]
                pending.remove(name)
        if pending:
            time.sleep(0.25)
    for name in pending:
        status[name] = "readiness_timeout"
    return status


# Stop all sidecar containers by sending SIGINT and waiting for them to exit, returning a list of dictionaries with stop results and statistics.
def stop_sidecars(names: list[str], runner: Callable = call) -> list[dict]:
    outcomes = []
    # Signal every listener before waiting on any of them.
    for name in reversed(names):
        result = runner(["docker", "kill", "--signal=SIGINT", name], timeout=10)
        outcomes.append(
            {"sidecar": name, "stop_requested": result["ok"], "error": result["stderr"]}
        )
    for outcome in outcomes:
        name = outcome["sidecar"]
        waited = runner(["docker", "wait", name], timeout=15)
        outcome["exit_code"] = waited["stdout"] if waited["ok"] else None
        outcome["clean_exit"] = waited["ok"] and waited["stdout"] == "0"
        logs = runner(["docker", "logs", name], timeout=10)
        outcome["logs"] = logs
        text = logs["stdout"] + "\n" + logs["stderr"]
        outcome["statistics"] = {
            label.replace(" ", "_"): int(match.group(1))
            for label in (
                "packets captured",
                "packets received by filter",
                "packets dropped by kernel",
            )
            if (match := re.search(r"(\d+) " + label, text))
        }
        if not outcome["clean_exit"]:
            runner(["docker", "kill", name], timeout=10)
        removed = runner(["docker", "rm", "-f", name], timeout=10)
        outcome["removed"] = removed["ok"]
    return outcomes


# List every PID visible in /proc, returning a set of PIDs.
def live_capture_pids() -> set[int]:
    """PIDs of all processes visible on this host (Linux /proc).

    Any live PID protects the helpers it owns, whatever the process's command line:
    command lines can be unreadable or misleading, and keeping a helper whose
    owner is alive is always safe. Raises OSError if /proc cannot be listed.
    """
    return {int(entry.name) for entry in Path("/proc").iterdir() if entry.name.isdigit()}


# Remove capture helpers left behind by a Phase 2 run that no longer exists, returning a list of dictionaries with removal results and metadata.
def cleanup_orphans(
    runner: Callable = call, live_pids: Callable[[], set[int]] = live_capture_pids
) -> list[dict]:
    """Remove capture helpers left behind by a Phase 2 run that no longer exists.

    A helper is removed only when all of these hold: its name starts with srv6cap-,
    it carries the capture label (value 1), its owner label is a positive PID, that
    PID is not this process, and that PID is not alive. Anything unlabelled,
    malformed or with an unknown owner is kept. If the live PIDs cannot be read,
    nothing is removed.
    """
    listing = runner(
        [
            "docker",
            "ps",
            "-a",
            "--filter",
            f"name={SIDECAR_PREFIX}",
            "--filter",
            f"label={CAPTURE_LABEL}=1",
            "--format",
            '{{.Names}}\t{{.Label "'
            + OWNER_LABEL
            + '"}}\t{{.Label "'
            + CAPTURE_LABEL
            + '"}}',
        ]
    )
    if not listing["ok"]:
        return [{"error": "Cannot list capture helpers: " + listing["stderr"]}]
    try:
        active = live_pids()
    except OSError as error:
        return [{"error": f"Cannot inspect capture owners: {error}"}]
    removed = []
    for line in listing["stdout"].splitlines():
        fields = line.split("\t")
        if len(fields) != 3:
            continue  # malformed listing line
        name, owner, capture = fields
        if not name.startswith(SIDECAR_PREFIX) or capture != "1":
            continue  # not one of our capture helpers
        if not owner.isdigit() or int(owner) <= 0:
            continue  # owner unknown: never guess
        pid = int(owner)
        if pid == os.getpid() or pid in active:
            continue  # its owner (possibly this process) is still running
        result = runner(["docker", "rm", "-f", name], timeout=15)
        removed.append(
            {"sidecar": name, "owner_pid": owner or None, "removed": result["ok"]}
        )
    return removed


# Validate classic tcpdump PCAP framing without interpreting packet journeys, returning a dictionary with validation results and packet counts.
def inspect_pcap(path: Path) -> dict:
    """Validate classic tcpdump PCAP framing without interpreting packet journeys."""
    result = {"valid": False, "packet_count": 0, "truncated_packets": 0}
    try:
        with path.open("rb") as stream:
            header = stream.read(24)
            formats = {
                b"\xd4\xc3\xb2\xa1": ("<", 1000000),
                b"\xa1\xb2\xc3\xd4": (">", 1000000),
                b"\x4d\x3c\xb2\xa1": ("<", 1000000000),
                b"\xa1\xb2\x3c\x4d": (">", 1000000000),
            }
            if len(header) != 24 or header[:4] not in formats:
                raise ValueError("Missing or invalid PCAP global header")
            endian, resolution = formats[header[:4]]
            major, minor, _, _, snaplen, linktype = struct.unpack(
                endian + "HHIIII", header[4:]
            )
            if (major, minor) != (2, 4) or not snaplen:
                raise ValueError("Unsupported PCAP header")
            result.update(
                {
                    "linktype": linktype,
                    "snaplen": snaplen,
                    "timestamp_resolution": resolution,
                }
            )
            while packet_header := stream.read(16):
                if len(packet_header) != 16:
                    raise ValueError("Incomplete PCAP record header")
                _sec, fraction, captured, original = struct.unpack(
                    endian + "IIII", packet_header
                )
                if fraction >= resolution or captured > snaplen or captured > original:
                    raise ValueError("Invalid PCAP record lengths or timestamp")
                if captured > path.stat().st_size - stream.tell():
                    raise ValueError("Incomplete PCAP packet data")
                stream.seek(captured, 1)
                result["packet_count"] += 1
                result["truncated_packets"] += int(captured < original)
            result["valid"] = True
    except (OSError, ValueError) as exc:
        result["error"] = str(exc)
    return result


# Coordinate the entire capture
def run_capture(
    phase1: Path,
    output: Path,
    image: str,
    source: str,
    destination: str,
    count: int,
    max_packets: int,
    duration: float,
    runner: Callable = call,
) -> dict:
    output = output.resolve()
    if output == phase1.resolve() or phase1.resolve().is_relative_to(output):
        raise ValueError("Phase 2 output must be separate from its Phase 1 input")
    snapshot = {}
    topology, state = load_phase1(phase1, snapshot)
    plan = create_plan(topology, state)
    if plan["unresolved"]:
        raise ValueError(
            f"Unresolved container mappings ({len(plan['unresolved'])}); run Phase 1 again"
        )
    if not plan["capture_points"]:
        raise ValueError("No declared data-link capture points")
    if (
        count < 1
        or count > 20
        or max_packets < 10
        or max_packets > 100000
        or not math.isfinite(duration)
        or duration < 0.5
        or duration > 120
    ):
        raise ValueError(
            "Use 1–20 probes, 10–100000 maximum packets, 0.5–120 seconds duration"
        )
    addr = str(ipaddress.IPv6Address(destination))
    if source not in {p["node"] for p in plan["capture_points"]}:
        raise ValueError("Source must be a declared node with a capture point")
    mapping = state["nodes"].get(source, {}).get("mapping", {})
    if mapping.get("status") != "matched":
        raise ValueError(f"Source node {source} is not mapped to a running container")
    source_container = validate_identifier(mapping["container"])
    # Pin current container IDs so later name reuse cannot redirect a capture.
    identities = {}
    for point in plan["capture_points"]:
        node = point["node"]
        if node not in identities:
            info = runner(["docker", "inspect", point["container"]])
            if not info["ok"]:
                raise RuntimeError(
                    f"Cannot inspect {point['container']}: {info['stderr']}"
                )
            try:
                details = json.loads(info["stdout"])[0]
                labels = details["Config"].get("Labels") or {}
                identity = validate_identifier(details["Id"])
                running = details["State"]["Running"]
            except (ValueError, KeyError, IndexError, TypeError) as exc:
                raise RuntimeError("Invalid Docker container inspection") from exc
            saved_id = state["nodes"][node]["mapping"].get("container_id")
            if (
                not running
                or not isinstance(labels, dict)
                or labels.get("clab-topo-name", labels.get("containerlab"))
                != topology["lab_name"]
                or labels.get("clab-node-name") != node
                or (saved_id and saved_id != identity)
            ):
                raise RuntimeError(f"Stale or incorrect Phase 1 mapping for {node}")
            identities[node] = identity
        point["container_id"] = identities[node]
    source_container = identities[source]
    output.mkdir(parents=True, exist_ok=True)
    captures = output / "captures"
    captures.mkdir(exist_ok=True)
    for filename, data in snapshot.items():
        target = output / "phase1" / filename
        target.parent.mkdir(exist_ok=True)
        replace_bytes(target, data)
    write_json(output / "capture_plan.json", plan)
    session = uuid.uuid4().hex[:12]
    started: list[str] = []
    records: list[dict] = []
    result: dict[str, Any] = {
        "phase": 2,
        "schema_version": "phase2-v1",
        "session_id": session,
        "started_at": utc(),
        "phase1_source": str(phase1.resolve()),
        "phase1_hashes": {
            "topology.json": hashlib.sha256(snapshot["topology.json"]).hexdigest(),
            "network_state.json": hashlib.sha256(
                snapshot["network_state.json"]
            ).hexdigest(),
        },
        "capture_image": image,
        "filter": "ip6",
        "snaplen": 0,
        "post_probe_seconds": duration,
        "max_packets_per_point": max_packets,
        "capture_points": records,
        "probe": {
            "source_node": source,
            "destination_ipv6": addr,
            "count": count,
            "status": "not_started",
        },
        "stop_results": [],
        "errors": [],
        "status": "incomplete",
    }
    try:
        result["orphan_cleanup"] = cleanup_orphans(runner)
        ensure_containers(plan, runner)
        result["interface_checks"] = check_interfaces(plan, runner)
        failed = [x for x in result["interface_checks"] if not x["ok"]]
        if failed:
            details = "; ".join(
                x["node"]
                + ": "
                + (
                    "missing " + ", ".join(x["missing"])
                    if x.get("missing")
                    else x.get("error", "inspection failed").splitlines()[0][:180]
                )
                for x in failed[:3]
            )
            raise RuntimeError(
                f"Interface preflight failed on {len(failed)} node(s): {details}. "
                "No captures started and no probe sent. Check the Containerlab deployment/data links, "
                "then refresh Phase 1 before retrying. See interface_checks for all nodes."
            )
        image_check = runner(["docker", "image", "inspect", image])
        if not image_check["ok"]:
            raise RuntimeError(
                f"Capture image unavailable locally: {image}. Pull it explicitly first."
            )
        try:
            image_id = json.loads(image_check["stdout"])[0]["Id"]
        except (ValueError, KeyError, IndexError, TypeError) as exc:
            raise RuntimeError("Invalid Docker image inspection") from exc
        result["capture_image_id"] = image_id
        for i, point in enumerate(plan["capture_points"]):
            name = f"srv6cap-{session}-{i}"
            started.append(name)
            rec = start_sidecar(name, point, captures, image_id, max_packets, runner)
            rec.update(
                {
                    "node": point["node"],
                    "interface": point["interface"],
                    "container": point["container"],
                    "container_id": point["container_id"],
                }
            )
            records.append(rec)
            if rec["status"] != "started":
                raise RuntimeError(
                    f"Capture failed to start for {point['node']}:{point['interface']}: {rec['error']}"
                )
        readiness = wait_ready(started, runner)
        for rec in records:
            rec["readiness"] = readiness[rec["name"]]
        if any(s != "ready" for s in readiness.values()):
            failures = [
                f"{r['node']}:{r['interface']}: {r['readiness']}"
                for r in records
                if r["readiness"] != "ready"
            ]
            raise RuntimeError(
                "Capture readiness failed; no probe sent: " + "; ".join(failures[:3])
            )
        for name in started:
            live = runner(["docker", "inspect", "--format", "{{.State.Running}}", name])
            if not live["ok"] or live["stdout"] != "true":
                raise RuntimeError(f"Capture sidecar exited before probe: {name}")
        token = uuid.uuid4().hex[:16]
        # ping -p accepts a hex pattern. Token is useful but not unique proof across all tools.
        command = [
            "docker",
            "exec",
            source_container,
            "ping",
            "-6",
            "-n",
            "-c",
            str(count),
            "-W",
            "2",
            "-p",
            token,
            addr,
        ]
        result["probe"].update(
            {"payload_pattern": token, "command": command, "sent_at": utc()}
        )
        p = runner(command, timeout=max(20, count * 4 + 5))
        result["probe"].update(
            {
                "status": "command_ok" if p["ok"] else "command_failed",
                "returncode": p["code"],
                "stdout": p["stdout"],
                "stderr": p["stderr"],
                "finished_at": utc(),
            }
        )
        # Allow downstream captures to flush, but never claim packet delivery on timeout.
        time.sleep(duration)
    except KeyboardInterrupt:
        # Ctrl+C, the web server's timeout, or SIGTERM: stop the helpers (finally) and
        # record that the capture window was cut short, so it is never marked complete.
        result["errors"].append("Capture interrupted before it completed")
        raise
    except Exception as exc:
        result["errors"].append(str(exc))
    finally:
        result["stop_results"] = stop_sidecars(started, runner)
        for rec in records:
            p = captures / rec["filename"]
            rec["file"] = str(Path("captures") / rec["filename"])
            rec["exists"] = p.is_file()
            rec["bytes"] = p.stat().st_size if p.is_file() else 0
            rec["sha256"] = digest(p) if p.is_file() else None
            rec["pcap"] = inspect_pcap(p)
            rec["pcap_nonempty"] = (
                rec["pcap"]["valid"] and rec["pcap"]["packet_count"] > 0
            )
        for outcome in result["stop_results"]:
            if not outcome["logs"]["ok"]:
                result["errors"].append(
                    f"Capture logs unavailable: {outcome['sidecar']}"
                )
            if outcome["statistics"].get("packets_dropped_by_kernel", 0):
                result["errors"].append(
                    f"Kernel capture drops reported: {outcome['sidecar']}"
                )
            if not outcome["clean_exit"]:
                result["errors"].append(
                    f"Capture exited unsuccessfully: {outcome['sidecar']} (exit={outcome['exit_code']})"
                )
            if not outcome["removed"]:
                result["errors"].append(f"Capture cleanup failed: {outcome['sidecar']}")
        for rec in records:
            if not rec["pcap"]["valid"]:
                result["errors"].append(
                    f"Invalid PCAP {rec['file']}: {rec['pcap'].get('error')}"
                )
            if rec["pcap"]["truncated_packets"]:
                result["errors"].append(f"Truncated packets in {rec['file']}")
            if rec["pcap"]["packet_count"] >= max_packets:
                result["errors"].append(
                    f"Packet limit reached at {rec['node']}:{rec['interface']}; coverage may be incomplete"
                )
        result["finished_at"] = utc()
        result["status"] = (
            "captured_unverified"
            if not result["errors"]
            and all(x["pcap"]["valid"] for x in records)
            and all(x["clean_exit"] and x["removed"] for x in result["stop_results"])
            else "incomplete"
        )
        result["note"] = (
            "Raw PCAP collection only; no correlated node execution, packet delivery, "
            "or five-level evidence is claimed. Nonempty PCAP does not mean probe matched."
        )
        write_json(output / "capture_manifest.json", result)
        write_json(
            output / "manifest.json",
            {
                "schema_version": "phase2-v1",
                "files": {
                    str(p.relative_to(output)): digest(p)
                    for p in [
                        output / "capture_plan.json",
                        output / "capture_manifest.json",
                        *(output / "phase1" / name for name in snapshot),
                        *(
                            captures / rec["filename"]
                            for rec in records
                            if rec["exists"]
                        ),
                    ]
                },
            },
        )
    return result


# Signal handler to treat SIGTERM like Ctrl+C, ensuring that run_capture's cleanup always runs.
def _raise_interrupt(signum, frame):
    """Treat SIGTERM like Ctrl+C so run_capture's cleanup always runs."""
    raise KeyboardInterrupt


# Interactive capture argument collection for IDE Run button usage, prompting for source node and destination IPv6 address if not provided.
def interactive_capture_args(
    topology: dict,
    state: dict,
    source: str | None = None,
    destination: str | None = None,
    output: Path | None = None,
) -> tuple[str, str, Path]:
    """Collect probe settings when launched with an IDE Run button."""
    plan = create_plan(topology, state)
    sources = sorted({point["node"] for point in plan["capture_points"]})
    if plan["unresolved"] or not sources:
        raise ValueError(
            "Phase 1 has unresolved or missing capture points; run Phase 1 against the running lab first"
        )
    print("Phase 2 interactive capture setup")
    print("Available source nodes: " + ", ".join(sources))
    if source is not None and source not in sources:
        raise ValueError(f"Unknown or unmapped source node: {source}")
    while source is None:
        source = input("Source node (blank to cancel): ").strip()
        if not source:
            raise KeyboardInterrupt
        if source in sources:
            break
        print("Choose a source node from the list above.")
        source = None
    if destination is not None:
        destination = str(ipaddress.IPv6Address(destination))
    while destination is None:
        destination = input("Destination IPv6 address (blank to cancel): ").strip()
        if not destination:
            raise KeyboardInterrupt
        try:
            destination = str(ipaddress.IPv6Address(destination))
            break
        except ValueError:
            print(
                "Enter a valid IPv6 address, for example the destination host address from Phase 1."
            )
            destination = None
    output = (
        output if output is not None else PROJECT_ROOT / "data" / "sessions" / "phase2"
    )
    print(f"Capture artifacts will be saved to: {output}")
    return source, destination, output


# Initialize and run the Phase 2 capture process, handling command-line arguments, interactive prompts, and error reporting.
def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="SRv6 Phase 2 safe PCAP capture")
    parser.add_argument(
        "--phase1",
        type=Path,
        default=PHASE1_OUTPUT_DIR,
        help=f"Folder containing Phase 1 output (default: {PHASE1_OUTPUT_DIR})",
    )
    parser.add_argument(
        "--output",
        type=Path,
        default=PROJECT_ROOT / "data" / "sessions" / "phase2",
        help="Output folder; JSON files are updated on each run (default: data/sessions/phase2)",
    )
    parser.add_argument(
        "--plan", action="store_true", help="Show capture plan; no Docker commands"
    )
    parser.add_argument("--source", help="Logical source node ID, e.g. client1")
    parser.add_argument(
        "--destination-ipv6", help="Explicit IPv6 destination for the probe"
    )
    parser.add_argument("--count", type=int, default=1)
    parser.add_argument("--max-packets", type=int, default=2000)
    parser.add_argument(
        "--duration",
        type=float,
        default=2.0,
        help="Seconds to continue capturing after the probe finishes (0.5–120)",
    )
    parser.add_argument("--image", default="nicolaka/netshoot:latest")
    parser.add_argument(
        "--cleanup-orphans",
        action="store_true",
        help="Remove capture helpers left by Phase 2 runs that no longer exist, then exit",
    )
    arguments = sys.argv[1:] if argv is None else argv
    args = parser.parse_args(arguments)
    if args.cleanup_orphans:
        print(json.dumps(cleanup_orphans(), indent=2))
        return 0
    signal.signal(signal.SIGTERM, _raise_interrupt)
    capturing = False
    try:
        topology, state = load_phase1(args.phase1)
        if args.plan:
            print(json.dumps(create_plan(topology, state), indent=2))
            return 0
        if not args.output or not args.source or not args.destination_ipv6:
            args.source, args.destination_ipv6, args.output = interactive_capture_args(
                topology, state, args.source, args.destination_ipv6, args.output
            )
        capturing = True
        report = run_capture(
            args.phase1,
            args.output,
            args.image,
            args.source,
            args.destination_ipv6,
            args.count,
            args.max_packets,
            args.duration,
        )
        print(
            json.dumps(
                {
                    "status": report["status"],
                    "session_id": report["session_id"],
                    "capture_points_attempted": len(report["capture_points"]),
                    "pcaps": sum(
                        r.get("exists", False) for r in report["capture_points"]
                    ),
                    "error_count": len(report["errors"]),
                    "errors": report["errors"][:5],
                    "saved": str(args.output),
                },
                indent=2,
            )
        )
        return 0 if report["status"] == "captured_unverified" else 2
    except KeyboardInterrupt:
        if not capturing:
            print("Capture setup cancelled.")
            return 0
        print(
            "Capture interrupted. Capture helpers were stopped; the partial manifest "
            f"is in {args.output}",
            file=sys.stderr,
        )
        return 130
    except EOFError:
        print(
            "Interactive input is unavailable. Supply --output, --source, and "
            "--destination-ipv6, or use --plan.",
            file=sys.stderr,
        )
        return 1
    except (OSError, ValueError, json.JSONDecodeError, RuntimeError) as exc:
        print(f"Phase 2 error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    exit_code = main()
    if exit_code:
        sys.exit(exit_code)
