"""SRv6 Phase 3: parse PCAP files and reconstruct conservative observation links.

Requirements: scapy, tshark. Does not alter the running lab.
"""

from __future__ import annotations

import argparse
import hashlib
import ipaddress
import json
import subprocess
import sys
from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

# Support both `python lab/src/phase3.py` and package imports in tests.
if __package__:
    from .output_files import replace_bytes
    from .phase2 import PROJECT_ROOT, inspect_pcap
else:
    from output_files import replace_bytes
    from phase2 import PROJECT_ROOT, inspect_pcap

SESSIONS_DIR = PROJECT_ROOT / "data" / "sessions"

# TShark (the independent second reader) runs once per PCAP; files are independent, so
# up to this many run at the same time. Results are still used in capture-plan order.
TSHARK_WORKERS = 8


def sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def save_json(path: Path, value: Any) -> None:
    replace_bytes(
        path, (json.dumps(value, indent=2, ensure_ascii=False) + "\n").encode("utf-8")
    )


def load_json(path: Path) -> dict:
    result = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(result, dict):
        raise ValueError(f"Expected a JSON object: {path}")
    return result


def resolve_inside(root: Path, rel: str) -> Path:
    if Path(rel).is_absolute():
        raise ValueError("Absolute artifact path forbidden")
    candidate = (root / rel).resolve()
    if not candidate.is_relative_to(root.resolve()):
        raise ValueError(f"Artifact path escapes session: {rel}")
    return candidate


def load_inputs(phase1: Path, phase2: Path) -> tuple[dict, dict, dict, dict]:
    topo = load_json(phase1 / "topology.json")
    state = load_json(phase1 / "network_state.json")
    plan = load_json(phase2 / "capture_plan.json")
    manifest = load_json(phase2 / "capture_manifest.json")
    if not isinstance(topo.get("links"), list):
        raise ValueError("Invalid Phase 1 topology links")
    if not isinstance(plan.get("capture_points"), list) or not isinstance(
        manifest.get("capture_points"), list
    ):
        raise ValueError("Invalid Phase 2 capture list")
    return topo, state, plan, manifest


def verify_inputs(phase1: Path, phase2: Path, plan: dict, manifest: dict) -> list[dict]:
    issues: list[dict] = []
    declared = {(x["node"], x["interface"]) for x in plan["capture_points"]}
    recorded = {(x.get("node"), x.get("interface")) for x in manifest["capture_points"]}
    if len(declared) != len(plan["capture_points"]):
        issues.append({"kind": "duplicate_capture_point_in_plan"})
    if declared != recorded:
        issues.append({"kind": "capture_plan_manifest_mismatch"})
    if manifest.get("status") != "captured_unverified":
        issues.append({"kind": "phase2_incomplete", "status": manifest.get("status")})
    for filename, expected in manifest.get("phase1_hashes", {}).items():
        p = resolve_inside(phase1, filename)
        if not p.exists() or sha256(p) != expected:
            issues.append({"kind": "phase1_hash_mismatch", "file": filename})
    for filename in ("topology.json", "network_state.json"):
        if filename not in manifest.get("phase1_hashes", {}):
            issues.append({"kind": "missing_phase1_hash", "file": filename})
    if len(recorded) != len(manifest["capture_points"]):
        issues.append({"kind": "duplicate_capture_point_in_manifest"})
    if not declared:
        issues.append({"kind": "empty_capture_plan"})
    file_manifest = phase2 / "manifest.json"
    if file_manifest.exists():
        files = load_json(file_manifest).get("files", {})
        required = {"capture_plan.json", "capture_manifest.json"}
        required.update(x["file"] for x in manifest["capture_points"] if x.get("file"))
        for filename in sorted(required - files.keys()):
            issues.append({"kind": "missing_phase2_hash", "file": filename})
        for filename, expected in files.items():
            p = resolve_inside(phase2, filename)
            if not p.is_file() or sha256(p) != expected:
                issues.append({"kind": "phase2_hash_mismatch", "file": filename})
    else:
        issues.append({"kind": "missing_phase2_manifest"})
    seen_files = set()
    for record in manifest["capture_points"]:
        rel = record.get("file")
        if not rel:
            issues.append({"kind": "missing_capture_file_reference"})
            continue
        pcap = resolve_inside(phase2, rel)
        if pcap in seen_files:
            issues.append({"kind": "duplicate_capture_file", "file": rel})
        seen_files.add(pcap)
        if (
            not pcap.is_file()
            or not record.get("sha256")
            or sha256(pcap) != record["sha256"]
        ):
            issues.append({"kind": "pcap_hash_mismatch", "file": rel})
    return issues


def ipv6_layers(packet: Any) -> list[Any]:
    from scapy.layers.inet6 import (
        ICMPv6DestUnreach,
        ICMPv6PacketTooBig,
        ICMPv6ParamProblem,
        ICMPv6TimeExceeded,
        IPv6,
    )

    result = []
    node = packet
    for _ in range(24):
        if isinstance(
            node,
            (
                ICMPv6DestUnreach,
                ICMPv6TimeExceeded,
                ICMPv6ParamProblem,
                ICMPv6PacketTooBig,
            ),
        ):
            break  # Quoted packets are error context, not another encapsulation layer.
        if isinstance(node, IPv6):
            result.append(node)
        nxt = getattr(node, "payload", None)
        if nxt is None or nxt is node or nxt.__class__.__name__ == "NoPayload":
            break
        node = nxt
    return result


def extract_frame(
    packet: Any, number: int, point: dict, file_name: str, session_id: str
) -> dict | None:
    """Extract wire fields while keeping outer and inner IPv6 distinct."""
    from scapy.layers.inet6 import (
        ICMPv6EchoReply,
        ICMPv6EchoRequest,
        IPv6ExtHdrSegmentRouting,
        _IPv6ExtHdr,
    )
    from scapy.layers.l2 import Ether

    layers = ipv6_layers(packet)
    if not layers:
        return None
    ips = []
    for ip in layers:
        # Search this IPv6 header chain only; never attribute an inner SRH to the outer IP.
        srh = None
        current = ip.payload
        for _ in range(12):
            if isinstance(current, IPv6ExtHdrSegmentRouting):
                srh = current
                break
            if not isinstance(current, _IPv6ExtHdr):
                break
            current = getattr(current, "payload", None)
        ips.append(
            {
                "src": str(ip.src),
                "dst": str(ip.dst),
                "hop_limit": int(ip.hlim),
                "traffic_class": int(ip.tc),
                "flow_label": int(ip.fl),
                "payload_length": int(ip.plen),
                "next_header": int(ip.nh),
                "srh": {
                    "present": True,
                    "segments_left": int(srh.segleft),
                    "last_entry": int(srh.lastentry),
                    "addresses": [str(x) for x in srh.addresses],
                    "length": 8 * (int(srh.len) + 1),
                }
                if srh is not None
                else {"present": False},
            }
        )
    echo = packet.getlayer(ICMPv6EchoRequest) or packet.getlayer(ICMPv6EchoReply)
    # Avoid treating an ICMP error's quoted Echo packet as a primary probe.
    outer_icmp = None
    if echo is not None:
        node = layers[-1].payload
        for _ in range(16):
            if node is echo:
                outer_icmp = echo
                break
            if node.__class__.__name__ in (
                "NoPayload",
                "ICMPv6DestUnreach",
                "ICMPv6TimeExceeded",
                "ICMPv6ParamProblem",
                "ICMPv6PacketTooBig",
            ):
                break
            node = node.payload
    identity = None
    if outer_icmp is not None:
        payload = bytes(outer_icmp)[8:]  # Includes Scapy's Echo data field.
        # Scapy defines ICMPv6EchoReply as a SUBCLASS of ICMPv6EchoRequest, so an
        # isinstance(..., ICMPv6EchoRequest) test is also true for replies. Test the reply first.
        identity = {
            "type": "echo_reply"
            if isinstance(outer_icmp, ICMPv6EchoReply)
            else "echo_request",
            "icmp_id": int(outer_icmp.id),
            "sequence": int(outer_icmp.seq),
            "payload_sha256": hashlib.sha256(payload).hexdigest(),
            "payload_hex_prefix": payload[:32].hex(),
            "payload_length": len(payload),
            "logical_src": ips[-1]["src"],
            "logical_dst": ips[-1]["dst"],
        }
    eth = packet.getlayer(Ether)
    return {
        "id": f"{point['node']}:{point['interface']}:{number}",
        "run_id": session_id,
        "node": point["node"],
        "interface": point["interface"],
        "capture_file": file_name,
        "frame": number,
        "timestamp_ns": str(int(packet.time * 1_000_000_000)),
        "wire_length": int(getattr(packet, "wirelen", None) or len(bytes(packet))),
        "captured_length": len(bytes(packet)),
        "frame_sha256": hashlib.sha256(bytes(packet)).hexdigest(),
        "ethernet": {"src": str(eth.src), "dst": str(eth.dst)} if eth else None,
        "direction": "unresolved",
        "ipv6_headers": ips,
        "probe": identity,
        "parser": "scapy",
    }


TSHARK_FIELDS = [
    "frame.number",
    "frame.len",
    "ipv6.src",
    "ipv6.dst",
    "ipv6.hlim",
    "ipv6.routing.segleft",
    "ipv6.routing.srh.addr",
    "icmpv6.type",
    "icmpv6.echo.identifier",
    "icmpv6.echo.sequence_number",
]


def tshark_rows(pcap: Path) -> dict[int, dict]:
    """Independent reader for every field the journey view relies on.

    -E occurrence=a returns every occurrence of a field, outer header first, so
    encapsulated packets yield one entry per IPv6 header and per SRH address.
    Lists may also contain headers quoted inside ICMPv6 errors; the comparison
    therefore checks that Scapy's headers are a prefix of TShark's.
    """
    command = [
        "tshark",
        "-r",
        str(pcap),
        "-Y",
        "ipv6",
        "-T",
        "fields",
        "-E",
        "separator=\t",
        "-E",
        "occurrence=a",
        "-E",
        "aggregator=|",
    ]
    for field in TSHARK_FIELDS:
        command += ["-e", field]
    try:
        proc = subprocess.run(
            command, capture_output=True, text=True, timeout=120, check=False
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise RuntimeError(f"TShark unavailable or timed out: {exc}") from exc
    if proc.returncode != 0:
        raise RuntimeError(f"TShark parse failed: {proc.stderr[-400:]}")
    rows = {}
    for line in proc.stdout.splitlines():
        parts = line.split("\t")
        if len(parts) != len(TSHARK_FIELDS):
            raise RuntimeError("Malformed TShark output row")
        split = [[x for x in part.split("|") if x != ""] for part in parts]
        try:
            no = int(parts[0])
            length = int(parts[1])
            hop_limits = [int(x) for x in split[4]]
            seglefts = [int(x) for x in split[5]]
            icmp_types = [int(x) for x in split[7]]
            icmp_ids = [int(x, 0) for x in split[8]]
            icmp_seqs = [int(x, 0) for x in split[9]]
        except ValueError as exc:
            raise RuntimeError("Invalid numeric field in TShark output") from exc
        if no in rows:
            raise RuntimeError("Duplicate frame number in TShark output")
        if not split[2] or not split[3] or not hop_limits:
            raise RuntimeError("TShark row without an IPv6 header")
        rows[no] = {
            "wire_length": length,
            "src": split[2][0],
            "dst": split[3][0],
            "hop_limit": hop_limits[0],
            "headers": {
                "src": split[2],
                "dst": split[3],
                "hop_limit": hop_limits,
                "segments_left": seglefts,
                "srh_addresses": split[6],
                "icmp_type": icmp_types,
                "icmp_id": icmp_ids,
                "icmp_sequence": icmp_seqs,
            },
        }
    return rows


def deep_disagreements(obs: dict, headers: dict) -> list[str]:
    """Compare inner headers, SRH and ICMPv6 echo identity between the two readers."""
    problems = []
    ips = obs["ipv6_headers"]

    def prefix(name, scapy_values, tshark_values, same=lambda a, b: a == b):
        if len(tshark_values) < len(scapy_values) or not all(
            same(a, b) for a, b in zip(scapy_values, tshark_values)
        ):
            problems.append(name)

    prefix("ipv6.src", [h["src"] for h in ips], headers["src"], same_ipv6)
    prefix("ipv6.dst", [h["dst"] for h in ips], headers["dst"], same_ipv6)
    prefix("ipv6.hlim", [h["hop_limit"] for h in ips], headers["hop_limit"])
    srhs = [h["srh"] for h in ips if h.get("srh", {}).get("present")]
    prefix(
        "srh.segments_left",
        [s["segments_left"] for s in srhs],
        headers["segments_left"],
    )
    prefix(
        "srh.addresses",
        [a for s in srhs for a in s["addresses"]],
        headers["srh_addresses"],
        same_ipv6,
    )
    probe = obs.get("probe")
    if probe:
        expected = 129 if probe["type"] == "echo_reply" else 128
        if expected not in headers["icmp_type"][:1] + headers["icmp_type"][-1:]:
            problems.append("icmpv6.type")
        if (
            probe["icmp_id"] not in headers["icmp_id"]
            or probe["sequence"] not in headers["icmp_sequence"]
        ):
            problems.append("icmpv6.echo")
    return problems


def same_ipv6(left: str, right: str) -> bool:
    try:
        return ipaddress.IPv6Address(left) == ipaddress.IPv6Address(right)
    except ValueError:
        return False


def compare_readers(observations: list[dict], tshark: dict[int, dict]) -> list[dict]:
    issues = []
    seen = {obs["frame"] for obs in observations}
    for number in sorted(tshark.keys() - seen):
        issues.append({"frame": number, "reason": "missing_scapy_ipv6_frame"})
    for obs in observations:
        actual = tshark.get(obs["frame"])
        if actual is None:
            issues.append(
                {"frame": obs["frame"], "reason": "missing_tshark_ipv6_frame"}
            )
            obs["reader_agreement"] = False
            continue
        outer = obs["ipv6_headers"][0]
        matches = (
            same_ipv6(outer["src"], actual["src"])
            and same_ipv6(outer["dst"], actual["dst"])
            and outer["hop_limit"] == actual["hop_limit"]
            and obs["wire_length"] == actual["wire_length"]
        )
        # 'outer_only' when the reader row has no per-header lists (older callers/tests).
        deep = (
            deep_disagreements(obs, actual["headers"]) if "headers" in actual else None
        )
        obs["reader_scope"] = "outer_only" if deep is None else "all_ipv6_srh_icmpv6"
        if deep:
            matches = False
        obs["reader_agreement"] = matches
        if not matches:
            issues.append(
                {
                    "frame": obs["frame"],
                    "reason": "independent_reader_disagreement",
                    "fields": deep or ["outer_ipv6_or_length"],
                    "scapy": {
                        "src": outer["src"],
                        "dst": outer["dst"],
                        "hop_limit": outer["hop_limit"],
                        "wire_length": obs["wire_length"],
                    },
                    "tshark": {k: v for k, v in actual.items() if k != "headers"},
                }
            )
    return issues


def probe_key(obs: dict) -> tuple | None:
    p = obs.get("probe")
    if not p or not obs.get("reader_agreement") or not obs.get("input_integrity", True):
        return None
    # Endpoints reverse for Echo Reply; do not conflate request and reply.
    return (
        p["type"],
        p["icmp_id"],
        p["sequence"],
        p["payload_sha256"],
        p["logical_src"],
        p["logical_dst"],
    )


def links_index(topology: dict) -> list[dict]:
    result = []
    for link in topology["links"]:
        endpoints = link.get("endpoints")
        if not isinstance(endpoints, list) or len(endpoints) != 2:
            continue
        a, b = endpoints
        result.append(
            {
                "id": link.get("id"),
                "a": (a["node"], a["interface"]),
                "b": (b["node"], b["interface"]),
            }
        )
    return result


def correlate(observations: list[dict], topology: dict) -> dict:
    """Build conservative candidates, never manufacture definitive packet journey order."""
    groups = defaultdict(list)
    for ob in observations:
        key = probe_key(ob)
        if key is not None:
            groups[key].append(ob)
    crossings = []
    node_brackets = []
    warnings = []
    for key, frames in groups.items():
        by_location = defaultdict(list)
        for ob in frames:
            by_location[(ob["node"], ob["interface"])].append(ob)
        for link in links_index(topology):
            left, right = by_location.get(link["a"], []), by_location.get(link["b"], [])
            for first in left:
                for second in right:
                    # Captures from different namespaces may share the exact same L2 frame.
                    same_wire = (
                        first["ethernet"] is not None
                        and first["ethernet"] == second["ethernet"]
                        and first.get("frame_sha256") is not None
                        and first["frame_sha256"] == second.get("frame_sha256")
                    )
                    if not same_wire:
                        continue
                    crossings.append(
                        {
                            "link_id": link["id"],
                            "observation_refs": [first["id"], second["id"]],
                            "probe_key": list(key),
                            "status": "candidate",
                            "reason": "matching_wire_headers_on_declared_link; direction_unverified",
                        }
                    )
        for node in sorted({x["node"] for x in frames}):
            local = [x for x in frames if x["node"] == node]
            for i, before in enumerate(local):
                for after in local[i + 1 :]:
                    # A one-armed router (e.g. R1) receives and sends on the same interface.
                    # Two sightings there only form a candidate if they are different frames.
                    if before["interface"] == after["interface"] and before.get(
                        "frame_sha256"
                    ) == after.get("frame_sha256"):
                        continue
                    node_brackets.append(
                        {
                            "node": node,
                            "observation_refs": [before["id"], after["id"]],
                            "probe_key": list(key),
                            "status": "candidate",
                            "reason": "same_probe_distinct_sightings; ingress_egress_unverified",
                        }
                    )
    # Duplicate sightings of a probe at any location may create ambiguity.
    for key, frames in groups.items():
        count = defaultdict(int)
        for ob in frames:
            count[(ob["node"], ob["interface"])] += 1
        for (node, interface), n in count.items():
            if n > 1:
                warnings.append(
                    {
                        "kind": "duplicate_probe_sighting",
                        "probe_key": list(key),
                        "node": node,
                        "interface": interface,
                        "count": n,
                    }
                )
    return {
        "probe_groups": [
            {
                "key": list(key),
                "observations": [x["id"] for x in frames],
                "status": "observed_unordered",
            }
            for key, frames in groups.items()
        ],
        "link_crossings": crossings,
        "node_brackets": node_brackets,
        "warnings": warnings,
        "verification": "candidates_only_no_confirmed_forwarding_or_sid_execution",
    }


def parse_session(
    phase1: Path, phase2: Path, output: Path, allow_unverified: bool = False
) -> dict:
    output = output.resolve()
    if any(source.resolve().is_relative_to(output) for source in (phase1, phase2)):
        raise ValueError("Phase 3 output must be separate from its input directories")
    topology, _state, plan, manifest = load_inputs(phase1, phase2)
    issues = verify_inputs(phase1, phase2, plan, manifest)
    input_integrity = not issues
    if issues and not allow_unverified:
        raise ValueError(
            f"Input verification failed ({len(issues)} issues): {issues[:3]}"
        )
    try:
        # Register link and IPv6 dissectors before PcapReader reads its first frame.
        from scapy.layers import inet6, l2  # noqa: F401
        from scapy.utils import PcapReader
    except ImportError as exc:
        raise RuntimeError("Missing Scapy: pip install scapy>=2.6,<3") from exc
    by_point = {(x["node"], x["interface"]): x for x in plan["capture_points"]}
    observations = []
    capture_records = []
    pool = ThreadPoolExecutor(max_workers=TSHARK_WORKERS)
    tshark_jobs = {}
    for record in manifest["capture_points"]:
        rel = record.get("file")
        if rel and (record["node"], record["interface"]) in by_point:
            pcap = resolve_inside(phase2, rel)
            if pcap.is_file():
                tshark_jobs[pcap] = pool.submit(tshark_rows, pcap)
    for record in manifest["capture_points"]:
        key = (record["node"], record["interface"])
        if key not in by_point:
            continue
        rel = record.get("file")
        if not rel:
            continue
        pcap = resolve_inside(phase2, rel)
        capture = {
            "node": key[0],
            "interface": key[1],
            "file": rel,
            "status": "pending",
            "observations": 0,
            "reader_mismatches": [],
        }
        if not pcap.is_file():
            capture["status"] = "missing"
            capture_records.append(capture)
            issues.append({"kind": "missing_pcap", "file": rel})
            continue
        parsed = []
        validation = inspect_pcap(pcap)
        capture["pcap"] = validation
        capture["sha256"] = sha256(pcap)
        if not validation["valid"] or validation["truncated_packets"]:
            capture["status"] = "invalid_or_truncated_pcap"
            capture_records.append(capture)
            issues.append(
                {"kind": "invalid_or_truncated_pcap", "file": rel, "detail": validation}
            )
            continue
        try:
            with PcapReader(str(pcap)) as reader:
                for number, packet in enumerate(reader, 1):
                    ob = extract_frame(
                        packet,
                        number,
                        by_point[key],
                        rel,
                        manifest.get("session_id", "unknown"),
                    )
                    if ob:
                        ob["input_integrity"] = input_integrity
                        ob["reader_agreement"] = False
                        parsed.append(ob)
            # .result() re-raises a TShark failure here, inside this capture's try.
            cross = compare_readers(parsed, tshark_jobs[pcap].result())
            capture["reader_mismatches"] = cross
            capture["status"] = (
                "verified_outer_ipv6" if not cross else "reader_disagreement"
            )
            capture["observations"] = len(parsed)
            issues.extend(
                {"kind": "reader_disagreement", "file": rel, **x} for x in cross
            )
        except (OSError, ValueError, RuntimeError, TypeError, AttributeError) as exc:
            capture["status"] = "parse_error"
            capture["error"] = str(exc)
            issues.append({"kind": "parse_error", "file": rel, "error": str(exc)})
        capture["observations"] = len(parsed)
        observations.extend(parsed)
        capture_records.append(capture)
    pool.shutdown(cancel_futures=True)
    linked = correlate(observations, topology)
    output.mkdir(parents=True, exist_ok=True)
    replace_bytes(
        output / "observations.jsonl",
        "".join(
            json.dumps(ob, ensure_ascii=False) + "\n" for ob in observations
        ).encode("utf-8"),
    )
    save_json(output / "correlation.json", linked)
    save_json(
        output / "input_references.json",
        {
            "phase1_hashes": {
                name: sha256(phase1 / name)
                for name in ("topology.json", "network_state.json")
            },
            "phase2_hashes": {
                name: sha256(phase2 / name)
                for name in ("capture_plan.json", "capture_manifest.json")
            },
            "captures": capture_records,
        },
    )
    report = {
        "phase": 3,
        "created_at": datetime.now(UTC).isoformat(),
        "session_id": manifest.get("session_id"),
        "phase1": str(phase1.resolve()),
        "phase2": str(phase2.resolve()),
        "observations": len(observations),
        "matched_probe_groups": len(linked["probe_groups"]),
        "candidate_link_crossings": len(linked["link_crossings"]),
        "candidate_node_brackets": len(linked["node_brackets"]),
        "status": "parsed_candidates_only"
        if not issues
        else "incomplete_or_unverified",
        # False when any input check failed: then no observation is correlated.
        "input_integrity": input_integrity,
        "issues": issues,
        "captures": capture_records,
        "five_levels": {
            "OCP": "phase1_reference_only",
            "ON": "candidate_only",
            "ODP": "phase1_reference_only",
            "OP": "fields_extracted_no_stage_proof",
            "ONW": "candidate_only",
        },
        "note": "Phase 3 does not establish ingress/egress direction, exact link crossing, forwarding or SID execution.",
    }
    save_json(output / "phase3_report.json", report)
    save_json(
        output / "manifest.json",
        {
            "files": {
                p.name: sha256(p)
                for p in output.iterdir()
                if p.is_file() and p.name != "manifest.json"
            }
        },
    )
    return report


def latest_phase2(sessions: Path) -> Path:
    candidates = [p.parent for p in sessions.glob("*/capture_manifest.json")]
    if not candidates:
        raise ValueError(
            f"No Phase 2 capture sessions found in {sessions}. Run phase2.py first."
        )
    return max(
        candidates,
        key=lambda p: (p.joinpath("capture_manifest.json").stat().st_mtime_ns, p.name),
    )


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(
        description="Phase 3: parse Phase 2 PCAPs and create conservative correlation candidates"
    )
    p.add_argument(
        "--phase1",
        type=Path,
        help="Defaults to the Phase 1 snapshot inside the selected Phase 2 session",
    )
    p.add_argument(
        "--phase2",
        type=Path,
        help="Defaults to the latest capture session under data/sessions",
    )
    p.add_argument(
        "--output",
        type=Path,
        help="Output folder; files are updated each run (default: data/sessions/phase3)",
    )
    p.add_argument(
        "--allow-unverified",
        action="store_true",
        help="Keep processing even when Phase 2 manifest flags problems",
    )
    args = p.parse_args(argv)
    try:
        args.phase2 = args.phase2 or latest_phase2(SESSIONS_DIR)
        args.phase1 = args.phase1 or args.phase2 / "phase1"
        args.output = args.output or SESSIONS_DIR / "phase3"
        print(f"Phase 2 input: {args.phase2}")
        print(f"Phase 1 snapshot: {args.phase1}")
        report = parse_session(
            args.phase1, args.phase2, args.output, args.allow_unverified
        )
    except (OSError, ValueError, RuntimeError, KeyError) as exc:
        print(f"Phase 3 failed: {exc}", file=sys.stderr)
        return 1
    print(
        f"Phase 3: {report['status']}; observations={report['observations']}; "
        f"probe_groups={report['matched_probe_groups']}; "
        f"candidates={report['candidate_link_crossings']} link + {report['candidate_node_brackets']} node"
    )
    print(f"Saved: {args.output / 'phase3_report.json'}")
    return 0 if report["status"] == "parsed_candidates_only" else 2


if __name__ == "__main__":
    exit_code = main()
    if exit_code:
        raise SystemExit(exit_code)
