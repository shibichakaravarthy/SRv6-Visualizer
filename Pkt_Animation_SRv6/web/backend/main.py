"""Read saved lab phase outputs and export a static web dataset. Standard library only.

No lab modules are imported or executed. No server, network or subprocess calls.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import struct
from datetime import UTC, datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


def digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def contained(root, name):
    path = (root / name).resolve()
    if not path.is_relative_to(root.resolve()):
        raise ValueError(f"Path leaves source directory: {name}")
    return path


def relocate(recorded, anchor):
    """Find a recorded session path again after the project folder was moved.

    Saved reports store absolute paths. If one no longer exists, keep the part
    after ``data/sessions/`` and look for it under the sessions folder that
    contains ``anchor``. Callers still check content hashes, so this only finds
    the candidate; it never vouches for it.
    """
    path = Path(recorded)
    if not recorded or path.exists():
        return path

    def sessions_index(parts):
        for i in range(len(parts) - 1, 0, -1):
            if parts[i - 1 : i + 1] == ("data", "sessions"):
                return i
        return None

    old = sessions_index(path.parts)
    here = Path(anchor).resolve()
    new = sessions_index(here.parts)
    if old is None or new is None:
        return path
    candidate = Path(*here.parts[: new + 1], *path.parts[old + 1 :])
    return candidate if candidate.exists() else path


def portable_path(path):
    """Shorten a recorded path to the part from ``sessions/`` on (e.g. sessions/live-x/phase4).

    Anything outside a data/sessions folder is reduced to its final name.
    """
    if not path:
        return path
    parts = Path(path).parts
    for i in range(len(parts) - 1, 0, -1):
        if parts[i - 1 : i + 1] == ("data", "sessions"):
            return str(Path(*parts[i:]))
    return Path(path).name


def read_object(path):
    value = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(value, dict):
        raise ValueError("Expected a JSON object")
    return value


def read_document(folder, name, issues, default=None):
    try:
        return read_object(contained(folder, name))
    except (OSError, ValueError) as exc:
        issues.append(f"{folder.name}/{name}: {exc}")
        return {} if default is None else default


def verify(folder, issues, required=()):
    manifest = read_document(folder, "manifest.json", issues)
    files = manifest.get("files", {})
    if not isinstance(files, dict) or not files:
        issues.append(f"{folder.name}: missing or invalid manifest file list")
        return {}
    verified = {}
    for name in required:
        if name not in files:
            issues.append(f"{folder.name}/{name}: missing manifest hash")
    for name, entry in files.items():
        expected = entry.get("sha256") if isinstance(entry, dict) else entry
        try:
            path = contained(folder, name)
            valid = isinstance(expected, str) and digest(path) == expected
            verified[name] = valid
            if not valid:
                issues.append(f"{folder.name}/{name}: manifest hash mismatch")
        except (OSError, ValueError) as exc:
            verified[name] = False
            issues.append(f"{folder.name}/{name}: {exc}")
    return verified


def capture_frames(path):
    """Read original classic-PCAP frame bytes without decoding or collecting traffic."""
    data = path.read_bytes()
    formats = {
        b"\xd4\xc3\xb2\xa1": "<",
        b"\xa1\xb2\xc3\xd4": ">",
        b"\x4d\x3c\xb2\xa1": "<",
        b"\xa1\xb2\x3c\x4d": ">",
    }
    if len(data) < 24 or data[:4] not in formats:
        raise ValueError("Unsupported or truncated PCAP header")
    endian = formats[data[:4]]
    offset, frames = 24, []
    while offset < len(data):
        if offset + 16 > len(data):
            raise ValueError("Truncated PCAP record")
        _, _, size, original = struct.unpack_from(endian + "IIII", data, offset)
        offset += 16
        if size > original or offset + size > len(data):
            raise ValueError("Invalid PCAP frame size")
        frames.append(data[offset : offset + size])
        offset += size
    return frames


def node_role(node, results):
    # Display classification from recorded evidence; never used to infer forwarding.
    if (
        results.get("frr_running_config", {}).get("status") == "ok"
        or "frr" in node.get("image", "").lower()
    ):
        return "router"
    interfaces = results.get("interfaces", {}).get("data") or []
    if any(i.get("linkinfo", {}).get("info_kind") == "bridge" for i in interfaces):
        return "bridge"
    return "server" if "server" in node["id"].lower() else "host"


def make_view(topology, state):
    nodes = []
    for row in topology.get("nodes", []):
        name = row["id"]
        saved = state.get("nodes", {}).get(name, {})
        results = saved.get("installed_state", {}).get("results", {})
        addresses = []
        observation = results.get("ipv6_addresses", {})
        if observation.get("status") == "ok":
            for interface in observation.get("data") or []:
                for address in interface.get("addr_info", []):
                    if address.get("family") == "inet6":
                        addresses.append(
                            {
                                "address": address.get("local", ""),
                                "interface": interface["ifname"],
                                "prefixlen": address.get("prefixlen"),
                                "scope": address.get("scope"),
                            }
                        )
        nodes.append(
            {
                **row,
                "name": name,
                "role": node_role(row, results),
                "lab_id": topology.get("lab_name", ""),
                "state": saved.get("mapping", {}).get("status", "not_recorded"),
                "addresses": addresses,
                "results": results,
                "mapping": saved.get("mapping", {}),
            }
        )
    links = []
    for row in topology.get("links", []):
        endpoints = row.get("endpoints", [])
        if len(endpoints) != 2:
            continue
        a, b = endpoints
        links.append(
            {
                "id": row["id"],
                "source": a["node"],
                "target": b["node"],
                "source_name": a["node"],
                "target_name": b["node"],
                "source_interface": a["interface"],
                "target_interface": b["interface"],
                "status": "declared",
            }
        )
    return {
        "nodes": nodes,
        "links": links,
        "collected_at": state.get("collected_at"),
        "lab_name": topology.get("lab_name", ""),
    }


def configuration_files(project, configuration):
    result = []
    lab = (project / "lab").resolve()
    for row in configuration.get("files", []):
        item = dict(row)
        try:
            path = contained(project, row["path"])
            if not path.is_relative_to(lab):
                raise ValueError("Configuration reference is outside lab/")
            item["current_sha256"] = digest(path)
            item["current_status"] = (
                "matches_recorded_hash"
                if item["current_sha256"] == row.get("sha256")
                else "changed_since_collection"
            )
            item["content"] = path.read_text(encoding="utf-8")
        except (OSError, ValueError, KeyError) as exc:
            item.update(current_status="unavailable", error=str(exc))
        result.append(item)
    return result


def matches(folder, hashes):
    if not isinstance(hashes, dict) or not hashes:
        return False
    try:
        return all(
            digest(contained(folder, name)) == value for name, value in hashes.items()
        )
    except (OSError, ValueError):
        return False


def build_dataset(project=ROOT, data=None):
    project = Path(project).resolve()
    data = Path(data).resolve() if data else project / "data"
    sessions = data / "sessions"
    issues, snapshots, captures, runs, assessments = [], [], [], [], []
    if not sessions.is_dir():
        issues.append(
            "No data/sessions directory. Run the lab phases separately, then rebuild."
        )
    # Reports identify output folders, so timestamped output folders work too.
    for report_path in sorted(sessions.rglob("phase1_report.json")):
        folder, errors = report_path.parent, []
        verified = verify(
            folder,
            errors,
            (
                "topology.json",
                "network_state.json",
                "configuration.json",
                "phase1_report.json",
            ),
        )
        topology = read_document(folder, "topology.json", errors)
        state = read_document(folder, "network_state.json", errors)
        configuration = read_document(folder, "configuration.json", errors)
        report = read_document(folder, report_path.name, errors)
        try:
            view = make_view(topology, state)
        except (KeyError, TypeError, AttributeError) as exc:
            errors.append(f"Invalid Phase 1 shape: {exc}")
            view = make_view({}, {})
        snapshots.append(
            {
                "id": str(folder.relative_to(data)),
                "view": view,
                "report": report,
                "configuration": configuration_files(project, configuration),
                "hints": configuration.get("policy_and_routing_hints", []),
                "verified": verified,
                "issues": errors,
            }
        )
    for manifest_path in sorted(sessions.rglob("capture_manifest.json")):
        folder, errors = manifest_path.parent, []
        verified = verify(
            folder, errors, ("capture_manifest.json", "capture_plan.json")
        )
        manifest = read_document(folder, manifest_path.name, errors)
        captures.append(
            {
                "id": str(folder.relative_to(data)),
                "manifest": manifest,
                "plan": read_document(folder, "capture_plan.json", errors),
                "verified": verified,
                "issues": errors,
            }
        )
    for report_path in sorted(sessions.rglob("phase3_report.json")):
        folder, errors = report_path.parent, []
        verified = verify(
            folder,
            errors,
            (
                "observations.jsonl",
                "correlation.json",
                "phase3_report.json",
                "input_references.json",
            ),
        )
        report = read_document(folder, report_path.name, errors)
        refs = read_document(folder, "input_references.json", errors)
        correlation = read_document(folder, "correlation.json", errors)
        observations = []
        try:
            for number, line in enumerate(
                (folder / "observations.jsonl")
                .read_text(encoding="utf-8")
                .splitlines(),
                1,
            ):
                if not line.strip():
                    continue
                try:
                    row = json.loads(line)
                    if (
                        not isinstance(row, dict)
                        or not isinstance(row.get("id"), str)
                        or not isinstance(row.get("node"), str)
                    ):
                        raise ValueError(
                            "Expected an observation with string id and node"
                        )
                    # Preserve nanoseconds as strings: JS Number cannot represent these exactly.
                    row["timestamp_ns"] = str(int(row["timestamp_ns"]))
                    observations.append(row)
                except (ValueError, KeyError, TypeError) as exc:
                    errors.append(f"observations.jsonl line {number}: {exc}")
        except OSError as exc:
            errors.append(str(exc))
        ids = [row["id"] for row in observations]
        if len(set(ids)) != len(ids):
            errors.append("Duplicate observation IDs; correlation is ambiguous")
        observations.sort(key=lambda row: (int(row["timestamp_ns"]), row["id"]))
        # Match content hashes, never a stale absolute source path or newest snapshot.
        candidates = [data / c["id"] / "phase1" for c in captures] + [
            data / s["id"] for s in snapshots
        ]
        source = next(
            (p for p in candidates if matches(p, refs.get("phase1_hashes"))), None
        )
        view = make_view({}, {})
        if source:
            try:
                view = make_view(
                    read_object(source / "topology.json"),
                    read_object(source / "network_state.json"),
                )
            except (OSError, ValueError, KeyError, TypeError, AttributeError) as exc:
                errors.append(f"Cannot read capture-time Phase 1 snapshot: {exc}")
        else:
            errors.append(
                "No Phase 1 snapshot matches the Phase 3 input hashes; topology is unavailable for this run"
            )
        capture = next(
            (c for c in captures if matches(data / c["id"], refs.get("phase2_hashes"))),
            None,
        )
        if capture is None:
            errors.append("No Phase 2 capture matches the Phase 3 input hashes")
        else:
            for reference in refs.get("captures", []):
                try:
                    if digest(
                        contained(data / capture["id"], reference["file"])
                    ) != reference.get("sha256"):
                        errors.append(f"Capture hash mismatch: {reference['file']}")
                except (OSError, ValueError, KeyError) as exc:
                    errors.append(f"Capture reference: {exc}")
        if (
            capture
            and verified.get("observations.jsonl")
            and verified.get("input_references.json")
        ):
            frame_cache = {}
            reference_hashes = {
                r.get("file"): r.get("sha256") for r in refs.get("captures", [])
            }
            for row in observations:
                name = row.get("capture_file")
                try:
                    if (
                        not capture["verified"].get(name)
                        or name not in reference_hashes
                    ):
                        raise ValueError(
                            "Capture is not verified by both source manifests"
                        )
                    if name not in frame_cache:
                        path = contained(data / capture["id"], name)
                        if digest(path) != reference_hashes[name]:
                            raise ValueError("Phase 3 capture hash mismatch")
                        frame_cache[name] = capture_frames(path)
                    number = row.get("frame")
                    if not isinstance(number, int) or not 1 <= number <= len(
                        frame_cache[name]
                    ):
                        raise ValueError("Frame number outside capture")
                    raw = frame_cache[name][number - 1]
                    if hashlib.sha256(raw).hexdigest() != row.get("frame_sha256"):
                        raise ValueError("Frame hash does not match observation")
                    row["frame_hex"] = raw.hex()
                except (OSError, ValueError, TypeError) as exc:
                    row["frame_bytes_error"] = str(exc)
        for required in (
            "observations.jsonl",
            "correlation.json",
            "phase3_report.json",
            "input_references.json",
        ):
            if not verified.get(required):
                errors.append(f"Unverified Phase 3 input: {required}")
        runs.append(
            {
                "id": str(folder.relative_to(data)),
                "report": report,
                "view": view,
                "snapshot_source": str(source.relative_to(data)) if source else None,
                "capture_id": capture["id"] if capture else None,
                "observations": observations,
                "correlation": correlation,
                "input_references": refs,
                "verified": verified,
                "issues": errors,
            }
        )
    for report_path in sorted(sessions.rglob("phase4_report.json")):
        folder, errors = report_path.parent, []
        verified = verify(folder, errors, ("phase4_report.json", "evidence.json"))
        assessments.append(
            {
                "id": str(folder.relative_to(data)),
                "report": read_document(folder, report_path.name, errors),
                "evidence": read_document(folder, "evidence.json", errors),
                "verified": verified,
                "issues": errors,
            }
        )
    return {
        "schema_version": "saved-lab-view-v1",
        "generated_at": datetime.now(UTC).isoformat(),
        "snapshots": snapshots,
        "captures": captures,
        "runs": runs,
        "assessments": assessments,
        "issues": issues,
    }


def student_topology(topology, state, roles):
    """Only what the topology canvas needs: devices, roles, data-plane addresses and links."""
    view = make_view(topology, state)
    nodes = [
        {
            "id": n["id"],
            "role": roles.get(n["id"], n["role"]),
            "state": n["state"],
            "addresses": [
                {"address": a["address"], "interface": a["interface"]}
                for a in n["addresses"]
                if a["interface"] != "eth0" and a.get("scope") == "global"
            ],
        }
        for n in view["nodes"]
    ]
    links = [
        {
            k: l[k]
            for k in ("id", "source", "target", "source_interface", "target_interface")
        }
        for l in view["links"]
    ]
    return {
        "lab_name": view["lab_name"],
        "collected_at": view["collected_at"],
        "nodes": nodes,
        "links": links,
    }


def build_studio(phase4_dir):
    """Compact student dataset for one Phase 4 result: topology + reconstructed journeys.

    The topology comes from the exact Phase 1 snapshot the journeys were built from,
    after checking it against the hashes Phase 3 recorded.
    """
    phase4_dir = Path(phase4_dir).resolve()
    issues = []
    verified = verify(phase4_dir, issues, ("journeys.json", "phase4_report.json"))
    journeys = read_object(phase4_dir / "journeys.json")
    phase1 = relocate(journeys.get("source_phase1", ""), phase4_dir)
    phase3 = relocate(journeys.get("source_phase3", ""), phase4_dir)
    refs = read_document(phase3, "input_references.json", issues) if phase3.name else {}
    topology = {"lab_name": "", "collected_at": None, "nodes": [], "links": []}
    if phase1.name and matches(phase1, refs.get("phase1_hashes")):
        roles = {n["id"]: n["role"] for n in journeys.get("nodes", [])}
        topology = student_topology(
            read_object(phase1 / "topology.json"),
            read_object(phase1 / "network_state.json"),
            roles,
        )
    else:
        issues.append(
            "The Phase 1 snapshot used by these journeys is missing or changed; topology unavailable."
        )
    if not verified.get("journeys.json"):
        issues.append("journeys.json is not verified by the Phase 4 manifest.")
    # Exported datasets must not carry machine-specific absolute paths.
    journeys = {
        **journeys,
        "source_phase1": portable_path(journeys.get("source_phase1")),
        "source_phase3": portable_path(journeys.get("source_phase3")),
    }
    return {
        "schema_version": "studio-v1",
        "generated_at": datetime.now(UTC).isoformat(),
        "session_id": journeys.get("session_id"),
        "source": portable_path(phase4_dir),
        "topology": topology,
        "journeys": journeys,
        "issues": issues,
    }


def latest_phase4(data):
    """Newest Phase 4 result that contains journeys (saved or live)."""
    found = sorted(
        Path(data).glob("sessions/**/journeys.json"), key=lambda p: p.stat().st_mtime_ns
    )
    return found[-1].parent if found else None


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--project", type=Path, default=ROOT)
    parser.add_argument(
        "--data", type=Path, help="Saved data root (default: PROJECT/data)"
    )
    parser.add_argument(
        "--phase4",
        type=Path,
        help="Phase 4 folder to export (default: newest with journeys.json)",
    )
    parser.add_argument(
        "--output", type=Path, default=ROOT / "data/exports/studio.json"
    )
    parser.add_argument(
        "--full-workspace",
        action="store_true",
        help="Export the legacy full evidence dataset (all sessions, frame bytes) instead",
    )
    args = parser.parse_args()
    if args.full_workspace:
        result = build_dataset(args.project, args.data)
        summary = (
            f"{len(result['snapshots'])} snapshots, {len(result['captures'])} captures, "
            f"{len(result['runs'])} parsed runs"
        )
    else:
        folder = args.phase4 or latest_phase4(args.data or Path(args.project) / "data")
        if folder is None:
            result = {
                "schema_version": "studio-v1",
                "topology": {"nodes": [], "links": []},
                "journeys": {"pings": [], "journeys": []},
                "issues": [
                    "No Phase 4 journeys found. Run phases 1-4 or send a live ping."
                ],
            }
            summary = "no journeys"
        else:
            result = build_studio(folder)
            summary = (
                f"{len(result['journeys'].get('journeys', []))} journeys from {folder}"
            )
    args.output.parent.mkdir(parents=True, exist_ok=True)
    temporary = args.output.with_suffix(".tmp")
    temporary.write_text(
        json.dumps(result, ensure_ascii=True, allow_nan=False) + "\n", encoding="utf-8"
    )
    temporary.replace(args.output)
    print(f"Exported {summary} to {args.output}")


if __name__ == "__main__":
    main()
