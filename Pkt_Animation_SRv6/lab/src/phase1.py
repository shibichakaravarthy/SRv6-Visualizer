"""
This file collects every possible data about SRv6 from running Docker Labs and configuring files.
"""

import argparse
import hashlib
import json
import os
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime
from pathlib import Path

# Project directories
PROJECT_ROOT = Path(__file__).resolve().parents[2]
LAB_ROOT = PROJECT_ROOT / "lab"

# Input paths
TOPOLOGY_PATH = LAB_ROOT / "topology" / "SRv6_lab.yml"
CONFIGS_DIR = LAB_ROOT / "configs"
DEPLOYMENT_DIR = LAB_ROOT / "deployment"

# Output paths
OUTPUT_ROOT = PROJECT_ROOT / "data"
OUTPUT_DIR = OUTPUT_ROOT / "sessions" / "phase1"

try:
    import yaml
except ImportError:
    print(
        "PyYAML is not installed. Install it with:  pip install pyyaml", file=sys.stderr
    )
    sys.exit(1)


# ---------------------------------------------------------------------------
# SETTINGS (change things here, not inside the functions)
# ---------------------------------------------------------------------------

# Only files with these endings are searched for configuration hints.
FILE_EXTENSIONS_TO_SCAN = [".sh", ".conf", ".cfg", ".txt", ".yml", ".yaml"]

# Files bigger than this (in bytes) are recorded but not searched.
MAX_SCAN_SIZE = 2000000

# A line containing one of these words is saved as a "hint".
HINT_TOKENS = [
    "seg6local",
    "encap seg6",
    "segment-routing",
    "srv6",
    "locator",
    "isis",
    "ipv6 route",
    "ipv6 address",
    "ip -6 route",
    "ip -6 rule",
]

# Commands that are run INSIDE each router container; they print JSON.
JSON_COMMANDS = {
    "interfaces": ["ip", "-j", "-d", "link", "show"],
    "ipv6_addresses": ["ip", "-j", "-6", "addr", "show"],
    "ipv6_routes_all_tables": ["ip", "-j", "-d", "-6", "route", "show", "table", "all"],
    "ipv6_rules": ["ip", "-j", "-6", "rule", "show"],
    "ipv6_neighbors": ["ip", "-j", "-6", "neigh", "show"],
    "frr_ipv6_routes": ["vtysh", "-c", "show ipv6 route json"],
    "frr_isis_neighbors": ["vtysh", "-c", "show isis neighbor json"],
    "frr_isis_database": ["vtysh", "-c", "show isis database json"],
}

# Whether each declared node runs FRR. On False nodes the vtysh commands (the frr_* JSON
# commands and frr_running_config) are skipped instead of being reported as failures.
# Live collection refuses to start if a declared node is missing here.
FRR_REQUIRED_BY_NODE = {
    "edge1": True,
    "edge4": True,
    "R1": True,
    "R2": True,
    "R3": True,
    "R4": True,
    "R5": True,
    "R6": True,
    "R7": True,
    "R8": True,
    "R9": True,
    "firewall": True,
    "ids1": True,
    "ce1": True,
    "ce2": True,
    "client1": False,
    "client2": False,
    "client3": False,
    "webserver": False,
    "backup-server": False,
    "cloudserver": False,
    "sw1": False,
    "sw2": False,
}

# How many router containers are queried at the same time. Each node's commands still
# run one after another; nodes are independent, so their order does not matter.
MAX_PARALLEL_NODES = 8

# Commands that print a single value (not JSON).
VALUE_COMMANDS = {
    "ipv6_forwarding": ["sysctl", "-n", "net.ipv6.conf.all.forwarding"],
    "seg6_enabled_all": ["sysctl", "-n", "net.ipv6.conf.all.seg6_enabled"],
}


# ---------------------------------------------------------------------------
# PART 1: small helper functions
# ---------------------------------------------------------------------------

# Generate a timestamp

def utc_now():
    """Return the current time in UTC as text, e.g. 2026-11-12T10:15:00+00:00"""
    return datetime.now(UTC).isoformat()

# Calculate a file hash
def sha256_of_file(path):
    """Return the SHA-256 hash of a file (read in 1 MB pieces)."""
    digest = hashlib.sha256()
    with open(path, "rb") as stream:
        while True:
            chunk = stream.read(1024 * 1024)
            if len(chunk) == 0:
                break
            digest.update(chunk)
    return digest.hexdigest()

# Save a dictionary to a JSON file
def save_json(path, data):
    """Write data to a JSON file. Missing folders are created."""
    folder = os.path.dirname(path)
    if folder != "":
        os.makedirs(folder, exist_ok=True)
    # default=str: anything JSON cannot store (e.g. a date) is saved as text.
    text = json.dumps(data, indent=2, ensure_ascii=False, default=str)
    with open(path, "w", encoding="utf-8") as stream:
        stream.write(text + "\n")

# Shorten a path relative to the repository root, if possible
def make_relative(path, repo_root):
  
    full_path = os.path.abspath(path)
    full_root = os.path.abspath(repo_root)
    if full_path.startswith(full_root + os.sep):
        return full_path[len(full_root) + 1 :]
    return path

# Run a command and return a dictionary describing what happened
def run_command(args, timeout=20):
   
    started = utc_now()
    try:
        completed = subprocess.run(
            args,
            capture_output=True,
            timeout=timeout,
            check=False,
            encoding="utf-8",
            errors="replace",
        )
    except (OSError, subprocess.TimeoutExpired) as error:
        # OSError: program not found / not allowed. TimeoutExpired: too slow.
        return {
            "status": "error",
            "command": args,
            "collected_at": started,
            "error": str(error),
            "returncode": None,
        }

    if completed.returncode == 0:
        status = "ok"
    else:
        status = "error"
    return {
        "status": status,
        "command": args,
        "collected_at": started,
        "returncode": completed.returncode,
        "stdout": completed.stdout,
        "stderr": completed.stderr,
    }


# ---------------------------------------------------------------------------
# PART 2: read the declared network (the Containerlab YAML file)
# ---------------------------------------------------------------------------

# Parse one endpoint of a link, e.g. "r1:eth1" or {"node": "r1", "interface": "eth1"}.
def parse_endpoint(endpoint, node_ids, link_number):

    if isinstance(endpoint, dict):
        node = endpoint.get("node")
        interface = endpoint.get("interface")
        if node is None or interface is None:
            raise ValueError(
                "Link #" + str(link_number) + ": endpoint needs node and interface"
            )
        node = str(node)
        interface = str(interface)
    elif isinstance(endpoint, str) and ":" in endpoint:
        parts = endpoint.split(":", 1)
        node = parts[0]
        interface = parts[1]
    else:
        raise ValueError(
            "Link #" + str(link_number) + ": invalid endpoint " + str(endpoint)
        )

    if node not in node_ids:
        raise ValueError(
            "Link #" + str(link_number) + ": unknown node in endpoint " + str(endpoint)
        )
    if interface == "":
        raise ValueError(
            "Link #"
            + str(link_number)
            + ": empty interface in endpoint "
            + str(endpoint)
        )
    return {"node": node, "interface": interface}

# Read the topology from a YAML file and return a dictionary with nodes and links.
def read_topology(path):
    """Read the YAML file. No container is touched here."""
    with open(path, "r", encoding="utf-8") as stream:
        raw = yaml.safe_load(stream)

    if not isinstance(raw, dict):
        raise ValueError("The YAML file must contain a mapping at top level")
    topo = raw.get("topology")
    if not isinstance(topo, dict):
        raise ValueError('Expected a "topology:" section in the YAML file')
    declared_nodes = topo.get("nodes")
    if not isinstance(declared_nodes, dict):
        raise ValueError("Expected topology.nodes to be a mapping")

    # --- nodes ---
    nodes = []
    node_ids = []
    for name in declared_nodes:
        spec = declared_nodes[name]
        if spec is None:
            spec = {}  # a node written as "r1:" with nothing below it
        if not isinstance(spec, dict):
            raise ValueError("Invalid node declaration: " + str(name))
        keys = []
        for key in spec:
            keys.append(str(key))
        keys.sort()
        nodes.append(
            {
                "id": str(name),
                "kind": spec.get("kind"),
                "image": spec.get("image"),
                "config_keys": keys,
            }
        )
        node_ids.append(str(name))

    # --- links ---
    declared_links = topo.get("links")
    if declared_links is None:
        declared_links = []  # "links:" present but empty
    if not isinstance(declared_links, list):
        raise ValueError("Expected topology.links to be a list")

    links = []
    link_number = 0
    for link in declared_links:
        link_number = link_number + 1
        if not isinstance(link, dict):
            raise ValueError("Link #" + str(link_number) + " must be a mapping")
        endpoints = link.get("endpoints")
        if not isinstance(endpoints, list) or len(endpoints) != 2:
            raise ValueError(
                "Link #" + str(link_number) + " must have exactly two endpoints"
            )
        parsed = []
        for endpoint in endpoints:
            parsed.append(parse_endpoint(endpoint, node_ids, link_number))
        links.append({"id": "link-" + str(link_number), "endpoints": parsed})

    lab_name = raw.get("name")
    if not isinstance(lab_name, str) or not lab_name.strip():
        raise ValueError("Topology requires a nonempty lab name")

    return {
        "lab_name": str(lab_name),
        "source": str(path),
        "source_sha256": sha256_of_file(path),
        "nodes": nodes,
        "links": links,
    }


# ---------------------------------------------------------------------------
# PART 3: inventory of config files and configuration hints
# ---------------------------------------------------------------------------

# Scan one text file for lines that contain interesting keywords. Return them as a list of dictionaries.
def find_hints_in_file(path, shown_path):
    
    hints = []
    try:
        with open(path, "r", encoding="utf-8") as stream:
            lines = stream.read().splitlines()
    except (OSError, UnicodeDecodeError):
        return hints  # unreadable or not text: just skip it

    line_number = 0
    for line in lines:
        line_number = line_number + 1
        clean = line.strip()
        if clean == "" or clean.startswith("#"):
            continue
        lowered = clean.lower()
        found = False
        for token in HINT_TOKENS:
            if token in lowered:
                found = True
        if found:
            hints.append(
                {
                    "file": shown_path,
                    "line": line_number,
                    "text": clean,
                    "classification": "declaration_candidate_not_verified",
                }
            )
    return hints

# Scan all files in the given folders, record their size and hash, and collect configuration hints from text files.
def scan_files(folders, repo_root):
    
    inventory = []
    hints = []

    for folder in folders:
        if not os.path.isdir(folder):
            inventory.append({"path": str(folder), "status": "directory_missing"})
            continue

        # Collect every file path below this folder.
        all_files = []
        for dir_path, _dir_names, file_names in os.walk(folder):
            for file_name in file_names:
                all_files.append(os.path.join(dir_path, file_name))
        all_files.sort()

        for path in all_files:
            if os.path.islink(path):
                continue  # symbolic links are ignored
            shown_path = make_relative(path, repo_root)
            try:
                size = os.path.getsize(path)
                file_hash = sha256_of_file(path)
            except OSError as error:
                inventory.append(
                    {"path": shown_path, "status": "unreadable", "error": str(error)}
                )
                continue
            inventory.append(
                {
                    "path": shown_path,
                    "size": size,
                    "sha256": file_hash,
                    "status": "recorded",
                }
            )

            extension = os.path.splitext(path)[1].lower()
            if size > MAX_SCAN_SIZE or extension not in FILE_EXTENSIONS_TO_SCAN:
                continue
            hints.extend(find_hints_in_file(path, shown_path))

    return {"files": inventory, "policy_and_routing_hints": hints}


# ---------------------------------------------------------------------------
# PART 4: ask Docker and the routers (read-only)
# ---------------------------------------------------------------------------

# List all running Docker containers and return a dictionary of their names and details.
def list_running_containers():
    
    listing = run_command(["docker", "ps", "--format", "{{.Names}}"])
    if listing["status"] != "ok":
        return {}, listing

    names = []
    for line in listing["stdout"].splitlines():
        if line.strip() != "":
            names.append(line.strip())
    if len(names) == 0:
        return {}, {"status": "ok", "count": 0}

    detail = run_command(["docker", "inspect"] + names, timeout=30)
    if detail["status"] != "ok":
        return {}, detail
    try:
        inspected = json.loads(detail["stdout"])
    except json.JSONDecodeError as error:
        return {}, {
            "status": "error",
            "error": "Invalid docker inspect JSON: " + str(error),
        }
    if not isinstance(inspected, list):
        return {}, {"status": "error", "error": "docker inspect did not return a list"}

    found = {}
    for item in inspected:
        if not isinstance(item, dict):
            continue
        name = str(item.get("Name") or "").lstrip("/")
        config = item.get("Config")
        if not isinstance(config, dict):
            config = {}
        labels = config.get("Labels")
        if not isinstance(labels, dict):
            labels = {}
        state = item.get("State")
        if not isinstance(state, dict):
            state = {}
        found[name] = {
            "name": name,
            "labels": labels,
            "image": config.get("Image"),
            "running": bool(state.get("Running")),
            "id": item.get("Id", ""),
        }
    return found, {"status": "ok", "count": len(found)}

# Match a node name from the topology to a running Docker container, using both naming conventions and labels.
def map_node(node, lab_name, containers):
    
    matches = []
    conventional = None
    if lab_name != "":
        conventional = "clab-" + lab_name + "-" + node

    for name in containers:
        if not containers[name].get("running", False):
            continue
        labels = containers[name]["labels"]
        labelled_node = labels.get("clab-node-name")
        labelled_lab = labels.get("clab-topo-name")
        if labelled_lab is None:
            labelled_lab = labels.get("containerlab")
        name_matches = name == conventional
        label_matches = labelled_node == node and labelled_lab == lab_name
        if (
            name_matches
            and (labelled_lab in (None, lab_name))
            and (labelled_node in (None, node))
        ) or label_matches:
            matches.append(name)

    if len(matches) == 0:
        return {"status": "missing", "candidates": matches}
    if len(matches) > 1:
        return {"status": "ambiguous", "candidates": matches}
    return {
        "status": "matched",
        "container": matches[0],
        "container_id": containers[matches[0]].get("id"),
    }

def skipped_frr(container, command):
    """Result for an FRR command that is not run because the node has no FRR."""
    return {
        "status": "skipped",
        "reason": "FRR not required on this node",
        "command": ["docker", "exec", container] + command,
    }


# Run all read-only commands inside one router container and collect their results.
# With frr_required=False the vtysh (FRR) commands are recorded as skipped, not run.
def collect_router(container, frr_required=True):

    results = {}

    for key, command in JSON_COMMANDS.items():
        if not frr_required and command[0] == "vtysh":
            results[key] = skipped_frr(container, command)
            continue
        response = run_command(["docker", "exec", container] + command)
        if response["status"] == "ok":
            try:
                response["data"] = json.loads(response["stdout"])
                del response["stdout"]
            except json.JSONDecodeError:
                # The raw stdout is kept, so you can see what went wrong
                # (e.g. an FRR version without this JSON command).
                response["status"] = "error"
                response["error"] = "Command succeeded but output is not valid JSON"
        results[key] = response

    for key, command in VALUE_COMMANDS.items():
        response = run_command(["docker", "exec", container] + command)
        if response["status"] == "ok":
            response["value"] = response["stdout"].strip()
            del response["stdout"]
        results[key] = response

    running_config = ["vtysh", "-c", "show running-config"]
    if frr_required:
        results["frr_running_config"] = run_command(
            ["docker", "exec", container] + running_config
        )
    else:
        results["frr_running_config"] = skipped_frr(container, running_config)
    return {"container": container, "collected_at": utc_now(), "results": results}


# ---------------------------------------------------------------------------
# PART 5: put everything together
# ---------------------------------------------------------------------------

# Check that the FRR policy gives a True/False answer for every declared node.
def validate_frr_policy(policy, node_ids):
    missing = [node for node in node_ids if node not in policy]
    if missing:
        raise ValueError(
            "FRR_REQUIRED_BY_NODE has no entry for: " + ", ".join(missing)
        )
    not_bool = [node for node in node_ids if not isinstance(policy[node], bool)]
    if not_bool:
        raise ValueError(
            "FRR_REQUIRED_BY_NODE values must be True or False for: "
            + ", ".join(not_bool)
        )


# Run Phase 1: read the topology, scan files, query Docker and routers, and save all artifacts.
def run_phase1(
    topology_path,
    configs_folder,
    deployment_folder,
    output_folder,
    offline,
    workers=MAX_PARALLEL_NODES,
    frr_required_by_node=None,
):
    repo_root = str(topology_path.resolve().parent.parent.parent)
    if frr_required_by_node is None:
        frr_required_by_node = FRR_REQUIRED_BY_NODE

    topology_data = read_topology(topology_path)
    inventory = scan_files([configs_folder, deployment_folder], repo_root)

    # Offline mode runs no router commands, so the policy is only needed live.
    # Checked before Docker is queried, so a bad policy fails fast.
    if not offline:
        validate_frr_policy(
            frr_required_by_node, [node["id"] for node in topology_data["nodes"]]
        )

    if offline:
        containers = {}
        docker_status = {"status": "skipped", "reason": "offline mode"}
    else:
        containers, docker_status = list_running_containers()

    network_state = {"collected_at": utc_now(), "docker": docker_status, "nodes": {}}
    for node in topology_data["nodes"]:
        logical_id = node["id"]
        if docker_status["status"] == "ok":
            mapping = map_node(logical_id, topology_data["lab_name"], containers)
        else:
            mapping = {"status": "unavailable"}
        network_state["nodes"][logical_id] = {"mapping": mapping}

    # Query matched containers in parallel (bounded). Results are written back into the
    # dictionary built above, so the saved file keeps the topology's node order.
    to_collect = [
        (logical_id, entry)
        for logical_id, entry in network_state["nodes"].items()
        if entry["mapping"]["status"] == "matched"
    ]
    matched_nodes = [entry for _, entry in to_collect]
    with ThreadPoolExecutor(max_workers=max(1, workers)) as pool:
        states = pool.map(
            collect_router,
            [entry["mapping"]["container"] for _, entry in to_collect],
            [frr_required_by_node[logical_id] for logical_id, _ in to_collect],
        )
        for entry, installed in zip(matched_nodes, states, strict=True):
            entry["installed_state"] = installed
    matched = len(matched_nodes)

    # No packet capture happens in Phase 1, so no execution claims are made.
    report = {
        "phase": 1,
        "created_at": utc_now(),
        "lab_name": topology_data["lab_name"],
        "declared_nodes": len(topology_data["nodes"]),
        "mapped_running_nodes": matched,
        "declared_links": len(topology_data["links"]),
        "docker_status": docker_status["status"],
        "policy_execution": "not_established_no_packet_capture",
        "observation_levels": {
            "OCP": "operational_state_collected_where_available",
            "ON": "not_collected_phase1",
            "ODP": "installed_forwarding_context_collected_where_available",
            "OP": "not_collected_phase1",
            "ONW": "not_collected_phase1",
        },
        "notes": [
            "Configuration hints are not proof of installed behaviour.",
            "Installed state is not proof of packet-specific execution.",
            "Inspect per-command statuses before trusting collected state.",
        ],
    }

    save_json(os.path.join(output_folder, "topology.json"), topology_data)
    save_json(os.path.join(output_folder, "configuration.json"), inventory)
    save_json(os.path.join(output_folder, "network_state.json"), network_state)
    save_json(os.path.join(output_folder, "phase1_report.json"), report)

    manifest = {"schema_version": "phase1-v1", "created_at": utc_now(), "files": {}}
    file_names = [
        "topology.json",
        "configuration.json",
        "network_state.json",
        "phase1_report.json",
    ]
    for file_name in file_names:
        file_path = os.path.join(output_folder, file_name)
        manifest["files"][file_name] = {"sha256": sha256_of_file(file_path)}
    save_json(os.path.join(output_folder, "manifest.json"), manifest)

    return report

def main():
    parser = argparse.ArgumentParser(
        description="Read-only SRv6 Phase 1 evidence collector"
    )

    parser.add_argument("--topology", type=Path, default=TOPOLOGY_PATH)
    parser.add_argument("--configs", type=Path, default=CONFIGS_DIR)
    parser.add_argument("--deployment", type=Path, default=DEPLOYMENT_DIR)
    parser.add_argument("--output", type=Path, default=OUTPUT_DIR)
    parser.add_argument("--offline", action="store_true", help="Skip Docker collection")
    parser.add_argument(
        "--workers",
        type=int,
        default=MAX_PARALLEL_NODES,
        help=f"Containers queried in parallel (default {MAX_PARALLEL_NODES}; 1 = sequential)",
    )

    args = parser.parse_args()

    try:
        report = run_phase1(
            topology_path=args.topology,
            configs_folder=args.configs,
            deployment_folder=args.deployment,
            output_folder=args.output,
            offline=args.offline,
            workers=args.workers,
        )

    except (OSError, ValueError, yaml.YAMLError) as error:
        print(f"Phase 1 failed: {error}", file=sys.stderr)
        return 1

    print(json.dumps(report, indent=2))
    print(f"Artifacts: {args.output}")

    if not args.offline and report["docker_status"] != "ok":
        return 2

    return 0


if __name__ == "__main__":
    sys.exit(main())
