"""Install/verify TShark on this topology's running nodes without redeployment."""

import argparse
import json
import subprocess
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[3]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--topology", type=Path, default=ROOT / "lab/topology/SRv6_lab.yml"
    )
    args = parser.parse_args()
    # The IPv6 topology has an optional second document for fiber metadata.
    topology = next(yaml.safe_load_all(args.topology.read_text()))
    lab = topology["name"]
    nodes = set(topology["topology"]["nodes"])
    # Match by lab AND logical node labels, never by a loose name prefix.
    listing = subprocess.run(
        ["docker", "ps", "-q"], capture_output=True, text=True, check=True
    )
    ids = listing.stdout.split()
    containers = (
        json.loads(
            subprocess.run(
                ["docker", "inspect", *ids], capture_output=True, text=True, check=True
            ).stdout
        )
        if ids
        else []
    )
    matched = {node: [] for node in nodes}
    for container in containers:
        labels = container.get("Config", {}).get("Labels") or {}
        node = labels.get("clab-node-name")
        if (
            labels.get("clab-topo-name", labels.get("containerlab")) == lab
            and node in nodes
        ):
            matched[node].append(container["Id"])
    script = Path(__file__).with_name("install-tshark.sh").read_text()

    def install(node):
        if len(matched[node]) != 1:
            return {
                "node": node,
                "ok": False,
                "error": "Missing or ambiguous running container",
            }
        cid = matched[node][0]
        try:
            result = subprocess.run(
                ["docker", "exec", "-u", "0", "-i", cid, "sh", "-s"],
                input=script,
                capture_output=True,
                text=True,
                timeout=300,
                check=False,
            )
            record = {
                "node": node,
                "container_id": cid,
                "ok": result.returncode == 0,
                "returncode": result.returncode,
                "stdout": result.stdout,
                "stderr": result.stderr,
            }
        except subprocess.TimeoutExpired:
            record = {
                "node": node,
                "container_id": cid,
                "ok": False,
                "error": "Installation timed out; check for a still-running package manager before retrying",
            }
        print(f"{node}: {'OK' if record['ok'] else 'FAILED'}", flush=True)
        return record

    with ThreadPoolExecutor(max_workers=3) as pool:
        results = list(pool.map(install, sorted(nodes)))
    out = ROOT / "data" / "tshark-installations"
    out.mkdir(parents=True, exist_ok=True)
    report = out / (datetime.now(UTC).strftime("%Y%m%dT%H%M%S%fZ") + ".json")
    report.write_text(
        json.dumps(
            {"lab": lab, "topology": str(args.topology.resolve()), "nodes": results},
            indent=2,
        )
        + "\n"
    )
    print(
        f"Verified {sum(r['ok'] for r in results)}/{len(results)} nodes. Report: {report}"
    )
    return 0 if all(r["ok"] for r in results) else 1


if __name__ == "__main__":
    raise SystemExit(main())
