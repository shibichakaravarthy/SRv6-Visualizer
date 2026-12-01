import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from lab.src.phase1 import (
    collect_router,
    map_node,
)
from lab.src.phase1 import (
    read_topology as topology_from_yaml,
)
from lab.src.phase1 import (
    run_phase1 as phase1,
)
from lab.src.phase1 import (
    scan_files as files_and_hints,
)
from lab.src.phase1 import (
    sha256_of_file as sha256,
)

SAMPLE = """name: sample
 topology: bad
"""
GOOD = """name: sample
topology:
  nodes:
    edge1:
      kind: linux
      image: frr:latest
    r4:
      kind: linux
  links:
    - endpoints: ["edge1:eth1", "r4:eth2"]
"""


class Phase1Tests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.topo = self.root / "lab.yml"
        self.topo.write_text(GOOD)

    def test_topology_and_hash(self):
        result = topology_from_yaml(self.topo)
        self.assertEqual(result["lab_name"], "sample")
        self.assertEqual(len(result["nodes"]), 2)
        self.assertEqual(
            result["links"][0]["endpoints"][1], {"node": "r4", "interface": "eth2"}
        )
        self.assertEqual(result["source_sha256"], sha256(self.topo))

    def test_invalid_link_is_rejected(self):
        self.topo.write_text(GOOD.replace("r4:eth2", "unknown:eth2"))
        with self.assertRaises(ValueError):
            topology_from_yaml(self.topo)

    def test_config_evidence_is_only_candidate(self):
        config = self.root / "configs"
        config.mkdir()
        (config / "edge1.sh").write_text(
            "#!/bin/sh\nip -6 route add x encap seg6 mode encap segs 2001:db8::1\n"
        )
        results = files_and_hints([config], self.root)
        self.assertEqual(len(results["files"]), 1)
        self.assertEqual(
            results["policy_and_routing_hints"][0]["classification"],
            "declaration_candidate_not_verified",
        )

    def test_strict_lab_mapping(self):
        containers = {
            "clab-other-edge1": {"labels": {}, "running": True},
            "clab-sample-edge1": {"labels": {}, "running": True},
        }
        self.assertEqual(
            map_node("edge1", "sample", containers)["container"], "clab-sample-edge1"
        )
        self.assertEqual(map_node("r4", "sample", containers)["status"], "missing")

    @patch("lab.src.phase1.run_command")
    def test_failure_is_not_empty_state(self, mock_run):
        mock_run.return_value = {
            "status": "error",
            "returncode": 127,
            "stderr": "unsupported",
            "command": [],
            "collected_at": "now",
        }
        state = collect_router("clab-sample-edge1")
        self.assertEqual(state["results"]["ipv6_routes_all_tables"]["status"], "error")
        self.assertNotIn("data", state["results"]["ipv6_routes_all_tables"])

    def test_offline_outputs_have_no_execution_claim(self):
        output = self.root / "out"
        report = phase1(
            self.topo,
            self.root / "missing-configs",
            self.root / "missing-deployment",
            output,
            offline=True,
        )
        self.assertEqual(
            report["policy_execution"], "not_established_no_packet_capture"
        )
        self.assertEqual(report["mapped_running_nodes"], 0)
        self.assertTrue((output / "manifest.json").exists())
        network = json.loads((output / "network_state.json").read_text())
        self.assertEqual(network["nodes"]["edge1"]["mapping"]["status"], "unavailable")


class MappingRegressionTests(unittest.TestCase):
    def test_stopped_container_is_not_mapped(self):
        self.assertEqual(
            map_node(
                "edge1",
                "sample",
                {"clab-sample-edge1": {"labels": {}, "running": False}},
            )["status"],
            "missing",
        )

    def test_conflicting_labels_are_not_mapped(self):
        self.assertEqual(
            map_node(
                "edge1",
                "sample",
                {
                    "clab-sample-edge1": {
                        "labels": {"containerlab": "other"},
                        "running": True,
                    }
                },
            )["status"],
            "missing",
        )


if __name__ == "__main__":
    unittest.main()


class ParallelCollectionTests(unittest.TestCase):
    """Bounded parallel collection keeps topology order and per-node results (audit M3)."""

    def test_parallel_results_match_sequential_and_keep_order(self):
        import threading
        import time

        nodes = [f"r{i}" for i in range(12)]
        topo_text = "name: lab\ntopology:\n  nodes:\n" + "".join(
            f"    {n}: {{kind: linux}}\n" for n in nodes
        )
        containers = {
            f"clab-lab-{n}": {
                "name": f"clab-lab-{n}",
                "labels": {"clab-node-name": n, "clab-topo-name": "lab"},
                "running": True,
                "id": n,
            }
            for n in nodes
        }
        active, peak = [0], [0]
        lock = threading.Lock()

        def collect(container):
            with lock:
                active[0] += 1
                peak[0] = max(peak[0], active[0])
            # Later nodes finish first, to expose any order dependence.
            time.sleep(0.002 * (20 - int(container.rsplit("r", 1)[1])))
            with lock:
                active[0] -= 1
            return {"container": container, "results": {}}

        outputs = {}
        with tempfile.TemporaryDirectory() as t:
            root = Path(t)
            (root / "lab.yml").write_text(topo_text)
            for workers in (1, 4):
                with (
                    patch(
                        "lab.src.phase1.list_running_containers",
                        return_value=(containers, {"status": "ok"}),
                    ),
                    patch("lab.src.phase1.collect_router", side_effect=collect),
                ):
                    phase1(
                        root / "lab.yml",
                        root,
                        root,
                        root / f"w{workers}",
                        False,
                        workers,
                    )
                outputs[workers] = json.loads(
                    (root / f"w{workers}" / "network_state.json").read_text()
                )["nodes"]
                if workers == 4:
                    self.assertLessEqual(peak[0], 4)
                    self.assertGreater(peak[0], 1)
                peak[0] = 0
        self.assertEqual(list(outputs[4]), nodes)
        self.assertEqual(outputs[1], outputs[4])
        self.assertEqual(
            outputs[4]["r7"]["installed_state"]["container"], "clab-lab-r7"
        )
