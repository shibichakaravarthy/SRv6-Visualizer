
import hashlib
import json
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import pytest

from lab.src.phase1 import (
    FRR_REQUIRED_BY_NODE,
    TOPOLOGY_PATH,
    collect_router,
    list_running_containers,
    main,
    map_node,
    run_command,
    validate_frr_policy,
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



class ParallelCollectionTests(unittest.TestCase):
    """Bounded parallel collection keeps topology order and per-node results (audit M3)."""

    def test_parallel_results_match_sequential_and_keep_order(self):
        import threading
        import time

        nodes = [f"r{i}" for i in range(12)]
        topo_text = "name: lab\ntopology:\n  nodes:\n" + "".join(
            f"    {n}: {{kind: linux}}\n" for n in nodes
        )
        # Synthetic nodes are not in the real lab's policy: even ones run FRR.
        frr_policy = {n: i % 2 == 0 for i, n in enumerate(nodes)}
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

        def collect(container, frr_required=True):
            with lock:
                active[0] += 1
                peak[0] = max(peak[0], active[0])
            # Later nodes finish first, to expose any order dependence.
            time.sleep(0.002 * (20 - int(container.rsplit("r", 1)[1])))
            with lock:
                active[0] -= 1
            return {
                "container": container,
                "frr_required": frr_required,
                "results": {},
            }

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
                        frr_policy,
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
        # Each node's own capability reached its collector, even out of order.
        for n in nodes:
            self.assertEqual(
                outputs[4][n]["installed_state"]["frr_required"], frr_policy[n]
            )


class FrrCapabilityTests(unittest.TestCase):
    """Nodes without FRR skip vtysh commands; the policy must cover every node."""

    @staticmethod
    def ok(stdout):
        # A fresh dictionary per call, because collect_router modifies responses.
        return lambda args, timeout=20: {
            "status": "ok", "stdout": stdout, "returncode": 0, "command": args,
        }

    @patch("lab.src.phase1.run_command")
    def test_non_frr_node_skips_vtysh_commands(self, mock_run):
        mock_run.side_effect = self.ok("[]")

        state = collect_router("clab-sample-client1", frr_required=False)
        results = state["results"]

        frr_keys = [
            "frr_ipv6_routes",
            "frr_isis_neighbors",
            "frr_isis_database",
            "frr_running_config",
        ]
        for key in frr_keys:
            self.assertEqual(results[key]["status"], "skipped", key)
            self.assertEqual(results[key]["command"][:4], [
                "docker", "exec", "clab-sample-client1", "vtysh",
            ])
        # Linux state is still collected, and vtysh is never executed.
        self.assertEqual(results["ipv6_routes_all_tables"]["status"], "ok")
        self.assertEqual(results["ipv6_forwarding"]["status"], "ok")
        for call in mock_run.call_args_list:
            self.assertNotIn("vtysh", call.args[0])

    @patch("lab.src.phase1.run_command")
    def test_frr_node_runs_vtysh_commands(self, mock_run):
        mock_run.side_effect = self.ok("{}")

        results = collect_router("clab-sample-edge1")["results"]

        self.assertEqual(results["frr_isis_database"]["status"], "ok")
        self.assertEqual(results["frr_running_config"]["status"], "ok")
        vtysh_calls = [c for c in mock_run.call_args_list if "vtysh" in c.args[0]]
        self.assertEqual(len(vtysh_calls), 4)

    def test_live_run_rejects_node_missing_from_policy(self):
        with tempfile.TemporaryDirectory() as t:
            root = Path(t)
            (root / "lab.yml").write_text(GOOD)
            with (
                patch("lab.src.phase1.list_running_containers") as discover,
                self.assertRaisesRegex(ValueError, "r4"),
            ):
                phase1(
                    root / "lab.yml", root, root, root / "out", False,
                    frr_required_by_node={"edge1": True},
                )
            # Fails before Docker is queried or any artifact is written.
            discover.assert_not_called()
            self.assertFalse((root / "out").exists())

    def test_live_run_rejects_non_boolean_policy_value(self):
        with tempfile.TemporaryDirectory() as t:
            root = Path(t)
            (root / "lab.yml").write_text(GOOD)
            with self.assertRaisesRegex(ValueError, "True or False"):
                phase1(
                    root / "lab.yml", root, root, root / "out", False,
                    frr_required_by_node={"edge1": True, "r4": "no"},
                )

    def test_real_lab_policy_covers_every_declared_node(self):
        topology = topology_from_yaml(TOPOLOGY_PATH)
        validate_frr_policy(
            FRR_REQUIRED_BY_NODE, [n["id"] for n in topology["nodes"]]
        )


class RunCommandTests(unittest.TestCase):
    """Command failure tests for run_command."""

    @patch("lab.src.phase1.subprocess.run")
    def test_success_preserves_output_and_execution_options(self, mock_run):
        args = ["docker", "ps"]
        mock_run.return_value = subprocess.CompletedProcess(
            args, 0, stdout="router1\n", stderr="diagnostic\n"
        )

        result = run_command(args, timeout=7)

        self.assertEqual(result["status"], "ok")
        self.assertEqual(result["returncode"], 0)
        self.assertEqual(result["stdout"], "router1\n")
        self.assertEqual(result["stderr"], "diagnostic\n")
        self.assertEqual(result["command"], args)
        mock_run.assert_called_once_with(
            args, capture_output=True, timeout=7, check=False,
            encoding="utf-8", errors="replace",
        )

    @patch("lab.src.phase1.subprocess.run")
    def test_nonzero_exit_is_error_even_with_stdout(self, mock_run):
        args = ["docker", "ps"]
        mock_run.return_value = subprocess.CompletedProcess(
            args, 1, stdout="partial output", stderr="permission denied"
        )

        result = run_command(args)

        self.assertEqual(result["status"], "error")
        self.assertEqual(result["returncode"], 1)
        self.assertEqual(result["stdout"], "partial output")
        self.assertEqual(result["stderr"], "permission denied")

    @patch("lab.src.phase1.subprocess.run")
    def test_timeout_returns_error_without_claiming_exit_code(self, mock_run):
        args = ["docker", "ps"]
        mock_run.side_effect = subprocess.TimeoutExpired(args, 2)

        result = run_command(args, timeout=2)

        self.assertEqual(result["status"], "error")
        self.assertIsNone(result["returncode"])
        self.assertEqual(result["command"], args)
        self.assertTrue(result["error"])

    @patch("lab.src.phase1.subprocess.run")
    def test_missing_executable_returns_error(self, mock_run):
        mock_run.side_effect = FileNotFoundError("docker executable not found")

        result = run_command(["docker", "ps"])

        self.assertEqual(result["status"], "error")
        self.assertIsNone(result["returncode"])
        self.assertIn("docker executable not found", result["error"])


# ---------------------------------------------------------------------------
# CLI exit codes (main)
# ---------------------------------------------------------------------------


def test_offline_success_returns_zero(capsys):
    report = {"docker_status": "skipped"}

    with (
        patch("sys.argv", ["phase1.py", "--offline"]),
        patch("lab.src.phase1.run_phase1", return_value=report) as run,
    ):
        result = main()

    assert result == 0
    assert run.call_args.kwargs["offline"] is True
    assert "Artifacts:" in capsys.readouterr().out


@pytest.mark.parametrize(
    "failure",
    [
        ValueError("Invalid topology"),
        PermissionError("Cannot write output"),
    ],
)
def test_collection_failure_returns_one(failure, capsys):
    with (
        patch("sys.argv", ["phase1.py"]),
        patch("lab.src.phase1.run_phase1", side_effect=failure),
    ):
        result = main()

    captured = capsys.readouterr()
    assert result == 1
    assert "Phase 1 failed:" in captured.err
    assert str(failure) in captured.err
    assert "Artifacts:" not in captured.out


def test_live_docker_failure_returns_two():
    with (
        patch("sys.argv", ["phase1.py"]),
        patch(
            "lab.src.phase1.run_phase1",
            return_value={"docker_status": "error"},
        ),
    ):
        result = main()

    assert result == 2


def test_live_success_returns_zero():
    with (
        patch("sys.argv", ["phase1.py"]),
        patch(
            "lab.src.phase1.run_phase1",
            return_value={"docker_status": "ok"},
        ),
    ):
        result = main()

    assert result == 0


# ---------------------------------------------------------------------------
# Container discovery (list_running_containers)
# ---------------------------------------------------------------------------


def success(stdout):
    return {
        "status": "ok",
        "returncode": 0,
        "stdout": stdout,
        "stderr": "",
    }


def test_docker_failure_is_not_reported_as_empty_success():
    failure = {
        "status": "error",
        "returncode": 1,
        "stderr": "Cannot connect to the Docker daemon",
    }

    with patch(
        "lab.src.phase1.run_command", return_value=failure
    ) as command:
        containers, status = list_running_containers()

    assert containers == {}
    assert status["status"] == "error"
    assert "Cannot connect" in status["stderr"]
    command.assert_called_once()


def test_no_running_containers_is_valid_empty_result():
    with patch(
        "lab.src.phase1.run_command", return_value=success("\n")
    ) as command:
        containers, status = list_running_containers()

    assert containers == {}
    assert status == {"status": "ok", "count": 0}
    command.assert_called_once()


def test_inspect_failure_is_preserved():
    responses = [
        success("clab-sample-edge1\n"),
        {
            "status": "error",
            "returncode": 1,
            "stderr": "No such container",
        },
    ]

    with patch("lab.src.phase1.run_command", side_effect=responses):
        containers, status = list_running_containers()

    assert containers == {}
    assert status["status"] == "error"
    assert status["stderr"] == "No such container"


@pytest.mark.parametrize("inspect_output", ["not JSON", "{}"])
def test_invalid_inspect_output_is_rejected(inspect_output):
    responses = [
        success("clab-sample-edge1\n"),
        success(inspect_output),
    ]

    with patch("lab.src.phase1.run_command", side_effect=responses):
        containers, status = list_running_containers()

    assert containers == {}
    assert status["status"] == "error"
    assert status["error"]


def test_valid_discovery_preserves_container_identity():
    inspected = [
        {
            "Name": "/clab-sample-edge1",
            "Id": "container-id-123",
            "Config": {
                "Image": "test-router:1",
                "Labels": {
                    "clab-node-name": "edge1",
                    "clab-topo-name": "sample",
                },
            },
            "State": {"Running": True},
        }
    ]
    responses = [
        success("clab-sample-edge1\n"),
        success(json.dumps(inspected)),
    ]

    with patch(
        "lab.src.phase1.run_command", side_effect=responses
    ) as command:
        containers, status = list_running_containers()

    assert status == {"status": "ok", "count": 1}
    container = containers["clab-sample-edge1"]
    assert container["id"] == "container-id-123"
    assert container["running"] is True
    assert container["image"] == "test-router:1"
    assert container["labels"]["clab-topo-name"] == "sample"

    command.assert_any_call(
        ["docker", "inspect", "clab-sample-edge1"], timeout=30
    )


# ---------------------------------------------------------------------------
# Evidence integrity
# ---------------------------------------------------------------------------


def test_invalid_router_json_is_reported_as_error():
    """A successful command must not make malformed JSON valid evidence."""

    def fake_command(args, timeout=20):
        # Return a fresh dictionary because collect_router modifies responses.
        return {
            "status": "ok",
            "command": args,
            "returncode": 0,
            "stdout": "not valid JSON",
            "stderr": "",
            "collected_at": "test",
        }

    with patch("lab.src.phase1.run_command", side_effect=fake_command):
        state = collect_router("clab-sample-edge1")

    result = state["results"]["ipv6_routes_all_tables"]

    assert result["status"] == "error"
    assert "data" not in result
    assert result["stdout"] == "not valid JSON"
    assert "not valid JSON" in result["error"]


def test_ambiguous_mapping_does_not_choose_a_container():
    """Two matching containers must not produce an arbitrary selection."""
    containers = {
        name: {
            "running": True,
            "labels": {
                "clab-node-name": "edge1",
                "clab-topo-name": "sample",
            },
        }
        for name in ("container-a", "container-b")
    }

    result = map_node("edge1", "sample", containers)

    assert result["status"] == "ambiguous"
    assert set(result["candidates"]) == {"container-a", "container-b"}
    assert "container" not in result


def test_offline_manifest_matches_every_artifact(tmp_path):
    """Independently verify hashes and ensure offline mode never queries Docker."""
    topology = tmp_path / "lab.yml"
    topology.write_text(
        "name: sample\n"
        "topology:\n"
        "  nodes:\n"
        "    edge1: {kind: linux}\n",
        encoding="utf-8",
    )
    output = tmp_path / "output"

    with (
        patch("lab.src.phase1.list_running_containers") as discover,
        patch("lab.src.phase1.collect_router") as collect,
    ):
        phase1(
            topology,
            tmp_path / "configs",
            tmp_path / "deployment",
            output,
            offline=True,
        )

    discover.assert_not_called()
    collect.assert_not_called()

    manifest = json.loads(
        (output / "manifest.json").read_text(encoding="utf-8")
    )

    expected_files = {
        "topology.json",
        "configuration.json",
        "network_state.json",
        "phase1_report.json",
    }
    assert set(manifest["files"]) == expected_files

    for filename in expected_files:
        artifact = output / filename
        actual_hash = hashlib.sha256(artifact.read_bytes()).hexdigest()
        assert manifest["files"][filename]["sha256"] == actual_hash, filename


if __name__ == "__main__":
    unittest.main()