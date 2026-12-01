"""Live job validation, routing gate, and phase ordering regression checks."""

import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "backend"))
import server


def router(name="R1"):
    return {
        "id": name,
        "role": "router",
        "mapping": {"container": "clab-lab-" + name},
        "results": {
            "frr_isis_database": {
                "status": "ok",
                "data": {
                    "areas": [
                        {
                            "levels": [
                                {
                                    "lsps": [
                                        {
                                            "lsp": {"id": "R1.00-00"},
                                            "seqNumber": "1",
                                            "chksum": "abc",
                                        }
                                    ]
                                }
                            ]
                        }
                    ]
                },
            },
            "frr_isis_neighbors": {
                "status": "ok",
                "data": {
                    "areas": [
                        {
                            "circuits": [
                                {"adj": "R2", "interface": "eth1", "state": "Up"}
                            ]
                        }
                    ]
                },
            },
            "frr_ipv6_routes": {
                "status": "ok",
                "data": {
                    "fc00::/64": [
                        {
                            "installed": True,
                            "selected": True,
                            "metric": 10,
                            "nexthops": [{"interfaceName": "eth1"}],
                        }
                    ]
                },
            },
        },
    }


STUDIO = {
    "journeys": {"journeys": [{"id": "request-1-1", "complete": True}]},
    "issues": [],
}


class LiveServerTests(unittest.TestCase):
    def test_rejects_unknown_source_invalid_destinations_and_unbounded_counts(self):
        for changes in [
            {"source": "R1; touch /tmp/x"},
            {"destination": "::1"},
            {"destination": "ff02::1"},
            {"destination": "fe80::1"},
            {"destination": "not-ipv6"},
            {"count": 100},
            {"count": True},
        ]:
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                server.validate_request(
                    {"source": "R1", "destination": "fc00::2", "count": 1, **changes},
                    {"R1"},
                )
        self.assertEqual(
            server.validate_request({"source": "R1", "destination": "fc00::2"}, {"R1"}),
            ("R1", "fc00::2", 1),
        )

    def test_routing_requires_advertisements_adjacencies_and_installed_routes(self):
        node = router()
        view = {"nodes": [node], "links": []}
        checks, signature = server.routing_evidence(view)
        self.assertTrue(checks[0]["ready"])
        node["results"]["frr_isis_database"]["data"]["areas"][0]["levels"][0]["lsps"][
            0
        ]["seqNumber"] = "2"
        self.assertNotEqual(signature, server.routing_evidence(view)[1])
        node["results"]["frr_isis_neighbors"]["data"]["areas"][0]["circuits"][0][
            "state"
        ] = "Down"
        self.assertFalse(server.routing_evidence(view)[0][0]["ready"])

    def test_missing_declared_router_adjacency_blocks_readiness(self):
        view = {
            "nodes": [router(), router("R2")],
            "links": [
                {
                    "source": "R1",
                    "target": "R2",
                    "source_interface": "eth2",
                    "target_interface": "eth1",
                }
            ],
        }
        self.assertFalse(server.routing_evidence(view)[0][0]["ready"])

    def run_pipeline(self, ready=True, source_route="eth1"):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        root = Path(temp.name)
        calls = []
        view = {"nodes": [router()], "links": []}
        if not ready:
            view["nodes"][0]["results"]["frr_isis_neighbors"]["data"] = {}

        def phase(number, *args, **kwargs):
            calls.append(number)
            output = Path(args[args.index("--output") + 1])
            output.mkdir(parents=True, exist_ok=True)
            if number == 1:
                for name in ("topology.json", "network_state.json"):
                    (output / name).write_text("{}")
            elif number == 2:
                (output / "capture_manifest.json").write_text(
                    json.dumps({"probe": {"status": "command_ok"}, "errors": []})
                )
            return 0

        def command(args, *unused):
            return (
                (0, json.dumps([{"dev": source_route}]))
                if args[0] == "docker"
                else (0, "")
            )

        server.job = {"busy": True}
        server.stopping.clear()
        with (
            patch.object(server, "ROOT", root),
            patch.object(server, "phase", side_effect=phase),
            patch.object(server, "command", side_effect=command),
            patch.object(server, "make_view", return_value=view),
            patch.object(server.stopping, "wait", return_value=False),
            patch.object(server, "build_studio", return_value=STUDIO),
        ):
            server.run_job("R1", "fc00::2", 1, "test")
        assert server.job is not None
        return calls, server.job

    def test_job_does_not_carry_the_full_routing_view(self):
        _, result = self.run_pipeline()
        self.assertNotIn("view", result)

    def test_unready_routing_never_sends_ping(self):
        calls, result = self.run_pipeline(ready=False)
        self.assertEqual(calls, [1, 1, 1])
        self.assertEqual(result["stage"], "error")
        self.assertIn("No ping was sent", result["message"])

    def test_stable_snapshots_precede_capture_and_parse(self):
        calls, result = self.run_pipeline()
        self.assertEqual(calls, [1, 1, 2, 3, 4])
        self.assertEqual(result["stage"], "complete")
        self.assertFalse(result["busy"])
        self.assertEqual(
            result["dataset"]["journeys"]["journeys"][0]["id"], "request-1-1"
        )

    def test_no_reconstructed_journey_is_an_error(self):
        global STUDIO
        saved, STUDIO = STUDIO, {"journeys": {"journeys": []}, "issues": []}
        try:
            _calls, result = self.run_pipeline()
        finally:
            STUDIO = saved
        self.assertEqual(result["stage"], "error")

    def test_management_route_is_not_used_for_probe(self):
        calls, result = self.run_pipeline(source_route="eth0")
        self.assertEqual(calls, [1, 1])
        self.assertEqual(result["stage"], "error")


if __name__ == "__main__":
    unittest.main()


class EvidenceMessageTests(unittest.TestCase):
    """The user is told *why* evidence is limited, not just that it is (audit M7)."""

    def write(self, root, manifest, report):
        p2, p3 = root / "p2", root / "p3"
        p2.mkdir()
        p3.mkdir()
        (p2 / "capture_manifest.json").write_text(json.dumps(manifest))
        (p3 / "phase3_report.json").write_text(json.dumps(report))
        return p2, p3

    def test_incomplete_capture_and_untrusted_inputs_are_explained(self):
        with tempfile.TemporaryDirectory() as t:
            p2, p3 = self.write(
                Path(t),
                {
                    "status": "incomplete",
                    "errors": ["Kernel capture drops reported: srv6cap-x-3"],
                    "probe": {"status": "command_failed"},
                },
                {"input_integrity": False, "issues": [{"kind": "phase2_incomplete"}]},
            )
            text = " ".join(server.evidence_problems(p2, p3))
        self.assertIn("Kernel capture drops reported", text)
        self.assertIn("ping command reported failure", text)
        self.assertIn("phase2_incomplete", text)
        self.assertIn("no observation was used", text)

    def test_clean_capture_has_no_reasons(self):
        with tempfile.TemporaryDirectory() as t:
            p2, p3 = self.write(
                Path(t),
                {"status": "captured_unverified", "errors": [], "probe": {}},
                {"input_integrity": True, "issues": []},
            )
            self.assertEqual(server.evidence_problems(p2, p3), [])

    def test_missing_files_are_reported_not_raised(self):
        with tempfile.TemporaryDirectory() as t:
            self.assertEqual(
                server.evidence_problems(Path(t), Path(t)),
                ["The capture manifest could not be read."],
            )


class CommandTimeoutTests(unittest.TestCase):
    """A phase that ignores SIGINT is killed after a bounded wait (audit M5)."""

    def test_timeout_interrupts_then_kills(self):
        server.stopping.clear()
        ignore_sigint = (
            "import signal, time; signal.signal(signal.SIGINT, signal.SIG_IGN); "
            "time.sleep(30)"
        )
        with (
            patch.object(server, "CLEANUP_SECONDS", 1),
            self.assertRaises(RuntimeError) as caught,
        ):
            server.command([sys.executable, "-c", ignore_sigint], timeout=1)
        self.assertIn("timed out", str(caught.exception))
        self.assertIsNone(server.process)


class LabNodesTests(unittest.TestCase):
    def test_missing_yaml_becomes_a_clear_request_error(self):
        with (
            patch.dict(sys.modules, {"phase1": None}),
            self.assertRaises(ValueError) as caught,
        ):
            server.lab_nodes()
        self.assertIn("PyYAML", str(caught.exception))


class PollingPayloadTests(unittest.TestCase):
    """The 1.5 s poll must not resend the finished dataset (audit M6)."""

    def test_dataset_only_on_request(self):
        dataset = {"journeys": {"journeys": [1] * 1000}}
        with patch.object(
            server, "job", {"id": "j", "stage": "complete", "dataset": dataset}
        ):
            light = server.job_snapshot()
            full = server.job_snapshot(full=True)
        self.assertNotIn("dataset", light)
        self.assertTrue(light["dataset_ready"])
        self.assertEqual(full["dataset"], dataset)

    def test_idle_and_running_jobs(self):
        with patch.object(server, "job", None):
            self.assertEqual(server.job_snapshot(), {"stage": "idle", "busy": False})
        with patch.object(server, "job", {"id": "j", "stage": "capture"}):
            self.assertNotIn("dataset_ready", server.job_snapshot())


class RequestValidationTests(unittest.TestCase):
    def test_invalid_destination_message_is_plain(self):
        for bad in ("not-an-ip", "", "10.0.0.1", 42):
            with self.assertRaises(ValueError) as caught:
                server.validate_request({"source": "R1", "destination": bad}, {"R1"})
            self.assertEqual(
                str(caught.exception), "Enter a valid IPv6 destination address."
            )
