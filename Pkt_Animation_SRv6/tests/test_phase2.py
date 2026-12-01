import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from lab.src.phase2 import (
    create_plan,
    load_phase1,
    run_capture,
    wait_ready,
)

TOPO = {
    "lab_name": "test",
    "nodes": [{"id": "client1"}, {"id": "r4"}, {"id": "webserver"}],
    "links": [
        {
            "id": "l1",
            "endpoints": [
                {"node": "client1", "interface": "eth1"},
                {"node": "r4", "interface": "eth1"},
            ],
        },
        {
            "id": "l2",
            "endpoints": [
                {"node": "r4", "interface": "eth2"},
                {"node": "webserver", "interface": "eth1"},
            ],
        },
    ],
}
STATE = {
    "nodes": {
        n: {"mapping": {"status": "matched", "container": "clab-test-" + n}}
        for n in ("client1", "r4", "webserver")
    }
}


class Phase2Tests(unittest.TestCase):
    def test_capture_all_both_ends(self):
        p = create_plan(TOPO, STATE)
        self.assertEqual(len(p["capture_points"]), 4)
        self.assertFalse(p["unresolved"])

    def test_missing_node_not_guessed(self):
        state = json.loads(json.dumps(STATE))
        state["nodes"]["r4"]["mapping"] = {"status": "missing"}
        p = create_plan(TOPO, state)
        self.assertEqual(len(p["unresolved"]), 2)

    def test_reject_bad_interface(self):
        t = json.loads(json.dumps(TOPO))
        t["links"][0]["endpoints"][0]["interface"] = "eth1;touch /tmp/foo"
        with self.assertRaises(ValueError):
            create_plan(t, STATE)

    def test_readiness_timeout(self):
        def fake(args, timeout=20):
            return {"ok": True, "stdout": "", "stderr": "", "code": 0}

        with patch("lab.src.phase2.time.sleep", lambda n: None):
            result = wait_ready(["cap"], fake, seconds=0.01)
        self.assertEqual(result["cap"], "readiness_timeout")

    def test_offline_plan_from_files(self):
        with tempfile.TemporaryDirectory() as d:
            folder = Path(d)
            (folder / "topology.json").write_text(json.dumps(TOPO))
            (folder / "network_state.json").write_text(json.dumps(STATE))
            a, b = load_phase1(folder)
            self.assertEqual(len(create_plan(a, b)["capture_points"]), 4)

    def test_output_cannot_overwrite_phase1(self):
        with tempfile.TemporaryDirectory() as d:
            base = Path(d)
            with self.assertRaisesRegex(ValueError, "separate"):
                run_capture(base, base, "image", "client1", "2001:db8::1", 1, 100, 1)


class CaptureHarness(unittest.TestCase):
    """Fake Docker runner and a one-link Phase 1 snapshot; no tests of its own."""

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.p1 = self.root / "phase1"
        self.p1.mkdir()
        (self.p1 / "topology.json").write_text(json.dumps(TOPO))
        (self.p1 / "network_state.json").write_text(json.dumps(STATE))
        self.commands = []
        self.limit = False
        self.fail_start = False

    @staticmethod
    def pcap(packet=False):
        import struct

        header = struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 262144, 1)
        return header + (struct.pack("<IIII", 1, 0, 1, 1) + b"x" if packet else b"")

    def runner(self, args, timeout=20):
        self.commands.append(args)
        out, code = "", 0
        if args[:2] == ["docker", "inspect"]:
            if "--format" in args:
                out = "true"
            else:
                node = args[-1].removeprefix("clab-test-")
                out = json.dumps(
                    [
                        {
                            "Id": "id-" + node,
                            "State": {"Running": True},
                            "Config": {
                                "Labels": {
                                    "containerlab": "test",
                                    "clab-node-name": node,
                                }
                            },
                        }
                    ]
                )
        elif args[:3] == ["docker", "image", "inspect"]:
            out = json.dumps([{"Id": "sha256:abc"}])
        elif args[:2] == ["docker", "run"]:
            if self.fail_start:
                return {"ok": False, "stdout": "", "stderr": "timeout", "code": None}
            filename = Path(args[args.index("-w") + 1]).name
            (self.root / "session" / "captures" / filename).write_bytes(self.pcap())
        elif args[:2] == ["docker", "logs"]:
            out = "listening on eth1\n0 packets captured\n0 packets dropped by kernel"
        elif args[:2] == ["docker", "wait"]:
            out = "0"
        elif args[:2] == ["docker", "exec"] and args[-4:] == [
            "ip",
            "-j",
            "link",
            "show",
        ]:
            out = json.dumps(
                [{"ifname": name} for name in ("lo", "eth0", "eth1", "eth2")]
            )
        elif args[:2] == ["docker", "exec"]:
            code = 1  # No echo reply is still useful packet evidence.
        return {"ok": code == 0, "stdout": out, "stderr": "", "code": code}

    def capture(self):
        return run_capture(
            self.p1,
            self.root / "session",
            "image",
            "client1",
            "2001:db8::1",
            1,
            100,
            3,
            self.runner,
        )


class CaptureEvidenceTests(CaptureHarness):
    @patch("lab.src.phase2.time.sleep")
    def test_quiet_links_and_failed_ping_preserve_valid_evidence(self, sleep):
        result = self.capture()
        self.assertEqual(result["status"], "captured_unverified")
        self.assertEqual(result["probe"]["status"], "command_failed")
        self.assertTrue(all(r["pcap"]["valid"] for r in result["capture_points"]))
        self.assertTrue(all(not r["pcap_nonempty"] for r in result["capture_points"]))
        sleep.assert_any_call(3)
        self.assertEqual(
            (self.root / "session/phase1/topology.json").read_bytes(),
            (self.p1 / "topology.json").read_bytes(),
        )
        self.assertTrue(all(x["logs"]["ok"] for x in result["stop_results"]))
        run = next(c for c in self.commands if c[:2] == ["docker", "run"])
        self.assertNotIn("--rm", run)
        self.assertIn("container:id-client1", run)
        self.assertIn("sha256:abc", run)

    @patch("lab.src.phase2.time.sleep")
    def test_failed_start_still_attempts_cleanup_and_writes_manifest(self, sleep):
        self.fail_start = True
        result = self.capture()
        self.assertEqual(result["status"], "incomplete")
        self.assertTrue(any(c[:2] == ["docker", "rm"] for c in self.commands))
        self.assertTrue((self.root / "session/capture_manifest.json").exists())

    @patch("lab.src.phase2.time.sleep")
    def test_rerun_updates_json_and_retains_distinct_pcaps(self, sleep):
        first = self.capture()
        second = self.capture()
        output = self.root / "session"
        saved = json.loads((output / "capture_manifest.json").read_text())
        self.assertEqual(saved["session_id"], second["session_id"])
        self.assertNotEqual(first["session_id"], second["session_id"])
        for record in first["capture_points"]:
            self.assertTrue((output / record["file"]).exists())
        hashes = json.loads((output / "manifest.json").read_text())["files"]
        self.assertFalse(any(r["file"] in hashes for r in first["capture_points"]))
        self.assertTrue(all(r["file"] in hashes for r in second["capture_points"]))

    def test_missing_interfaces_fail_before_starting_captures(self):
        def runner(args, timeout=20):
            result = self.runner(args, timeout)
            if args[-4:] == ["ip", "-j", "link", "show"]:
                result["stdout"] = json.dumps([{"ifname": "lo"}, {"ifname": "eth0"}])
            return result

        report = run_capture(
            self.p1,
            self.root / "session",
            "image",
            "client1",
            "2001:db8::1",
            1,
            100,
            1,
            runner,
        )
        self.assertEqual(report["status"], "incomplete")
        self.assertEqual(report["probe"]["status"], "not_started")
        self.assertFalse(report["capture_points"])
        self.assertEqual(len(report["errors"]), 1)
        self.assertIn("missing eth1", report["errors"][0])
        self.assertEqual(len(report["interface_checks"]), 3)
        self.assertFalse(any(c[:2] == ["docker", "run"] for c in self.commands))
        self.assertFalse(any("ping" in c for c in self.commands))
        self.assertTrue((self.root / "session/capture_manifest.json").exists())

    def test_interface_inspection_error_is_not_missing_interface_evidence(self):
        from lab.src.phase2 import check_interfaces

        def runner(args, timeout=20):
            return {"ok": False, "stdout": "", "stderr": "ip command failed", "code": 1}

        checks = check_interfaces(create_plan(TOPO, STATE), runner)
        self.assertTrue(
            all(not x["ok"] and "error" in x and "missing" not in x for x in checks)
        )

    def test_modified_phase1_rejected_before_docker(self):
        (self.p1 / "manifest.json").write_text(
            json.dumps({"files": {"topology.json": {"sha256": "wrong"}}})
        )
        with self.assertRaisesRegex(ValueError, "integrity"):
            self.capture()
        self.assertFalse(self.commands)

    def test_nonfinite_duration_rejected(self):
        with self.assertRaises(ValueError):
            run_capture(
                self.p1,
                self.root / "session",
                "image",
                "client1",
                "2001:db8::1",
                1,
                100,
                float("nan"),
                self.runner,
            )
        self.assertFalse(self.commands)

    def test_pcap_validation(self):
        from lab.src.phase2 import inspect_pcap

        p = self.root / "test.pcap"
        for data in (b"x" * 100, self.pcap() + b"x", self.pcap(True)[:-1]):
            p.write_bytes(data)
            self.assertFalse(inspect_pcap(p)["valid"])
        p.write_bytes(self.pcap(True))
        self.assertTrue(inspect_pcap(p)["valid"])
        self.assertEqual(inspect_pcap(p)["packet_count"], 1)

    @patch("lab.src.phase2.time.sleep")
    def test_kernel_drops_mark_coverage_incomplete(self, sleep):
        def runner(args, timeout=20):
            result = self.runner(args, timeout)
            if args[:2] == ["docker", "logs"]:
                result["stdout"] = result["stdout"].replace(
                    "0 packets dropped", "7 packets dropped"
                )
            return result

        result = run_capture(
            self.p1,
            self.root / "session",
            "image",
            "client1",
            "2001:db8::1",
            1,
            100,
            1,
            runner,
        )
        self.assertEqual(result["status"], "incomplete")
        self.assertTrue(any("drops" in error for error in result["errors"]))

    @patch("lab.src.phase2.time.sleep")
    def test_shutdown_failure_keeps_manifest_and_pcaps(self, sleep):
        def runner(args, timeout=20):
            result = self.runner(args, timeout)
            if args[:2] == ["docker", "wait"]:
                result.update(ok=False, stdout="", stderr="timeout")
            return result

        result = run_capture(
            self.p1,
            self.root / "session",
            "image",
            "client1",
            "2001:db8::1",
            1,
            100,
            1,
            runner,
        )
        self.assertEqual(result["status"], "incomplete")
        self.assertTrue(all(r["exists"] for r in result["capture_points"]))
        self.assertTrue((self.root / "session/manifest.json").exists())

    def test_stale_container_id_rejected(self):
        state = json.loads(json.dumps(STATE))
        state["nodes"]["client1"]["mapping"]["container_id"] = "old-id"
        (self.p1 / "network_state.json").write_text(json.dumps(state))
        with self.assertRaisesRegex(RuntimeError, "Stale"):
            self.capture()
        self.assertFalse(any(c[:2] == ["docker", "run"] for c in self.commands))


class InteractiveStartupTests(unittest.TestCase):
    @patch("lab.src.phase2.run_capture")
    @patch("lab.src.phase2.load_phase1", return_value=(TOPO, STATE))
    @patch(
        "builtins.input",
        side_effect=["unknown", "client1", "bad-address", "2001:db8::1"],
    )
    @patch("builtins.print")
    def test_ide_run_prompts_and_generates_output(
        self, printing, inputs, load, capture
    ):
        from lab.src.phase2 import PROJECT_ROOT, main

        capture.return_value = {
            "status": "captured_unverified",
            "session_id": "test",
            "capture_points": [],
            "errors": [],
        }
        self.assertEqual(main([]), 0)
        args = capture.call_args.args
        self.assertEqual(args[1].parent, PROJECT_ROOT / "data" / "sessions")
        self.assertEqual(args[1].name, "phase2")
        self.assertEqual(args[3:5], ("client1", "2001:db8::1"))

    @patch("lab.src.phase2.run_capture")
    @patch("lab.src.phase2.load_phase1", return_value=(TOPO, STATE))
    @patch("builtins.input", return_value="")
    @patch("builtins.print")
    def test_blank_input_cancels_without_capture(self, printing, inputs, load, capture):
        from lab.src.phase2 import main

        self.assertEqual(main([]), 0)
        capture.assert_not_called()

    @patch("lab.src.phase2.run_capture")
    @patch("lab.src.phase2.load_phase1", return_value=(TOPO, STATE))
    @patch("builtins.input", return_value="2001:db8::1")
    @patch("builtins.print")
    def test_partial_arguments_prompt_only_for_missing_settings(
        self, printing, inputs, load, capture
    ):
        from lab.src.phase2 import main

        capture.return_value = {
            "status": "captured_unverified",
            "session_id": "test",
            "capture_points": [],
            "errors": [],
        }
        self.assertEqual(
            main(["--source", "client1", "--output", "/tmp/example-session"]), 0
        )
        inputs.assert_called_once()
        args = capture.call_args.args
        self.assertEqual(args[1], Path("/tmp/example-session"))
        self.assertEqual(args[3:5], ("client1", "2001:db8::1"))

    @patch("lab.src.phase2.load_phase1", return_value=(TOPO, STATE))
    @patch("builtins.input")
    @patch("builtins.print")
    def test_plan_does_not_prompt(self, printing, inputs, load):
        from lab.src.phase2 import main

        self.assertEqual(main(["--plan"]), 0)
        inputs.assert_not_called()


if __name__ == "__main__":
    unittest.main()


class OrphanCleanupTests(unittest.TestCase):
    """Leftover capture helpers are removed only when nothing owns them (audit M4)."""

    # owner 111 is gone (orphan); 222 is still capturing; one unlabelled legacy helper;
    # and a foreign name that only substring-matches docker's name filter.
    LISTING = (
        "srv6cap-aaa-0\t111\nsrv6cap-bbb-0\t222\nsrv6cap-old-0\t\nother-srv6cap-x\t111"
    )

    def run_cleanup(self, active):
        from lab.src.phase2 import cleanup_orphans

        calls = []

        def runner(args, timeout=20):
            calls.append(args)
            out = self.LISTING if args[:2] == ["docker", "ps"] else ""
            return {"ok": True, "stdout": out, "stderr": "", "code": 0}

        result = cleanup_orphans(runner, lambda: active)
        removed = [c[-1] for c in calls if c[:3] == ["docker", "rm", "-f"]]
        return result, removed, calls[0]

    def test_only_unowned_helpers_are_removed(self):
        _, removed, listing = self.run_cleanup(active={222})
        self.assertEqual(removed, ["srv6cap-aaa-0"])
        self.assertIn("name=srv6cap-", listing)

    def test_unlabelled_helpers_removed_only_when_no_capture_runs(self):
        _, removed, _ = self.run_cleanup(active=set())
        self.assertEqual(removed, ["srv6cap-aaa-0", "srv6cap-bbb-0", "srv6cap-old-0"])

    def test_listing_failure_removes_nothing(self):
        from lab.src.phase2 import cleanup_orphans

        def runner(args, timeout=20):
            return {"ok": False, "stdout": "", "stderr": "denied", "code": 1}

        self.assertIn("error", cleanup_orphans(runner, set)[0])

    def test_new_helpers_carry_owner_labels(self):
        import os

        from lab.src.phase2 import start_sidecar

        calls = []
        start_sidecar(
            "srv6cap-x-0",
            {"node": "r1", "interface": "eth1", "container": "c"},
            Path("."),
            "img",
            10,
            lambda args, timeout=20: (
                calls.append(args)
                or {"ok": True, "stdout": "", "stderr": "", "code": 0}
            ),
        )
        self.assertIn(f"io.srv6-packet-studio.owner-pid={os.getpid()}", calls[0])


class InterruptTests(CaptureHarness):
    """An interrupted capture is cleaned up and never reported complete (audit M5)."""

    @patch("lab.src.phase2.time.sleep", side_effect=KeyboardInterrupt)
    def test_interrupt_during_capture_cleans_up_and_is_incomplete(self, sleep):
        with self.assertRaises(KeyboardInterrupt):
            self.capture()
        saved = json.loads((self.root / "session/capture_manifest.json").read_text())
        self.assertEqual(saved["status"], "incomplete")
        self.assertIn("Capture interrupted before it completed", saved["errors"])
        self.assertTrue(any(c[:2] == ["docker", "rm"] for c in self.commands))

    @patch("lab.src.phase2.run_capture", side_effect=KeyboardInterrupt)
    @patch("lab.src.phase2.load_phase1", return_value=(TOPO, STATE))
    @patch("lab.src.phase2.signal.signal")
    def test_main_exit_code_distinguishes_interrupt(self, sig, load, capture):
        from lab.src.phase2 import main

        code = main(
            [
                "--output",
                str(self.root / "s"),
                "--source",
                "client1",
                "--destination-ipv6",
                "2001:db8::1",
            ]
        )
        self.assertEqual(code, 130)
