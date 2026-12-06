"""Phase 2 tests. No Docker calls or live captures are made."""

import hashlib
import json
import os
import struct
import subprocess
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from lab.src.phase2 import (
    create_plan,
    inspect_pcap,
    load_phase1,
    run_capture,
    wait_ready,
)


def _no_real_subprocess(*args, **kwargs):
    raise AssertionError("Unexpected real subprocess in Phase 2 tests")


# Replace only phase2's own reference to the subprocess module. Patching
# "lab.src.phase2.subprocess.run" would change the shared subprocess module and
# leak into other test files (e.g. Phase 3's tshark calls).
_SUBPROCESS_GUARD = patch(
    "lab.src.phase2.subprocess",
    SimpleNamespace(
        run=_no_real_subprocess, TimeoutExpired=subprocess.TimeoutExpired
    ),
)


def setUpModule():
    _SUBPROCESS_GUARD.start()


def tearDownModule():
    # tearDownModule (not addModuleCleanup) so pytest also removes the guard.
    _SUBPROCESS_GUARD.stop()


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
    """Fake Docker runner and a two-link Phase 1 snapshot; no tests of its own."""

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.p1 = self.root / "phase1"
        self.p1.mkdir()
        (self.p1 / "topology.json").write_text(json.dumps(TOPO))
        (self.p1 / "network_state.json").write_text(json.dumps(STATE))
        self.commands = []
        self.fail_start = False

    @staticmethod
    def pcap(packet=False):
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

    def test_readiness_failure_blocks_probe_and_cleans_all_helpers(self):
        def not_ready(names, runner):
            return {name: "readiness_timeout" for name in names}

        with patch(
            "lab.src.phase2.wait_ready",
            side_effect=not_ready,
        ):
            result = self.capture()

        self.assertEqual(result["status"], "incomplete")
        self.assertEqual(result["probe"]["status"], "not_started")
        self.assertTrue(any("readiness failed" in error for error in result["errors"]))
        self.assertFalse(any("ping" in command for command in self.commands))

        started = {
            command[command.index("--name") + 1]
            for command in self.commands
            if command[:2] == ["docker", "run"]
        }
        removed = {
            command[-1]
            for command in self.commands
            if command[:3] == ["docker", "rm", "-f"]
        }

        self.assertEqual(len(started), 4)
        self.assertEqual(removed, started)

        saved = json.loads((self.root / "session/capture_manifest.json").read_text())
        self.assertEqual(saved["status"], "incomplete")


class InteractiveStartupTests(unittest.TestCase):
    def setUp(self):
        handler = patch("lab.src.phase2.signal.signal")
        handler.start()
        self.addCleanup(handler.stop)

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


class OrphanCleanupTests(unittest.TestCase):
    """Leftover capture helpers are removed only when nothing owns them (audit M4)."""

    # owner 111 is gone (orphan); 222 is still capturing; one unlabelled legacy helper;
    # and a foreign name that only substring-matches docker's name filter.
    LISTING = (
        "srv6cap-aaa-0\t111\t1\n"
        "srv6cap-bbb-0\t222\t1\n"
        "srv6cap-old-0\t\t\n"
        "other-srv6cap-x\t111\t1\n"
        "srv6cap-foreign-0\t111\t\n"
        "srv6cap-unknown-0\tunknown\t1\n"
        "srv6cap-zero-0\t0\t1\n"
        "srv6cap-malformed-0"
    )

    def run_cleanup(self, active):
        from lab.src.phase2 import cleanup_orphans

        calls = []

        def runner(args, timeout=20):
            calls.append(args)
            out = self.LISTING if args[:2] == ["docker", "ps"] else ""
            return {"ok": True, "stdout": out, "stderr": "", "code": 0}

        with patch("lab.src.phase2.os.getpid", return_value=999):
            result = cleanup_orphans(runner, lambda: active)
        removed = [c[-1] for c in calls if c[:3] == ["docker", "rm", "-f"]]
        return result, removed, calls[0]

    def test_only_unowned_helpers_are_removed(self):
        _, removed, listing = self.run_cleanup(active={222})
        self.assertEqual(removed, ["srv6cap-aaa-0"])
        self.assertIn("name=srv6cap-", listing)
        self.assertIn("label=io.srv6-packet-studio.capture=1", listing)

    def test_unknown_or_unlabelled_helpers_are_preserved(self):
        _, removed, _ = self.run_cleanup(active=set())
        self.assertEqual(removed, ["srv6cap-aaa-0", "srv6cap-bbb-0"])

    def test_listing_failure_removes_nothing(self):
        from lab.src.phase2 import cleanup_orphans

        def runner(args, timeout=20):
            return {"ok": False, "stdout": "", "stderr": "denied", "code": 1}

        self.assertIn("error", cleanup_orphans(runner, set)[0])

    def test_new_helpers_carry_owner_labels(self):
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

    def test_cleanup_preserves_helper_owned_by_current_process(self):
        from lab.src.phase2 import cleanup_orphans

        commands = []
        helper = "srv6cap-current-session-0"

        def runner(args, timeout=20):
            commands.append(args)
            stdout = ""
            if args[:2] == ["docker", "ps"]:
                stdout = f"{helper}\t{os.getpid()}\t1\n"
            return {
                "ok": True,
                "stdout": stdout,
                "stderr": "",
                "code": 0,
            }

        # Protect the current owner even if the supplied snapshot omits it.
        cleanup_orphans(runner, live_pids=lambda: set())

        removals = [
            command for command in commands if command[:3] == ["docker", "rm", "-f"]
        ]
        self.assertEqual(removals, [])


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


class Phase1InputTests(unittest.TestCase):
    """Validate evidence hashes when a manifest is present."""

    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.topology = {"lab_name": "sample", "nodes": [], "links": []}
        self.state = {"nodes": {}}
        documents = {
            "topology.json": self.topology,
            "network_state.json": self.state,
        }
        files = {}
        for name, value in documents.items():
            data = json.dumps(value).encode("utf-8")
            (self.root / name).write_bytes(data)
            files[name] = {"sha256": hashlib.sha256(data).hexdigest()}
        (self.root / "manifest.json").write_text(
            json.dumps({"files": files}), encoding="utf-8"
        )

    def test_valid_manifest_loads_exact_snapshot(self):
        snapshot = {}
        topology, state = load_phase1(self.root, snapshot)
        self.assertEqual(topology, self.topology)
        self.assertEqual(state, self.state)
        for name in ("topology.json", "network_state.json"):
            self.assertEqual(snapshot[name], (self.root / name).read_bytes())

    def test_modified_evidence_is_rejected(self):
        (self.root / "network_state.json").write_text(
            '{"nodes": {}, "changed": true}', encoding="utf-8"
        )
        with self.assertRaisesRegex(ValueError, "integrity check failed"):
            load_phase1(self.root)

    def test_missing_required_file_is_rejected(self):
        (self.root / "topology.json").unlink()
        with self.assertRaises(FileNotFoundError):
            load_phase1(self.root)

    def test_manifest_missing_hash_is_rejected(self):
        (self.root / "manifest.json").write_text('{"files": {}}', encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "integrity check failed"):
            load_phase1(self.root)


class PcapFramingTests(unittest.TestCase):
    """Classic-PCAP framing checks on synthetic bytes."""

    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.path = Path(temporary.name) / "capture.pcap"

    @staticmethod
    def header():
        # Classic little-endian PCAP, version 2.4, Ethernet, microseconds.
        return struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)

    def inspect(self, data):
        self.path.write_bytes(data)
        return inspect_pcap(self.path)

    def test_complete_record_is_valid_framing(self):
        # Synthetic bytes test framing only, not Ethernet or IPv6 decoding.
        payload = b"abcd"
        record = struct.pack("<IIII", 1, 0, len(payload), len(payload))
        result = self.inspect(self.header() + record + payload)
        self.assertTrue(result["valid"])
        self.assertEqual(result["packet_count"], 1)
        self.assertEqual(result["truncated_packets"], 0)

    def test_header_only_is_valid_but_contains_no_packets(self):
        result = self.inspect(self.header())
        self.assertTrue(result["valid"])
        self.assertEqual(result["packet_count"], 0)

    def test_zero_byte_file_is_invalid(self):
        result = self.inspect(b"")
        self.assertFalse(result["valid"])
        self.assertIn("global header", result["error"])

    def test_incomplete_packet_data_is_invalid(self):
        record = struct.pack("<IIII", 1, 0, 8, 8)
        result = self.inspect(self.header() + record + b"abcd")
        self.assertFalse(result["valid"])
        self.assertIn("Incomplete PCAP packet data", result["error"])

    def test_snaplen_truncation_is_reported(self):
        record = struct.pack("<IIII", 1, 0, 4, 8)
        result = self.inspect(self.header() + record + b"abcd")
        self.assertTrue(result["valid"])
        self.assertEqual(result["truncated_packets"], 1)

    def test_incomplete_record_header_is_invalid(self):
        result = self.inspect(self.header() + b"abc")
        self.assertFalse(result["valid"])
        self.assertIn("Incomplete PCAP record header", result["error"])


class OwnerDiscoveryTests(unittest.TestCase):
    def test_all_visible_pids_are_preserved_regardless_of_command(self):
        from lab.src.phase2 import live_capture_pids

        entries = [Path("/proc/111"), Path("/proc/222"), Path("/proc/self")]
        with (
            patch("lab.src.phase2.Path.iterdir", return_value=iter(entries)),
            patch(
                "lab.src.phase2.Path.read_bytes",
                side_effect=AssertionError(
                    "Owner protection must not depend on process command lines"
                ),
            ),
            patch("lab.src.phase2.os.getpid", return_value=111),
        ):
            self.assertEqual(live_capture_pids(), {111, 222})

    def test_process_discovery_failure_prevents_removal(self):
        from lab.src.phase2 import cleanup_orphans

        commands = []

        def runner(args, timeout=20):
            commands.append(args)
            return {
                "ok": True,
                "code": 0,
                "stderr": "",
                "stdout": "srv6cap-orphan-0\t111\t1\n",
            }

        def unavailable():
            raise PermissionError("Cannot inspect /proc")

        result = cleanup_orphans(runner, live_pids=unavailable)
        self.assertIn("Cannot inspect capture owners", result[0]["error"])
        self.assertEqual(len(commands), 1)
        self.assertEqual(commands[0][:2], ["docker", "ps"])


if __name__ == "__main__":
    unittest.main()
