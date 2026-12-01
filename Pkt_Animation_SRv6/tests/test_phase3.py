import json
import shutil
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from lab.src.phase3 import (
    compare_readers,
    correlate,
    extract_frame,
    probe_key,
    resolve_inside,
    sha256,
    verify_inputs,
)

TOPO = {
    "nodes": [{"id": "a"}, {"id": "b"}],
    "links": [
        {
            "id": "link1",
            "endpoints": [
                {"node": "a", "interface": "eth1"},
                {"node": "b", "interface": "eth2"},
            ],
        }
    ],
}
KEY = {
    "type": "echo_request",
    "icmp_id": 7,
    "sequence": 1,
    "payload_sha256": "test",
    "logical_src": "2001:db8::1",
    "logical_dst": "2001:db8::2",
}


def observation(node, interface, no=1, payload=None, verified=True):
    return {
        "id": f"{node}:{interface}:{no}",
        "run_id": "session-1",
        "node": node,
        "interface": interface,
        "frame": no,
        "reader_agreement": verified,
        "frame_sha256": "same-frame",
        "ipv6_headers": [{"src": "2001:db8::1", "dst": "2001:db8::2", "hop_limit": 63}],
        "ethernet": {"src": "aa", "dst": "bb"},
        "probe": payload if payload is not None else KEY,
    }


class Phase3Tests(unittest.TestCase):
    def test_probe_key_needs_independent_agreement(self):
        self.assertIsNone(probe_key(observation("a", "eth1", verified=False)))

    def test_request_and_reply_not_confused(self):
        request = observation("a", "eth1")
        reply = observation("a", "eth1", payload={**KEY, "type": "echo_reply"})
        self.assertNotEqual(probe_key(request), probe_key(reply))

    def test_matching_link_candidates(self):
        result = correlate([observation("a", "eth1"), observation("b", "eth2")], TOPO)
        self.assertEqual(len(result["link_crossings"]), 1)
        self.assertEqual(len(result["node_brackets"]), 0)
        self.assertEqual(result["link_crossings"][0]["status"], "candidate")

    def test_no_invented_link_without_wire_match(self):
        b = observation("b", "eth2")
        b["ipv6_headers"][0]["hop_limit"] = 62
        b["frame_sha256"] = "different-frame"
        self.assertFalse(
            correlate([observation("a", "eth1"), b], TOPO)["link_crossings"]
        )

    def test_node_candidates_do_not_claim_direction(self):
        obs = [observation("a", "eth1"), observation("a", "eth2")]
        result = correlate(obs, TOPO)
        self.assertEqual(len(result["node_brackets"]), 1)
        self.assertIn("unverified", result["node_brackets"][0]["reason"])

    def test_duplicate_sightings_flagged(self):
        obs = [observation("a", "eth1", 1), observation("a", "eth1", 2)]
        self.assertEqual(
            correlate(obs, TOPO)["warnings"][0]["kind"], "duplicate_probe_sighting"
        )

    def test_reader_mismatch_cannot_be_used(self):
        obs = observation("a", "eth1")
        obs["wire_length"] = 100
        issues = compare_readers(
            [obs],
            {
                1: {
                    "wire_length": 100,
                    "src": "bad",
                    "dst": "2001:db8::2",
                    "hop_limit": 63,
                }
            },
        )
        self.assertEqual(len(issues), 1)
        self.assertFalse(obs["reader_agreement"])

    def test_reject_traversal(self):
        with tempfile.TemporaryDirectory() as t, self.assertRaises(ValueError):
            resolve_inside(Path(t), "../outside.pcap")

    def test_phase1_hash_mismatch(self):
        with tempfile.TemporaryDirectory() as t:
            root = Path(t)
            (root / "p1").mkdir()
            (root / "p2").mkdir()
            (root / "p1" / "topology.json").write_text("{}")
            plan = {"capture_points": [{"node": "a", "interface": "eth1"}]}
            manifest = {
                "capture_points": [{"node": "a", "interface": "eth1"}],
                "status": "captured_unverified",
                "phase1_hashes": {"topology.json": "invalid"},
            }
            issues = verify_inputs(root / "p1", root / "p2", plan, manifest)
            self.assertEqual(issues[0]["kind"], "phase1_hash_mismatch")


class PacketRegressionTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        from scapy.layers.inet6 import (
            ICMPv6EchoRequest,
            ICMPv6TimeExceeded,
            IPv6,
            IPv6ExtHdrSegmentRouting,
        )
        from scapy.layers.l2 import Ether

        cls.IPv6, cls.Echo, cls.Error, cls.SRH, cls.Ether = (
            IPv6,
            ICMPv6EchoRequest,
            ICMPv6TimeExceeded,
            IPv6ExtHdrSegmentRouting,
            Ether,
        )

    def extract(self, packet):
        from lab.src.phase3 import extract_frame

        frame = extract_frame(
            self.Ether(bytes(packet)),
            1,
            {"node": "a", "interface": "eth1"},
            "a.pcap",
            "s",
        )
        assert frame is not None
        return frame

    def packet(self, data=b"probe"):
        return (
            self.Ether()
            / self.IPv6(src="2001:db8::1", dst="2001:db8::2")
            / self.Echo(id=1, seq=2, data=data)
        )

    def test_echo_data_is_hashed(self):
        import hashlib

        first, second = (
            self.extract(self.packet(b"one")),
            self.extract(self.packet(b"two")),
        )
        self.assertEqual(
            first["probe"]["payload_sha256"], hashlib.sha256(b"one").hexdigest()
        )
        self.assertNotEqual(
            first["probe"]["payload_sha256"], second["probe"]["payload_sha256"]
        )

    def test_quoted_echo_and_srh_are_not_primary_headers(self):
        packet = (
            self.Ether()
            / self.IPv6()
            / self.Error()
            / self.IPv6()
            / self.SRH(addresses=["2001:db8::1"])
            / self.Echo(data=b"quoted")
        )
        ob = self.extract(packet)
        self.assertIsNone(ob["probe"])
        self.assertEqual(len(ob["ipv6_headers"]), 1)
        self.assertFalse(ob["ipv6_headers"][0]["srh"]["present"])

    def test_encapsulation_keeps_both_ipv6_headers(self):
        packet = (
            self.Ether()
            / self.IPv6()
            / self.SRH(addresses=["2001:db8::1"])
            / self.IPv6()
            / self.Echo(data=b"inner")
        )
        ob = self.extract(packet)
        self.assertEqual(len(ob["ipv6_headers"]), 2)
        self.assertTrue(ob["ipv6_headers"][0]["srh"]["present"])
        self.assertFalse(ob["ipv6_headers"][1]["srh"]["present"])
        self.assertEqual(ob["probe"]["payload_length"], 5)

    def test_missing_tshark_preserves_observations(self):
        from scapy.utils import wrpcap

        from lab.src.phase3 import parse_session

        with tempfile.TemporaryDirectory() as t:
            root = Path(t)
            p1 = root / "p1"
            p2 = root / "p2"
            p1.mkdir()
            p2.mkdir()
            (p1 / "topology.json").write_text(json.dumps(TOPO))
            (p1 / "network_state.json").write_text("{}")
            point = {"node": "a", "interface": "eth1", "file": "a.pcap"}
            wrpcap(str(p2 / "a.pcap"), self.packet())
            point["sha256"] = sha256(p2 / "a.pcap")
            (p2 / "capture_plan.json").write_text(
                json.dumps({"capture_points": [point]})
            )
            manifest = {
                "status": "captured_unverified",
                "session_id": "s",
                "capture_points": [point],
                "phase1_hashes": {p.name: sha256(p) for p in p1.iterdir()},
            }
            (p2 / "capture_manifest.json").write_text(json.dumps(manifest))
            (p2 / "manifest.json").write_text(
                json.dumps({"files": {p.name: sha256(p) for p in p2.iterdir()}})
            )
            with patch(
                "lab.src.phase3.tshark_rows",
                side_effect=RuntimeError("TShark unavailable"),
            ):
                report = parse_session(p1, p2, root / "out")
                # Reuse the exact same files: stale content is replaced, not appended.
                (root / "out/observations.jsonl").write_text("stale content")
                report = parse_session(p1, p2, root / "out")
            self.assertEqual(report["observations"], 1)
            self.assertEqual(report["status"], "incomplete_or_unverified")
            self.assertEqual(report["matched_probe_groups"], 0)
            ob = json.loads((root / "out/observations.jsonl").read_text())
            self.assertFalse(ob["reader_agreement"])
            self.assertTrue((root / "out/manifest.json").exists())

    @unittest.skipUnless(shutil.which("tshark"), "TShark not installed")
    def test_parallel_tshark_failure_stays_with_its_capture(self):
        """TShark runs in parallel (audit perf); one failing file must not affect another."""
        from scapy.utils import wrpcap

        from lab.src.phase3 import parse_session, tshark_rows

        with tempfile.TemporaryDirectory() as t:
            root = Path(t)
            p1, p2 = root / "p1", root / "p2"
            p1.mkdir()
            p2.mkdir()
            (p1 / "topology.json").write_text(json.dumps(TOPO))
            (p1 / "network_state.json").write_text("{}")
            points = []
            for node in ("a", "b"):
                point = {"node": node, "interface": "eth1", "file": f"{node}.pcap"}
                wrpcap(str(p2 / point["file"]), self.packet())
                point["sha256"] = sha256(p2 / point["file"])
                points.append(point)
            (p2 / "capture_plan.json").write_text(
                json.dumps({"capture_points": points})
            )
            (p2 / "capture_manifest.json").write_text(
                json.dumps(
                    {
                        "status": "captured_unverified",
                        "session_id": "s",
                        "capture_points": points,
                        "phase1_hashes": {p.name: sha256(p) for p in p1.iterdir()},
                    }
                )
            )
            (p2 / "manifest.json").write_text(
                json.dumps({"files": {p.name: sha256(p) for p in p2.iterdir()}})
            )

            def reader(pcap):
                if pcap.name == "b.pcap":
                    raise RuntimeError("TShark parse failed: b")
                return tshark_rows(pcap)

            with patch("lab.src.phase3.tshark_rows", side_effect=reader):
                report = parse_session(p1, p2, root / "out")
            status = {c["node"]: c["status"] for c in report["captures"]}
            self.assertEqual(status, {"a": "verified_outer_ipv6", "b": "parse_error"})
            self.assertEqual(report["observations"], 2)


class IntegrationRegressionTests(unittest.TestCase):
    def test_extra_tshark_frame_is_disagreement(self):
        self.assertEqual(
            compare_readers([], {1: {}})[0]["reason"], "missing_scapy_ipv6_frame"
        )

    def test_untrusted_inputs_are_not_correlated(self):
        ob = observation("a", "eth1")
        ob["input_integrity"] = False
        self.assertIsNone(probe_key(ob))

    def test_phase1_hash_paths_cannot_escape(self):
        with tempfile.TemporaryDirectory() as t, self.assertRaises(ValueError):
            verify_inputs(
                Path(t),
                Path(t),
                {"capture_points": []},
                {"capture_points": [], "phase1_hashes": {"../outside": "bad"}},
            )

    @patch("lab.src.phase3.parse_session")
    @patch("builtins.print")
    def test_default_startup_connects_snapshot_and_output(self, printing, parse):
        from lab.src.phase3 import main

        with tempfile.TemporaryDirectory() as t:
            sessions = Path(t)
            capture = sessions / "phase2-example"
            capture.mkdir()
            (capture / "capture_manifest.json").write_text("{}")
            parse.return_value = {
                "status": "parsed_candidates_only",
                "observations": 0,
                "matched_probe_groups": 0,
                "candidate_link_crossings": 0,
                "candidate_node_brackets": 0,
            }
            with patch("lab.src.phase3.SESSIONS_DIR", sessions):
                self.assertEqual(main([]), 0)
            args = parse.call_args.args
            self.assertEqual(args[0], capture / "phase1")
            self.assertEqual(args[1], capture)
            self.assertEqual(args[2], sessions / "phase3")


class ClassificationAndReaderTests(unittest.TestCase):
    """Regressions for the Echo Reply mislabel and the all-header reader check."""

    def frame(self, icmp):
        from scapy.layers.inet6 import IPv6
        from scapy.layers.l2 import Ether

        raw = bytes(
            Ether(src="aa:00:00:00:00:01", dst="aa:00:00:00:00:02")
            / IPv6(src="2001:db8::2", dst="2001:db8::1")
            / icmp
        )
        packet = Ether(raw)
        packet.time = 1.0
        frame = extract_frame(
            packet, 1, {"node": "a", "interface": "eth1"}, "a.pcap", "run"
        )
        assert frame is not None
        return frame

    def test_echo_reply_is_not_labelled_request(self):
        # Scapy's ICMPv6EchoReply subclasses ICMPv6EchoRequest; isinstance alone mislabels it.
        from scapy.layers.inet6 import ICMPv6EchoReply, ICMPv6EchoRequest

        self.assertEqual(
            self.frame(ICMPv6EchoReply(id=5, seq=3))["probe"]["type"], "echo_reply"
        )
        self.assertEqual(
            self.frame(ICMPv6EchoRequest(id=5, seq=3))["probe"]["type"], "echo_request"
        )

    def reader_row(self, obs, **changes):
        headers = {
            "src": [h["src"] for h in obs["ipv6_headers"]],
            "dst": [h["dst"] for h in obs["ipv6_headers"]],
            "hop_limit": [h["hop_limit"] for h in obs["ipv6_headers"]],
            "segments_left": [5],
            "srh_addresses": ["fcbb::2", "fcbb::1"],
            "icmp_type": [128],
            "icmp_id": [7],
            "icmp_sequence": [1],
        }
        headers.update(changes)
        outer = obs["ipv6_headers"][0]
        return {
            1: {
                "wire_length": 100,
                "src": outer["src"],
                "dst": outer["dst"],
                "hop_limit": outer["hop_limit"],
                "headers": headers,
            }
        }

    def srv6_observation(self):
        obs = observation("a", "eth1")
        obs["wire_length"] = 100
        obs["ipv6_headers"] = [
            {
                "src": "2001:db8::9",
                "dst": "fcbb::1",
                "hop_limit": 63,
                "srh": {
                    "present": True,
                    "segments_left": 5,
                    "addresses": ["fcbb::2", "fcbb::1"],
                },
            },
            {
                "src": "2001:db8::1",
                "dst": "2001:db8::2",
                "hop_limit": 63,
                "srh": {"present": False},
            },
        ]
        return obs

    def test_deep_agreement_covers_srh_and_inner_header(self):
        obs = self.srv6_observation()
        self.assertEqual(compare_readers([obs], self.reader_row(obs)), [])
        self.assertTrue(obs["reader_agreement"])
        self.assertEqual(obs["reader_scope"], "all_ipv6_srh_icmpv6")

    def test_segments_left_disagreement_rejects_frame(self):
        obs = self.srv6_observation()
        issues = compare_readers([obs], self.reader_row(obs, segments_left=[4]))
        self.assertFalse(obs["reader_agreement"])
        self.assertIn("srh.segments_left", issues[0]["fields"])

    def test_icmp_type_disagreement_rejects_frame(self):
        obs = self.srv6_observation()
        compare_readers([obs], self.reader_row(obs, icmp_type=[129]))
        self.assertFalse(obs["reader_agreement"])

    def test_one_armed_router_forms_candidate(self):
        received, sent = observation("a", "eth1", 1), observation("a", "eth1", 2)
        sent["frame_sha256"] = "rewritten-by-router"
        self.assertEqual(len(correlate([received, sent], TOPO)["node_brackets"]), 1)


if __name__ == "__main__":
    unittest.main()
