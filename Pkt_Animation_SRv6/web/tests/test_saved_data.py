"""Saved-data exporter regression tests."""

import hashlib
import json
import struct
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "backend"))
from main import (
    build_dataset,
    build_studio,
    capture_frames,
    configuration_files,
    contained,
    make_view,
    relocate,
)


def write(folder, name, value):
    folder.mkdir(parents=True, exist_ok=True)
    (folder / name).write_text(json.dumps(value), encoding="utf-8")


def manifest(folder):
    files = {
        p.name: hashlib.sha256(p.read_bytes()).hexdigest()
        for p in folder.iterdir()
        if p.is_file() and p.name != "manifest.json"
    }
    write(folder, "manifest.json", {"files": files})
    return files


class SavedDataTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.p1 = self.root / "data/sessions/old-snapshot"
        write(
            self.p1,
            "topology.json",
            {
                "lab_name": "lab",
                "nodes": [{"id": "R1", "image": "frr:test"}],
                "links": [],
            },
        )
        write(
            self.p1,
            "network_state.json",
            {"collected_at": "2026-01-01T00:00:00Z", "nodes": {}},
        )
        write(self.p1, "configuration.json", {"files": []})
        write(self.p1, "phase1_report.json", {"phase": 1})
        self.hashes = manifest(self.p1)

    def run_fixture(self):
        p3 = self.root / "data/sessions/run-example"
        write(p3, "phase3_report.json", {"phase": 3, "session_id": "abc"})
        write(
            p3,
            "input_references.json",
            {
                "phase1_hashes": {
                    k: self.hashes[k] for k in ("topology.json", "network_state.json")
                }
            },
        )
        write(
            p3,
            "correlation.json",
            {"probe_groups": [], "verification": "candidates_only"},
        )
        rows = [
            {"id": "late", "node": "R1", "timestamp_ns": "1794589820999388002"},
            {"id": "early", "node": "R1", "timestamp_ns": "1794589820999388001"},
        ]
        (p3 / "observations.jsonl").write_text("\n".join(map(json.dumps, rows)))
        manifest(p3)
        return p3

    def test_empty_data_is_explicit(self):
        result = build_dataset(self.root / "absent")
        self.assertEqual(result["runs"], [])
        self.assertTrue(result["issues"])

    def test_phase1_snapshot_uses_saved_state(self):
        result = build_dataset(self.root)
        self.assertEqual(result["snapshots"][0]["view"]["nodes"][0]["id"], "R1")
        self.assertEqual(
            result["snapshots"][0]["view"]["nodes"][0]["state"], "not_recorded"
        )
        self.assertEqual(result["snapshots"][0]["issues"], [])

    def test_hash_matching_and_nanoseconds(self):
        self.run_fixture()
        run = build_dataset(self.root)["runs"][0]
        self.assertEqual(run["snapshot_source"], "sessions/old-snapshot")
        self.assertEqual([r["id"] for r in run["observations"]], ["early", "late"])
        self.assertEqual(run["observations"][0]["timestamp_ns"], "1794589820999388001")
        self.assertEqual(run["correlation"]["verification"], "candidates_only")

    def test_changed_snapshot_is_not_substituted(self):
        self.run_fixture()
        write(self.p1, "network_state.json", {"nodes": {}, "changed": True})
        run = build_dataset(self.root)["runs"][0]
        self.assertIsNone(run["snapshot_source"])
        self.assertEqual(run["view"]["nodes"], [])
        self.assertTrue(any("No Phase 1" in e for e in run["issues"]))

    def test_frozen_snapshot_and_capture_are_matched_by_hash(self):
        p3 = self.run_fixture()
        p2 = self.root / "data/sessions/capture"
        frozen = p2 / "phase1"
        frozen.mkdir(parents=True)
        for name in ("topology.json", "network_state.json"):
            (frozen / name).write_bytes((self.p1 / name).read_bytes())
        write(p2, "capture_manifest.json", {"session_id": "abc", "capture_points": []})
        write(p2, "capture_plan.json", {"capture_points": []})
        capture_hashes = manifest(p2)
        references = json.loads((p3 / "input_references.json").read_text())
        references["phase2_hashes"] = capture_hashes
        write(p3, "input_references.json", references)
        manifest(p3)
        write(self.p1, "network_state.json", {"changed": True})
        run = build_dataset(self.root)["runs"][0]
        self.assertEqual(run["snapshot_source"], "sessions/capture/phase1")
        self.assertEqual(run["capture_id"], "sessions/capture")
        self.assertEqual(run["issues"], [])

    def test_missing_manifest_entry_is_not_verified(self):
        write(
            self.p1,
            "manifest.json",
            {"files": {"topology.json": self.hashes["topology.json"]}},
        )
        result = build_dataset(self.root)["snapshots"][0]
        self.assertTrue(
            any(
                "network_state.json: missing manifest hash" in e
                for e in result["issues"]
            )
        )

    def test_corrupt_observation_is_visible(self):
        p3 = self.run_fixture()
        with (p3 / "observations.jsonl").open("a") as f:
            f.write("\nnot json\n")
        run = build_dataset(self.root)["runs"][0]
        self.assertEqual(len(run["observations"]), 2)
        self.assertTrue(any("line 3" in e for e in run["issues"]))
        self.assertFalse(run["verified"]["observations.jsonl"])

    def test_manifest_escape_is_rejected(self):
        write(self.p1, "manifest.json", {"files": {"../../outside": "fake"}})
        snapshot = build_dataset(self.root)["snapshots"][0]
        self.assertTrue(any("leaves source directory" in e for e in snapshot["issues"]))
        with self.assertRaises(ValueError):
            contained(self.root, "../outside")

    def test_changed_lab_file_is_not_historical_content(self):
        lab = self.root / "lab/configs"
        lab.mkdir(parents=True)
        (lab / "R1.conf").write_text("new configuration")
        result = configuration_files(
            self.root, {"files": [{"path": "lab/configs/R1.conf", "sha256": "old"}]}
        )
        self.assertEqual(result[0]["current_status"], "changed_since_collection")
        self.assertEqual(result[0]["content"], "new configuration")

    def test_declared_links_are_not_promoted_to_observed(self):
        view = make_view(
            {
                "nodes": [],
                "links": [
                    {
                        "id": "l",
                        "endpoints": [
                            {"node": "a", "interface": "eth1"},
                            {"node": "b", "interface": "eth2"},
                        ],
                    }
                ],
            },
            {},
        )
        self.assertEqual(view["links"][0]["status"], "declared")

    def test_phase4_is_optional_and_saved_only(self):
        folder = self.root / "data/sessions/assessment"
        write(folder, "phase4_report.json", {"established_sid_execution_events": 0})
        write(
            folder, "evidence.json", {"verification": "provisional_only", "events": []}
        )
        manifest(folder)
        result = build_dataset(self.root)["assessments"][0]
        self.assertEqual(result["evidence"]["verification"], "provisional_only")
        self.assertEqual(result["issues"], [])

    def test_capture_bytes_preserve_frame_contents(self):
        raw = bytes.fromhex("00112233445566778899aabb86dd")
        path = self.root / "capture.pcap"
        path.write_bytes(
            struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)
            + struct.pack("<IIII", 0, 0, len(raw), len(raw))
            + raw
        )
        self.assertEqual(capture_frames(path), [raw])
        path.write_bytes(path.read_bytes()[:-1])
        with self.assertRaises(ValueError):
            capture_frames(path)


class StudioExportTests(unittest.TestCase):
    """The compact student export must keep the hash chain to its evidence."""

    def make_session(self, root):
        p1, p3, p4 = root / "p1", root / "p3", root / "p4"
        for folder in (p1, p3, p4):
            folder.mkdir()
        (p1 / "topology.json").write_text(
            json.dumps(
                {
                    "lab_name": "lab",
                    "nodes": [{"id": "a"}, {"id": "b"}],
                    "links": [
                        {
                            "id": "link-1",
                            "endpoints": [
                                {"node": "a", "interface": "eth1"},
                                {"node": "b", "interface": "eth1"},
                            ],
                        }
                    ],
                }
            )
        )
        (p1 / "network_state.json").write_text(json.dumps({"nodes": {}}))
        digest = lambda path: hashlib.sha256(path.read_bytes()).hexdigest()
        (p3 / "input_references.json").write_text(
            json.dumps(
                {
                    "phase1_hashes": {
                        n: digest(p1 / n)
                        for n in ("topology.json", "network_state.json")
                    }
                }
            )
        )
        (p4 / "journeys.json").write_text(
            json.dumps(
                {
                    "source_phase1": str(p1),
                    "source_phase3": str(p3),
                    "nodes": [{"id": "a", "role": "router"}],
                    "journeys": [],
                    "pings": [],
                }
            )
        )
        (p4 / "phase4_report.json").write_text("{}")
        (p4 / "manifest.json").write_text(
            json.dumps(
                {
                    "files": {
                        n: digest(p4 / n)
                        for n in ("journeys.json", "phase4_report.json")
                    }
                }
            )
        )
        return p1, p4

    def test_studio_has_topology_and_roles(self):
        with tempfile.TemporaryDirectory() as t:
            _, p4 = self.make_session(Path(t))
            studio = build_studio(p4)
            self.assertEqual(studio["issues"], [])
            self.assertEqual(
                [n["role"] for n in studio["topology"]["nodes"]], ["router", "host"]
            )
            self.assertEqual(studio["topology"]["links"][0]["source_interface"], "eth1")

    def test_export_has_no_absolute_paths(self):
        """Exported datasets are committed and shared: no machine paths (audit H5)."""
        with tempfile.TemporaryDirectory() as t:
            root = Path(t) / "proj" / "data" / "sessions" / "live-1"
            root.mkdir(parents=True)
            _, p4 = self.make_session(root)
            studio = build_studio(p4)
            text = json.dumps(studio)
            self.assertNotIn(t, text)
            self.assertEqual(studio["source"], "sessions/live-1/p4")
            self.assertEqual(studio["journeys"]["source_phase1"], "sessions/live-1/p1")
            self.assertEqual(studio["issues"], [])

    def test_committed_demo_fixture_is_portable(self):
        fixture = (
            Path(__file__).resolve().parents[1] / "frontend/fixtures/studio-srv6.json"
        )
        self.assertNotIn("/home/", fixture.read_text())

    def test_changed_snapshot_hides_topology(self):
        with tempfile.TemporaryDirectory() as t:
            p1, p4 = self.make_session(Path(t))
            (p1 / "network_state.json").write_text('{"nodes": {"edited": {}}}')
            studio = build_studio(p4)
            self.assertEqual(studio["topology"]["nodes"], [])
            self.assertTrue(studio["issues"])

    def test_tampered_journeys_flagged(self):
        with tempfile.TemporaryDirectory() as t:
            _, p4 = self.make_session(Path(t))
            data = json.loads((p4 / "journeys.json").read_text())
            data["pings"] = [{"sequence": 9}]
            (p4 / "journeys.json").write_text(json.dumps(data))
            self.assertTrue(
                any("journeys.json" in i for i in build_studio(p4)["issues"])
            )


class RelocateTests(unittest.TestCase):
    """Recorded absolute paths must still resolve after the project folder moves."""

    def test_moved_project_finds_session_under_current_data(self):
        with tempfile.TemporaryDirectory() as t:
            target = Path(t) / "new" / "data" / "sessions" / "live-x" / "phase3"
            target.mkdir(parents=True)
            anchor = Path(t) / "new" / "data" / "sessions" / "live-x" / "phase4"
            old = "/gone/project/data/sessions/live-x/phase3"
            self.assertEqual(relocate(old, anchor), target.resolve())

    def test_existing_or_unmatched_paths_are_left_alone(self):
        with tempfile.TemporaryDirectory() as t:
            here = Path(t)
            self.assertEqual(relocate(str(here), here / "x"), here)
            self.assertEqual(
                relocate("/gone/elsewhere/p3", here), Path("/gone/elsewhere/p3")
            )
            self.assertEqual(relocate("", here).name, "")


if __name__ == "__main__":
    unittest.main()
