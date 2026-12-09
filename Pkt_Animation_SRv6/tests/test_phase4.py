import shutil
import tempfile
import unittest
from copy import deepcopy
from pathlib import Path
from typing import ClassVar

from lab.src.phase4 import (
    build_journeys,
    change,
    classify_event,
    direction,
    find_installed_sid,
    mac_by_interface,
    packet_compat,
    unique_pairs,
)

PROJECT = Path(__file__).resolve().parents[1]


def observation(id, iface, mac, hl=60, sl=2):
    return {
        "id": id,
        "run_id": "run1",
        "node": "r4",
        "interface": iface,
        "ethernet": {"src": mac, "dst": "ff:ff:ff:ff:ff:ff"},
        "reader_agreement": True,
        "timestamp_ns": "100",
        "wire_length": 216,
        "probe": {
            "type": "echo_request",
            "icmp_id": 3,
            "sequence": 1,
            "payload_sha256": "xyz",
            "logical_src": "2001:db8::1",
            "logical_dst": "2001:db8::2",
        },
        "ipv6_headers": [
            {
                "src": "2001:db8::1",
                "dst": "fcbb:2000:4:5::",
                "hop_limit": hl,
                "srh": {"present": True, "segments_left": sl},
            }
        ],
    }


class TestPhase4(unittest.TestCase):
    def test_direction(self):
        m = {("r4", "eth1"): "aa:bb:cc:00:00:01"}
        self.assertEqual(
            direction(observation("a", "eth1", "aa:bb:cc:00:00:01"), m), "egress"
        )
        self.assertEqual(
            direction(observation("b", "eth1", "aa:bb:cc:00:00:02"), m), "ingress"
        )
        self.assertEqual(
            direction(observation("b", "eth2", "aa:bb:cc:00:00:02"), m), "unresolved"
        )

    def test_probe_match(self):
        a = observation("a", "eth1", "a")
        b = observation("b", "eth2", "b")
        self.assertTrue(packet_compat(a, b))
        b["probe"]["sequence"] = 2
        self.assertFalse(packet_compat(a, b))

    def test_unique_bracket(self):
        a = observation("a", "eth1", "a")
        b = observation("b", "eth2", "b")
        lookup = {"a": a, "b": b}
        result = unique_pairs(
            [{"observation_refs": ["a", "b"]}],
            lookup,
            {"a": "ingress", "b": "egress"},
            "ingress",
            "egress",
        )
        self.assertEqual(result[0]["status"], "unique_directional_pair")

    def test_ambiguity(self):
        lookup = {n: observation(n, "eth" + str(i), "a") for i, n in enumerate("abc")}
        candidates = [
            {"observation_refs": ["a", "b"]},
            {"observation_refs": ["a", "c"]},
        ]
        result = unique_pairs(
            candidates,
            lookup,
            {"a": "ingress", "b": "egress", "c": "egress"},
            "ingress",
            "egress",
        )
        self.assertTrue(all(x["status"] == "ambiguous" for x in result))

    def test_srh_absent_distinct(self):
        a = observation("a", "eth1", "a")
        b = observation("b", "eth2", "b")
        a["ipv6_headers"][0]["srh"] = {"present": False}
        b["ipv6_headers"][0]["srh"] = {"present": False}
        self.assertEqual(change(a, b)["segments_left_state"], "absent_both")

    def test_not_comparable_encapsulation(self):
        a = observation("a", "eth1", "a")
        b = observation("b", "eth2", "b")
        b["ipv6_headers"].append(b["ipv6_headers"][0].copy())
        self.assertIn("not_comparable", change(a, b)["segments_left_state"])

    def test_route_matching(self):
        routes = [
            {
                "dst": "fcbb:2000:4:5::/128",
                "encap": {
                    "encap_type": "seg6local",
                    "action": "End.X",
                    "nh6": "fc00::2",
                },
                "dev": "eth4",
            }
        ]
        self.assertEqual(len(find_installed_sid(routes, "fcbb:2000:4:5::")), 1)
        self.assertFalse(find_installed_sid(routes, "fcbb:2000:7:5::"))

    def test_no_established_execution_without_full_parser(self):
        a = observation("a", "eth1", "a")
        b = observation("b", "eth4", "b")
        state = {
            "nodes": {
                "r4": {
                    "installed_state": {
                        "results": {
                            "ipv6_routes_all_tables": {
                                "status": "ok",
                                "data": [
                                    {
                                        "dst": "fcbb:2000:4:5::/128",
                                        "encap": {
                                            "encap_type": "seg6local",
                                            "action": "End.X",
                                            "nh6": "fc00::2",
                                        },
                                        "dev": "eth4",
                                    }
                                ],
                            }
                        }
                    }
                }
            }
        }
        e = classify_event(
            {"before_ref": "a", "after_ref": "b", "status": "unique_directional_pair"},
            {"a": a, "b": b},
            state,
            {"b": ["c"]},
            False,
        )
        self.assertEqual(e["five_levels"]["OCP"]["status"], "installed_sid_matched")
        self.assertEqual(e["execution_status"], "not_established")

    def test_unknown_route(self):
        self.assertIsNone(mac_by_interface({"nodes": {}}).get(("r4", "eth4")))
        self.assertEqual(find_installed_sid(None, "2001:db8::1"), [])


# --- Journey reconstruction: h1 -- r1 -- h2 ----------------------------------
MAC = {
    ("h1", "eth1"): "aa:00:00:00:00:01",
    ("r1", "eth1"): "aa:00:00:00:01:01",
    ("r1", "eth2"): "aa:00:00:00:01:02",
    ("h2", "eth1"): "aa:00:00:00:00:02",
}
TOPOLOGY = {
    "nodes": [{"id": "h1"}, {"id": "r1"}, {"id": "h2"}],
    "links": [
        {
            "id": "link-1",
            "endpoints": [
                {"node": "h1", "interface": "eth1"},
                {"node": "r1", "interface": "eth1"},
            ],
        },
        {
            "id": "link-2",
            "endpoints": [
                {"node": "r1", "interface": "eth2"},
                {"node": "h2", "interface": "eth1"},
            ],
        },
    ],
}


def node_state(node, address=None, routes=None):
    results = {
        "interfaces": {
            "status": "ok",
            "data": [
                {"ifname": i, "address": m} for (n, i), m in MAC.items() if n == node
            ],
        },
        "ipv6_addresses": {
            "status": "ok",
            "data": [
                {
                    "ifname": "eth1",
                    "addr_info": [
                        {"family": "inet6", "scope": "global", "local": address}
                    ],
                }
            ]
            if address
            else [],
        },
    }
    if routes is not None:
        results["ipv6_routes_all_tables"] = {"status": "ok", "data": routes}
        results["frr_running_config"] = {"status": "ok"}
    return {"installed_state": {"results": results}}


STATE = {
    "nodes": {
        "h1": node_state("h1", "2001:db8:1::10"),
        "h2": node_state("h2", "2001:db8:2::10"),
        "r1": node_state(
            "r1",
            routes=[
                {
                    "dst": "2001:db8:2::/64",
                    "dev": "eth2",
                    "table": "main",
                    "type": "unicast",
                }
            ],
        ),
    }
}
PROBE = {
    "type": "echo_request",
    "icmp_id": 9,
    "sequence": 1,
    "payload_sha256": "p",
    "logical_src": "2001:db8:1::10",
    "logical_dst": "2001:db8:2::10",
}


def sighting(node, iface, src_mac, dst_mac, frame, ts, hop_limit):
    return {
        "id": f"{node}:{iface}:{ts}",
        "node": node,
        "interface": iface,
        "timestamp_ns": str(ts),
        "frame_sha256": frame,
        "ethernet": {"src": src_mac, "dst": dst_mac},
        "probe": dict(PROBE),
        "reader_agreement": True,
        "reader_scope": "all_ipv6_srh_icmpv6",
        "input_integrity": True,
        "ipv6_headers": [
            {
                "src": PROBE["logical_src"],
                "dst": PROBE["logical_dst"],
                "hop_limit": hop_limit,
                "srh": {"present": False},
            }
        ],
    }


def full_path():
    h1, r1a, r1b, h2 = (
        MAC[("h1", "eth1")],
        MAC[("r1", "eth1")],
        MAC[("r1", "eth2")],
        MAC[("h2", "eth1")],
    )
    return [
        sighting("h1", "eth1", h1, r1a, "f1", 100, 64),
        sighting("r1", "eth1", h1, r1a, "f1", 101, 64),
        sighting("r1", "eth2", r1b, h2, "f2", 105, 63),
        sighting("h2", "eth1", r1b, h2, "f2", 106, 63),
    ]


class JourneyTests(unittest.TestCase):
    def journey(self, observations):
        result = build_journeys(observations, TOPOLOGY, STATE, {})
        self.assertEqual(len(result["journeys"]), 1)
        return result["journeys"][0]

    def test_complete_ipv6_journey(self):
        j = self.journey(full_path())
        self.assertEqual(
            [s["action"]["code"] for s in j["steps"]],
            ["sent", "ipv6_forward", "delivered"],
        )
        self.assertEqual(j["steps"][1]["in_interface"], "eth1")
        self.assertEqual(j["steps"][1]["out_interface"], "eth2")
        self.assertEqual(j["steps"][1]["link_in"]["id"], "link-1")
        self.assertEqual(
            j["steps"][1]["status"], "corroborated"
        )  # route to h2 leaves via eth2
        self.assertTrue(j["complete"])

    def test_missing_downstream_capture_stops_with_unknown(self):
        j = self.journey(full_path()[:2])
        self.assertEqual(j["steps"][-1]["action"]["code"], "evidence_ends")
        self.assertEqual(j["steps"][-1]["status"], "unknown")
        self.assertFalse(j["complete"])
        self.assertEqual(j["gaps"][0]["reason"], "no_departure_captured")

    def test_one_missing_side_is_inferred_not_hidden(self):
        observations = [o for o in full_path() if o["id"] != "r1:eth2:105"]
        j = self.journey(observations)
        self.assertEqual(j["steps"][-1]["action"]["code"], "delivered")
        self.assertEqual(j["steps"][1]["status"], "inferred")

    def test_unverified_frames_are_not_used(self):
        observations = full_path()
        for o in observations:
            o["reader_agreement"] = False
        self.assertEqual(
            build_journeys(observations, TOPOLOGY, STATE, {})["journeys"], []
        )

    def test_route_inconsistency_is_reported(self):
        state = {
            "nodes": {
                **STATE["nodes"],
                "r1": node_state(
                    "r1",
                    routes=[
                        {
                            "dst": "2001:db8:2::/64",
                            "dev": "eth9",
                            "table": "main",
                            "type": "unicast",
                        }
                    ],
                ),
            }
        }
        step = build_journeys(full_path(), TOPOLOGY, state, {})["journeys"][0]["steps"][
            1
        ]
        self.assertEqual(step["five_levels"]["ODP"], "inconsistent")
        self.assertEqual(step["status"], "observed")


# Request/reply identity regression using the synthetic h1 -- r1 -- h2 topology.
def test_different_payload_reply_is_not_paired():
    request = full_path()
    reply = deepcopy(list(reversed(request)))

    for index, obs in enumerate(reply):
        obs["id"] = "reply-" + obs["id"]
        obs["timestamp_ns"] = str(200 + index)
        obs["frame_sha256"] = "reply-" + obs["frame_sha256"]
        eth = obs["ethernet"]
        eth["src"], eth["dst"] = eth["dst"], eth["src"]
        for header in obs["ipv6_headers"]:
            header["src"], header["dst"] = header["dst"], header["src"]
        probe = obs["probe"]
        probe["type"] = "echo_reply"
        probe["logical_src"], probe["logical_dst"] = (
            probe["logical_dst"],
            probe["logical_src"],
        )
        probe["payload_sha256"] = "different-payload"

    result = build_journeys(request + reply, TOPOLOGY, STATE, {})
    assert {j["direction"] for j in result["journeys"]} == {"request", "reply"}
    assert not any(p["status"] == "replied" for p in result["pings"])


def test_reused_icmp_identity_keeps_distinct_journeys():
    first = full_path()
    second = deepcopy(first)

    for obs in second:
        obs["id"] = "second-" + obs["id"]
        obs["timestamp_ns"] = str(int(obs["timestamp_ns"]) + 100)
        obs["frame_sha256"] = "second-" + obs["frame_sha256"]
        obs["probe"]["payload_sha256"] = "second-payload"

    result = build_journeys(first + second, TOPOLOGY, STATE, {})

    journeys = result["journeys"]
    assert len(journeys) == 2

    # Different payloads must retain different journey identities.
    assert len({journey["id"] for journey in journeys}) == 2

    # Both requests must remain represented in the ping summary.
    assert len(result["pings"]) == 2
    assert {ping["request"] for ping in result["pings"]} == {
        journey["id"] for journey in journeys
    }


SAVED = PROJECT / "data/sessions/phase2"


@unittest.skipUnless(
    (SAVED / "capture_manifest.json").is_file() and shutil.which("tshark"),
    "saved capture or TShark unavailable",
)
class SavedCaptureJourneyTests(unittest.TestCase):
    """End-to-end regression on the real saved capture (client1 -> webserver, 1 ping)."""

    @classmethod
    def setUpClass(cls):
        import json

        from lab.src.phase3 import parse_session
        from lab.src.phase4 import load

        cls.tmp = tempfile.TemporaryDirectory()
        out = Path(cls.tmp.name) / "p3"
        parse_session(SAVED / "phase1", SAVED, out)
        observations = [
            json.loads(l)
            for l in (out / "observations.jsonl").read_text().splitlines()
            if l
        ]
        cls.result = build_journeys(
            observations,
            load(SAVED / "phase1/topology.json"),
            load(SAVED / "phase1/network_state.json"),
            {},
        )
        cls.by_dir = {j["direction"]: j for j in cls.result["journeys"]}

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def test_request_and_reply_are_paired(self):
        self.assertEqual(
            [(p["sequence"], p["status"]) for p in self.result["pings"]],
            [(1, "replied")],
        )

    def test_request_path_and_actions(self):
        steps = self.by_dir["request"]["steps"]
        self.assertEqual(
            [
                (s["node"], s["action"]["code"], s["action"]["srv6_behavior"])
                for s in steps
            ],
            [
                ("client1", "sent", None),
                ("sw1", "l2_switch", None),
                ("ce1", "ipv6_forward", None),
                ("edge1", "srv6_encap", "H.Encaps"),
                ("ids1", "ipv6_forward", None),
                ("R1", "srv6_end", "End"),
                ("ids1", "srv6_end", "End"),
                ("R4", "ipv6_forward", None),
                ("R7", "srv6_end", "End"),
                ("R8", "srv6_end", "End"),
                ("firewall", "srv6_end", "End"),
                ("edge4", "srv6_decap", "End.DX6"),
                ("ce2", "ipv6_forward", None),
                ("sw2", "l2_switch", None),
                ("webserver", "delivered", None),
            ],
        )

    def test_one_armed_r1_and_segments_left(self):
        r1 = self.by_dir["request"]["steps"][5]
        self.assertEqual((r1["in_interface"], r1["out_interface"]), ("eth1", "eth1"))
        self.assertEqual(
            (
                r1["srv6"]["before"]["segments_left"],
                r1["srv6"]["after"]["segments_left"],
            ),
            (5, 4),
        )
        self.assertEqual(r1["srv6"]["next_sid_owner"], "ids1")

    def test_every_step_uses_a_declared_link(self):
        for journey in self.result["journeys"]:
            for prev, step in zip(journey["steps"], journey["steps"][1:]):
                self.assertEqual(step["link_in"]["from_node"], prev["node"])

    def test_flood_copies_are_not_journey_steps(self):
        nodes = [s["node"] for s in self.by_dir["request"]["steps"]]
        self.assertNotIn("client2", nodes)
        self.assertEqual(
            {
                c["to_node"]
                for c in self.by_dir["request"]["steps"][1]["evidence"]["flood_copies"]
            },
            {"client2", "client3"},
        )

    def test_all_sightings_explained(self):
        self.assertEqual(self.result["unexplained_observations"], [])



def explained(code, behavior=None, srv6=None, link_in=None, before=None, after=None):
    from lab.src.phase4 import explain

    step = {
        "node": "n1",
        "packet_dst": "2001:db8:2::10",
        "action": {"code": code, "srv6_behavior": behavior},
        "srv6": srv6,
        "link_in": link_in,
        "headers": {"before": before, "after": after},
    }
    return explain(step, "Echo Request #1", "h2")


SR_BEFORE = {
    "active_sid": "fc00::1",
    "segments_left": 1,
    "segments": ["fc00::2", "fc00::1"],
}
SR_AFTER = {
    "active_sid": "fc00::2",
    "segments_left": 0,
    "segments": ["fc00::2", "fc00::1"],
}


class ExplanationTests(unittest.TestCase):
    """Explanations must only state what the step's evidence supports (audit M1)."""

    def test_delivered_mac_claim_follows_evidence(self):
        self.assertIn(
            "addressed to its interface",
            explained("delivered", link_in={"addressed_to_receiver": True}),
        )
        text = explained("delivered", link_in={"addressed_to_receiver": False})
        self.assertNotIn("addressed to its interface", text)
        self.assertIn("does not match", text)

    def test_forward_reports_observed_hop_limits_only(self):
        text = explained(
            "ipv6_forward", before=[{"hop_limit": 64}], after=[{"hop_limit": 63}]
        )
        self.assertNotIn("only the hop limit", text)
        self.assertIn("from 64 to 63", text)

    def test_end_without_installed_sid_is_not_called_processed(self):
        srv6 = {"before": SR_BEFORE, "after": SR_AFTER}
        unconfirmed = explained("srv6_end", None, srv6)
        self.assertIn("No installed SID route", unconfirmed)
        self.assertNotIn("(End)", unconfirmed)
        self.assertIn("(End)", explained("srv6_end", "End", srv6))

    def test_encap_and_decap_name_behaviour_only_when_matched(self):
        encap = {"before": None, "after": SR_BEFORE}
        self.assertNotIn("H.Encaps", explained("srv6_encap", None, encap))
        self.assertIn("H.Encaps", explained("srv6_encap", "H.Encaps", encap))
        decap = {"before": SR_AFTER, "after": None}
        self.assertIn("final segment", explained("srv6_decap", "End.DX6", decap))
        early = {"before": SR_BEFORE, "after": None}
        self.assertNotIn("final segment", explained("srv6_decap", None, early))
        self.assertNotIn("End.DX6", explained("srv6_decap", None, early))

    def test_encap_mode_names(self):
        from lab.src.phase4 import ENCAP_MODES, _same_sids

        self.assertEqual(ENCAP_MODES["encap"], "H.Encaps")
        self.assertEqual(ENCAP_MODES["encap.red"], "H.Encaps.Red")
        self.assertTrue(_same_sids(["fc00:0:0::1"], ["fc00::1"]))
        self.assertFalse(_same_sids(["fc00::1"], ["fc00::1", "fc00::2"]))

    def test_sid_processed_label_needs_installed_sid(self):
        from lab.src.phase4 import action_label

        self.assertEqual(
            action_label({"code": "srv6_end", "srv6_behavior": "End"}),
            "SRv6 SID processed",
        )
        self.assertEqual(
            action_label({"code": "srv6_end", "srv6_behavior": None}),
            "SRv6 header advanced",
        )


class EndXForwardingCheckTests(unittest.TestCase):
    """End.X forwards to its nh6 adjacency, not along the FIB route to the next SID."""

    SEGMENTS: ClassVar[list[str]] = [  # SRH order
        "fcbb:2000:9::",
        "fcbb:2000:7::",
        "fcbb:2000:1::",
    ]

    def visit(self, out_if, encap_extra=None):
        from lab.src.phase4 import classify_visit

        def side(iface, dst, sl):
            return {
                "interface": iface,
                "ipv6_headers": [
                    {
                        "dst": dst,
                        "hop_limit": 60,
                        "srh": {
                            "present": True,
                            "segments_left": sl,
                            "addresses": self.SEGMENTS,
                        },
                    }
                ],
            }

        routes = [
            {
                "dst": "fcbb:2000:1::",
                "encap": {
                    "encap_type": "seg6local",
                    "action": "End.X",
                    "nh6": "fc00:1000:203::2",
                    **(encap_extra or {}),
                },
                "dev": "eth2",
            },
            # The IGP route to the next SID leaves on a different interface.
            {"dst": "fcbb:2000:7::", "dev": "eth4", "protocol": "isis"},
        ]
        state = {"nodes": {"R1": node_state("R1", routes=routes)}}
        return classify_visit(
            "R1",
            "router",
            side("eth1", "fcbb:2000:1::", 2),
            side(out_if, "fcbb:2000:7::", 1),
            state,
            {},
        )

    def test_end_x_egress_on_its_adjacency_is_consistent(self):
        result = self.visit("eth2")
        self.assertEqual(result["code"], "srv6_end")
        self.assertEqual(result["srv6_behavior"], "End.X")
        self.assertEqual(result["odp"], "consistent")

    def test_end_x_egress_along_the_fib_route_is_inconsistent(self):
        self.assertEqual(self.visit("eth4")["odp"], "inconsistent")

    def test_end_x_oif_takes_precedence_over_dev(self):
        self.assertEqual(self.visit("eth3", {"oif": "eth3"})["odp"], "consistent")


if __name__ == "__main__":
    unittest.main()