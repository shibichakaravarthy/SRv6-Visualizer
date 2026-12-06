"""Phase 4: conservative five-level evidence assessment from Phase 1 + Phase 3.

Read-only; never turns a candidate into proof without the necessary checks.
Python standard library only.
"""

from __future__ import annotations

import argparse
import hashlib
import ipaddress
import json
import sys
from collections import Counter, defaultdict
from datetime import UTC, datetime
from pathlib import Path


def relocate(recorded, anchor):
    """Find a recorded session path again after the project folder was moved.

    Saved reports store absolute paths. If one no longer exists, keep the part
    after ``data/sessions/`` and look for it under the sessions folder that
    contains ``anchor``. Callers still check content hashes, so this only finds
    the candidate; it never vouches for it.
    """
    path = Path(recorded)
    if not recorded or path.exists():
        return path

    def sessions_index(parts):
        for i in range(len(parts) - 1, 0, -1):
            if parts[i - 1 : i + 1] == ("data", "sessions"):
                return i
        return None

    old = sessions_index(path.parts)
    here = Path(anchor).resolve()
    new = sessions_index(here.parts)
    if old is None or new is None:
        return path
    candidate = Path(*here.parts[: new + 1], *path.parts[old + 1 :])
    return candidate if candidate.exists() else path


def load(path):
    obj = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(obj, dict):
        raise ValueError(f"Expected JSON object: {path}")
    return obj


def digest(path):
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def verify_manifest(folder, required):
    manifest = load(folder / "manifest.json")
    hashes = manifest.get("files", {})
    for name in required:
        entry = hashes.get(name)
        expected = entry.get("sha256") if isinstance(entry, dict) else entry
        path = folder / name
        if (
            not isinstance(expected, str)
            or not path.is_file()
            or digest(path) != expected
        ):
            raise ValueError(f"Unverified input hash: {path}")


def mac_by_interface(state):
    result = {}
    for node, entry in state.get("nodes", {}).items():
        cmd = (
            (entry.get("installed_state") or {})
            .get("results", {})
            .get("interfaces", {})
        )
        if cmd.get("status") != "ok" or not isinstance(cmd.get("data"), list):
            continue
        for interface in cmd["data"]:
            mac = interface.get("address")
            if mac and interface.get("ifname"):
                result[(node, interface["ifname"])] = str(mac).lower()
    return result


def direction(obs, macs):
    """'egress' only when the Ethernet source is the local interface MAC.

    'ingress' needs a foreign source MAC; this is a L2 observation, not a
    proof of kernel forwarding. With unknown MAC, direction is unresolved.
    """
    eth = obs.get("ethernet") or {}
    source = eth.get("src")
    local = macs.get((obs.get("node"), obs.get("interface")))
    if not source or not local:
        return "unresolved"
    return "egress" if source.lower() == local else "ingress"


def packet_compat(before, after):
    """Avoid full-header matching across SRv6 transformations."""
    a = before.get("probe") or {}
    b = after.get("probe") or {}
    fields = (
        "type",
        "icmp_id",
        "sequence",
        "payload_sha256",
        "logical_src",
        "logical_dst",
    )
    return bool(a) and all(
        a.get(k) is not None and a.get(k) == b.get(k) for k in fields
    )


def unique_pairs(candidates, obs_by_id, directions, first_dir, second_dir):
    """Resolve *only* when exactly one oriented candidate is available per frame.

    Every candidate sharing a frame is left unresolved; do not pick by order.
    """
    oriented = []
    for item in candidates:
        ids = item.get("observation_refs", [])
        if len(ids) != 2 or ids[0] == ids[1] or any(x not in obs_by_id for x in ids):
            continue
        a, b = (obs_by_id[x] for x in ids)
        if a.get("run_id") != b.get("run_id") or not packet_compat(a, b):
            continue
        if not a.get("reader_agreement") or not b.get("reader_agreement"):
            continue
        da, db = directions[a["id"]], directions[b["id"]]
        if (da, db) == (first_dir, second_dir):
            oriented.append((a["id"], b["id"], item))
        elif (db, da) == (first_dir, second_dir):
            oriented.append((b["id"], a["id"], item))
    # Never accept a router bracket when the egress timestamp precedes ingress.
    ordered = []
    for before_id, after_id, item in oriented:
        before, after = obs_by_id[before_id], obs_by_id[after_id]
        if (
            first_dir == "ingress"
            and second_dir == "egress"
            and before.get("node") == after.get("node")
        ):
            try:
                if int(before["timestamp_ns"]) > int(after["timestamp_ns"]):
                    continue
            except (ValueError, TypeError, KeyError):
                continue
        ordered.append((before_id, after_id, item))
    oriented = ordered
    counts = Counter(ref for a, b, _ in oriented for ref in (a, b))
    result = []
    seen = set()
    for a, b, item in oriented:
        if (a, b) in seen:
            continue
        seen.add((a, b))
        status = (
            "unique_directional_pair"
            if counts[a] == 1 and counts[b] == 1
            else "ambiguous"
        )
        result.append(
            {
                "before_ref": a,
                "after_ref": b,
                "status": status,
                "source_candidate": item,
            }
        )
    return result


def change(before, after):
    """Outer/inner fields retained separately; absent SRH != unchanged SL."""
    x, y = before["ipv6_headers"], after["ipv6_headers"]

    def shape(headers):
        return [
            {
                "src": h.get("src"),
                "dst": h.get("dst"),
                "hop_limit": h.get("hop_limit"),
                "traffic_class": h.get("traffic_class"),
                "flow_label": h.get("flow_label"),
                "payload_length": h.get("payload_length"),
                "next_header": h.get("next_header"),
                "srh": h.get("srh"),
            }
            for h in headers
        ]

    output = {
        "before": shape(x),
        "after": shape(y),
        "encapsulation_depth_delta": len(y) - len(x),
        "wire_length_delta": after.get("wire_length", 0) - before.get("wire_length", 0),
    }
    if len(x) == len(y) and x and y:
        bx, ay = x[0], y[0]
        br, ar = bx.get("srh") or {}, ay.get("srh") or {}
        output["destination_changed"] = bx.get("dst") != ay.get("dst")
        output["hop_limit_delta"] = (
            (ay["hop_limit"] - bx["hop_limit"])
            if isinstance(ay.get("hop_limit"), int)
            and isinstance(bx.get("hop_limit"), int)
            else None
        )
        if br.get("present") and ar.get("present"):
            output["segments_left_state"] = "comparable"
            output["segments_left_delta"] = (
                ar["segments_left"] - br["segments_left"]
                if isinstance(ar.get("segments_left"), int)
                and isinstance(br.get("segments_left"), int)
                else None
            )
        elif not br.get("present") and not ar.get("present"):
            output["segments_left_state"] = "absent_both"
        else:
            output["segments_left_state"] = "not_comparable"
    else:
        output["segments_left_state"] = "not_comparable_header_structure_changed"
    return output


def routes_for(state, node):
    results = (
        ((state.get("nodes") or {}).get(node) or {}).get("installed_state") or {}
    ).get("results", {})
    record = results.get("ipv6_routes_all_tables", {})
    if record.get("status") != "ok" or not isinstance(record.get("data"), list):
        return None
    return record["data"]


def encap_kind(encap):
    """iproute2 JSON names the field 'encap_type' (e.g. {"encap_type": "seg6local"})."""
    return str(encap.get("encap_type", encap.get("type", ""))).lower()


def find_installed_sid(routes, address):
    if routes is None or not address:
        return []
    try:
        addr = ipaddress.IPv6Address(address)
    except ValueError:
        return []
    found = []
    for r in routes:
        encap = r.get("encap")
        if not isinstance(encap, dict) or encap_kind(encap) != "seg6local":
            continue
        dst = r.get("dst")
        if not dst:
            continue
        try:
            prefix = ipaddress.IPv6Network(dst, strict=False)
        except ValueError:
            continue
        if addr in prefix:
            found.append(
                {
                    "dst": dst,
                    "encap": encap,
                    "gateway": r.get("gateway"),
                    "dev": r.get("dev"),
                    "table": r.get("table"),
                }
            )
    return found


def classify_event(pair, obs, state, downstream, blockers):
    a, b = obs[pair["before_ref"]], obs[pair["after_ref"]]
    node = a["node"]
    changes = change(a, b)
    routes = routes_for(state, node)
    active_da = a["ipv6_headers"][0].get("dst") if a.get("ipv6_headers") else None
    matches = find_installed_sid(routes, active_da)
    sid_unique = len(matches) == 1
    local = matches[0] if sid_unique else {}
    encap = local.get("encap") or {}
    action = encap.get("action")
    if pair["status"] != "unique_directional_pair":
        on = "ambiguous"
    else:
        on = "supported"
    if routes is None:
        ocp = odp = "unavailable"
    elif not sid_unique:
        ocp = odp = "not_established"
    else:
        ocp = "installed_sid_matched"
        # The next-hop / OIF may vary by installed behaviour and route format.
        odp = (
            "forwarding_context_available"
            if local.get("dev") or encap.get("nh6") or encap.get("table") is not None
            else "incomplete"
        )
    # Phase 3 cross-parser only agreed on outer header; not full SRH/inner fields.
    op = "provisional_outer_header_only"
    nw = downstream.get(b["id"], [])
    onw = "supported" if len(nw) == 1 else ("ambiguous" if nw else "not_established")
    reasons = []
    if blockers:
        reasons.append("phase3_integrity_or_capture_issues")
    if on != "supported":
        reasons.append("node_bracket_not_unique")
    if ocp != "installed_sid_matched":
        reasons.append("installed_active_sid_not_uniquely_matched")
    if odp != "forwarding_context_available":
        reasons.append("forwarding_context_incomplete")
    if onw != "supported":
        reasons.append("downstream_continuation_not_unique")
    reasons.append(
        "phase3_independent_parser_did_not_validate_full_srh_and_inner_packet"
    )
    return {
        "node": node,
        "probe": a.get("probe"),
        "ingress_ref": a["id"],
        "egress_ref": b["id"],
        "kind": "sid_endpoint_candidate"
        if action
        else "ordinary_forwarding_or_unresolved",
        "behavior": action,
        "active_destination": active_da,
        "installed_sid_matches": matches,
        "transform": changes,
        "five_levels": {
            "OCP": {"status": ocp, "state_ref": "phase1/network_state.json"},
            "ON": {"status": on, "ingress_ref": a["id"], "egress_ref": b["id"]},
            "ODP": {"status": odp, "matching_entries": matches},
            "OP": {"status": op, "transform": changes},
            "ONW": {"status": onw, "downstream_refs": nw},
        },
        "execution_status": "not_established",
        "blockers": reasons,
    }


# ---------------------------------------------------------------------------
# Packet journeys
#
# A capture "sighting" is one frame seen on one interface. Both ends of a veth
# link see the same frame, so the journey is built from WIRE EVENTS: one frame
# crossing one declared link, oriented sender -> receiver from Ethernet MACs.
# Hops are then chained: a packet that arrives at node N continues with the
# next wire event SENT by N (same packet identity, not earlier in time).
# Nothing is created that no capture shows; missing pieces are labelled.
# ---------------------------------------------------------------------------

STATUS_ORDER = ("corroborated", "observed", "inferred", "unknown")


def probe_identity(obs):
    """Logical packet identity; header changes along the path do not alter it."""
    p = obs.get("probe") or {}
    fields = (
        "type",
        "icmp_id",
        "sequence",
        "payload_sha256",
        "logical_src",
        "logical_dst",
    )
    if not p or any(p.get(k) is None for k in fields):
        return None
    return tuple(p[k] for k in fields)


def interface_table(state):
    """{(node, ifname): interface JSON} from Phase 1 `ip -j -d link show`."""
    table = {}
    for node, entry in state.get("nodes", {}).items():
        cmd = (
            (entry.get("installed_state") or {})
            .get("results", {})
            .get("interfaces", {})
        )
        if cmd.get("status") == "ok" and isinstance(cmd.get("data"), list):
            for item in cmd["data"]:
                if isinstance(item, dict) and item.get("ifname"):
                    table[(node, item["ifname"])] = item
    return table


def bridge_nodes(state):
    """Nodes whose captured interfaces are ports of a Linux bridge (layer-2 switches)."""
    result = set()
    for (node, _), item in interface_table(state).items():
        if (item.get("linkinfo") or {}).get("info_slave_kind") == "bridge":
            result.add(node)
    return result


def node_addresses(state):
    """{IPv6Address: node} for global data-plane addresses (management eth0 excluded)."""
    owners = {}
    for node, entry in state.get("nodes", {}).items():
        cmd = (
            (entry.get("installed_state") or {})
            .get("results", {})
            .get("ipv6_addresses", {})
        )
        if cmd.get("status") != "ok":
            continue
        for item in cmd.get("data") or []:
            if item.get("ifname") == "eth0":
                continue
            for a in item.get("addr_info", []):
                if a.get("family") == "inet6" and a.get("scope") == "global":
                    try:
                        owners[ipaddress.IPv6Address(a["local"])] = node
                    except (KeyError, ValueError):
                        pass
    return owners


def owner_of(owners, address):
    try:
        return owners.get(ipaddress.IPv6Address(address))
    except ValueError:
        return None


def route_devices(route):
    if route.get("dev"):
        return [route["dev"]]
    return [
        h.get("dev")
        for h in route.get("nexthops", [])
        if isinstance(h, dict) and h.get("dev")
    ]


def lookup_route(routes, address):
    """Longest-prefix match in the main table, as the kernel would for forwarding."""
    if routes is None:
        return None
    try:
        addr = ipaddress.IPv6Address(address)
    except ValueError:
        return None
    best = None
    for r in routes:
        if r.get("table", "main") != "main" or r.get("type", "unicast") not in (
            "unicast",
        ):
            continue
        dst = r.get("dst")
        try:
            prefix = ipaddress.IPv6Network(
                "::/0" if dst == "default" else dst, strict=False
            )
        except (TypeError, ValueError):
            continue
        if addr in prefix and (best is None or prefix.prefixlen > best[0].prefixlen):
            best = (prefix, r)
    return best[1] if best else None


def route_summary(node, route):
    if route is None:
        return None
    encap = route.get("encap") if isinstance(route.get("encap"), dict) else None
    return {
        "node": node,
        "dst": route.get("dst"),
        "devices": route_devices(route),
        "gateway": route.get("gateway"),
        "protocol": route.get("protocol"),
        "encap": {
            "kind": encap_kind(encap),
            **{k: v for k, v in encap.items() if k not in ("encap_type", "type")},
        }
        if encap
        else None,
        "source": "phase1/network_state.json ipv6_routes_all_tables",
    }


def sid_owners(state):
    """{SID address: (node, behavior)} from installed seg6local routes."""
    owners = {}
    for node in state.get("nodes", {}):
        for r in routes_for(state, node) or []:
            encap = r.get("encap")
            if isinstance(encap, dict) and encap_kind(encap) == "seg6local":
                try:
                    owners[
                        ipaddress.IPv6Network(r["dst"], strict=False).network_address
                    ] = (node, encap.get("action"))
                except (KeyError, ValueError):
                    pass
    return owners


def compact_headers(obs):
    if not obs:
        return None
    out = []
    for h in obs.get("ipv6_headers", []):
        srh = h.get("srh") or {}
        out.append(
            {
                "src": h.get("src"),
                "dst": h.get("dst"),
                "hop_limit": h.get("hop_limit"),
                "next_header": h.get("next_header"),
                "traffic_class": h.get("traffic_class"),
                "flow_label": h.get("flow_label"),
                "payload_length": h.get("payload_length"),
                "srh": {
                    "segments_left": srh.get("segments_left"),
                    "segments": srh.get("addresses", []),
                    "last_entry": srh.get("last_entry"),
                    "length": srh.get("length"),
                }
                if srh.get("present")
                else None,
            }
        )
    return out


def sighting(obs):
    """Evidence reference for one capture: where to find the frame in the PCAP."""
    if not obs:
        return None
    return {
        "observation_id": obs["id"],
        "node": obs["node"],
        "interface": obs["interface"],
        "capture_file": obs.get("capture_file"),
        "frame": obs.get("frame"),
        "timestamp_ns": str(obs.get("timestamp_ns")),
        "frame_sha256": obs.get("frame_sha256"),
        "ethernet": obs.get("ethernet"),
        "reader_agreement": obs.get("reader_agreement"),
        "reader_scope": obs.get("reader_scope", "outer_only"),
    }


def build_wire_events(observations, topology, macs, bridges):
    """Pair sightings of the same frame on the two ends of each declared link."""
    links = links_by_endpoint(topology)
    groups = defaultdict(lambda: defaultdict(list))
    for ob in observations:
        key = probe_identity(ob)
        if (
            key is None
            or not ob.get("reader_agreement")
            or not ob.get("input_integrity", True)
        ):
            continue
        location = (ob["node"], ob["interface"])
        if location in links:
            groups[(key, ob.get("frame_sha256"))][links[location]["id"]].append(ob)
    events = []
    for (key, _frame), by_link in groups.items():
        for link_id, sightings in by_link.items():
            link = next(l for l in links.values() if l["id"] == link_id)
            a_side = sorted(
                (x for x in sightings if (x["node"], x["interface"]) == link["a"]),
                key=_ts,
            )
            b_side = sorted(
                (x for x in sightings if (x["node"], x["interface"]) == link["b"]),
                key=_ts,
            )
            for i in range(max(len(a_side), len(b_side))):
                a = a_side[i] if i < len(a_side) else None
                b = b_side[i] if i < len(b_side) else None
                event = orient(link, a, b, macs, bridges)
                if event:
                    event["key"] = key
                    events.append(event)
    events.sort(key=lambda e: (e["timestamp_ns"], e["link_id"]))
    for i, event in enumerate(events):
        event["id"] = f"wire-{i:04d}"
    return events


def _ts(obs):
    return int(obs["timestamp_ns"])


def links_by_endpoint(topology):
    result = {}
    for link in links_index(topology):
        result[link["a"]] = link
        result[link["b"]] = link
    return result


def links_index(topology):
    out = []
    for link in topology.get("links", []):
        ends = link.get("endpoints") or []
        if len(ends) == 2:
            out.append(
                {
                    "id": link.get("id"),
                    "a": (ends[0]["node"], ends[0]["interface"]),
                    "b": (ends[1]["node"], ends[1]["interface"]),
                }
            )
    return out


def orient(link, a_obs, b_obs, macs, bridges):
    """Decide which end transmitted the frame, using only Ethernet addresses.

    source MAC = local interface MAC  -> that end sent it
    destination MAC = local MAC       -> that end received it
    bridge port with neither MAC      -> the switch forwarded it (incl. floods)
    """
    seen = a_obs or b_obs
    eth = seen.get("ethernet") or {}
    src, dst = str(eth.get("src", "")).lower(), str(eth.get("dst", "")).lower()
    a, b = link["a"], link["b"]
    sender = basis = None
    if macs.get(a) == src:
        sender, basis = a, "source_mac"
    elif macs.get(b) == src:
        sender, basis = b, "source_mac"
    elif macs.get(b) == dst:
        sender, basis = a, "destination_mac"
    elif macs.get(a) == dst:
        sender, basis = b, "destination_mac"
    elif a[0] in bridges and b[0] not in bridges:
        sender, basis = a, "bridge_forwarded"
    elif b[0] in bridges and a[0] not in bridges:
        sender, basis = b, "bridge_forwarded"
    if sender is None:
        return None
    receiver = b if sender == a else a
    obs_at = {a: a_obs, b: b_obs}
    times = [_ts(x) for x in (a_obs, b_obs) if x]
    return {
        "link_id": link["id"],
        "sender": sender,
        "receiver": receiver,
        "sender_obs": obs_at[sender],
        "receiver_obs": obs_at[receiver],
        "timestamp_ns": min(times),
        "basis": basis,
        "addressed_to_receiver": macs.get(receiver) == dst,
    }


def classify_visit(node, role, before, after, state, sids):
    """Name what a node did to the packet, from the headers seen entering and leaving."""
    bf, af = before.get("ipv6_headers", []), after.get("ipv6_headers", [])
    routes = routes_for(state, node)
    result = {
        "code": "unclassified",
        "srv6_behavior": None,
        "routes": [],
        "ocp": "not_applicable",
        "odp": "not_applicable",
        "srv6": None,
        "notes": [],
    }
    if not bf or not af:
        return result
    out_if = after["interface"]
    if role == "bridge":
        same = before.get("frame_sha256") == after.get("frame_sha256")
        result["code"] = "l2_switch" if same else "unclassified"
        if not same:
            result["notes"].append("Switch output frame differs from its input frame.")
        return result

    def srv6_state(headers):
        srh = headers[0].get("srh") or {}
        if not srh.get("present"):
            return None
        return {
            "active_sid": headers[0]["dst"],
            "segments_left": srh.get("segments_left"),
            "segments": srh.get("addresses", []),
        }

    def odp_for(address):
        route = lookup_route(routes, address)
        result["routes"].append(route_summary(node, route))
        if routes is None:
            return "unavailable"
        if route is None:
            return "no_route"
        return "consistent" if out_if in route_devices(route) else "inconsistent"

    if len(af) == len(bf) + 1 and (af[0].get("srh") or {}).get("present"):
        result["code"] = "srv6_encap"
        route = lookup_route(routes, bf[0]["dst"])
        result["routes"].append(route_summary(node, route))
        encap = (route or {}).get("encap") or {}
        segs = encap.get("segs") or []
        observed = (af[0]["srh"] or {}).get("addresses", [])
        # The SRH stores the segment list in reverse order (last segment first).
        if routes is None:
            result["ocp"] = "unavailable"
        elif encap_kind(encap) == "seg6" and _same_sids(reversed(segs), observed):
            result["ocp"] = "matched"
            # Name the RFC 8986 behaviour only from the installed route's mode.
            mode = str(encap.get("mode", ""))
            result["srv6_behavior"] = ENCAP_MODES.get(mode, mode or None)
        else:
            result["ocp"] = "not_found"
        result["odp"] = (
            "consistent"
            if route and out_if in route_devices(route)
            else "unavailable"
            if routes is None
            else "inconsistent"
        )
        result["srv6"] = {"before": None, "after": srv6_state(af)}
    elif len(af) == len(bf) - 1:
        result["code"] = "srv6_decap"
        sid = bf[0]["dst"]
        route = lookup_route(routes, sid)
        result["routes"].append(route_summary(node, route))
        encap = (route or {}).get("encap") or {}
        if routes is None:
            result["ocp"] = "unavailable"
        elif encap_kind(encap) == "seg6local" and route_covers(route, sid):
            result["ocp"] = "matched"
            result["srv6_behavior"] = encap.get("action")
        else:
            result["ocp"] = "not_found"
        result["odp"] = (
            "consistent"
            if route and out_if in route_devices(route)
            else "unavailable"
            if routes is None
            else "inconsistent"
        )
        result["srv6"] = {"before": srv6_state(bf), "after": None}
    elif len(af) == len(bf):
        b0, a0 = bf[0], af[0]
        sb, sa = srv6_state(bf), srv6_state(af)
        if b0["dst"] == a0["dst"]:
            result["code"] = "ipv6_forward"
            result["odp"] = odp_for(a0["dst"])
            hb, ha = b0.get("hop_limit"), a0.get("hop_limit")
            if isinstance(hb, int) and isinstance(ha, int) and ha != hb - 1:
                result["notes"].append(
                    f"Hop limit changed {hb} -> {ha} (expected a decrease of 1)."
                )
            if sb:
                result["srv6"] = {"before": sb, "after": sa, "transit": True}
        elif (
            sb
            and sa
            and isinstance(sb["segments_left"], int)
            and isinstance(sa["segments_left"], int)
            and sa["segments_left"] == sb["segments_left"] - 1
            and 0 <= sa["segments_left"] < len(sa["segments"])
            and same_address(sa["segments"][sa["segments_left"]], a0["dst"])
        ):
            result["code"] = "srv6_end"
            route = lookup_route(routes, b0["dst"])
            result["routes"].append(route_summary(node, route))
            encap = (route or {}).get("encap") or {}
            if routes is None:
                result["ocp"] = "unavailable"
            elif encap_kind(encap) == "seg6local" and route_covers(route, b0["dst"]):
                result["ocp"] = "matched"
                result["srv6_behavior"] = encap.get("action")
            else:
                result["ocp"] = "not_found"
            if result["ocp"] == "matched" and (encap.get("nh6") or encap.get("oif")):
                # End.X (RFC 8986 4.2) sends to its configured layer-3 adjacency
                # without a FIB lookup, so the SID route's own nh6/oif decides egress.
                devices = [encap["oif"]] if encap.get("oif") else route_devices(route)
                result["odp"] = "consistent" if out_if in devices else "inconsistent"
            else:
                # After End, the kernel forwards on the NEW destination address.
                result["odp"] = odp_for(a0["dst"])
            result["srv6"] = {"before": sb, "after": sa}
    srv6: dict | None = result["srv6"]
    if srv6:
        after_state = srv6.get("after") or srv6.get("before")
        if after_state:
            nxt = after_state["active_sid"] if srv6.get("after") else None
            if nxt:
                owner = sids.get(_addr(nxt))
                srv6["next_sid"] = nxt
                srv6["next_sid_owner"] = owner[0] if owner else None
    return result


def route_covers(route, address):
    try:
        return ipaddress.IPv6Address(address) in ipaddress.IPv6Network(
            route["dst"], strict=False
        )
    except (KeyError, ValueError):
        return False


def same_address(a, b):
    return _addr(a) is not None and _addr(a) == _addr(b)


def _same_sids(left, right):
    """Compare SID lists as IPv6 addresses, not as text (iproute2 and Scapy may format differently)."""
    left, right = list(left), list(right)
    return len(left) == len(right) and all(map(same_address, left, right))


# iproute2 `encap seg6 mode ...` -> RFC 8986 headend behaviour name.
ENCAP_MODES = {
    "encap": "H.Encaps",
    "encap.red": "H.Encaps.Red",
    "l2encap": "H.Encaps.L2",
    "l2encap.red": "H.Encaps.L2.Red",
    "inline": "H.Insert",
}


def _addr(value):
    try:
        return ipaddress.IPv6Address(value)
    except (TypeError, ValueError):
        return None


ACTION_LABELS = {
    "sent": "Sent",
    "delivered": "Delivered",
    "l2_switch": "Switched (layer 2)",
    "ipv6_forward": "Forwarded (IPv6)",
    "srv6_encap": "SRv6 encapsulated",
    "srv6_end": "SRv6 SID processed",
    "srv6_decap": "SRv6 decapsulated",
    "evidence_ends": "Last seen here",
    "unclassified": "Changed (unclassified)",
}


def action_label(action):
    """'SID processed' is claimed only when an installed SID route confirmed it."""
    if action["code"] == "srv6_end" and not action.get("srv6_behavior"):
        return "SRv6 header advanced"
    return ACTION_LABELS.get(action["code"], action["code"])


def explain(step, packet_name, dst_node):
    """One short sentence per step, built only from facts recorded in the step."""
    code, node = step["action"]["code"], step["node"]
    srv6 = step.get("srv6") or {}
    behavior = step["action"].get("srv6_behavior")
    before, after = srv6.get("before") or {}, srv6.get("after") or {}
    if code == "sent":
        return (
            f"{node} sends the {packet_name} toward {dst_node or step['packet_dst']}."
        )
    if code == "delivered":
        addressed = (step.get("link_in") or {}).get("addressed_to_receiver")
        mac = (
            "; the frame is addressed to its interface"
            if addressed
            else "; the frame's destination MAC does not match its interface"
        )
        return f"{node} receives the {packet_name}{mac}."
    if code == "l2_switch":
        return f"Switch {node} passes the same Ethernet frame on; the IPv6 packet is not changed."
    if code == "ipv6_forward":
        hops = _hop_limits(step)
        if srv6.get("transit"):
            return (
                f"{node} is not the active segment ({before.get('active_sid')}). It forwards the "
                f"packet using its IPv6 routing table without changing the SRv6 header{hops}."
            )
        return (
            f"{node} forwards the packet using its IPv6 routing table; the destination "
            f"address is unchanged{hops}."
        )
    if code == "srv6_encap":
        n = len(after.get("segments", []))
        how = (
            f" This matches its installed SRv6 policy ({behavior})."
            if behavior
            else " No installed SRv6 policy on this device was found to confirm it."
        )
        return (
            f"{node} adds a new outer IPv6 header with a Segment Routing Header of {n} segments "
            f"around the original packet. The first segment to visit is "
            f"{after.get('active_sid')}.{how}"
        )
    if code == "srv6_end":
        owner = f" ({srv6['next_sid_owner']})" if srv6.get("next_sid_owner") else ""
        change = (
            f"Segments Left goes from {before.get('segments_left')} to "
            f"{after.get('segments_left')} and the destination becomes the next SID "
            f"{after.get('active_sid')}{owner}."
        )
        if behavior:
            return (
                f"{node} has an installed SRv6 SID route for the active segment "
                f"{before.get('active_sid')} ({behavior}). {change}"
            )
        return (
            f"The packet leaves {node} with its SRv6 header advanced: {change} "
            "No installed SID route on this device was found to confirm SID processing."
        )
    if code == "srv6_decap":
        final = (
            " Segments Left was 0, so this was the final segment."
            if before.get("segments_left") == 0
            else ""
        )
        how = (
            f" This matches its installed SID route ({behavior})."
            if behavior
            else " No installed SID route on this device was found to confirm it."
        )
        return f"{node} removes the outer IPv6 header and forwards the original packet.{final}{how}"
    if code == "evidence_ends":
        return (
            f"The packet was captured arriving at {node}, but no later capture shows it leaving. "
            "It may have been dropped, or the capture missed it."
        )
    return f"{node} changed the packet in a way this tool does not classify."


def _hop_limits(step):
    """', and the hop limit goes from X to Y' from the captured headers, or ''."""
    before = (step["headers"].get("before") or [{}])[0].get("hop_limit")
    after = (step["headers"].get("after") or [{}])[0].get("hop_limit")
    if isinstance(before, int) and isinstance(after, int):
        return f", and the hop limit goes from {before} to {after}"
    return ""


def step_status(step):
    """Observed / Corroborated / Inferred / Unknown from the five evidence levels."""
    lv = step["five_levels"]
    code = step["action"]["code"]
    if code == "evidence_ends":
        return "unknown"
    if lv["ON"] in ("partial", "inferred") or lv["ONW"] == "inferred_from_link":
        return "inferred"
    if lv["ODP"] in ("inconsistent", "no_route") or lv["OCP"] == "not_found":
        return "observed"  # Seen on the wire, but installed state does not back it up.
    corroborating = (
        lv["OCP"] == "matched" or lv["ODP"] == "consistent" or lv.get("reply_seen")
    )
    return "corroborated" if corroborating else "observed"


def make_step(
    node, role, kind, arrival, departure, state, sids, packet_name, dst_node, packet_dst
):
    """One student-visible event: what one device did with the packet."""
    before = arrival["receiver_obs"] if arrival else None
    after = departure["sender_obs"] if departure else None
    action = {"code": kind, "srv6_behavior": None}
    detail = {
        "routes": [],
        "ocp": "not_applicable",
        "odp": "not_applicable",
        "srv6": None,
        "notes": [],
    }
    if kind == "visit":
        if before and after:
            detail = classify_visit(node, role, before, after, state, sids)
            action = {"code": detail["code"], "srv6_behavior": detail["srv6_behavior"]}
        else:
            action = {"code": "unclassified", "srv6_behavior": None}
            detail["notes"].append(
                "Entry or exit frame was not captured at this device."
            )
    on = (
        ("observed" if before and after else "partial")
        if kind == "visit"
        else ("observed" if (after if kind == "sent" else before) else "inferred")
    )
    if kind == "delivered" and arrival and not arrival.get("addressed_to_receiver"):
        detail["notes"].append(
            "Frame destination MAC does not match this host interface."
        )
    if departure is None:
        onw = "not_applicable"
    elif departure.get("receiver_obs"):
        onw = "observed"
    else:
        onw = "inferred_from_link"
    readers = [x for x in (before, after) if x]
    op = (
        "observed_two_readers"
        if readers
        and all(x.get("reader_scope") == "all_ipv6_srh_icmpv6" for x in readers)
        else "observed_outer_header_only"
        if readers
        else "not_observed"
    )
    step = {
        "node": node,
        "role": role,
        "in_interface": arrival["receiver"][1] if arrival else None,
        "out_interface": departure["sender"][1] if departure else None,
        "link_in": {
            "id": arrival["link_id"],
            "from_node": arrival["sender"][0],
            "from_interface": arrival["sender"][1],
            "to_interface": arrival["receiver"][1],
            "basis": arrival["basis"],
            "addressed_to_receiver": arrival.get("addressed_to_receiver"),
        }
        if arrival
        else None,
        "link_out": {
            "id": departure["link_id"],
            "to_node": departure["receiver"][0],
            "to_interface": departure["receiver"][1],
        }
        if departure
        else None,
        "action": {**action, "label": action_label(action)},
        "headers": {"before": compact_headers(before), "after": compact_headers(after)},
        "srv6": detail.get("srv6"),
        "timestamps_ns": {
            "in": str(_ts(before)) if before else None,
            "out": str(_ts(after)) if after else None,
        },
        "five_levels": {
            "OCP": detail["ocp"],
            "ON": on,
            "ODP": detail["odp"],
            "OP": op,
            "ONW": onw,
        },
        "evidence": {
            "ingress": sighting(before),
            "egress": sighting(after),
            "arrival_peer": sighting(arrival["sender_obs"]) if arrival else None,
            "departure_peer": sighting(departure["receiver_obs"])
            if departure
            else None,
            "routes": [r for r in detail["routes"] if r],
            "notes": detail["notes"],
        },
        "packet_dst": packet_dst,
    }
    if kind == "evidence_ends":
        step["action"] = {
            "code": "evidence_ends",
            "srv6_behavior": None,
            "label": ACTION_LABELS["evidence_ends"],
        }
    step["explanation"] = explain(step, packet_name, dst_node)
    step["status"] = step_status(step)
    return step


def build_journey(key, events, owners, roles, state, sids):
    kind, icmp_id, seq, _payload, src, dst = key
    src_node, dst_node = owner_of(owners, src), owner_of(owners, dst)
    packet_name = (
        "Echo Request" if kind == "echo_request" else "Echo Reply"
    ) + f" #{seq}"
    mine = [e for e in events if e["key"] == key]
    gaps, steps, used = [], [], set()
    start = next((e for e in mine if e["sender"][0] == src_node), None)
    if start is None and mine:
        start = mine[0]
        gaps.append(
            {
                "at": start["sender"][0],
                "reason": "origin_not_captured",
                "detail": f"No capture shows {src_node or src} sending this packet.",
            }
        )
    if start is None:
        return None
    if start["sender"][0] == src_node:
        steps.append(
            make_step(
                src_node,
                roles.get(src_node, "host"),
                "sent",
                None,
                start,
                state,
                sids,
                packet_name,
                dst_node,
                dst,
            )
        )
    used.add(start["id"])
    current = start
    flood_copies = []
    for _ in range(64):
        node = current["receiver"][0]
        if node == dst_node:
            steps.append(
                make_step(
                    node,
                    roles.get(node, "host"),
                    "delivered",
                    current,
                    None,
                    state,
                    sids,
                    packet_name,
                    dst_node,
                    dst,
                )
            )
            break
        candidates = [
            e
            for e in mine
            if e["id"] not in used
            and e["sender"][0] == node
            and e["timestamp_ns"] >= current["timestamp_ns"]
        ]
        if roles.get(node) == "bridge":
            # A switch may flood copies out of several ports. The onward path is the copy
            # addressed (by destination MAC) to the device on the other end of the link.
            onward = [e for e in candidates if e["addressed_to_receiver"]]
            for copy in candidates:
                if (
                    copy not in onward
                    and copy.get("sender_obs", {})
                    and copy["sender_obs"].get("frame_sha256")
                    == (current["receiver_obs"] or current["sender_obs"] or {}).get(
                        "frame_sha256"
                    )
                ):
                    flood_copies.append(copy)
                    used.add(copy["id"])
            candidates = onward
        if not candidates:
            steps.append(
                make_step(
                    node,
                    roles.get(node, "router"),
                    "evidence_ends",
                    current,
                    None,
                    state,
                    sids,
                    packet_name,
                    dst_node,
                    dst,
                )
            )
            gaps.append(
                {
                    "at": node,
                    "reason": "no_departure_captured",
                    "detail": f"No capture shows {node} sending this packet onward.",
                }
            )
            break
        candidates.sort(key=lambda e: e["timestamp_ns"])
        departure = candidates[0]
        step = make_step(
            node,
            roles.get(node, "router"),
            "visit",
            current,
            departure,
            state,
            sids,
            packet_name,
            dst_node,
            dst,
        )
        if (
            len(candidates) > 1
            and candidates[1]["timestamp_ns"] == departure["timestamp_ns"]
        ):
            step["evidence"]["notes"].append(
                "Two departures share the same timestamp; the earliest by link order was chosen."
            )
            step["status"] = "inferred"
        if flood_copies and roles.get(node) == "bridge":
            step["evidence"]["flood_copies"] = [
                {
                    "to_node": c["receiver"][0],
                    "to_interface": c["receiver"][1],
                    "out_interface": c["sender"][1],
                    "observation": sighting(c["receiver_obs"] or c["sender_obs"]),
                }
                for c in flood_copies
            ]
            flood_copies = []
        steps.append(step)
        used.add(departure["id"])
        current = departure
    else:
        gaps.append({"at": current["receiver"][0], "reason": "step_limit"})
    for i, step in enumerate(steps, 1):
        step["step"] = i
    outcome = steps[-1]["action"]["code"] if steps else "unknown"
    return {
        "direction": "request" if kind == "echo_request" else "reply",
        "packet": {
            "type": kind,
            "name": packet_name,
            "icmp_id": icmp_id,
            "sequence": seq,
            "src": src,
            "dst": dst,
            "payload_sha256": _payload,
        },
        "src_node": src_node,
        "dst_node": dst_node,
        "outcome": "delivered" if outcome == "delivered" else "incomplete",
        "complete": outcome == "delivered" and not gaps,
        "steps": steps,
        "gaps": gaps,
        "used_wire_events": sorted(used),
    }


def node_roles(topology, state, owners):
    bridges = bridge_nodes(state)
    roles = {}
    for node in topology.get("nodes", []):
        name = node["id"]
        routes = routes_for(state, name) or []
        results = (
            (state.get("nodes", {}).get(name) or {}).get("installed_state") or {}
        ).get("results", {})
        if name in bridges:
            roles[name] = "bridge"
        elif results.get("frr_running_config", {}).get("status") == "ok" or any(
            isinstance(r.get("encap"), dict) for r in routes
        ):
            roles[name] = "router"
        else:
            roles[name] = "host"
    return roles


def probe_details(report3, phase3=None):
    """Ping command facts from the Phase 2 manifest named by the Phase 3 report, if present."""
    try:
        phase2 = (
            relocate(report3["phase2"], phase3) if phase3 else Path(report3["phase2"])
        )
        manifest = load(phase2 / "capture_manifest.json")
    except (KeyError, OSError, ValueError, TypeError):
        return None
    probe = manifest.get("probe") or {}
    return {
        "source_node": probe.get("source_node"),
        "destination": probe.get("destination_ipv6"),
        "count": probe.get("count"),
        "command_status": probe.get("status"),
        "output": probe.get("stdout"),
        "session_id": manifest.get("session_id"),
    }


def build_journeys(observations, topology, state, report3, phase3=None):
    macs = mac_by_interface(state)
    owners = node_addresses(state)
    roles = node_roles(topology, state, owners)
    sids = sid_owners(state)
    events = build_wire_events(
        observations, topology, macs, {n for n, r in roles.items() if r == "bridge"}
    )
    # key = (kind, icmp_id, sequence, payload, src, dst). The trailing str() fields
    # only break ties, so packets that reuse an ICMP identity sort the same every run.
    keys = sorted(
        {e["key"] for e in events},
        key=lambda k: (
            k[2], k[1], k[0] != "echo_request", str(k[3]), str(k[4]), str(k[5])
        ),
    )
    journeys = []
    seen_ids = {}
    for key in keys:
        journey = build_journey(key, events, owners, roles, state, sids)
        if journey:
            base = (
                f"{journey['direction']}-{journey['packet']['icmp_id']}-{journey['packet']['sequence']}"
            )
            # A reused ICMP id/sequence with another payload is a different packet:
            # suffix its id instead of letting it overwrite the first journey's id.
            seen_ids[base] = seen_ids.get(base, 0) + 1
            journey["id"] = base if seen_ids[base] == 1 else f"{base}-{seen_ids[base]}"
            journeys.append(journey)
    # Pair each request with the reply carrying the same identifier, sequence and
    # payload: a reply only counts if it echoes the request's data (RFC 4443 4.2).
    pings = {}
    for j in journeys:
        p = j["packet"]
        entry = pings.setdefault(
            (p["icmp_id"], p["sequence"], p["payload_sha256"]),
            {
                "icmp_id": p["icmp_id"],
                "sequence": p["sequence"],
                "request": None,
                "reply": None,
            },
        )
        entry[j["direction"]] = j["id"]
    by_id = {j["id"]: j for j in journeys}
    for entry in pings.values():
        req, rep = by_id.get(entry["request"]), by_id.get(entry["reply"])
        if (
            req
            and rep
            and req["packet"]["src"] == rep["packet"]["dst"]
            and req["packet"]["dst"] == rep["packet"]["src"]
            and req["packet"]["payload_sha256"] == rep["packet"]["payload_sha256"]
        ):
            entry["status"] = "replied"
            # The reply was sent by the destination itself: it really received the request.
            last = req["steps"][-1]
            if last["action"]["code"] == "delivered":
                last["five_levels"]["reply_seen"] = True
                last["status"] = step_status(last)
        elif req:
            entry["status"] = "no_reply_captured"
        else:
            entry["status"] = "request_not_captured"
    probe = probe_details(report3, phase3)
    count = (probe or {}).get("count")
    if isinstance(count, int):
        known = {e["sequence"] for e in pings.values()}
        for seq in range(1, count + 1):
            if seq not in known:
                pings[(None, seq, None)] = {
                    "icmp_id": None,
                    "sequence": seq,
                    "request": None,
                    "reply": None,
                    "status": "request_not_captured",
                }
    used = {w for j in journeys for w in j["used_wire_events"]}
    used_obs = set()
    for e in events:
        if e["id"] in used:
            used_obs.update(x["id"] for x in (e["sender_obs"], e["receiver_obs"]) if x)
    unexplained = sorted(
        o["id"] for o in observations if probe_identity(o) and o["id"] not in used_obs
    )
    return {
        "schema_version": "journeys-v1",
        "probe": probe,
        "pings": sorted(pings.values(), key=lambda e: e["sequence"]),
        "journeys": journeys,
        "nodes": [
            {"id": n["id"], "role": roles.get(n["id"], "host")}
            for n in topology.get("nodes", [])
        ],
        "unexplained_observations": unexplained,
        "status_meaning": {
            "corroborated": "Seen entering and leaving, and the installed routing/SRv6 state agrees.",
            "observed": "Seen entering and leaving in the captures; no independent installed-state check.",
            "inferred": "Part of this step was not captured and is reconstructed from the declared link.",
            "unknown": "The captures do not show what happened next.",
        },
        "limitations": [
            "Installed state comes from the Phase 1 snapshot taken before the capture, not at the packet instant.",
            "Capture timestamps have microsecond resolution; hop order comes from link adjacency, not time alone.",
            "Bridge forwarding tables are not collected; switch steps are observed, never corroborated.",
        ],
    }


def verify_phase1(phase1, phase3):
    """Check the Phase 1 files against the hashes Phase 3 recorded when it parsed them.

    Phase 2 copies only topology.json and network_state.json into its session
    (without a manifest), so Phase 3's input_references.json is the authority
    for which snapshot belongs to this capture.
    """
    refs = load(phase3 / "input_references.json").get("phase1_hashes", {})
    for name in ("topology.json", "network_state.json"):
        path = phase1 / name
        if (
            not isinstance(refs.get(name), str)
            or not path.is_file()
            or digest(path) != refs[name]
        ):
            raise ValueError(
                f"Phase 1 snapshot does not match the Phase 3 input hash: {path}"
            )


def default_phase1(phase3):
    """The snapshot Phase 3 parsed, as recorded in its report."""
    recorded = load(phase3 / "phase3_report.json").get("phase1")
    if not recorded:
        raise ValueError(
            "Phase 3 report does not name its Phase 1 snapshot; pass --phase1"
        )
    return relocate(recorded, phase3)


def reconstruct(phase1, phase3, output):
    if output.exists():
        raise FileExistsError(f"Output already exists: {output}")
    verify_manifest(
        phase3,
        (
            "observations.jsonl",
            "correlation.json",
            "phase3_report.json",
            "input_references.json",
        ),
    )
    verify_phase1(phase1, phase3)
    topology = load(phase1 / "topology.json")
    state = load(phase1 / "network_state.json")
    correlation = load(phase3 / "correlation.json")
    report3 = load(phase3 / "phase3_report.json")
    observations = []
    for line in (
        (phase3 / "observations.jsonl").read_text(encoding="utf-8").splitlines()
    ):
        if line.strip():
            ob = json.loads(line)
            if not isinstance(ob, dict):
                raise ValueError("Invalid observation")
            observations.append(ob)
    if len({x["id"] for x in observations}) != len(observations):
        raise ValueError("Duplicate observation IDs")
    obs = {x["id"]: x for x in observations}
    macs = mac_by_interface(state)
    directions = {x["id"]: direction(x, macs) for x in observations}
    brackets = unique_pairs(
        correlation.get("node_brackets", []), obs, directions, "ingress", "egress"
    )
    crossings = unique_pairs(
        correlation.get("link_crossings", []), obs, directions, "egress", "ingress"
    )
    supported_crossings = [
        x for x in crossings if x["status"] == "unique_directional_pair"
    ]
    downstream = defaultdict(list)
    for x in supported_crossings:
        downstream[x["before_ref"]].append(x["after_ref"])
    blockers = report3.get("status") != "parsed_candidates_only" or bool(
        report3.get("issues")
    )
    events = [classify_event(p, obs, state, downstream, blockers) for p in brackets]
    for i, event in enumerate(events, 1):
        event["event_id"] = f"event-{i:05d}"
    # No policy stage is attributed without parsed + verified headend/policy mapping.
    result = {
        "schema_version": "phase4-v1",
        "created_at": datetime.now(UTC).isoformat(),
        "source_phase1": str(phase1.resolve()),
        "source_phase3": str(phase3.resolve()),
        "policy_stage_attribution": "not_implemented_requires_explicit_verified_policy",
        "events": events,
        "link_crossings": [{**p, "direction": "egress_to_ingress"} for p in crossings],
        "unmatched_observation_refs": [
            x
            for x in obs
            if x
            not in {
                r
                for p in brackets + crossings
                for r in (p["before_ref"], p["after_ref"])
            }
        ],
        "observation_directions": directions,
        "verification": "provisional_only_no_confirmed_sr_endpoint_execution",
    }
    output.mkdir(parents=True)
    (output / "evidence.json").write_text(
        json.dumps(result, indent=2) + "\n", encoding="utf-8"
    )
    journeys = build_journeys(observations, topology, state, report3, phase3)
    journeys.update(
        {
            "created_at": result["created_at"],
            "session_id": report3.get("session_id"),
            "source_phase1": str(phase1.resolve()),
            "source_phase3": str(phase3.resolve()),
            "phase3_status": report3.get("status"),
            "phase3_issue_count": len(report3.get("issues", [])),
        }
    )
    (output / "journeys.json").write_text(
        json.dumps(journeys, indent=2) + "\n", encoding="utf-8"
    )
    summary = {
        "phase": 4,
        "observations": len(observations),
        "candidate_node_events": len(events),
        "journeys": len(journeys["journeys"]),
        "complete_journeys": sum(j["complete"] for j in journeys["journeys"]),
        "pings": [
            {"sequence": p["sequence"], "status": p["status"]}
            for p in journeys["pings"]
        ],
        "directional_link_crossings": len(supported_crossings),
        "established_sid_execution_events": 0,
        "phase3_issues": report3.get("issues", []),
        "note": "Five-level evidence is provisional; full SRH parser verification and policy-stage mapping are required before execution proof.",
    }
    (output / "phase4_report.json").write_text(
        json.dumps(summary, indent=2) + "\n", encoding="utf-8"
    )
    manifest = {"files": {p.name: digest(p) for p in output.iterdir() if p.is_file()}}
    (output / "manifest.json").write_text(
        json.dumps(manifest, indent=2) + "\n", encoding="utf-8"
    )
    return summary


def main():
    ap = argparse.ArgumentParser(
        description="Phase 4: conservatively evaluate five SRv6 evidence levels"
    )
    ap.add_argument(
        "--phase1",
        type=Path,
        help="Defaults to the Phase 1 snapshot recorded in the Phase 3 report",
    )
    ap.add_argument("--phase3", type=Path, required=True)
    ap.add_argument(
        "--output", type=Path, required=True, help="New folder (must not exist)"
    )
    args = ap.parse_args()
    try:
        report = reconstruct(
            args.phase1 or default_phase1(args.phase3), args.phase3, args.output
        )
    except (OSError, ValueError, KeyError, TypeError) as exc:
        print(f"Phase 4 failed: {exc}", file=sys.stderr)
        return 1
    print(json.dumps(report, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
