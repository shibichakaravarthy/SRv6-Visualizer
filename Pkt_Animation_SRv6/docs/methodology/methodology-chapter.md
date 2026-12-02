# Research and Observation Methodology

## 1 Introduction

This chapter explains how SRv6 behaviour was observed and verified in this project. The
study uses classic SRv6 Segment Identifiers (SIDs): full 128-bit IPv6 addresses carried
uncompressed in the Segment Routing Header (SRH). Compressed SIDs (uSID) are outside the
scope of this work.

The method is empirical. A real packet is sent through an emulated SRv6 network, captured
on every link, and compared with the routing state that is installed on each router. All
of these steps are automated in Python. The guiding rule of the implementation is that no
evidence is invented: when a fact cannot be supported, it is reported as missing,
inferred or unknown.

## 2 Experimental environment

The network was emulated with Containerlab. It consists of 23 containers: 15 FRRouting
10.6 routers, six end hosts and two Linux bridges acting as layer-2 switches, connected
by 34 declared links. IS-IS (level 2, wide metrics) provides IPv6 reachability. Each SRv6
router has a /48 locator, `fcbb:2000:N::/48`. The locator is configured in FRRouting and
advertised in IS-IS.

The classic SIDs are installed as Linux kernel routes by start-up scripts. For example,
router R7 receives the End SID `fcbb:2000:7::/128` through:

`ip -6 route replace fcbb:2000:7::/128 encap seg6local action End`

Two edge routers act as SRv6 headends. edge1 encapsulates traffic for the web server with a
segment list of six SIDs (ids1, R1, R7, R8, firewall, edge4). edge4 encapsulates the
return traffic in the reverse order. The final SID on each side is an End.DX6
decapsulation SID.

## 3 The five observation levels

The implementation records five observation levels for every step a packet takes through
a device. The software labels them OCP, ON, ODP, OP and ONW. Table 1 describes each
level by what the software evaluates and which evidence it uses.

**Table 1. Observation levels as implemented**

| Level | What is evaluated | Evidence used |
| --- | --- | --- |
| OCP | Whether the router's installed SRv6 state explains the observed header change (an installed `seg6local` SID route, or an installed `seg6` policy with the same segment list) | Installed kernel routes |
| ON | Whether the packet was observed both entering and leaving the device | Packet captures on the device's interfaces |
| ODP | Whether the forwarding table agrees with the interface the packet actually left on (longest-prefix match) | Installed routes and the observed egress interface |
| OP | Whether the packet headers (IPv6, SRH, ICMPv6) were decoded identically by two independent parsers | Packet captures |
| ONW | Whether the same frame was captured at the far end of the outgoing link, so the packet continues through the network | Captures on the neighbouring device |

The levels depend on each other. OP acts as a gate: only frames that pass it are used.
ON and ONW are derived from frames that passed OP. OCP and ODP connect those frames to the
router's installed state. The five values are then combined into one verdict per step.
A step is *corroborated* when it was seen on the wire and the installed state supports it.
It is *observed* when it was seen but the installed state does not support it, or when no
installed-state check is possible. It is *inferred* when part of the step was not captured,
and *unknown* when the captures end.

The software deliberately never reports SID execution as "established". A corroborated
step means that the captures and the installed state agree. It is not direct proof of
what happened inside the router.

## 4 Automated evidence collection with Python

The observation process is divided into four Python programs (phases). Each phase writes
its results as JSON files together with a manifest of SHA-256 hashes. The next phase checks
these hashes before it uses the files, so the evidence chain can be traced from the raw
captures to the final verdict.

**Phase 1: network state.** The first program reads the Containerlab topology file and
maps each declared node to its running container. It then runs read-only commands inside
each container through `docker exec`:

- `ip -j -d link show` (interfaces and MAC addresses);
- `ip -j -6 addr show`;
- `ip -j -d -6 route show table all` (kernel routes, including `seg6` and `seg6local` entries);
- `vtysh -c "show ipv6 route json"`, `vtysh -c "show isis neighbor json"` and
  `vtysh -c "show isis database json"`;
- selected `sysctl` values.

All output is stored with its exit status. The program also records every line of the
configuration files and scripts that mentions SRv6, locators or IS-IS. These lines are
recorded as declarations only, not as proof of installed behaviour.

**Readiness gate.** Before any packet is sent, the web back end takes up to three Phase 1
snapshots. A ping is sent only if every router has IS-IS adjacencies up on all declared
router links, and two consecutive snapshots show the same IS-IS database versions and
selected routes. This ensures that the observations are made on a stable, converged
network.

**Phase 2: packet capture.** For each of the 68 link endpoints, a short-lived container
runs `tcpdump` inside the router's network namespace and captures full IPv6 frames. When
all capture points are ready, a single ping is sent from the source host. Its payload
contains a random 16-digit hexadecimal pattern, which makes the probe packets clearly
identifiable. Capture errors are recorded, and a run that has any of them is marked
incomplete. Such errors include kernel drops, a reached packet limit, truncated frames or
an unclean stop.

**Phase 3: packet decoding.** Every captured frame is decoded twice: once with Scapy and
once with TShark, which is based on Wireshark's dissectors. The two results are compared
field by field: all IPv6 addresses and hop limits, the SRH Segments Left value and segment
list, and the ICMPv6 type, identifier and sequence number. A frame where the two parsers
disagree is excluded from all further analysis. Outer and inner IPv6 headers are kept
separate, so an encapsulated packet keeps both headers.

**Phase 4: assessment.** The final program links the decoded frames into packet journeys
and assigns the five observation levels to each step, as explained in Sections 5 and 6.

## 5 Processing and verification logic

Phase 4 first builds *wire events*. A wire event is the same frame, identified by its hash,
seen at both ends of a declared link. The sender is found only from Ethernet addresses: the
end whose interface MAC address equals the frame's source MAC sent it. Wire events are then
chained hop by hop. A packet that arrives at a device continues with the next wire event
that the same device sent for the same packet.

For each device, the frames entering and leaving it are compared, and the operation is
classified from the header change alone:

- **H.Encaps:** one more IPv6 header with an SRH.
- **End:** the destination changes, Segments Left decreases by one, and the new destination
  equals the segment-list entry at the new Segments Left index. This follows the SRH
  definition in RFC 8754.
- **End.DX6:** the outer IPv6 header is removed.
- **IPv6 forwarding:** the destination is unchanged.
- **Layer-2 switching:** the frame is unchanged.

Next, the installed state of that device is consulted. The SRv6 behaviour name, as defined
in RFC 8986, is shown only when an installed route confirms it. For a headend, the installed
`seg6` route for the original destination must contain the same segment list as the
captured SRH (the SRH stores the list in reverse order). For an endpoint, a longest-prefix
match on the active SID must return a `seg6local` route; its action (End or End.DX6) gives
the behaviour name. If no such route exists, the step is only *observed*, and the
explanation states that no installed route confirmed it.

Finally, the end-to-end result is evaluated. Each Echo Request is paired with the Echo Reply
that has the same identifier and sequence number and reversed addresses. A captured reply
also confirms that the destination received the request.

## 6 SID-based correlation of evidence

Two identifiers connect the evidence. Packets are followed by their ICMPv6 Echo identity:
type, identifier, sequence number, payload hash, and the addresses of the innermost IPv6
header. This identity stays the same through encapsulation and decapsulation.

The classic SID connects the packet evidence to the router state. The active SID is read
from the captured destination address and looked up in that router's installed routes.
The next SID (the new destination) is looked up to check the egress interface. For classic
SIDs, this lookup normally matches the next router's /48 locator, which the router learned
through IS-IS. In this way, one SID links the configuration, the routing and forwarding
state, the packet headers and the end-to-end result.

**Example.** In a run on 1 December 2026, client1 sent one ping to the web server. At router
R7:

- The frame entering on eth1 had destination `fcbb:2000:7::` and Segments Left 3. Entry 3 of
  the segment list was `fcbb:2000:7::`. The same frame hash was captured on the R1 side of
  the link, and its source MAC was R1's.
- R7's installed routes contained `fcbb:2000:7::` as a `seg6local` End route (OCP: matched).
- The frame leaving on eth5 had destination `fcbb:2000:8::`, Segments Left 2, and an
  unchanged segment list.
- In R7's table, the longest-prefix match for `fcbb:2000:8::` is the IS-IS route
  `fcbb:2000:8::/48` via eth5, the interface actually used (ODP: consistent).
- Both frames were decoded identically by the two parsers (OP), the packet was seen
  entering and leaving R7 (ON), and the same frame was captured on R8's interface (ONW).

The step was therefore rated corroborated. The configuration script for R7 declares exactly
this SID, and edge1's policy lists it as the third segment. The complete journey was
delivered, and the reply passed through the same SID in the opposite direction.

Across all 27 saved runs (57 pings, all replied), 560 SRv6 steps were recorded: 80
encapsulations, 400 End operations and 80 decapsulations. All of them were corroborated.

## 7 Automated and manual verification

Python performs the following checks automatically:

- hash-chain integrity between phases and container identity checks;
- capture completeness;
- agreement between the two parsers;
- MAC-based direction;
- the Segments Left arithmetic;
- comparison of the observed behaviour with the installed state;
- request–reply pairing.

The researcher performed these tasks manually:

- interpreting the observation levels;
- checking the code logic against RFC 8754 and RFC 8986;
- confirming that the configured SIDs and policies match the installed routes (the software
  records both but does not compare them);
- inspecting individual packets in the user interface.

The project contains no external reference files or expected-value datasets. The reference
for "expected" behaviour is the router's own installed state, and the standards knowledge is
written into the program logic.

## 8 Limitations

Several limitations affect the interpretation of the results:

- The installed state is captured shortly before the probe, not at the moment each packet
  passes.
- Only the kernel's main routing table is modelled. Policy routing, VRFs and
  table-lookup behaviours such as End.DT6 are not included.
- For End.X, the forwarding check compares the egress interface with the SID route's own
  adjacency (`nh6`/`oif` and `dev`), not with a routing-table lookup of the next SID.
- IS-IS information is used only to decide whether the network is ready. It is not linked
  to individual SIDs, and locators are not parsed or checked.
- Switch steps can never be corroborated, because bridge forwarding tables are not
  collected.
- Only ICMPv6 Echo packets are correlated.
- All evidence comes from a single topology with fixed policies, and every recorded SRv6
  step was corroborated. The negative outcomes are therefore validated only by automated
  tests with synthetic inputs.
- The formal definitions of the five levels have not yet been checked against the
  implementation.

Within these limits, the method produces repeatable, traceable evidence. Each SRv6 step
can be followed back to specific captured frames and specific installed routes.
