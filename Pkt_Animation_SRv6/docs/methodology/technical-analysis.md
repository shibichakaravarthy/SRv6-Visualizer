# Technical analysis: the five-level observation methodology as implemented

Scope: classic (128-bit, uncompressed) SRv6 SIDs only. uSID / compressed SIDs are excluded.
Basis: the source code on branch `hardening` (commit `2281d75`), the lab files, and the saved
evidence in `data/sessions/` (27 sessions with Phase 4 results, the newest from 2026-12-01).
Every claim below was checked against the code or the saved data. Where something is not
implemented or not available, this is stated.

All paths are relative to `Pkt_Animation_SRv6/`.

---

## 0. Key findings in brief

1. **The five levels are named OCP, ON, ODP, OP and ONW in the code.** The code never spells
   out the acronyms. `AUDIT.md` §5 states that "the thesis definitions of OCP, ON, ODP, OP and
   ONW were not available" to the implementation, and the README (Limitations) states that the
   levels "have not yet been validated against the formal definitions of the five-level
   methodology". Their meaning in this report is taken from **what the code computes** for
   each level (section 1.2). You should check that this matches your formal definitions.
2. **The levels are computed per packet step, not per phase.** Phases 1 and 3 write fixed
   status strings for all five levels into their reports. Only Phase 4 computes a value for
   each level, for each device a packet passed through.
3. **Two Phase 4 models exist side by side:** the older `evidence.json` model
   (`classify_event`), and the current `journeys.json` model (`make_step`), which is the one the
   web application shows. They use different status vocabularies (section 4.9).
4. **"OCP" is computed from the Linux kernel's installed routes** (`ip -6 route`, the
   `seg6` / `seg6local` entries), not from FRRouting or IS-IS data. IS-IS and FRR data are
   used only by a readiness gate before a ping is sent (section 3.5).
5. **The SID is the join key between packet evidence and installed state.** The packet
   correlation key is the ICMPv6 Echo identity, not the SID (section 6).
6. **No external reference files exist.** RFC 8754 / RFC 8986 knowledge is written directly
   into the Python logic. The "expected" behaviour is the router's own installed state
   (section 5).
7. **Saved evidence:** 27 sessions, 57 pings (all replied), 114 journeys (all complete).
   560 SRv6 steps (80 H.Encaps, 400 End, 80 End.DX6) were all rated *corroborated*, with the
   same level values in every case. The software never reports SID execution as
   *established*: `established_sid_execution_events` is always `0`.

---

## 1. The five-level observation methodology

### 1.1 Where the levels appear in the code

| Location | What is written | Computed or fixed? |
| --- | --- | --- |
| [`phase1.py:542-548`](../../lab/src/phase1.py#L542-L548) `observation_levels` in `phase1_report.json` | OCP = `operational_state_collected_where_available`, ODP = `installed_forwarding_context_collected_where_available`, ON/OP/ONW = `not_collected_phase1` | Fixed text: says which levels Phase 1 collects input for |
| [`phase2.py:695-698`](../../lab/src/phase2.py#L695-L698) `note` | "no … five-level evidence is claimed" | Fixed text |
| [`phase3.py:696-702`](../../lab/src/phase3.py#L696-L702) `five_levels` in `phase3_report.json` | OCP/ODP = `phase1_reference_only`, ON/ONW = `candidate_only`, OP = `fields_extracted_no_stage_proof` | Fixed text |
| [`phase4.py:339-345`](../../lab/src/phase4.py#L339-L345) `classify_event` → `evidence.json` | one value per level per candidate node event | **Computed** (legacy model) |
| [`phase4.py:1034-1040`](../../lab/src/phase4.py#L1034-L1040) `make_step` → `journeys.json` | one value per level per journey step | **Computed** (current model) |
| [`phase4.py:942-955`](../../lab/src/phase4.py#L942-L955) `step_status` | combines the five values into corroborated / observed / inferred / unknown | **Computed** |
| `web/frontend/src/components/PduDialog.tsx:87-102` | shows the five values unchanged, with the note "Observation-level values are shown as Phase 4 recorded them" | Display only |

### 1.2 Operational meaning of each level (from the current `journeys.json` model)

| Level | What the code evaluates | Input data | Possible values | Code |
| --- | --- | --- | --- | --- |
| **OCP** | Does the router's installed SRv6 state explain the header change seen? Headend: installed `seg6` route whose segment list equals the captured SRH. Endpoint: installed `seg6local` route covering the captured active SID. | Phase 1 `ipv6_routes_all_tables` (kernel), captured outer IPv6 + SRH | `matched`, `not_found`, `unavailable`, `not_applicable` (non-SRv6 steps) | [`classify_visit` 662-795](../../lab/src/phase4.py#L662-L795) |
| **ON** | Was the packet seen both entering and leaving this node? | Phase 3 observations paired into wire events | `observed`, `partial` (one side missing), `inferred` | [`make_step` 981-985](../../lab/src/phase4.py#L981-L985) |
| **ODP** | Does the forwarding table agree with the interface the packet actually left on? Longest-prefix match (LPM) in the kernel main table on the relevant address, then: is the observed egress interface among the route's devices? | Phase 1 kernel routes, observed egress interface | `consistent`, `inconsistent`, `no_route`, `unavailable`, `not_applicable` | [`odp_for` 695-702](../../lab/src/phase4.py#L695-L702), [`lookup_route` 446-469](../../lab/src/phase4.py#L446-L469) |
| **OP** | Were the packet headers decoded, and did two independent parsers (Scapy and TShark) agree on all IPv6, SRH and ICMPv6 fields? | Phase 3 `reader_scope` per observation | `observed_two_readers`, `observed_outer_header_only`, `not_observed` | [`make_step` 996-1004](../../lab/src/phase4.py#L996-L1004) |
| **ONW** | Was the same frame captured at the far end of the outgoing link, so the packet continues in the network? | wire event `receiver_obs` | `observed`, `inferred_from_link`, `not_applicable` (final step) | [`make_step` 990-995](../../lab/src/phase4.py#L990-L995) |
| *(extra)* `reply_seen` | The destination sent the matching Echo Reply, so it received the request. | request/reply pairing | `true` on the final step only | [`build_journeys` 1302-1315](../../lab/src/phase4.py#L1302-L1315) |

Summary of the meaning: **OCP** checks installed SRv6 state against the captured header
change. **ON** is node-level observation, **ODP** checks forwarding-table consistency,
**OP** checks packet-header decoding, and **ONW** checks continuation to the next node in
the network.

### 1.3 How the levels become a verdict (`step_status`, [`phase4.py:942-955`](../../lab/src/phase4.py#L942-L955))

Rules, applied in this order:

1. Action `evidence_ends` → **unknown**.
2. ON is `partial` or `inferred`, **or** ONW is `inferred_from_link` → **inferred**.
3. ODP is `inconsistent` or `no_route`, **or** OCP is `not_found` → **observed** (seen on the
   wire, but installed state does not support it).
4. OCP is `matched`, **or** ODP is `consistent`, **or** `reply_seen` → **corroborated**.
5. Otherwise → **observed**.

Also: when two departures share the same timestamp, the step is forced to **inferred**
([`build_journey` 1180-1187](../../lab/src/phase4.py#L1180-L1187)).

OP is recorded but **does not affect the verdict**. Frames without two-reader agreement are
excluded earlier, in `build_wire_events`.

### 1.4 How the levels are connected

```text
Phase 1 snapshot ─────────────► OCP, ODP inputs (installed routes, MACs, addresses)
Phase 2 PCAPs ───► Phase 3 ───► OP (two-reader agreement), observation records
                     │
                     └─► Phase 4 wire events ─► ON (enter+leave), ONW (next link)
                                       │
                               classify_visit ─► OCP, ODP (join on the SID / DA)
                                       │
                               step_status ─► corroborated / observed / inferred / unknown
                               request/reply pairing ─► reply_seen, ping status
```

OP acts as a gate: only frames that pass it can form wire events. ON and ONW come from
wire events. OCP and ODP join a wire-event step to the Phase 1 state, using the addresses in
the captured header (the active SID, the next SID or the destination).

---

## 2. Python files and their responsibilities

| File | Role in the methodology |
| --- | --- |
| `lab/src/phase1.py` | Level inputs: declared topology, configuration hints, installed state |
| `lab/src/phase2.py` | Raw packet evidence: per-link PCAPs + controlled ping |
| `lab/src/phase3.py` | Packet decoding, two-reader validation (OP), candidate correlation |
| `lab/src/phase4.py` | Five-level assessment, journeys, verdicts |
| `lab/src/output_files.py` | Atomic file replacement (`replace_bytes`) used by Phases 2 and 3 |
| `web/backend/server.py` | Orchestrates Phases 1–4 for a live ping; IS-IS readiness gate |
| `web/backend/main.py` | Re-verifies hashes and builds the dataset the browser shows |
| `lab/deployment/tools/install_running_tshark.py` | Support only: installs TShark/iproute2 in nodes. Not part of the assessment. |
| `tests/test_phase*.py`, `web/tests/*.py` | 122 automated tests (all passed when run on 2026-12-01) |

`data/metric-audit/*.py` (untracked, ignored by git) is a separate one-off IS-IS metric study
from 27 November 2026. It is not part of the observation pipeline.

### 2.1 `lab/src/phase1.py`: read-only state collection

- **Purpose.** Records the declared network and the routers' installed state before any
  packet is sent. "No packet capture happens in Phase 1, so no execution claims are made"
  ([line 532](../../lab/src/phase1.py#L532)).
- **Input.** `lab/topology/SRv6_lab.yml`; `lab/configs/`, `lab/deployment/`; the running Docker containers.
- **Output** (`data/sessions/.../phase1/`): `topology.json`, `configuration.json`,
  `network_state.json`, `phase1_report.json`, `manifest.json` (SHA-256 of each file).
- **Functions:**
  - `run_command` (126-162): `subprocess.run` with timeout. It never raises. It returns
    `status` (`ok`/`error`), `command`, `collected_at`, `returncode`, `stdout`, `stderr`.
  - `read_topology` (204-274): parses the YAML with `yaml.safe_load` and validates that every
    link has two endpoints, each `node:interface`, on a declared node. Links get ids `link-1` … `link-34`.
  - `find_hints_in_file` / `scan_files` (282-357): hashes every file under `configs/` and
    `deployment/`. Each non-comment line that contains a `HINT_TOKENS` word (`seg6local`,
    `encap seg6`, `srv6`, `locator`, `isis`, …; lines 48-59) is saved with the classification
    `declaration_candidate_not_verified`.
  - `list_running_containers` (365-412) and `map_node` (415-451): map each logical node to
    exactly one running container. The match uses the `clab-<lab>-<node>` name **and** the
    Containerlab labels. The result is `matched`, `missing` or `ambiguous`.
  - `collect_router` (454-481): runs the read-only commands (section 3.1) inside one container.
  - `run_phase1` (489-573): queries up to 8 containers in parallel (`ThreadPoolExecutor`),
    writes the outputs, and writes the manifest.
- **Dependencies:** PyYAML; standard library. `server.py` imports `read_topology` from it.

### 2.2 `lab/src/phase2.py`: controlled capture

- **Purpose.** Captures every IPv6 frame on every declared data-link endpoint while a single
  ping with a unique payload is sent. "Raw PCAP collection only; no correlated node
  execution, packet delivery, or five-level evidence is claimed" ([695-698](../../lab/src/phase2.py#L695-L698)).
- **Input.** A Phase 1 folder, a source node, a destination IPv6 address, a count (1–20), a
  packet limit, and a post-probe duration.
- **Output.** `captures/srv6cap-<session>-<n>.pcap`, `capture_plan.json`, `capture_manifest.json`
  (probe command, stdout, per-capture statistics, errors, status), a `phase1/` copy of the
  topology and state, and `manifest.json`.
- **Functions:**
  - `load_phase1` (82-120): checks the Phase 1 manifest hashes.
  - `create_plan` (123-175): one capture point per declared link endpoint (68 points for 34
    links). Management interfaces are excluded.
  - Identity pinning (477-505): the container ID and labels are re-checked against Phase 1. A
    stale mapping aborts the run.
  - `check_interfaces` (189-220): checks that every required interface exists before any capture starts.
  - `start_sidecar` (223-276), `wait_ready` (279-300) and `stop_sidecars` (303-332): run the
    tcpdump helper containers (section 3.2).
  - `inspect_pcap` (389-432): validates the PCAP framing itself (magic number, version,
    record lengths, truncation).
  - `run_capture` (435-719): the whole sequence. It always cleans up in `finally`. The status
    is `captured_unverified` only when there are no errors.
  - `cleanup_orphans` (350-386): removes helpers left behind by dead runs.
- **Dependencies:** `output_files.replace_bytes`.

### 2.3 `lab/src/phase3.py`: decoding and packet-level validation

- **Purpose.** Decodes each frame with Scapy and checks every field with TShark as an
  independent second reader. Then builds *candidate* links. Phase 3 "does not establish
  ingress/egress direction, exact link crossing, forwarding or SID execution" ([703](../../lab/src/phase3.py#L703)).
- **Input.** Phase 1 folder, Phase 2 folder.
- **Output.** `observations.jsonl` (one record per decoded IPv6 frame), `correlation.json`,
  `input_references.json` (hashes of all inputs), `phase3_report.json`, `manifest.json`.
- **Functions:**
  - `verify_inputs` (79-129): checks the Phase 1/2 hashes, that the capture plan and manifest
    agree, the PCAP hashes, and duplicates. Each problem is recorded as an issue `kind`.
  - `ipv6_layers` (132-160): lists the IPv6 headers in one frame, outer header first. It stops at
    ICMPv6 error messages, so a quoted packet is not counted as an extra encapsulation layer.
  - `extract_frame` (163-262): per IPv6 header: src, dst, hop limit, traffic class, flow
    label, payload length, next header, and the SRH (Segments Left, Last Entry, segment list,
    length) searched **only within that header's extension chain**. Echo identity (type, id,
    sequence, SHA-256 of the payload, innermost src/dst), Ethernet src/dst, the SHA-256 of the
    whole frame, and the timestamp in ns.
  - `tshark_rows` (279-348): runs TShark (section 3.3) and parses every occurrence of each field.
  - `deep_disagreements` (351-387) and `compare_readers` (397-440): field-by-field
    comparison, with addresses compared as `ipaddress.IPv6Address`. They set `reader_agreement`
    and `reader_scope`.
  - `probe_key` (443-455) and `correlate` (475-559): group the frames of one probe. They form
    `link_crossings` (same frame hash and Ethernet header at both ends of a declared link) and
    `node_brackets`. Everything is labelled `candidate`.
  - `parse_session` (562-716): the whole sequence. TShark runs in parallel (8 workers).
- **Dependencies:** Scapy (GPL-2.0), host TShark; `phase2.inspect_pcap`, `phase2.PROJECT_ROOT`, `output_files`.

### 2.4 `lab/src/phase4.py`: five-level assessment

- **Purpose.** Turns verified observations and the Phase 1 state into per-device steps with
  five level values and a verdict. Standard library only.
- **Input.** Phase 3 folder; the Phase 1 snapshot named in the Phase 3 report.
- **Output.** `evidence.json` (legacy model), `journeys.json` (current model),
  `phase4_report.json`, `manifest.json`.
- **Functions, current model:**
  - `build_wire_events` (554-591): pairs sightings of the same frame at both ends of each declared link.
  - `orient` (621-659): finds the sender from MAC addresses only.
  - `build_journey` (1064-1225): chains hops from the source to the destination.
  - `make_step` (958-1061): one device visit, with the five levels, evidence references, explanation and status.
  - `classify_visit` (662-795): names the operation (encap / End / decap / forward / switch)
    and computes OCP and ODP.
  - `lookup_route` (446-469) does LPM in the main table. `sid_owners` (492-505) maps each SID
    to its node and behaviour. `node_addresses` (406-426) and `node_roles` (1228-1245) find
    owners and roles.
  - `step_status` (942-955), `explain` (854-930), `action_label` (847-851).
  - `build_journeys` (1268-1362): all journeys, request/reply pairing, `reply_seen`, missing
    sequences, unexplained observations.
- **Functions, legacy model:** `direction` (93-104), `unique_pairs` (124-180), `change`
  (183-232), `find_installed_sid` (250-279), `classify_event` (282-348).
- **Integrity:** `verify_manifest` (61-73) and `verify_phase1` (1365-1382) stop with an error on any hash mismatch.
- `reconstruct` (1395-1506): runs both models and writes all outputs.

### 2.5 `web/backend/server.py`: orchestration (main entry point of a live run)

- `POST /api/ping` → `validate_request` (234-258): the source must be a declared node and the
  destination a unicast IPv6 string; the count must be 1–5.
- `run_job` (261-399):
  1. Checks that PyYAML, Scapy and host TShark are available.
  2. Runs up to three Phase 1 snapshots (`phase1-check-N`). It continues only when every
     router is ready **and** two consecutive signatures are equal (`routing_evidence`, 74-166).
  3. Runs `ip -j -6 route get <dst>` in the source container. The route must use a data
     interface (not `eth0` or `lo`, not unreachable).
  4. Runs Phase 2 (exit code 0 or 2 accepted), Phase 3 with `--allow-unverified`, then Phase 4.
  5. `build_studio`. `evidence_problems` (183-216) explains limited results.
- Every subprocess runs through `command` (35-64) with no shell and a timeout. On timeout it
  sends SIGINT first, then kills.

### 2.6 `web/backend/main.py`: verified presentation dataset

- `build_studio` (488-529): checks the Phase 4 manifest. It loads the topology **only** if the
  Phase 1 snapshot matches the hashes recorded by Phase 3.
- `build_dataset` (239-454, legacy full export): checks every manifest again and re-reads
  each frame's bytes from the PCAP. If the SHA-256 differs from the observation's
  `frame_sha256`, it records `Frame hash does not match observation` (382-411).
- `configuration_files` (206-225): compares the current hash of each config file with the
  hash recorded in Phase 1 (`matches_recorded_hash` / `changed_since_collection`).

### 2.7 Complete execution flow

```text
Browser ─POST /api/ping─► server.py Handler.do_POST ─► validate_request
  └► thread run_job(source, destination, count, id)          folder data/sessions/live-<id>/
       ├─ prerequisite checks (python -c "import yaml/scapy", tshark --version)
       ├─ for attempt 1..3: phase1.py --output phase1-check-N
       │      make_view → routing_evidence → ready on all routers AND signature unchanged?
       ├─ docker exec <src> ip -j -6 route get <dst>            (data interface required)
       ├─ phase2.py --phase1 phase1-check-N --output phase2 --source … --destination-ipv6 … --count …
       ├─ phase3.py --phase2 phase2 --output phase3 --allow-unverified
       ├─ phase4.py --phase3 phase3 --output phase4
       └─ main.build_studio(phase4) → job["dataset"] → browser (event list, PDU window, five levels)
```

The phases can also be run one at a time from the command line (README "Live captures"). The
CLI defaults read and write `data/sessions/phase1` … `phase4`.

---

## 3. Network commands and evidence collection

Python talks to the emulated routers **only through the Docker CLI**: `docker exec`, `docker
run`, `docker inspect`, `docker logs`, `docker kill/wait/rm`. Commands are passed as argument
lists to `subprocess.run` / `Popen`. No shell is used. Output is captured as text (stdout and
stderr). No SSH, NETCONF or gNMI is used.

### 3.1 Phase 1 (read-only, inside each container: `docker exec <container> …`)

| Key in `network_state.json` | Exact command | Returns | Used by |
| --- | --- | --- | --- |
| `interfaces` | `ip -j -d link show` | interfaces, MAC addresses, bridge-port info | MAC-based direction (`mac_by_interface`, `orient`), bridge detection |
| `ipv6_addresses` | `ip -j -6 addr show` | IPv6 addresses per interface | address → node owner (`node_addresses`) |
| `ipv6_routes_all_tables` | `ip -j -d -6 route show table all` | kernel routes, including `encap` (`seg6` / `seg6local`) | **OCP and ODP** (`routes_for`, `lookup_route`, `sid_owners`) |
| `ipv6_rules` | `ip -j -6 rule show` | policy rules | collected, **not used** in the assessment |
| `ipv6_neighbors` | `ip -j -6 neigh show` | neighbour cache | collected, not used |
| `frr_ipv6_routes` | `vtysh -c "show ipv6 route json"` | FRR RIB (protocol, selected, installed, next hops) | readiness gate only |
| `frr_isis_neighbors` | `vtysh -c "show isis neighbor json"` | IS-IS adjacencies (interface, state) | readiness gate only |
| `frr_isis_database` | `vtysh -c "show isis database json"` | LSP summaries (id, seqNumber, chksum, holdtime) | readiness gate only |
| `ipv6_forwarding` | `sysctl -n net.ipv6.conf.all.forwarding` | `1`/`0` | collected, not checked |
| `seg6_enabled_all` | `sysctl -n net.ipv6.conf.all.seg6_enabled` | `1`/`0` | collected, not checked |
| `frr_running_config` | `vtysh -c "show running-config"` | running FRR configuration text | role detection only (`node_roles`) |

Host side: `docker ps --format {{.Names}}` and `docker inspect <names…>`.

**Capture and storage.** Each result is stored with its command, timestamp, return code and
stderr. JSON output is parsed with `json.loads`. If parsing fails, the status becomes `error`
and the raw stdout is kept ([phase1.py:458-469](../../lab/src/phase1.py#L458-L469)). Every
consumer checks `status == "ok"` before using `data`.

**Note on the IS-IS database.** `show isis database json` in this FRR version returns only LSP
summaries, for example `{"lsp":{"id":"R1.00-00"},"seqNumber":"0x00000002","chksum":"0x1d32",…}`.
The SRv6 Locator TLVs are not included, and Python does not request
`show isis database detail` or `show segment-routing srv6 locator`.

### 3.2 Phase 2 (capture and probe)

- Preflight: `docker exec <id> ip -j link show` (interface check),
  `docker inspect --format {{.State.Running}} <c>`, `docker inspect <c>`,
  `docker image inspect nicolaka/netshoot:latest`.
- Capture helper, one per link endpoint ([phase2.py:232-267](../../lab/src/phase2.py#L232-L267)):

  ```text
  docker run -d --pull=never --name srv6cap-<session>-<n>
    --label io.srv6-packet-studio.capture=1 --label io.srv6-packet-studio.owner-pid=<pid>
    --network container:<router-container-id> --cap-add NET_RAW --cap-add NET_ADMIN
    --mount type=bind,src=<phase2>/captures,dst=/captures --entrypoint tcpdump <image-id>
    -Z root -i <interface> -s 0 -U -n -c <max_packets> -w /captures/<name>.pcap ip6
  ```

  The helper shares the router's network namespace, so it sees exactly that router's
  interface. `-s 0` captures full frames and the filter `ip6` keeps IPv6 only.
- Readiness: `docker logs <name>` until `listening on` appears.
- Probe ([610-626](../../lab/src/phase2.py#L610-L626)):
  `docker exec <source-id> ping -6 -n -c <count> -W 2 -p <16-hex-token> <destination>`.
  The random token in `-p` fills the Echo payload, so the probe's packets can be told apart from other traffic.
- Stop: `docker kill --signal=SIGINT`, `docker wait`, `docker logs` (parsed for
  `packets captured / received by filter / dropped by kernel`), `docker rm -f`.

### 3.3 Phase 3 (host side, not inside the lab)

```text
tshark -r <pcap> -Y ipv6 -T fields -E separator=\t -E occurrence=a -E aggregator=|
  -e frame.number -e frame.len -e ipv6.src -e ipv6.dst -e ipv6.hlim
  -e ipv6.routing.segleft -e ipv6.routing.srh.addr -e icmpv6.type
  -e icmpv6.echo.identifier -e icmpv6.echo.sequence_number
```

`occurrence=a` returns every header occurrence, outer header first. Scapy's `PcapReader` reads the same file.

### 3.4 Live-run commands in `server.py`

`python -c "import yaml"`, `python -c "import scapy"`, `tshark --version`, the four phase
scripts, and `docker exec <src> ip -j -6 route get <destination>`.

### 3.5 What the routing-protocol information is used for

`routing_evidence` ([server.py:74-166](../../web/backend/server.py#L74-L166)) marks a router
ready only when all of these hold:

- IS-IS LSPs are present.
- Adjacencies exist and are all `Up`.
- Every declared router-to-router link has an `Up` adjacency.
- FRR shows `installed` + `selected` routes.
- All three FRR commands returned `ok`.

It then builds a signature from the LSP ids, sequence numbers and checksums, plus the
selected routes with their metrics and next hops. Two consecutive equal signatures mean
"stable". This information is **not** linked to individual SIDs or packet steps.

---

## 4. Observation logic and data processing

### 4.1 SRv6 locators and classic SIDs

- **Configured.** FRR config per router: `segment-routing / srv6 / locators / locator locN /
  prefix fcbb:2000:N::/48`, plus `router isis CORE / segment-routing srv6 / locator locN`
  (for example `lab/configs/SRv6/R7.conf`). The classic SIDs are installed separately by shell
  scripts as Linux routes, for example `lab/deployment/srv6_bash/R7.sh`:
  `ip -6 route replace fcbb:2000:7::/128 encap seg6local action End count dev eth1`.
- **Observed in installed state.** Each /48 locator appears at the other routers as an IS-IS
  route (`"dst":"fcbb:2000:7::/48","protocol":"isis"`). Each /128 SID appears on its owner as
  `"encap":{"encap_type":"seg6local","action":"End"},"protocol":"boot"`. In the saved
  snapshot, every `seg6local` route has `protocol boot`. No SID allocated by FRR was installed
  in the kernel.
- **Processing.** `sid_owners` builds `{SID address → (node, action)}` from all `seg6local`
  routes. `encap_kind` reads `encap_type`. Locators are **not** parsed or checked as such. The
  SID-to-locator relationship (/128 inside /48) is visible in the data but not verified by
  code. Locator routes matter only indirectly, as the LPM result in the ODP check (section 6).

### 4.2 SID endpoint behaviours

- The behaviour name comes **only** from installed state:
  - endpoints: `encap.action` of the matching `seg6local` route (End, End.DX6, …);
  - headends: the `ENCAP_MODES` map of the iproute2 mode
    ([818-824](../../lab/src/phase4.py#L818-L824)): `encap` → H.Encaps, `encap.red` →
    H.Encaps.Red, `l2encap` → H.Encaps.L2, `l2encap.red` → H.Encaps.L2.Red, `inline` → H.Insert.
- The header **operation** is decided from the captures alone. The behaviour **name** is shown
  only if OCP is `matched`. Otherwise the label is "SRv6 header advanced"
  (`action_label`, 847-851) and the explanation says no installed route was found.

### 4.3 Routing and forwarding table entries

`lookup_route` ([446-469](../../lab/src/phase4.py#L446-L469)) uses only routes with `table ==
main` and `type == unicast` (`default` is treated as `::/0`). It returns the longest matching
prefix. `route_devices` returns `dev`, or every `nexthops[].dev`. `route_summary` stores the
dst, devices, gateway, protocol and encap of each route used, with the source reference
`phase1/network_state.json ipv6_routes_all_tables`.

### 4.4 IPv6 destination address, SRH, Segment List, Segments Left

- `extract_frame` keeps outer and inner IPv6 headers as separate list entries. The SRH is
  attached only to the header whose extension chain contains it.
- The segment list is kept **in wire order**: index 0 is the last segment. The active SID is
  the outer DA.
- `change` (legacy) records the before/after shapes, `encapsulation_depth_delta`,
  `wire_length_delta`, `destination_changed`, `hop_limit_delta`, and
  `segments_left_delta` / `segments_left_state` (`comparable`, `absent_both`, `not_comparable…`).

### 4.5 Packet-forwarding behaviour: `classify_visit` ([662-795](../../lab/src/phase4.py#L662-L795))

Inputs: the frame seen **entering** the node (`before`) and the frame seen **leaving** it
(`after`). Decision on the IPv6 header lists `bf` and `af`:

| Condition | Code | OCP test | ODP test |
| --- | --- | --- | --- |
| node is a Linux bridge | `l2_switch` if the frame hash is unchanged, else `unclassified` | n/a | n/a |
| `len(af) == len(bf)+1` and the new outer header has an SRH | `srv6_encap` | LPM(original DA) is a `seg6` route **and** `reversed(segs)` equals the captured SRH list (compared as addresses, `_same_sids`) → `matched` | egress interface in that route's devices |
| `len(af) == len(bf)-1` | `srv6_decap` | LPM(outer DA) is `seg6local` and covers the DA → `matched` | egress interface in the **SID route's** devices |
| same depth, same outer DA | `ipv6_forward` (SRv6 transit if an SRH is present) | n/a | LPM(DA) devices contain the egress interface; a hop-limit change other than −1 is noted |
| same depth, DA changed, both SRHs present, SL_after = SL_before − 1, 0 ≤ SL_after < len(list), list[SL_after] = new DA | `srv6_end` | LPM(old DA = active SID) is `seg6local` and covers it → `matched`; behaviour = `action` | LPM(**new** DA = next SID) devices contain the egress interface |
| anything else | `unclassified` | n/a | n/a |

After classification, `next_sid` (the new active SID) is resolved to `next_sid_owner` through `sid_owners`.

### 4.6 Direction and link crossing

- `build_wire_events` ([554-591](../../lab/src/phase4.py#L554-L591)) groups observations by
  `(probe identity, frame_sha256)` and declared link. It uses only frames with
  `reader_agreement` and `input_integrity`. Sightings on the two link ends are paired in time order.
- `orient` ([621-659](../../lab/src/phase4.py#L621-L659)) finds the sender:
  1. the source MAC equals one end's interface MAC;
  2. otherwise the destination MAC equals one end's MAC (that end is the receiver);
  3. otherwise, for a bridge port, the bridge end is the sender.

  If none of these applies, no event is created. `addressed_to_receiver` records whether the
  destination MAC matches the receiver.
- `build_journey` starts at the event sent by the source owner. It repeatedly takes the
  earliest unused event that the current node sent, at or after the arrival time. For
  bridges, only the copy addressed to the receiver is followed; flood copies are listed
  separately. The loop stops at the destination owner (`delivered`), or with `evidence_ends`
  when no departure was captured, or after 64 steps.

### 4.7 End-to-end traffic results

- From Phase 2: the ping command's return code and stdout (for example "1 packets
  transmitted, 1 received, 0% packet loss").
- From Phase 4: request/reply pairing on `(icmp_id, sequence)` with reversed src/dst, giving
  `replied`, `no_reply_captured` or `request_not_captured`. Sequences sent but never seen are
  added as `request_not_captured`. Each journey has `outcome` (delivered / incomplete),
  `complete` (delivered with no gaps) and `gaps`. Sighted probe frames not used by any journey
  are listed in `unexplained_observations`.

### 4.8 Validation mechanisms on the packet level

- **Two-reader agreement** (`compare_readers`): the outer src, dst, hop limit and wire length
  must match. All IPv6 src/dst/hop-limit values, all SRH Segments Left values, all SRH
  addresses, the ICMPv6 type and the Echo id/sequence must form a prefix of TShark's lists.
  Frames present in only one reader are issues. Any disagreement sets `reader_agreement =
  False`, and the frame is never correlated.
- **Echo Reply before Echo Request** (Scapy defines Reply as a subclass of Request, lines 231-236).
- **ICMPv6 error quotes** are not treated as encapsulated headers (`ipv6_layers`, lines 144-153).
- **PCAP framing check** (`inspect_pcap`) both in Phase 2 and again in Phase 3.

### 4.9 The legacy `evidence.json` model (`classify_event`)

This model works on Phase 3 `node_brackets` that become a unique ingress→egress pair. A pair
is accepted only when:

- both frames show reader agreement;
- the probe identities are equal;
- the direction is decided by MAC (`direction`);
- egress is not earlier than ingress;
- no frame takes part in more than one candidate.

The level values are:

- OCP = `installed_sid_matched` if exactly one `seg6local` route in any table covers the outer DA;
- ODP = `forwarding_context_available` if that route has `dev`, `nh6` or `table`;
- ON = `supported` or `ambiguous`;
- ONW = `supported` if exactly one downstream link crossing is found;
- **OP is always `provisional_outer_header_only`** (line 310).

`execution_status` is always `not_established`, and `phase4_report.json` always has
`established_sid_execution_events: 0`. `AUDIT.md` §5 and §7 describe the fixed OP value as
stale, because Phase 3 now compares all fields, and leave the decision to the author.
Neither the web app nor `build_studio` reads this file.

---

## 5. External information and reference-based verification

### 5.1 What exists

| Kind of reference | Present? | How represented | How compared |
| --- | --- | --- | --- |
| RFC 8754 (SRH) semantics | Yes, **embedded in code** | logic in `classify_visit`: reversed list, `list[SL] == DA`, SL decrement | automatic, per step |
| RFC 8986 behaviour names | Yes, embedded | `ENCAP_MODES` dict; `seg6local` `action` strings as reported by iproute2 | automatic, naming only |
| RFC text / external reference files | **No** | none | none |
| Expected-value datasets (expected path, SID list, behaviour) | **No** (except one test) | `tests/test_phase4.py` `test_request_path_and_actions` hard-codes the expected step sequence of one saved capture | automatic regression test, not used at run time |
| Behaviour definition files | **No** | none | none |
| Router's own installed state | Yes (the main "reference") | Phase 1 `network_state.json` | OCP/ODP joins in Phase 4 |
| Declared topology | Yes | `topology.json` from the Containerlab YAML | link pairing only along declared links |
| Independent dissector | Yes | Wireshark/TShark field definitions | field-by-field reader agreement |
| Lab configuration / scripts | Yes | `configuration.json` hints + file hashes | **recorded and displayed only, never compared** |
| FRR documentation | Only in the separate metric audit | URL in `data/metric-audit/REPORT.txt` | manual |

### 5.2 Automated versus manual verification

**Automated (Python):**

- Hash-chain integrity between phases.
- Container identity pinning.
- Capture completeness (exit codes, drops, packet limit, truncation, PCAP framing).
- Two-reader agreement.
- MAC-based direction.
- Same-frame link crossing.
- SRH arithmetic for End.
- The headend segment list compared with the installed `seg6` route.
- The active SID matched to an installed `seg6local` route.
- LPM-based egress consistency.
- Request/reply pairing.
- The verdict rules.
- IS-IS readiness and stability before probing.
- 122 automated tests.

**Manual (researcher or auditor):**

- Interpreting what the five levels mean (section 1.2).
- Checking the code against RFC 8754/8986 (`AUDIT.md` §5, "Verified correct, against RFC 8754 / RFC 8986 and the code").
- Comparing the configured scripts with the installed routes. Python only records both.
- Confirming that the SRv6 policies represent the intended service chain.
- Inspecting PDU windows and the Evidence details in the browser.
- The IS-IS metric design and its Dijkstra check (`data/metric-audit`, one-off).
- Deciding whether a *corroborated* step counts as confirmed SID execution for the thesis.
  The software deliberately does not claim this.

---

## 6. SID-based evidence correlation

### 6.1 Two keys, two roles

1. **Packet identity** (`probe_identity`, [365-378](../../lab/src/phase4.py#L365-L378)):
   `(type, icmp_id, sequence, payload_sha256, logical_src, logical_dst)`. The logical src/dst
   are taken from the **innermost** IPv6 header. The key therefore stays the same across
   H.Encaps, End and End.DX6. It links all sightings of one packet across links. The frame
   hash (`frame_sha256`) additionally links the two ends of one link.
2. **The classic SID** joins packet evidence to installed state:
   - **Active SID = captured outer DA before the node.** LPM in **that node's** Phase 1 table
     must return a `seg6local` route that covers it. This gives OCP and the behaviour name.
   - **Next SID = captured outer DA after the node = `list[SL_after]`.** LPM in the same table
     must return a route whose device is the observed egress interface. This gives ODP. For
     classic SIDs, this route is normally the IS-IS-learned /48 locator of the next SID's owner.
   - **SID list at the headend.** The captured SRH (reversed) must equal the installed `seg6`
     route's `segs`, compared as addresses. This gives OCP at the headend.
   - **SID → owner.** `sid_owners` maps the next SID to the node that has it installed
     (`next_sid_owner`).

### 6.2 Data structures that hold the correlation

The step's fields: `srv6.before/after` (active_sid, segments_left, segments),
`srv6.next_sid`, `srv6.next_sid_owner`, `evidence.routes[]` (the exact installed entries used),
`evidence.ingress/egress/arrival_peer/departure_peer` (PCAP file, frame number, frame hash,
MACs, reader agreement), `five_levels`, `status`.

### 6.3 Complete example: classic SID `fcbb:2000:7::` (R7, End)

Session `data/sessions/live-0d53cb22023f/` (2026-12-01). Ping from client1 to webserver
`fc00:1000:1213::10`, payload token `3538c2eeabe94676`, ICMP id 4940, sequence 1. The
readiness gate passed on snapshots `phase1-check-1` and `phase1-check-2`; Phase 2 used
`phase1-check-2`. Phase 2 status `captured_unverified`, no errors. Phase 3 status
`parsed_candidates_only`, 124 observations, 0 issues, `input_integrity: true`.

| Evidence | Source | Content | Check |
| --- | --- | --- | --- |
| Configured SID | `lab/deployment/srv6_bash/R7.sh:3`, recorded in `configuration.json` hints as `declaration_candidate_not_verified` | `ip -6 route replace fcbb:2000:7::/128 encap seg6local action End count dev eth1` | recorded only |
| Configured locator | `lab/configs/SRv6/R7.conf` | `locator loc7 / prefix fcbb:2000:7::/48`, enabled under `router isis CORE` | recorded only |
| Configured policy | `lab/deployment/srv6_bash/edge1.sh:7` | `fc00:1000:1213::10/128 encap seg6 mode encap segs fcbb:2000:82::,fcbb:2000:1::,fcbb:2000:7::,…` (`fcbb:2000:7::` is the 3rd SID) | recorded only |
| Control plane | Phase 1 `frr_ipv6_routes` on R1 | `fcbb:2000:7::/48` via IS-IS, metric 21, next hop eth4 | readiness gate (R7 adjacencies Up, LSPs stable) |
| Installed SID (OCP input) | Phase 1 `ipv6_routes_all_tables` on R7 | `{"dst":"fcbb:2000:7::","encap":{"encap_type":"seg6local","action":"End"},"dev":"eth1","protocol":"boot"}` | |
| Installed forwarding (ODP input) | same, on R7 | `{"dst":"fcbb:2000:8::/48","dev":"eth5","gateway":"fe80::a8c1:abff:fe1f:9dc","protocol":"isis"}` | |
| Packet entering R7 | `R7:eth1:3` = `captures/srv6cap-cd2c141cd2f1-27.pcap` frame 3, hash `63a8f9b1…` | outer DA `fcbb:2000:7::`, SL 3, list `[10:100::, 77::, 8::, 7::, 1::, 82::]` (so list[3] = `fcbb:2000:7::`), hop limit 60; inner client1 → webserver | Scapy = TShark on all fields (`all_ipv6_srh_icmpv6`) |
| Same frame on the wire | `R1:eth4:3`, same hash `63a8f9b1…`, source MAC = R1 eth4 MAC | link-11 R1:eth4 → R7:eth1, `basis: source_mac`, `addressed_to_receiver: true` | |
| Packet leaving R7 | `R7:eth5:3`, frame hash `50cccfa7…` | outer DA `fcbb:2000:8::`, SL 2, list[2] = `fcbb:2000:8::`, hop limit 59; segment list unchanged | two readers agree |
| Next node | `R8:eth3:3`, same hash `50cccfa7…` | link-23 R7:eth5 → R8:eth3 | |
| Classification | `classify_visit` | SL 3 → 2 and new DA = list[2] → `srv6_end` | |
| **OCP** | LPM(`fcbb:2000:7::`) on R7 = /128 `seg6local End` | `matched`, behaviour `End` | |
| **ODP** | LPM(`fcbb:2000:8::`) on R7 = `/48 isis dev eth5`; egress eth5 | `consistent` | |
| **ON / OP / ONW** | | `observed` / `observed_two_readers` / `observed` | |
| Next SID owner | `sid_owners` | `fcbb:2000:8::` → R8 | |
| Verdict | `step_status` | **corroborated** | |
| Legacy model | `evidence.json` | OCP `installed_sid_matched`, ON `supported`, ODP `forwarding_context_available`, OP `provisional_outer_header_only`, ONW `supported` (R8:eth3:3); `execution_status: not_established` | |
| End-to-end | journeys + Phase 2 | request: 13 steps, `delivered`, `complete`; reply: R7 again processes `fcbb:2000:7::` (SL 3 → 2, new DA `fcbb:2000:1::`); ping `replied`, `reply_seen` at webserver; ping output "1 received, 0% packet loss, 1.65 ms" | |

Generated explanation (stored in the step): *"R7 has an installed SRv6 SID route for the
active segment fcbb:2000:7:: (End). Segments Left goes from 3 to 2 and the destination
becomes the next SID fcbb:2000:8:: (R8)."*

Ingress and egress timestamps differ by 97 µs (1796139081571425000 → …571522000 ns).

---

## 7. Verification and validation mechanism

- **Expected and actual.** The expected behaviour is not taken from an external specification.
  It is what the node's installed state predicts: the SID route, the encap route, and the LPM
  egress. The actual behaviour is the header change and egress interface seen in captures
  that passed two-reader validation. Agreement gives OCP `matched` / ODP `consistent`.
  Disagreement gives OCP `not_found` / ODP `inconsistent` / `no_route`, and the step is
  downgraded to **observed** with an explanation such as "No installed SID route on this
  device was found to confirm SID processing".
- **Where results are recorded.** In `journeys.json`: per step, the `five_levels`, `status`,
  `explanation`, `evidence.routes` and `evidence.notes`; per journey, `gaps`; plus `pings`,
  `unexplained_observations`, `limitations` and `status_meaning`. In `phase4_report.json`:
  the counts and the Phase 3 issues. Each phase writes a manifest with SHA-256 hashes.

### 7.1 Failure handling

| Situation | Handling |
| --- | --- |
| Command fails or times out (Phase 1) | `status: error` + stderr. Consumers get `None` → OCP/ODP `unavailable` |
| Command output is not JSON | `status: error`, raw stdout kept |
| Container missing or ambiguous | mapping status recorded. Phase 2 refuses to run ("Unresolved container mappings") |
| Interface missing | Phase 2 aborts before any capture; no probe is sent |
| Lab not converged | server sends no ping: "Routing snapshots are missing, not ready, or still changing" |
| Capture problems (drops, packet limit, truncation, unclean exit, cleanup failure) | appended to `errors` → status `incomplete` |
| Ping fails | `probe.status = command_failed`, kept separate from capture success |
| Input hash mismatch (Phase 3) | issue recorded. Without `--allow-unverified` → abort. With it (live server) → `input_integrity: false` → **no observation is correlated** |
| Reader disagreement or parse error | the frame (or capture) is excluded, the issue is recorded |
| Hash mismatch in Phase 4 inputs | hard failure (`Unverified input hash`, `Phase 1 snapshot does not match the Phase 3 input hash`) |
| Missing capture on one side | ON `partial` / ONW `inferred_from_link` → **inferred**; a missing departure → `evidence_ends` (**unknown**) + gap |
| SID or policy mismatch | OCP `not_found` → **observed**; no behaviour name is shown |
| Same-timestamp departures | **inferred** + note |
| Probe never captured | ping `request_not_captured` |
| Phase 1 snapshot changed after the run | `build_studio`: "topology unavailable" |
| Frame bytes changed | `build_dataset`: `Frame hash does not match observation` |

---

## 8. Complete observation workflow (step by step)

1. The researcher deploys the lab (`containerlab deploy -t lab/topology/SRv6_lab.yml`). The
   node `exec` scripts start FRR and install the SIDs and policies. This step is manual.
2. In the browser, the researcher selects the source, destination and count. `POST /api/ping`.
3. `server.py` checks the prerequisites.
4. Readiness gate: up to three Phase 1 snapshots. All routers must be ready (IS-IS) and two
   consecutive signatures must match.
5. The source route check `ip -j -6 route get` must use a data interface.
6. Phase 2: identity pinning, interface preflight, 68 tcpdump helpers, readiness, a ping with a
   unique payload, flush time, stop and clean up, PCAP validation, manifest.
7. Phase 3: input hash checks, Scapy decode, TShark decode, field-by-field agreement, candidate
   correlation, input references.
8. Phase 4: hash checks, MAC-oriented wire events, hop chaining, `classify_visit` (OCP/ODP),
   ON/OP/ONW, `step_status`, request/reply pairing, `journeys.json`, legacy `evidence.json`, report.
9. `build_studio` re-verifies and returns the dataset. The browser animates each step and shows
   the badge, the five levels, the routes used, and the captured frames.
10. The researcher interprets the results (manual).

---

## 9. Implementation status and limitations

### 9.1 Status

| Function | Status |
| --- | --- |
| Read-only collection of interfaces, addresses, kernel routes, FRR/IS-IS state | Fully implemented |
| Configuration hint extraction | Implemented, but **record-only** (never compared with installed state) |
| Per-link packet capture with a controlled, uniquely marked ping | Fully implemented |
| Two-reader packet validation (IPv6, SRH, ICMPv6) | Fully implemented |
| MAC-based direction, same-frame link crossing, hop chaining | Fully implemented |
| Classification of H.Encaps / End / End.DX6 / IPv6 forward / L2 switch | Fully implemented and exercised on real data |
| OCP (installed SID / policy match) and ODP (LPM egress consistency) | Implemented, using kernel main table only |
| Five-level values and verdict per step | Implemented; **formal definitions not validated** |
| IS-IS readiness and stability gate | Implemented (pre-probe only) |
| Per-SID correlation with IS-IS / locator advertisements | **Not implemented** |
| Locator parsing; SID-within-locator check | **Not implemented** |
| Comparison of configured SIDs/policies with installed state | **Manual** |
| Policy-stage attribution | **Not implemented** (`policy_stage_attribution: not_implemented_requires_explicit_verified_policy`) |
| "Established" SID execution | **Never claimed** (always 0) |
| End.DT6, H.Encaps.Red without SRH, VRFs, `ip -6 rule` | **Not modelled** |
| SID counters (`count` keyword in the scripts) | Enabled in the lab, **not collected** |
| Interpretation against RFCs | Embedded in code + manual review |

### 9.2 Limitations that affect accuracy, reliability or completeness

1. **Level definitions.** The meaning of OCP/ON/ODP/OP/ONW is inferred from the code. It has
   not been validated against the thesis definitions (README, `AUDIT.md` §5).
2. **"OCP" uses kernel state, not the control-plane protocol.** IS-IS/FRR data only gates the
   probe. A SID that is installed but not advertised would still be `matched`.
3. **Timing of state.** The installed state is from the snapshot before the capture, not from
   the moment each packet passed.
4. **Main table only.** Policy rules, VRFs and table lookups (End.DT6) are not modelled.
   H.Encaps.Red without an SRH would appear as `unclassified`.
5. **End.X ODP uses the SID route's adjacency.** For a matched SID route carrying `nh6` or
   `oif` (End.X), ODP compares the egress interface with that route's `oif`/`dev` instead of the
   LPM of the next SID, because End.X forwards to its configured neighbour without a FIB lookup.
   Verified on live session `live-d24b966cc659` (client1 → webserver, 2 pings: every R1/R8
   End.X step has ODP `consistent` and is rated **corroborated**) and covered by
   `EndXForwardingCheckTests` in `tests/test_phase4.py`. The
   `nh6` address itself is not compared with the observed next-hop MAC.
6. **Weaker End checks.** The End check does not verify that the incoming DA equals
   list[SL_before], that the segment list is unchanged, or the hop limit on SRv6 steps.
7. **Decap ODP** compares the egress interface with the SID route's `dev`, not with a lookup of
   the inner destination (correct for this lab's End.DX6 routes, `AUDIT.md` §5).
8. **Bridges** are never corroborated (no FDB collected).
9. **Timestamps** have microsecond resolution. The hop order comes from link adjacency, not time alone.
10. **Only ICMPv6 Echo probes** are correlated. Other traffic is decoded but has no identity.
11. **Two models.** The legacy `evidence.json` reports OP as provisional and never
    "supported", while `journeys.json` rates the same steps *corroborated*. The vocabularies
    differ. `AUDIT.md` §7 lists this as an open decision (M2).
12. **No negative cases in real data.** Every saved SRv6 step is corroborated. The
    `not_found` / `inconsistent` / `inferred` paths are tested only with synthetic unit-test inputs.
13. **Hashes show consistency, not authenticity.** Phase 1 and Phase 4 writes are not atomic
    (`AUDIT.md` §7).
14. **Single lab.** The results come from one 23-node topology with fixed SRv6 policies, one
    source per run, and 1–5 pings (web) or 1–20 pings (CLI).

### 9.3 Saved-evidence totals (27 sessions with Phase 4 results)

| Item | Count |
| --- | --- |
| Pings | 57, all `replied` |
| Journeys | 114, all complete |
| H.Encaps steps | 80, corroborated |
| End steps | 400, corroborated |
| End.DX6 steps | 80, corroborated |
| IPv6 forward steps | 502, corroborated |
| Layer-2 switch steps | 226, observed |
| Distinct classic SIDs processed | `fcbb:2000:82::` (ids1), `fcbb:2000:1::` (R1), `fcbb:2000:7::` (R7), `fcbb:2000:8::` (R8), `fcbb:2000:77::` (firewall), 80 times each; `fcbb:2000:10:100::` (edge4, End.DX6) 36; `fcbb:2000:11:100::` (edge1, End.DX6) 44 |
| Level values of every SRv6 step | OCP `matched`, ON `observed`, ODP `consistent`, OP `observed_two_readers`, ONW `observed` |

(`AUDIT.md` reports 26 sessions and 56 pings. The difference is the 2026-12-01 session added afterwards.)
