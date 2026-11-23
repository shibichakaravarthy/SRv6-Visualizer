# IPv6 and SRv6 packet-journey evidence

This project collects network configuration, captures real packets in a
Containerlab network, and reconstructs conservative relationships between packet
observations. Each phase has a separate evidentiary role:

| Phase | Input | Result | Interpretation |
| --- | --- | --- | --- |
| 1 | Topology, configuration files, running containers | Declared topology and installed network state | What the network contains and how it is configured |
| 2 | Phase 1 snapshot and a controlled IPv6 probe | PCAPs indexed by node and interface | Where packets were observed |
| 3 | Phase 2 session and its preserved Phase 1 snapshot | Parsed observations and correlation candidates | Possible relationships between observations |

A configured SID is not proof that a packet executed it. A nonempty PCAP is not
proof that it contains the controlled probe. Phase 3 candidates do not establish
packet direction, a definitive forwarding order, or SID execution.

## Prerequisites

Run the commands below from the project root. Use your normal approved Docker and
Containerlab permissions; running the IDE as root is unnecessary.

- Python environment with `requirements.txt` installed.
- Docker and Containerlab, with the local `frr-usid:10.6.0` image available.
- The topology's Netshoot and Alpine images, and a local capture image containing
  tcpdump (`nicolaka/netshoot:latest` by default).
- Host TShark on PATH for Phase 3's independent reader.

```sh
python3 -m venv .venv
.venv/bin/python -m pip install -r requirements.txt
tshark --version
```

TShark is an operating-system package, not a pip package. Both topology files
install or verify TShark and full `iproute2` inside every node during startup. New containers need
access to their configured package repositories. See
[the node installation guide](lab/deployment/tools/README.md).

## Deploy and collect

```sh
containerlab deploy -t lab/topology/SRv6_lab.yml
.venv/bin/python lab/src/phase1.py
.venv/bin/python lab/src/phase2.py --plan
.venv/bin/python lab/src/phase2.py --source client1 --destination-ipv6 fc00:1000:1213::10
.venv/bin/python lab/src/phase3.py
```

The destination above is the webserver address declared in this project's SRv6
topology. Use the actual destination address if you change the topology.

In Spyder, run Phase 1, then Phase 2, then Phase 3. Phase 2 prompts for any missing
source/destination settings. Enter an IPv6 address at the destination prompt;
logical node names such as `webserver` are not accepted there. Blank input cancels
setup. Reload externally edited files before running them.

Refresh Phase 1 after redeployment because container IDs change. Run the phases
sequentially so Phase 3 reads a completed capture.

## Output structure

```text
data/
  sessions/
    phase1/
      topology.json
      configuration.json
      network_state.json
      phase1_report.json
      manifest.json
    phase2/
      capture_plan.json
      capture_manifest.json
      manifest.json
      phase1/                  # Exact topology/state used for this capture
      captures/                # Unique PCAP filenames for each capture run
    phase3/
      observations.jsonl
      correlation.json
      input_references.json
      phase3_report.json
      manifest.json
  tshark-installations/        # Per-node installation/verification reports
```

The default folders are reused. JSON results and Phase 3's JSONL observations are
replaced, not appended. Phase 2 retains older raw PCAPs, while its current manifest
references only the newest run. Historical timestamped sessions remain untouched.
Use `--output` to select another reusable folder.

Phase 3 selects the Phase 2 session with the newest capture-manifest modification
time. Use `--phase2 data/sessions/phase2` to select the fixed folder explicitly.
By default it reads the Phase 1 snapshot inside that capture session, not the
possibly newer live Phase 1 output.

Individual output files are replaced atomically. Updates to an entire output
folder are not a transaction: do not run concurrent writers or parse an active
capture. A failure before output generation can leave the previous report in
place, so check the reported session ID, timestamps, and process status.

## Evidence checks and status

Phase 2 checks live container identity and the existence of every declared capture
interface before creating capture containers. It waits for tcpdump listeners,
sends a bounded probe, then stops and waits for the capture processes. Reports
retain commands, readiness, exit status, logs, drop statistics, PCAP validation,
and SHA-256 hashes. `--duration` is the observation time after the probe command
finishes; `--max-packets` limits each listener.

A valid empty PCAP records zero observations. A failed ping is recorded separately
and does not invalidate an otherwise complete collection. Missing interfaces,
startup failures, kernel drops, truncated/corrupt PCAPs, or exhausted packet limits
produce `incomplete`. `captured_unverified` means collection passed its checks;
it does not establish probe delivery.

Phase 3 verifies input hashes, parses IPv6/SRv6 with Scapy, and compares outer IPv6
addresses, hop limit, and original frame length with TShark. This check does not
independently verify every probe or SRH field. `parsed_candidates_only` means the
implemented checks passed; `incomplete_or_unverified` records outstanding issues.
If TShark is unavailable, Scapy observations are retained but excluded from
correlation. `--allow-unverified` allows diagnostic parsing of problematic inputs;
those inputs cannot produce trusted correlation candidates.

Exit status 2 indicates incomplete results. Spyder may display this as
`SystemExit: 2`; inspect the report's errors rather than treating that line as the
underlying cause. Hashes detect changes relative to a manifest, not malicious
modification of both files and manifest; they are not digital signatures.

## Recover missing lab interfaces

If Phase 2 reports missing `eth1`, `eth2`, etc., inspect the actual namespace:

```sh
docker exec clab-srv6-lab-R1 ip -br link
containerlab deploy --dry-run -t lab/topology/SRv6_lab.yml
```

Running containers with only `lo` and management `eth0` do not provide the declared
packet paths. Review the deployment plan: reconciling configuration changes can
recreate nodes and discard unsaved container changes. Apply the repair when a lab
interruption is acceptable, then refresh Phase 1 and rerun Phases 2 and 3. Do not
substitute management interfaces for missing data interfaces.

## Validation

```sh
.venv/bin/python -m pytest -q
```

Tests cover input integrity, container identity, missing-interface preflight,
capture cleanup, repeated output updates, PCAP framing, ICMP payload identity,
SRv6 encapsulation, quoted ICMP errors, and independent-reader disagreements.
Scapy inspects host interfaces during import; restrictive execution sandboxes may
need permission for this even when tests only read synthetic packets.

# Phase 4 — Five-level evidence assessment (conservative first version)

This is an **additive** Phase 4 package that consumes existing Phase 1 and Phase 3 outputs. No Docker commands, container configuration changes, packet transmission, or router deployment are performed.

## What it does

- Verifies SHA-256 manifests for Phase 1 and Phase 3 inputs.
- Recovers known local interface MACs from Phase 1's `ip -j -d link show` output and uses observed Ethernet source MAC to infer direction where possible. Unknown MACs stay unresolved.
- Uses Phase 3's candidate pairs, logical probe identity, run ID, independent-reader flags and direction to produce uniquely oriented candidates, leaving shared/duplicate matches ambiguous.
- Compares observed before/after packet headers, separating absent SRH from a present but unchanged Segments Left value and treating encapsulation/decapsulation as structurally noncomparable.
- Matches active destination to installed `seg6local` routes in the Phase 1 Linux state where available.
- Produces `evidence.json`, `phase4_report.json` and hashed `manifest.json` with **OCP, ON, ODP, OP and ONW** for each candidate event.

## Scientific limits — must read

**This version is a conservative evidence assessor, NOT a complete verification engine.** It deliberately sets `execution_status=not_established` and `established_sid_execution_events=0` because:

1. Phase 3 only independently validates outer IPv6 src/dst, Hop Limit, and wire length; it does not independently validate all inner IPv6 / SRH fields. The thesis requires two-reader agreement before admission of derived field transformations.
2. Phase 1 configuration output records unverified lines, not a normalized and validated policy/stage model. Consequently Phase 4 cannot reliably assign stages S0, S1, etc. or establish headend behaviour.
3. Linux route output schemas and MAC-based direction estimates can vary; an interface source MAC is useful but not sufficient by itself to prove forwarding, especially for virtual links or unusual L2 setups.
4. Phase 1 snapshot timing may not bracket capture; forwarding entries must be verified in appropriate pre/post states before strict claims.
5. ONW is `not_established` when the required unique downstream frame is missing. Terminal not-applicability requires an explicit policy/domain boundary, which is not yet parsed.

This produces useful intermediate **auditable evidence**, rather than pretending the five levels have already been established. It is designed to be extended once the real Phase 1/3 outputs and sample PCAPs have been inspected.

## Installation on Ubuntu

Extract `srv6_phase4_evidence.zip`, and copy the `phase4_evidence/` folder to the root of `~/Networking/Pkt_Animation_SRv6`. Copy `tests/test_phase4.py` into the existing `tests/` directory. No new pip dependencies are required for Phase 4 itself.

```bash
cd ~/Networking/Pkt_Animation_SRv6
.venv/bin/python -m unittest discover -s tests -p 'test_phase4.py' -v
```

## Execute (requires Phase 3 outputs)

```bash
.venv/bin/python -m phase4_evidence \
  --phase1 data/sessions/phase1 \
  --phase3 data/sessions/phase3-test-001 \
  --output data/sessions/phase4-test-001
```

Change Phase 3 directory to the actual successful output. Output directory must not exist already.

```bash
python3 -m json.tool data/sessions/phase4-test-001/phase4_report.json
python3 -m json.tool data/sessions/phase4-test-001/evidence.json | less
```

## Proposed next enhancements for thesis-grade Phase 4

- Independently decode and cross-check inner IPv6 and SRH fields (Scapy/TShark), and preserve detailed field-level disagreement.
- Parse configured policy and installed headend/SID state into a validated stage-by-stage policy model.
- Add behavior-specific validators for End, End.X, End.DX6, End.DT6, H.Encaps, NEXT-CSID including forwarding table/adjacency checks.
- Read before/after operational snapshots close to capture and use timestamps and direction/uniqueness constraints.
- Validate terminal ONW applicability and distinguish incomplete, ambiguous, contradicted, and established outcomes.
- Only then generate `animation.json` containing verified journey segments and quality labels.

## Local web interface

Start the packet viewer and live ping controls:

```sh
cd web/frontend
npm start
```

Open http://127.0.0.1:4173/ and use the bottom source/destination controls.
Press Ctrl+C in the terminal to stop. See [web setup and live capture guide](web/README.md)
for dependencies, routing readiness checks, and evidence limitations.
