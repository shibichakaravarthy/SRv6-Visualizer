# SRv6 Packet Studio

SRv6 Packet Studio shows how real ICMPv6 packets travel through a Segment Routing over IPv6
(SRv6) network. It captures packets on every link of a running
[Containerlab](https://containerlab.dev/) network, rebuilds each packet's hop-by-hop journey
from those captures, and animates it in the browser. You can open every step to see the
captured headers and the evidence behind it.

The tool is built for teaching and research, so it never invents data. Every step is
labelled with how strongly the evidence supports it:

| Label | Meaning |
| --- | --- |
| **Corroborated** | Seen entering and leaving the device, and the device's installed routing/SRv6 state agrees. |
| **Observed** | Seen in the captures, but there is no independent installed-state check (for example a layer-2 switch). |
| **Inferred** | Part of the step was not captured; it is reconstructed from the declared link. |
| **Unknown** | The captures do not show what happened next. |

An SRv6 behaviour name (H.Encaps, End, End.DX6, …) is shown only when the header change
seen in the captures matches a route installed on that device.

## How it works

```text
Containerlab lab (FRRouting + Linux SRv6)
  │
  ├─ Phase 1  lab/src/phase1.py   Read-only snapshot: topology, interfaces, addresses,
  │                               kernel routes (incl. seg6/seg6local), FRR IS-IS state
  ├─ Phase 2  lab/src/phase2.py   One short-lived tcpdump container per link endpoint,
  │                               then a bounded ping with a unique payload → PCAP files
  ├─ Phase 3  lab/src/phase3.py   Two independent readers (Scapy and TShark) decode every
  │                               frame; frames where they disagree are not trusted
  └─ Phase 4  lab/src/phase4.py   Same frame at both ends of a link → one wire event;
                                  wire events chained hop by hop → journeys.json
        │
        ▼
  web/backend/server.py  loopback-only web server: runs the phases for a live ping
  web/frontend/          React app: topology, packet animation, PDU inspection window
```

Each phase writes a `manifest.json` with SHA-256 hashes of its outputs, and the next phase
checks those hashes before it uses the files. All run data goes to `data/sessions/`, which
git ignores.

Before sending a live ping, the server takes up to three Phase 1 snapshots. It sends the
ping only when IS-IS adjacencies are up on every declared router link and two consecutive
snapshots of the routing state match. Otherwise it explains which routers are not ready.

## Quick start: the demonstration (no lab needed)

The repository includes one real recorded capture (`web/frontend/fixtures/studio-srv6.json`:
client1 → webserver through an SRv6 policy, four pings).

Requirements: Node.js 22.18 or later.

```sh
cd web/frontend
npm ci
npm run build
npm run preview          # open http://127.0.0.1:4173/
```

Replay works without any Python, Docker or lab. Press **Play**, or click a step to open its
PDU window.

## Live captures with the lab

Requirements: Linux, Docker, Containerlab, Python 3.11 or later, Node.js 22.18 or later,
TShark on the host (`sudo apt install tshark` on Debian/Ubuntu), and the
`nicolaka/netshoot` image pulled locally.

```sh
# 1. Python environment (from this folder)
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt

# 2. Deploy the lab (see lab/deployment/tools/README.md for TShark on the nodes)
sudo containerlab deploy -t lab/topology/SRv6_lab.yml
docker pull nicolaka/netshoot:latest

# 3. Build and start the web app with the live API
cd web/frontend
npm ci
npm start                # http://127.0.0.1:4173/ — Ctrl+C to stop
```

Pick a source and destination at the top and press **Ping**. A live job takes the routing
snapshots, captures, parses and rebuilds the journeys. It then loads the result into the
page. Each job's evidence is saved in `data/sessions/live-<id>/`.

The phases can also be run one at a time from the command line. Run any of them with
`--help` to see its options.

```sh
.venv/bin/python lab/src/phase1.py --output data/sessions/manual/phase1
.venv/bin/python lab/src/phase2.py --phase1 data/sessions/manual/phase1 \
    --output data/sessions/manual/phase2 --source client1 --destination-ipv6 fc00:1000:1213::10
.venv/bin/python lab/src/phase3.py --phase2 data/sessions/manual/phase2 --output data/sessions/manual/phase3
.venv/bin/python lab/src/phase4.py --phase3 data/sessions/manual/phase3 --output data/sessions/manual/phase4
```

## Safety

- **Read-only towards the lab.** Phase 1 only runs `ip … show`, `sysctl -n` and
  `vtysh -c "show …"`. No phase changes router configuration.
- **Capture helpers.** Phase 2 runs tcpdump in short-lived containers named `srv6cap-*` that
  share a router's network namespace (`NET_RAW`, `NET_ADMIN`). They are always stopped at the
  end of a run, including after Ctrl+C or SIGTERM. Helpers left behind by a killed run are
  removed at the start of the next run. Only `srv6cap-*` containers whose owning process is
  gone are removed: `.venv/bin/python lab/src/phase2.py --cleanup-orphans`.
- **Web server.** It listens on 127.0.0.1 only, checks the `Host` and `Origin` headers,
  accepts only small JSON requests, and runs one job at a time. Every subprocess argument
  is validated, and no command goes through a shell.
- **Docker access is root-equivalent.** Run the tool only on a machine you control.

## Development

```sh
.venv/bin/pip install -r requirements-dev.txt
.venv/bin/ruff check . && .venv/bin/ruff format --check .
.venv/bin/pyright lab web/backend web/tests tests
.venv/bin/python -m pytest -q          # tests needing saved captures skip without data/

cd web/frontend
npm test                               # journey/presentation unit tests
npx playwright install chromium        # once
npx playwright test                    # browser tests (desktop + mobile), API mocked
```

GitHub Actions runs the same checks (`.github/workflows/ci.yml`).

## Troubleshooting

| Symptom | Cause and fix |
| --- | --- |
| "Routing snapshots are missing, not ready, or still changing. No ping was sent." | IS-IS is not converged, or the lab's data links are missing. Run `docker exec clab-srv6-lab-R1 vtysh -c "show isis neighbor"`. If the nodes only have `eth0`/`lo` (for example after a host reboot), redeploy the lab. |
| "Interface preflight failed … missing eth1" | Same cause: the container exists but its Containerlab links do not. Redeploy. |
| "Host TShark is required" | Install TShark on the host. Installing it inside the nodes is not enough. |
| "Capture image unavailable locally" | `docker pull nicolaka/netshoot:latest` (the tool never pulls images itself). |
| "The web server needs PyYAML" | Create `.venv` as shown above; `npm run serve` uses it automatically. |
| A step shows **Observed** instead of **Corroborated** | The installed routes do not confirm the header change. Open **Evidence details** in the PDU window to see why. |
| Stray `srv6cap-*` containers | `.venv/bin/python lab/src/phase2.py --cleanup-orphans` |

## Limitations

- Installed state comes from the snapshot taken before the capture, not from the moment
  each packet passed.
- Route checks use the kernel main table. Policy routing (`ip -6 rule`), VRFs and
  End.DT6-style table lookups are not modelled. H.Encaps.Red without an SRH appears as
  "unclassified".
- Switch steps are never corroborated, because bridge forwarding tables are not collected.
- Capture timestamps have microsecond resolution. Hop order comes from link adjacency,
  not from time alone.
- The observation levels (OCP, ON, ODP, OP, ONW) are shown as recorded. They have not yet
  been validated against the formal definitions of the five-level methodology.

See [AUDIT.md](AUDIT.md) for the engineering audit, test results and open items.

## Licence

No licence has been chosen yet. Third-party notes: Scapy is GPL-2.0-only, and the web
dependencies are MIT/ISC/BSD-3.
