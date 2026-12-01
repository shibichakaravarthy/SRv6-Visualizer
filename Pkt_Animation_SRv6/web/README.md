# SRv6 Packet Studio

A local web application with Packet Tracer–style cable indicators, clickable
packet envelopes, saved evidence replay, and live IPv6 ping capture controls.

## Start and stop

From a terminal:

```sh
cd web/frontend          # from the Pkt_Animation_SRv6 folder
npm ci       # first setup, or after dependency changes
npm start
```

Open **http://127.0.0.1:4173/**. Keep the terminal open.
Press **Ctrl+C** in that terminal to stop the web server. If a capture is active,
wait for capture cleanup to finish. Closing the browser tab alone does not stop
an active capture or the server.

`npm start` builds the frontend and starts the Python web server and live API on
loopback port 4173 (using `.venv/bin/python` when it exists). The page bundles one
committed demonstration capture and replaces it with the newest saved journeys from
`/api/studio`. Run `npm run serve` to serve an
existing build with the live API. `npm run preview` serves a read-only Vite
preview without live ping support. Do not open `dist/index.html` directly.

## Live ping prerequisites

Use Python 3.11+, Node.js 22.18+, and npm. Live capture additionally needs the
root project's Python dependencies in `.venv`, host TShark, Docker access, the
running Containerlab topology, and the local `nicolaka/netshoot:latest` capture
image. The server uses `.venv/bin/python` when present.

From the project root, if the Python environment is not prepared:

```sh
python3 -m venv .venv
.venv/bin/python -m pip install -r requirements.txt
```

See the root README for lab deployment. The web app does not deploy or repair the
lab, modify router configuration, or download capture images.

## Send a ping and replay it

1. At the bottom, select **Source device** and **Destination device**, or enter
   a custom unicast **Destination IPv6**. Choose one to five packets.
2. Click **Send ping & capture**. The app reads IS-IS advertisements, adjacencies,
   and installed routes. It requires two consecutive matching LSP-version and
   route snapshots, ready adjacencies on declared router links, and a source
   route through a lab data interface. It tries up to three snapshots.
3. If routing checks pass, capture listeners start before the bounded ping.
   The app displays the ping command's actual result and capture errors.
4. After independent packet parsing, the new session loads into the event list.
   Use **Auto capture / play**, **Capture / forward**, and the speed slider.
   Click a packet envelope to inspect its captured bytes and headers.

Routing snapshots are a readiness gate, not a proof of global convergence or a
recording of advertisement exchange timing. No advertisement packets are
invented. If routing is unavailable or changing, the app sends no ping and shows
the affected nodes. A failed ping is distinct from a failed capture.

Black dashed cables represent declared links. Green/red/gray triangles show
up/down/unknown interface states from the displayed snapshot. Amber envelopes
travel along the actual cable geometry only for uniquely paired captures with
integrity and reader-agreement checks. Other observations appear at their capture
location. Capture timestamps and candidate pairs do not prove forwarding order,
a continuous end-to-end path, or SID execution.

Each live job writes to `data/sessions/live-<id>/`, preserving its own Phase 1,
Phase 2 PCAPs, and Phase 3 outputs. Only one live job runs at a time. Other command
line collectors must not be run concurrently against the same lab. Reloading the
browser can recover the current job while the server remains running; restarting
the server restores saved evidence at the next build.

## Data sources

| Source | Viewer |
| --- | --- |
| Phase 1 `topology.json`, `network_state.json`, `phase1_report.json` | Declared topology, recorded container mapping, IPv6 addresses/routes, FRR, IS-IS and command statuses |
| Phase 1 `configuration.json` + referenced files under `lab/` | Recorded hashes and current file content, explicitly marked if changed since collection |
| Phase 2 `capture_manifest.json`, `capture_plan.json`, `captures/` | Recorded probe output, capture points, packet counts and file-hash checks |
| Phase 3 `observations.jsonl`, `correlation.json`, `input_references.json`, `phase3_report.json` | Observation playback, headers, provenance, candidate pairs and parser limitations |
| Phase 4 `evidence.json`, `phase4_report.json` when present | Saved provisional five-level assessments and their original source references |

The exporter discovers phase output directories beneath `data/sessions/`,
including timestamped folders. It matches Phase 3's recorded input hashes to the
capture's frozen Phase 1 snapshot (or an exactly matching saved snapshot), never
to whichever snapshot happens to be newest. Missing or mismatched inputs produce
visible limitations. Manifest hashes check consistency, not authenticity.

Declared links remain declared. Playback steps through saved observations by
nanosecond timestamp and highlights the capture location; it does not animate
an inferred route. Phase 3 candidates do not prove direction, forwarding order,
or SID execution. The app does not run Phase 4 automatically. Saved Phase 4
assessments are shown separately with their original references.

## Development and verification

```sh
cd web/frontend
npm run build
npm test
npm run test:e2e
```

Browser checks use desktop Chromium and a mobile viewport. Install Chromium
once if needed: `npx playwright install chromium`. API responses are controlled
in browser regression tests so they do not send lab traffic.

From the project root, run the exporter and live orchestration regression checks
(`npm run export-data` writes a static dataset to `data/exports/studio.json`):

```sh
.venv/bin/python -m pytest -q web/tests
```

For frontend development, keep `npm run serve` running in one terminal and run
`npm run dev` in another. Open http://127.0.0.1:5173/; Vite proxies `/api` to the
local live server. Stop both terminals with Ctrl+C.
