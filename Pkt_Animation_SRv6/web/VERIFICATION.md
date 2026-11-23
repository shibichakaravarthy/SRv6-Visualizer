# Web verification — 2026-11-15

## Current changes

- Packet Tracer–style black cables, interface-state triangles, and packet
  envelopes moving along cable geometry, with dwell time and pause/resume.
- Bottom source-device, destination-device/custom-IPv6, and packet-count controls.
- Loopback live API orchestrating routing snapshots, bounded ping capture, and
  independent packet parsing using the existing lab phases.
- Two matching ready IS-IS/installed-route snapshots precede capture. Missing
  declared router adjacencies and management-only source routes block probes.
- Unique output folders preserve each live job. Capture cleanup runs on shutdown.

## Validation

| Check | Result |
| --- | --- |
| Python exporter and live orchestration regression checks | 18 passed |
| Frontend filtering, timestamps and paired-capture checks | 4 passed |
| TypeScript and Vite production build | Passed |
| Playwright desktop Chromium | 8 passed |
| Playwright mobile Chromium | 8 passed |
| Actual Docker lab routing preflight | Blocked correctly; zero IS-IS neighbors on all 15 routing nodes |
| Actual live ping and resulting PCAP replay | Not exercised: readiness gate withheld ping |

The actual preflight artifacts are under
`data/sessions/live-98c2369f3ee7/phase1/`. No ping was sent by that check and no
router configuration was changed. A ready-lab successful capture still needs
end-to-end validation. Success sequencing and loading the resulting session
were checked with controlled test inputs.

Browser coverage includes topology rendering, packet inspection, byte display,
controls, paused envelope position, filters, source data, endpoint submission,
routing failure details, live-result loading, and viewport overflow.
Browser API responses are controlled during tests; they do not send lab traffic.
Screenshots and the report are under `frontend/test-results/` and
`frontend/playwright-report/`.

The embedded dataset triggers Vite's bundle-size advisory. Firefox, Safari,
and physical mobile devices were not tested. Stable snapshots are a readiness
heuristic, not proof of global convergence. Paired captures remain candidates;
packet replay does not prove forwarding order or SID execution.
