# Engineering audit and hardening — SRv6 Packet Studio

Branch `hardening`, 2026-12-01. This file covers the original findings, what was changed and
why, the measured results, and what is still open. Every test result below comes from an
actual run. Where something could not be run, that is stated.

## 1. Summary

| Area | Before | After |
| --- | --- | --- |
| Evidence shown to students | Step status computed but never displayed; frontend fell back to H.Encaps / End / End.DX6 labels | Evidence badge per step; behaviour names only when installed routes confirm them; collapsed evidence details |
| Fresh clone | `npm run build` overwrote a tracked file and needed local session data | Builds and runs the bundled real-capture demo with no `data/` |
| Phase 1 snapshot (23 nodes) | 15.9 s median | 2.2 s median |
| Phase 3 parse (68 PCAPs) | 8.1 s | 2.0 s |
| `/api/job` poll, every 1.5 s | 242 KB running / 611 KB finished | 2.1 KB / 2.2 KB |
| Capture helper leftovers | Never cleaned up after a killed run | Removed on the next run, restricted to this app's own helpers |
| Lint / types | Not run | Ruff and Pyright clean; enforced in CI |
| Tests | 97 Python, 10 frontend unit, 24 browser | 122 Python, 14 frontend unit, 28 browser |

## 2. Original findings and status

Severity: H = high, M = medium, L = low.

| # | Finding | Status |
| --- | --- | --- |
| H1 | Git history contains `.venv`, packet captures and Containerlab runtime files, including a CA private key | **Open: needs your decision** (see section 4) |
| H2 | Step status / observation levels never shown in the UI | Fixed (`2187519`, `4368908`) |
| H3 | Frontend named SRv6 behaviours without evidence | Fixed (`2187519`) |
| H4 | Build overwrote tracked `studio.json`; fresh clone not reproducible | Fixed (`4368908`) |
| H5 | 3.7 MB unused `workspace.json`; absolute `/home/...` paths in data and docs | Fixed (`4368908`, `cce90ad`) |
| M1 | Phase 4 explanation sentences contradicted evidence | Fixed (`2187519`, `4368908`) |
| M2 | Legacy `evidence.json` model with a stale claim | **Open: needs your decision** (section 7) |
| M3 | Phase 1 slow (sequential `docker exec`) | Fixed (`a6c4202`) |
| M4 | Orphaned capture helpers | Fixed (`2c5c0f9`) |
| M5 | Interrupt returned exit 0 / could hang | Fixed (`2c5c0f9`) |
| M6 | Large repeated polling payloads | Fixed (`a6c4202`) |
| M7 | Unexplained "no journeys" when inputs failed checks | Fixed (`2c5c0f9`) |
| M8 | Outdated and machine-specific docs | Fixed (`cce90ad`) |
| M9 | No licence | **Open: your decision** (section 9) |
| M10 | No CI; dev and runtime deps mixed | Fixed (`cce90ad`) |
| new | JSON number accepted as IPv6 destination (`42` → `::2a`) | Fixed (`a8bf1b9`), found by live smoke test |
| new | Server ran with system `python3`; missing PyYAML silently broke `/api/ping` | Fixed (`2c5c0f9`) |
| new | Phase 3 spent 93 % of its time in sequential TShark calls | Fixed (`6b64659`) |
| L | Duplicate helpers; two role classifiers; non-atomic writes; float timestamps | Reviewed. Kept, with reasons in section 7 |

## 3. Changes in detail

### H2/H3/M1 — Evidence shown, never invented

- **What the code did.** Phase 4 rated each step corroborated/observed/inferred/unknown and
  recorded five observation levels, but the event list and PDU window ignored them.
  `journey.ts` also used fixed behaviour labels: encapsulation was always "H.Encaps", and
  `?? 'End'` / `?? 'End.DX6'` were used when no installed route matched. It stated
  "Segments Left is 0: final segment" and "matches an SRv6 policy" without checking.
  Phase 4's sentences claimed things like "the frame is addressed to its interface" even
  when its own note said the MAC did not match.
- **Why it mattered.** A student could not tell a confirmed SID execution from one guessed
  from header shape. That breaks the project's core rule of no fabricated evidence.
- **Fix.**
  - `srv6View`/`layerStops` show a behaviour name only from `step.action.srv6_behavior`, which
    Phase 4 sets only when OCP matched an installed `seg6`/`seg6local` route. Otherwise they
    say plainly that no installed route was found.
  - "Final segment" appears only when Segments Left was recorded as 0.
  - Hop-limit lines quote both captured values.
  - Phase 4 `explain()` follows the same rules, and "SRv6 SID processed" becomes
    "SRv6 header advanced" when unconfirmed.
  - The headend name now comes from the iproute2 mode (`encap` → H.Encaps,
    `encap.red` → H.Encaps.Red, …), and SID lists are compared as addresses, not strings.
  - UI: an **Evidence** column (small coloured badge) in the event list, the status in the
    PDU window, and a collapsed **Evidence details** section (explanation, OCP/ON/ODP/OP/ONW
    values, notes, installed routes, captured frames).
- **Files.** `lab/src/phase4.py` (`explain`, `action_label`, `_same_sids`, `ENCAP_MODES`,
  `classify_visit`, `make_step`); `web/frontend/src/journey.ts`; `components/EventList.tsx`,
  `PduDialog.tsx`, `App.tsx`, `styles.css`.
- **Validation.**
  - New tests: `ExplanationTests` (5) and the label test in `tests/test_phase4.py`; 4
    frontend tests that strip the confirmation from real fixture steps and check no
    behaviour name, "own SID" or "final segment" claim remains; 1 browser test for the PDU
    evidence section.
  - The old browser test asserting *no* status text in the main view was changed to the
    new requirement (one badge per row, still no legend).
  - In all real data every SRv6 step was confirmed, so labels students see for this lab are
    unchanged (section 6).
- **What to understand.** The PUSH/NEXT/POP operation is what the captures show. The
  behaviour name is what the router's installed state confirms. The UI now keeps these
  two separate.

### H4/H5 — Reproducible repository

- **What the code did.** `npm run build` first ran the exporter, which wrote the newest
  local session into the tracked `src/data/studio.json`. On a fresh clone this wrote an
  empty dataset over the demo. The export also contained absolute paths. A 3.7 MB legacy
  `workspace.json` (71 personal paths) was imported by nothing.
- **Fix.**
  - The app bundles the committed real capture `fixtures/studio-srv6.json` as its offline
    demo; `/api/studio` still replaces it with the newest saved journeys at runtime.
  - The build no longer exports.
  - `npm run export-data` writes to `data/exports/` (ignored).
  - `build_studio` emits paths relative to `data/` (`portable_path`), and the fixture was
    cleaned the same way.
  - `studio.json` and `workspace.json` are no longer tracked; both files are still on disk.
- **Files.** `web/frontend/src/App.tsx`, `package.json`, `fixtures/studio-srv6.json`,
  `web/backend/main.py`, `.gitignore`.
- **Validation.**
  - A fresh `git clone` (no `data/`) ran `npm ci`, the build and the unit tests, and left
    `git status` clean.
  - Python in the fresh clone: 116 passed, 6 skipped. Those 6 need saved captures.
  - New tests check that the export and the fixture contain no absolute paths.

### M4/M5/M7 — Reliability

- **Orphaned helpers.**
  - New helpers carry `io.srv6-packet-studio.capture=1` and
    `io.srv6-packet-studio.owner-pid=<pid>` labels.
  - `cleanup_orphans()` runs before every capture, and through `--cleanup-orphans`. It
    considers only `srv6cap-*` names. A labelled helper is removed only if its owner PID is
    no longer a running `phase2.py`. An unlabelled legacy helper is removed only when no
    other capture runs.
  - Other labs, and helpers owned by an active session, are never touched.
- **Interrupts.**
  - An interrupted capture now records "Capture interrupted before it completed", so it is
    never marked complete.
  - SIGTERM behaves like Ctrl+C, so clean-up always runs.
  - `main()` returns 130 (previously 0, "setup cancelled").
  - The server waits at most 120 s after SIGINT and then kills the phase.
- **Messages.** Phase 3 records `input_integrity`. When no journeys, or only limited ones,
  can be built, the server names the reasons: incomplete capture with its errors, failed
  ping, or the failed input checks. The conservative policy itself is unchanged: if inputs
  fail any check, no observation is correlated.
- **Files.** `lab/src/phase2.py`, `lab/src/phase3.py`, `web/backend/server.py`.
- **Validation.**
  - Unit tests: `OrphanCleanupTests` (4), `InterruptTests` (2), `EvidenceMessageTests` (3),
    `CommandTimeoutTests` (1, using a real child process that ignores SIGINT).
  - Live runs: section 6.

### M3/M6 + Phase 3 — Performance (measured on the running 23-node lab)

| Operation | Before | After | Notes |
| --- | --- | --- | --- |
| Phase 1 snapshot | 14.97 / 16.32 / 15.90 s | 2.16 / 2.17 / 4.41 s | 8 nodes in parallel; each node's commands stay in order |
| Readiness gate (3 snapshots) | ~50 s (estimate from the above) | 13.0 s measured live | |
| Phase 3, 68 PCAPs | 8.08 / 8.10 s | 1.99 / 2.06 / 2.02 s | TShark, up to 8 files at a time |
| `/api/job` while running | 242 KB per poll | 2.1 KB | full routing view removed |
| `/api/job` after finishing | 611 KB per poll | 2.2 KB | dataset (370 KB) fetched once via `?full=1` |

- **Equivalence checks.** Parallel Phase 1 gives the same node order, the same command
  statuses, and identical kernel route tables on 23/23 nodes. Parallel Phase 3 gives
  byte-identical `observations.jsonl`, `correlation.json` and `input_references.json`.
- **Tests.** Ordering under parallelism (`ParallelCollectionTests`, bounded to the worker
  count); a TShark failure stays with its own capture; the dataset is fetched once
  (browser test).

## 4. Git history exposure (H1) — investigation and recommended remediation

The `main` branch is already on GitHub (`origin/main`), and its history contains:

| Content | Commits | Risk |
| --- | --- | --- |
| `lab/topology/clab-srv6-lab/.tls/ca/ca.key` — Containerlab lab CA **private key** (+ `ca.pem`) | `57abe82`, `48af463` | **Real.** Anyone can issue certificates trusted by this lab's nodes. The same key is still on disk and in use. |
| Nornir/Ansible inventories | same | Usernames present, passwords empty |
| `.venv/` (7,716 files, e.g. 16 MB `uvloop` binary) | earlier commits | Public packages; size only. Only email found is virtualenv's upstream author line. |
| `data/` (1,441 files incl. 789 PCAPs, network snapshots) | earlier commits | Lab-only traffic on documentation/ULA prefixes, container IDs, MACs; 135 files contain `/home/shibi` paths |

A pattern scan of every non-library blob found no API tokens, cloud keys, SSH keys or
passwords.

**Recommended procedure.** Every step except the first needs your approval, and none of
them has been done.
1. **Rotate the CA now.** Destroy the lab with cleanup
   (`containerlab destroy -t lab/topology/SRv6_lab.yml --cleanup`), which removes
   `clab-srv6-lab/` including `.tls`, then redeploy. This invalidates the leaked key. It
   is needed anyway, because the running lab has lost its data links (section 6).
2. Choose one of these:
   - **(a) Rewrite history.** In a fresh mirror clone, run
     `git filter-repo --invert-paths --path Pkt_Animation_SRv6/.venv --path Pkt_Animation_SRv6/data --path Pkt_Animation_SRv6/lab/topology/clab-srv6-lab --path Pkt_Animation_SRv6/web/frontend/src/data/workspace.json`,
     then force-push. This breaks existing clones, and forks and caches may keep the old
     objects.
   - **(b) Publish a new repository.** Start it from a single squashed commit of `hardening`
     and archive or delete the old one. This is simpler and leaves no history.
3. If the repository was ever public, treat the CA key as compromised regardless. Step 1
   covers that.

## 5. Networking review

**Verified correct, against RFC 8754 / RFC 8986 and the code:**
- The SRH list is stored in reverse; the active SID is `DA == Segment List[SL]`.
- End decrements SL and the new DA is the next SID.
- H.Encaps segment lists match the installed `encap seg6` route.
- After End, forwarding is checked with a longest-prefix match on the new DA.
- Link direction comes from MAC addresses only.
- A link crossing needs the same frame hash at both ends.
- ICMPv6 error quotes are not treated as encapsulation.
- Echo Reply is tested before Echo Request (Scapy subclass trap).

**Limitations, documented in the README:**
- Main routing table only. Policy rules, VRFs and End.DT6 table lookups are not modelled.
- H.Encaps.Red without an SRH shows as "unclassified".
- The decap forwarding check uses the SID route's `dev` (correct for this lab's End.DX6
  routes).

**Five-level methodology.** The thesis definitions of OCP, ON, ODP, OP and ONW were not
available. The code's values are displayed unchanged, and **formal validation of the
methodology is postponed**. No methodology logic was changed. The legacy `evidence.json`
still reports OP as `provisional_outer_header_only` with the reason "independent parser
did not validate full SRH and inner packet". That is stale, because Phase 3 now compares
all IPv6, SRH and ICMPv6 fields. It was left as is because changing it touches the
methodology encoding (see M2).

## 6. Test results

**Automated (final run on `hardening`):**

| Suite | Result |
| --- | --- |
| Ruff check / format (0.17.6) | All checks passed; 20 files formatted |
| Pyright (1.1.414) | 0 errors |
| pytest | 122 passed (with local saved captures); fresh clone: 116 passed, 6 skipped |
| Frontend unit (`npm test`) | 14 passed |
| Production build (`tsc -b && vite build`) | Passed (Vite's >500 kB chunk advisory remains) |
| Playwright, desktop + mobile Chromium | 28 passed |
| CI Python job reproduced on a fresh clone with PyPI tools | Passed |
| GitHub Actions on GitHub | **Not run.** Nothing has been pushed |

**Replay of all 26 saved real sessions through the new Phase 3 + 4:**
- 56 pings, 112 journeys, all complete, all replied.
- **Every action sequence is identical to the saved results.**
- Step totals: 78 H.Encaps, 390 End and 78 End.DX6, all confirmed by installed routes
  (corroborated); 498 IPv6 forwards (corroborated); 222 layer-2 switch steps (observed);
  112 delivered.
- Scenarios covered:
  - SRv6 policy client1 → webserver through ids1 and the firewall.
  - Plain IPv6 to backup-server and cloudserver on several IS-IS paths (R4 > R7 > R6,
    R1 > R2 > R8, …).
  - A router-address destination (`fc00:1000:204::1`).
  - Older sessions where the policy revisits ids1 and R1.

**Live smoke tests (running lab, server on 127.0.0.1:4173):**
- **Lab state.** All 23 containers had been restarted at 10:03 UTC and **had no data links**
  (only `eth0` and `lo`; no IS-IS neighbours). A successful live ping and capture was
  therefore **not possible**. Redeploying would recreate your containers and was not done
  without approval.
- **14/14 API checks passed:**
  - health, and saved journeys served with relative paths
  - POST without or with a foreign Origin → 403
  - unknown source, multicast destination, count 9 and invalid IPv6 → 400
  - path traversal not served
  - ping accepted → 202; a repeated request while busy → 409
  - poll payload 180 bytes
  - degraded lab blocked in 13.0 s: "No ping was sent", 15 routers not ready
- **Cancellation.** SIGINT to the server mid-job: it exited in 0.2 s, with 0 leftover
  helpers and 0 stray phase processes.
- **Direct Phase 2 on the degraded lab.** The interface preflight named the missing
  interfaces per node, started no captures, sent no probe, exited with code 2, ran the
  orphan check through real Docker, and left 0 helpers.
- **Not tested live:** a real capture, cancellation during capture, packet-limit or
  kernel-drop conditions, and real animation of a new live run. These are covered by unit
  and browser tests with controlled inputs. Re-run them after redeploying the lab.

## 7. Legacy code and maintainability (investigated, nothing removed)

- **Legacy chain:** Phase 3 `correlate()` → `correlation.json` → Phase 4 `reconstruct()`
  part (`unique_pairs`, `classify_event`, ~270 lines) → `evidence.json` →
  `main.build_dataset()` (`--full-workspace`, ~220 lines) → the old full dataset.
- **Consumers:** no frontend code; `build_studio`/the live server do not read
  `evidence.json` or `correlation.json`. Consumers are `tests/test_phase4.py`
  (`TestPhase4`, 9 tests) and `web/tests/test_saved_data.py` (`SavedDataTests`, 12 tests).
  Phase 4 and the exporter also hash-check `correlation.json` as a required input.
- **Removing it** would delete about 570 lines plus 21 tests, and change the Phase
  3/4 output contracts. That is an architectural change and needs your approval. The
  alternative is to keep it and correct the stale OP statement.
- **Role classifiers.** `main.node_role` (map display and the routing gate) and
  `phase4.node_roles` (journeys) use different bridge tests. On both real snapshots they
  agree on all 23 nodes, apart from server/host naming. This is a latent risk only, so it
  is left as is.
- **Duplicate helpers** (hashing ×5, JSON save ×3, `relocate` ×2, probe identity ×3). The
  phases are deliberately standalone scripts, and merging the helpers would add an import
  dependency for little gain.
- **Remaining low items:** Phase 1/4 non-atomic writes; float nanosecond timestamps
  (harmless with tcpdump's microsecond PCAPs); `data/` growth (303 MB locally, no
  retention).

## 8. Security review

- **Subprocesses:** no `shell=True`. Container, interface and node names pass a strict
  regex. IPv6 values go through `ipaddress`, and the destination must now be a string.
  Images are run with `--pull=never` and pinned by ID. Containers are pinned by ID and
  Containerlab labels.
- **API:** loopback bind, `Host` and `Origin` checks, `Content-Type: application/json`,
  request size ≤ 2 KB, one job at a time (409), static files served by the standard library.
- **Docker:** capture helpers need `NET_RAW` and `NET_ADMIN` in the router namespace. Docker
  group membership is root-equivalent, as the README states.
- **Files:** manifests are hash-checked between phases, paths cannot leave their session
  folder, and exports carry no absolute paths.
- **Credentials:** see section 4 (lab CA key in history).

## 9. Licensing

| Component | Licence | Note |
| --- | --- | --- |
| React, react-dom, @xyflow/react, 7.css | MIT | bundled into the web app |
| lucide-react | ISC | bundled |
| Other npm runtime deps (28 total) | MIT / ISC / BSD-3-Clause | |
| PyYAML, pytest | MIT | |
| **Scapy** | **GPL-2.0-only** | imported by Phase 3. Affects which project licence is safest |
| TShark / Wireshark, FRRouting | GPL-2.0+ | separate programs / images, not distributed here |
| Containerlab | BSD-3-Clause | external tool |
| nicolaka/netshoot | Apache-2.0 | pulled by the user |
| `lab/topology/.clab-icons/*.png` | **unknown** | please confirm their source or replace them |

No project licence has been chosen; that is your decision. GPL-2.0-or-later is the most
conservative fit with Scapy. If this is thesis work, check your university's rules.

## 10. GitHub publication readiness

**Ready:**
- reproducible demo build
- no generated data or machine paths in tracked files
- docs, troubleshooting and CI workflow
- lint, type and test checks passing

**Blocking, needs your decision:**
1. History remediation, including CA key rotation (section 4).
2. Project licence (section 9) and the origin of the three icon files.
3. Merge `hardening` into `main` and push. Nothing has been pushed or published.

**Recommended before announcing:**
- redeploy the lab and run one live ping per scenario (SRv6 policy, plain IPv6), then
  check the animation
- decide on the legacy model (section 7)
- let CI run once on GitHub
