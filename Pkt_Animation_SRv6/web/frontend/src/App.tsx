import {useCallback, useEffect, useMemo, useState} from 'react';
import {Network, Play, Pause, RotateCcw, SkipBack, SkipForward, AlertTriangle} from 'lucide-react';
// Committed demonstration capture (offline fallback). The live server's /api/studio replaces it.
import bundled from '../fixtures/studio-srv6.json';
import {Topology, type Travel} from './components/Topology';
import {LivePing} from './components/LivePing';
import {EventList} from './components/EventList';
import {PduDialog} from './components/PduDialog';
import {actionBadge, arrivesEncapsulated, packetTag, pingFlow, pingLabel, srv6View, stepForNode} from './journey';
import {SegmentStrip} from './components/SegmentStrip';
import type {Studio} from './types';

/** Pause at each device after the packet has arrived (at 1x speed), like one simulation event. */
const DWELL_MS = 550;

export default function App() {
  const [studio, setStudio] = useState<Studio>(bundled as unknown as Studio);
  const [sequence, setSequence] = useState<number>((bundled as unknown as Studio).journeys.pings[0]?.sequence ?? 1);
  const [index, setIndex] = useState(0);
  const [animate, setAnimate] = useState(false);
  const [playing, setPlaying] = useState(false);
  const [speed, setSpeed] = useState(1);
  const [pdu, setPdu] = useState<number | null>(null);

  const data = studio.journeys;
  const ping = data.pings.find(p => p.sequence === sequence) ?? data.pings[0];
  const flow = useMemo(() => pingFlow(data, ping), [data, ping]);
  const item = flow[Math.min(index, flow.length - 1)];
  const step = item?.step;
  // The hop to animate: along the cable from the previous device, at constant speed (see Topology).
  const travel: Travel | undefined = animate && step?.link_in && item
    ? {fromNode: step.link_in.from_node, toNode: step.node, key: `${item.journey.id}:${index}`, speed} : undefined;
  // Key of the last hop whose envelope reached its device (reported by <Topology onArrive>).
  const [arrived, setArrived] = useState('');

  const load = useCallback((next: Studio) => {
    setStudio(next); setSequence(next.journeys.pings[0]?.sequence ?? 1);
    setIndex(0); setAnimate(false); setPlaying(false); setPdu(null);
  }, []);
  // Prefer the newest saved journeys from the live server; the bundled file is the offline fallback.
  useEffect(() => {
    fetch('/api/studio').then(r => r.ok ? r.json() : null).then(d => {if (d?.journeys?.journeys?.length) load(d);}).catch(() => {});
  }, [load]);
  useEffect(() => {setIndex(0); setAnimate(false); setPlaying(false);}, [sequence]);

  const go = useCallback((target: number, withMotion: boolean) => {
    setIndex(Math.max(0, Math.min(flow.length - 1, target)));
    setAnimate(withMotion);
  }, [flow.length]);
  const next = useCallback(() => go(index + 1, true), [go, index]);
  const previous = useCallback(() => {setPlaying(false); go(index - 1, false);}, [go, index]);
  const restart = useCallback(() => {go(0, false); setPlaying(true);}, [go]);
  const open = useCallback((i: number) => {setPlaying(false); go(i, false); setPdu(i);}, [go]);
  const togglePlay = useCallback(() => {
    if (playing) return setPlaying(false);
    if (index >= flow.length - 1) go(0, false);
    setPlaying(true);
  }, [playing, index, flow.length, go]);

  useEffect(() => {
    if (!playing || pdu !== null) return;
    if (index >= flow.length - 1) {setPlaying(false); return;}
    // Event by event: wait until the envelope has reached the device, then pause briefly there.
    if (travel && arrived !== travel.key) return;
    const timer = setTimeout(next, DWELL_MS / speed);
    return () => clearTimeout(timer);
  }, [playing, index, flow, speed, next, travel?.key, arrived, pdu]); // eslint-disable-line react-hooks/exhaustive-deps
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if (pdu !== null || (e.target as HTMLElement).closest('input,select,textarea')) return;
      if (e.key === 'ArrowRight') {setPlaying(false); next();}
      else if (e.key === 'ArrowLeft') previous();
      else if (e.key === ' ') {e.preventDefault(); togglePlay();}
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [next, previous, togglePlay, pdu]);
  useEffect(() => {const hide = () => {if (document.hidden) setPlaying(false);}; document.addEventListener('visibilitychange', hide); return () => document.removeEventListener('visibilitychange', hide);}, []);

  // Highlight the path of the packet currently shown (request or reply leg).
  const leg = useMemo(() => flow.slice(0, index + 1).filter(f => f.journey === item?.journey), [flow, index, item]);
  const pathNodes = useMemo(() => new Set(leg.map(f => f.step.node)), [leg]);
  const pathLinks = useMemo(() => new Set(leg.flatMap(f => f.step.link_in ? [f.step.link_in.id] : [])), [leg]);
  const label = item ? packetTag(item.journey) : '';
  // While the envelope is still on the cable, show the packet as the previous device sent it;
  // the new device's action appears when the envelope arrives (same moment as its badge).
  const onWire = travel && arrived !== travel.key ? flow[index - 1] : item;
  // Numbered SRv6 waypoints on the map: the SID owners of the current SRH, in visiting order.
  const waypoints = useMemo(() => {
    const view = onWire ? srv6View(onWire) : null;
    const marks: Record<string, {n: number; state: string}> = {};
    view?.segments.forEach((c, i) => {if (c.owner && !marks[c.owner]) marks[c.owner] = {n: i + 1, state: c.state};});
    return marks;
  }, [onWire]);
  const request = data.journeys.find(j => j.id === ping?.request), reply = data.journeys.find(j => j.id === ping?.reply);
  // Wall-clock time of the first frame of this ping, so a fresh live run is easy to recognise.
  const firstNs = flow[0]?.step.timestamps_ns.out ?? flow[0]?.step.timestamps_ns.in;
  const capturedAt = firstNs ? new Date(Number(firstNs.slice(0, -6))).toLocaleTimeString() : '';
  const warnings = [...studio.issues, ...[request, reply].flatMap(j => j?.gaps.map(g => g.detail || `${g.reason} at ${g.at}`) ?? [])];

  return <div className="app win7">
    <header className="topbar">
      <div className="brand"><Network size={24}/><h1>SRv6 Packet Studio</h1></div>
      <LivePing devices={studio.topology.nodes} onResult={load}/>
    </header>
    <main className="workspace">
      {/* Each panel is a Windows 7 window: glass frame, title bar, body. */}
      <div className="window glass active panel-window canvas-column">
        <div className="title-bar"><div className="title-bar-text">Logical Topology · Simulation</div></div>
        <div className="window-body">
        <Topology devices={studio.topology.nodes} links={studio.topology.links} activeNode={step?.node}
          activeLink={step?.link_in?.id} pathNodes={pathNodes} pathLinks={pathLinks} travel={travel}
          restNode={step?.node} packetLabel={label}
          badge={step ? actionBadge(step) : undefined} encapsulated={step ? arrivesEncapsulated(step) : false}
          reply={item?.journey.direction === 'reply'} waypoints={waypoints}
          onSelectNode={id => {const i = stepForNode(flow, id, index); if (i >= 0) {setPlaying(false); go(i, false);}}}
          onPacket={() => {if (item) open(index);}} onArrive={setArrived}/>
        <SegmentStrip item={onWire}/>
        <div className="playback" aria-label="Playback controls">
          <button aria-label="Restart" title="Restart" onClick={restart} disabled={!flow.length}><RotateCcw size={16}/></button>
          <button aria-label="Previous step" title="Previous step (←)" onClick={previous} disabled={index === 0}><SkipBack size={16}/></button>
          <button className="primary play" aria-label={playing ? 'Pause' : 'Play'} title="Play / pause (space)" onClick={togglePlay} disabled={flow.length < 2}>
            {playing ? <Pause size={18}/> : <Play size={18}/>}</button>
          <button aria-label="Next step" title="Next step (→)" onClick={() => {setPlaying(false); next();}} disabled={index >= flow.length - 1}><SkipForward size={16}/></button>
          <label className="speed">Speed<input aria-label="Playback speed" type="range" min="0.5" max="3" step="0.5" value={speed}
            onChange={e => setSpeed(Number(e.target.value))}/><span>{speed}×</span></label>
          <span className="step-count">Step {flow.length ? index + 1 : 0} / {flow.length}</span>
        </div>
        </div>
      </div>
      <aside className="window glass active panel-window sidebar" aria-label="Simulation panel">
        <div className="title-bar"><div className="title-bar-text">Simulation Panel · Event List</div></div>
        <div className="window-body">
        <div className="picker">
          <menu className="pings" role="tablist" aria-label="Ping">{data.pings.map(p =>
            <button key={p.sequence} role="tab" aria-selected={p.sequence === ping?.sequence} className={`ping-tab ${p.status}`}
              title={pingLabel(p)} onClick={() => setSequence(p.sequence)}>Ping #{p.sequence}</button>)}</menu>
          {ping && <p className="journey-summary">{request ? <>{request.src_node} → {request.dst_node}{reply ? ` → ${reply.dst_node}` : ''} · {flow.length} steps · </> : null}
            <span className={ping.status}>{pingLabel(ping)}</span>
            {capturedAt && <span className="captured-at" title="Time of the first captured frame of this ping"> · captured {capturedAt}</span>}</p>}
          {warnings.length > 0 && <details className="warnings"><summary><AlertTriangle size={13}/> {warnings.length} capture gap{warnings.length > 1 ? 's' : ''}</summary>
            <ul>{warnings.map((w, i) => <li key={i}>{w}</li>)}</ul></details>}
        </div>
        {flow.length ? <EventList flow={flow} current={index} onOpen={open} meanings={data.status_meaning}/>
          : <div className="empty-panel">{data.pings.length ? 'No packet of this ping was captured.' : 'No reconstructed journeys yet. Start the live server and send a ping.'}</div>}
        <p className="sidebar-hint">Click a step to open its PDU information.</p>
        </div>
      </aside>
    </main>
    {pdu !== null && flow[pdu] && <PduDialog key={`${flow[pdu].journey.id}:${pdu}`} item={flow[pdu]} onClose={() => setPdu(null)} meanings={data.status_meaning}/>}
  </div>;
}
