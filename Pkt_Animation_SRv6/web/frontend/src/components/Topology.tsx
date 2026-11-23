import {useEffect, useMemo, useRef, useState} from 'react';
import {ReactFlow, Background, Controls, Handle, Position, applyNodeChanges, ViewportPortal,
  type Edge, type Node, type NodeProps, type ReactFlowInstance} from '@xyflow/react';
import {Mail} from 'lucide-react';
import {DeviceIcon, deviceKind, KIND_LABEL} from './DeviceIcon';
import {PhysicalEdge} from './PhysicalEdge';
import {defaultLayout} from '../topologyLayout';
import type {Device, Link} from '../types';

/** Icon centre inside a device node (see .device / .icon-wrap in styles.css). Cables and the
 * packet both use this point, so the envelope always travels exactly along the cable. */
const ICON_CENTER = {x: 50, y: 31};
const centered = {top: '50%', left: '50%', right: 'auto', bottom: 'auto', transform: 'translate(-50%, -50%)'};

function DeviceNode({data}: NodeProps) {
  const name = String(data.name), kind = deviceKind(name, String(data.role));
  return <div className={`device ${data.active ? 'active' : ''} ${data.onPath ? 'on-path' : ''}`}
    title={`${KIND_LABEL[kind]}${data.address ? ' · ' + String(data.address) : ''}`}>
    <div className="icon-wrap">
      <Handle id="c" type="source" position={Position.Top} style={centered}/>
      <Handle id="c-in" type="target" position={Position.Top} style={centered}/>
      <DeviceIcon kind={kind}/>
    </div>
    <strong className="device-name">{name}</strong>
    {/* SRv6 waypoint: this device owns segment number n of the current packet's segment list. */}
    {data.waypoint ? <span className={`waypoint ${(data.waypoint as {state: string}).state}`}
      title={`SRv6 segment ${(data.waypoint as {n: number}).n} of this packet`}>
      {(data.waypoint as {state: string}).state === 'done' ? '✓' : (data.waypoint as {n: number}).n}</span> : null}
    {/* What the device did to the packet; pops up once the envelope has arrived (CSS delay). */}
    {data.badge ? <span key={String(data.badgeKey)} className="action-badge"
      style={{animationDelay: `${Number(data.badgeDelay) || 0}ms`}}>{String(data.badge)}</span> : null}
  </div>;
}
const nodeTypes = {device: DeviceNode}, edgeTypes = {cable: PhysicalEdge};

export interface Travel {fromNode: string; toNode: string; key: string; speed: number}

/** Packet speed on a cable at 1x, in canvas pixels per millisecond. Constant speed (no easing),
 * so the envelope never speeds up or slows down, and longer cables simply take longer. */
const PX_PER_MS = 0.2;
const MIN_TRAVEL_MS = 350;

const reducedMotion = () => typeof window !== 'undefined' && window.matchMedia?.('(prefers-reduced-motion: reduce)').matches;

export function Topology({devices, links, activeNode, activeLink, pathNodes, pathLinks, travel, restNode, packetLabel,
  onSelectNode, onPacket, badge, encapsulated, reply, onArrive, waypoints}: {
  devices: Device[]; links: Link[]; activeNode?: string; activeLink?: string; pathNodes: Set<string>; pathLinks: Set<string>;
  travel?: Travel; restNode?: string; packetLabel: string; onSelectNode: (id: string) => void; onPacket: () => void;
  /** Text shown above the active device, e.g. "SID · SL 4→3". */
  badge?: string;
  /** Envelope style: purple while the packet carries an SRv6 header, green for the reply. */
  encapsulated?: boolean; reply?: boolean;
  /** SRv6 segment owners of the current packet: device -> segment number and state. */
  waypoints?: Record<string, {n: number; state: string}>;
  /** Called with the travel key once the envelope has reached its device. */
  onArrive?: (key: string) => void;
}) {
  const [nodes, setNodes] = useState<Node[]>([]);
  const flow = useRef<ReactFlowInstance | null>(null);
  const mover = useRef<HTMLDivElement>(null);
  const key = `srv6-studio-layout-v6:${devices.map(d => d.id).sort().join(',')}`;
  const shownLinks = useMemo(() => links.filter(l => devices.some(d => d.id === l.source) && devices.some(d => d.id === l.target)), [links, devices]);
  const [reset, setReset] = useState(0);
  useEffect(() => {
    let saved: Record<string, {x: number; y: number}> = {};
    try {saved = JSON.parse(localStorage.getItem(key) || '{}');} catch { /* Positions are a per-viewer convenience. */ }
    const defaults = defaultLayout(devices, shownLinks);
    setNodes(devices.map(d => ({id: d.id, type: 'device', data: {name: d.id, role: d.role, address: d.addresses[0]?.address},
      position: Number.isFinite(saved[d.id]?.x) ? saved[d.id] : defaults[d.id]})));
    requestAnimationFrame(() => void flow.current?.fitView({padding: 0.05}));
  }, [devices, shownLinks, key, reset]);

  const center = (id?: string) => {
    const n = nodes.find(x => x.id === id);
    return n ? {x: n.position.x + ICON_CENTER.x, y: n.position.y + ICON_CENTER.y} : null;
  };
  // How long this hop takes: cable length / speed.
  const from = travel && center(travel.fromNode), to = travel && center(travel.toNode);
  const travelMs = from && to ? Math.max(MIN_TRAVEL_MS, Math.hypot(to.x - from.x, to.y - from.y) / (PX_PER_MS * travel!.speed)) : 0;

  // Move the single envelope element frame by frame along the straight line between the two
  // device centres: the same line the cable is drawn on. No easing, no side steps.
  useEffect(() => {
    const el = mover.current;
    if (!el) return;
    const place = (p: {x: number; y: number}) => {el.style.transform = `translate(${p.x}px, ${p.y}px)`;};
    if (travel && from && to && !reducedMotion()) {
      let frame = 0;
      const start = performance.now();
      const tick = (now: number) => {
        const t = Math.min(1, (now - start) / travelMs);
        place({x: from.x + (to.x - from.x) * t, y: from.y + (to.y - from.y) * t});
        if (t < 1) frame = requestAnimationFrame(tick);
        else onArrive?.(travel.key);
      };
      place(from);
      frame = requestAnimationFrame(tick);
      return () => cancelAnimationFrame(frame);
    }
    const rest = center(restNode);
    if (rest) place(rest);
    if (travel) onArrive?.(travel.key);   // reduced motion or no layout yet: arrive at once
  }, [travel?.key, restNode, nodes]); // eslint-disable-line react-hooks/exhaustive-deps

  const shown = useMemo<Node[]>(() => nodes.map(n => {
    const active = n.id === activeNode;
    return {...n, data: {...n.data, active, onPath: pathNodes.has(n.id), waypoint: waypoints?.[n.id],
      badge: active ? badge : undefined, badgeKey: travel?.key ?? `${activeNode}:${badge}`, badgeDelay: travelMs}};
  }), [nodes, activeNode, pathNodes, badge, travel?.key, travelMs, waypoints]); // eslint-disable-line react-hooks/exhaustive-deps
  // Cables stay underneath the devices (no zIndex lift); the active cable is drawn last so it is on top of other cables.
  const edges = useMemo<Edge[]>(() => {
    const rank = (id: string) => id === activeLink ? 2 : pathLinks.has(id) ? 1 : 0;
    return [...shownLinks].sort((a, b) => rank(a.id) - rank(b.id)).map(l => ({id: l.id, source: l.source, target: l.target,
      type: 'cable', sourceHandle: 'c', targetHandle: 'c-in',
      data: {active: l.id === activeLink, visited: pathLinks.has(l.id), sourcePort: l.source_interface, targetPort: l.target_interface,
        // While the packet travels on this cable, the cable fills in behind the envelope.
        fill: l.id === activeLink && travel ? {key: travel.key, ms: travelMs, reverse: travel.fromNode !== l.source} : null}}));
  }, [shownLinks, activeLink, pathLinks, travel?.key]); // eslint-disable-line react-hooks/exhaustive-deps

  return <section className="topology" aria-label="Network topology">
    <div className="canvas-tools"><span>{devices.length} devices · {links.length} links</span>
      <button onClick={() => {try {localStorage.removeItem(key);} catch { /* optional */ } setReset(v => v + 1);}}>Reset layout</button></div>
    {!devices.length && <div className="empty">No topology is available for this capture.</div>}
    <ReactFlow onInit={i => {flow.current = i;}} nodes={shown} edges={edges} nodeTypes={nodeTypes} edgeTypes={edgeTypes}
      onNodesChange={changes => setNodes(n => applyNodeChanges(changes, n))}
      onNodeClick={(_, node) => onSelectNode(node.id)}
      onNodeDragStop={(_, node) => {try {localStorage.setItem(key, JSON.stringify(Object.fromEntries(nodes.map(n => [n.id, n.id === node.id ? node.position : n.position]))));} catch { /* optional */ }}}
      fitView fitViewOptions={{padding: 0.05}} minZoom={0.15} maxZoom={2.5} nodesConnectable={false} deleteKeyCode={null}
      proOptions={{hideAttribution: true}}>
      <ViewportPortal>
        <div ref={mover} className="mover" hidden={!restNode}>
          <button className={`packet-envelope nodrag nopan ${encapsulated ? 'encap' : ''} ${reply ? 'reply' : ''}`}
            title={encapsulated ? 'Packet with an SRv6 header (outer IPv6 + SRH)' : 'Plain IPv6 packet'} aria-label={`Packet ${packetLabel}`} onClick={onPacket}>
            <Mail size={18}/><span>{packetLabel}</span></button>
        </div>
      </ViewportPortal>
      <Background gap={24} color="#dfe7ee"/><Controls showInteractive={false}/>
    </ReactFlow>
  </section>;
}
