/** Pure helpers for presenting reconstructed journeys. No guessing happens here:
 * every value and sentence is built from fields Phase 4 recorded. */
import type {Header, Journey, Journeys, Ping, Status, Step} from './types.ts';

/** One row of the event list: a step of the request or of the reply, numbered as one flow. */
export interface FlowItem {journey: Journey; step: Step; number: number}

/** Request steps followed by reply steps: one continuous ping flow. */
export function pingFlow(data: Journeys, ping: Ping | undefined): FlowItem[] {
  const parts = [ping?.request, ping?.reply].map(id => data.journeys.find(j => j.id === id)).filter(Boolean) as Journey[];
  return parts.flatMap(journey => journey.steps.map(step => ({journey, step}))).map((item, i) => ({...item, number: i + 1}));
}

export function pingLabel(ping: Ping): string {
  return ping.status === 'replied' ? 'Reply received'
    : ping.status === 'no_reply_captured' ? 'No reply captured' : 'Request not captured';
}

export function packetTag(journey: Journey): string {
  return `${journey.direction === 'request' ? 'Req' : 'Rep'} #${journey.packet.sequence}`;
}

export function isSrv6Action(step: Step): boolean {
  return ['srv6_encap', 'srv6_end', 'srv6_decap'].includes(step.action.code);
}

export function actionKind(step: Step): 'srv6' | 'ipv6' | 'l2' | 'endpoint' | 'gap' {
  const c = step.action.code;
  if (isSrv6Action(step)) return 'srv6';
  if (c === 'ipv6_forward') return 'ipv6';
  if (c === 'l2_switch') return 'l2';
  if (c === 'sent' || c === 'delivered') return 'endpoint';
  return 'gap';
}

/** Short text that pops up above a device when the packet arrives, built only from recorded fields. */
export function actionBadge(step: Step): string {
  const before = step.headers.before?.[0], after = step.headers.after?.[0];
  switch (step.action.code) {
    case 'sent': return 'Sent';
    case 'delivered': return 'Delivered';
    case 'l2_switch': return 'Switched';
    case 'ipv6_forward': return before?.hop_limit != null && after?.hop_limit != null ? `Routed · HL ${before.hop_limit}→${after.hop_limit}` : 'Routed';
    case 'srv6_encap': return '+ SRv6 header';
    case 'srv6_decap': return '− SRv6 header';
    case 'srv6_end': {
      const a = step.srv6?.before?.segments_left, b = step.srv6?.after?.segments_left;
      return a != null && b != null ? `SID · SL ${a}→${b}` : 'SID processed';
    }
    default: return step.action.label;
  }
}

/** True when the packet on the incoming cable (or leaving the sender) carries an SRv6 header. */
export function arrivesEncapsulated(step: Step): boolean {
  const onWire = step.headers.before ?? step.headers.after;
  return Boolean(onWire?.[0]?.srh);
}

/** One segment of the SRH, in the order the packet visits them. */
export interface SegmentChip {sid: string; owner: string | null; state: 'done' | 'active' | 'next'}
export interface Srv6View {
  operation: string;      // Cisco tutorial wording: PUSH / NEXT / CONTINUE / POP
  behavior: string;       // RFC 8986 behaviour name, when one ran here
  meaning: string;        // one plain sentence for students
  da: string; sl: number; segments: SegmentChip[];
}

/** SID -> owning device, taken only from what this journey recorded (Phase 4 route lookups). */
export function sidOwners(journey: Journey): Map<string, string> {
  const owners = new Map<string, string>();
  for (const step of journey.steps) {
    if (step.srv6?.next_sid && step.srv6.next_sid_owner) owners.set(step.srv6.next_sid, step.srv6.next_sid_owner);
    if ((step.action.code === 'srv6_end' || step.action.code === 'srv6_decap') && step.srv6?.before)
      owners.set(step.srv6.before.active_sid, step.node);
  }
  return owners;
}

/** What the SRv6 header looks like at this step, or null when the packet has no SRH here. */
export function srv6View(item: FlowItem): Srv6View | null {
  const {step, journey} = item;
  const code = step.action.code;
  const decap = code === 'srv6_decap';
  // Show the header as it leaves the device; for decapsulation, the header that was removed.
  const header = decap ? step.headers.before?.[0] : (step.headers.after ?? step.headers.before)?.[0];
  if (!header?.srh) return null;
  const {segments, segments_left: sl} = header.srh;
  const owners = sidOwners(journey);
  // The SRH stores the list in reverse: segments[last] is visited first, segments[SL] is active.
  const chips: SegmentChip[] = segments.map((sid, k) => ({sid, owner: owners.get(sid) ?? null,
    state: decap || k > sl ? 'done' as const : k === sl ? 'active' as const : 'next' as const})).reverse();
  const next = chips.find(c => c.state === 'active');
  const who = (c?: SegmentChip) => c ? `${c.sid}${c.owner ? ` (${c.owner})` : ''}` : '';
  const before = step.srv6?.before?.segments_left, after = step.srv6?.after?.segments_left;
  // PUSH / NEXT / POP describe the header change seen in the captures. The RFC 8986 behaviour name
  // is shown only when Phase 4 matched it to an installed route; it is never assumed.
  const behavior = isSrv6Action(step) ? step.action.srv6_behavior ?? '' : '';
  const unconfirmed = ' No installed SRv6 route on this device was found to confirm it.';
  let operation = 'CONTINUE', meaning =
    `${header.dst} is not a SID of ${step.node}, so it forwards the packet like any IPv6 packet. The SRH is not changed.`;
  if (code === 'srv6_encap') {
    operation = 'PUSH';
    meaning = `${step.node} wraps the original packet in a new IPv6 header with an SRH listing ${segments.length} segments. The destination becomes the first segment, ${who(next)}.${behavior ? '' : unconfirmed}`;
  } else if (code === 'srv6_end') {
    operation = 'NEXT';
    const change = `lowers Segments Left${before != null && after != null ? ` from ${before} to ${after}` : ''} and copies the next segment, ${who(next)}, into the destination address.`;
    meaning = behavior
      ? `The destination was ${step.node}'s own SID, so ${step.node} ${change}`
      : `The packet left ${step.node} with its SRv6 header advanced: it ${change}${unconfirmed}`;
  } else if (decap) {
    operation = 'POP';
    const final = step.srv6?.before?.segments_left === 0 ? 'Last segment reached: ' : '';
    meaning = `${final}${step.node} removes the outer IPv6 header and SRH and forwards the original packet to ${step.headers.after?.[0]?.dst ?? 'its destination'}.${behavior ? '' : unconfirmed}`;
  } else if (code === 'l2_switch') {
    meaning = `${step.node} is a layer 2 switch: it forwards the frame by MAC address and never reads the IPv6 or SRv6 headers.`;
  }
  return {operation, behavior, meaning, da: header.dst, sl, segments: chips};
}

/** 1 for the first time this packet (request or reply) reaches a device, 2 for the second time, ... */
export function visitNumber(flow: FlowItem[], index: number): number {
  const {journey, step} = flow[index];
  return flow.slice(0, index + 1).filter(f => f.journey === journey && f.step.node === step.node).length;
}

/** Sentence about equal-cost paths, only when the installed route really lists several next hops. */
function equalCostLine(step: Step, destination: string): string | null {
  const route = step.evidence.routes[step.evidence.routes.length - 1];
  const devices: string[] = route?.devices ?? [];
  if (devices.length < 2) return null;
  return `The routing table has ${devices.length} equal-cost paths toward ${destination} (${devices.join(', ')}); this packet was sent out of ${step.out_interface}.`;
}

/** Hop limit before and after, exactly as captured. */
function hopLimitLine(before?: Header, after?: Header): string {
  return before?.hop_limit != null && after?.hop_limit != null
    ? `The hop limit goes from ${before.hop_limit} to ${after.hop_limit}.` : `The hop limit is ${after?.hop_limit ?? 'not recorded'}.`;
}

/** True when two captured IPv6 headers carry identical recorded fields. */
function sameHeader(a?: Header, b?: Header): boolean {
  if (!a || !b) return false;
  const keys = ['src', 'dst', 'hop_limit', 'traffic_class', 'flow_label', 'payload_length', 'next_header'] as const;
  return keys.every(k => a[k] === b[k]);
}

/** Choose the flow row for a clicked device: its last visit up to `current`, else its first. */
export function stepForNode(flow: FlowItem[], node: string, current: number): number {
  for (let i = Math.min(current, flow.length - 1); i >= 0; i--) if (flow[i].step.node === node) return i;
  return flow.findIndex(f => f.step.node === node);
}

// ---------------------------------------------------------------------------
// OSI model view (Packet Tracer style): In Layers / Out Layers + layer-by-layer story
// ---------------------------------------------------------------------------

export const icmpName = (journey: Journey) => journey.packet.type === 'echo_request' ? 'Echo Request' : 'Echo Reply';
const icmpType = (journey: Journey) => journey.packet.type === 'echo_request' ? 128 : 129;

function layer3Text(headers: Header[], journey: Journey): string {
  const inner = headers[headers.length - 1];
  const icmp = `ICMPv6 Message Type: ${icmpType(journey)} (${icmpName(journey)})`;
  if (headers.length === 1) return `IPv6 Header Src. IP: ${inner.src}, Dest. IP: ${inner.dst}, ${icmp}`;
  const outer = headers[0];
  const srh = outer.srh ? ` SRH Segments Left: ${outer.srh.segments_left}.` : '';
  return `Outer IPv6 Src. IP: ${outer.src}, Dest. IP: ${outer.dst}.${srh} Inner IPv6 Src. IP: ${inner.src}, Dest. IP: ${inner.dst}, ${icmp}`;
}

/** Text for layers 1..7 (index 0 = Layer 1). null = layer not used at this device/direction. */
export function osiLayers(item: FlowItem): {in: (string | null)[]; out: (string | null)[]} {
  const {step, journey} = item;
  const bridge = step.role === 'bridge';
  const side = (headers: Header[] | null, port: string | null, eth?: {src: string; dst: string} | null) => {
    const cells: (string | null)[] = Array(7).fill(null);
    if (!headers?.length) return cells;
    cells[0] = port ? `Port ${port}` : null;
    cells[1] = eth ? `Ethernet II Header ${eth.src} >> ${eth.dst}` : 'Ethernet II Header';
    if (!bridge) cells[2] = layer3Text(headers, journey);   // a switch does not process layer 3
    return cells;
  };
  return {in: side(step.headers.before, step.in_interface, step.evidence.ingress?.ethernet),
    out: side(step.headers.after, step.out_interface, step.evidence.egress?.ethernet)};
}

export interface LayerStop {side: 'in' | 'out'; layer: number; lines: string[]}

/** The order Packet Tracer walks through the layers: up the In side, down the Out side. */
export function layerStops(item: FlowItem): LayerStop[] {
  const {step, journey} = item;
  const before = step.headers.before, after = step.headers.after;
  const b0 = before?.[0], a0 = after?.[0];
  const sb = step.srv6?.before, sa = step.srv6?.after;
  const behavior = step.action.srv6_behavior;
  const code = step.action.code;
  const bridge = step.role === 'bridge';
  const stops: LayerStop[] = [];
  if (before?.length) {
    stops.push({side: 'in', layer: 1, lines: [`${step.in_interface} receives the frame.`]});
    const dstMac = step.evidence.ingress?.ethernet?.dst;
    stops.push({side: 'in', layer: 2, lines: bridge
      ? [`The switch reads the destination MAC address${dstMac ? ` ${dstMac}` : ''}.`,
        `It forwards the frame out of ${step.out_interface ?? 'another port'} without changing it.`]
      : [`The frame's destination MAC address is ${dstMac ?? 'not recorded'}.`, 'The device takes the IPv6 packet out of the Ethernet frame.']});
    if (!bridge) {
      const inner = before[before.length - 1];
      const lines: string[] = [];
      if (code === 'delivered') lines.push(`The destination IP ${inner.dst} belongs to this device.`, `The ICMPv6 ${icmpName(journey)} is handed to ICMPv6.`);
      else if (code === 'ipv6_forward') {
        lines.push(`The destination IP ${b0!.dst} is not this device.`);
        if (step.srv6?.transit) lines.push('It is not a SID of this device, so the Segment Routing Header is not processed.');
        lines.push(`The device looks up ${b0!.dst} in its IPv6 routing table.`);
      } else if (code === 'srv6_encap') lines.push(behavior
        ? `The destination IP ${inner.dst} matches an installed SRv6 policy on this device (${behavior}).`
        : `No installed SRv6 policy for ${inner.dst} was found on this device; the encapsulation is seen only in the captures.`);
      else if (code === 'srv6_end' || code === 'srv6_decap') {
        lines.push(behavior
          ? `The destination ${b0!.dst} is an installed local SRv6 SID (${behavior}).`
          : `No installed SID route for ${b0!.dst} was found on this device; the change is seen only in the captures.`);
        const sl = sb?.segments_left;
        lines.push(code === 'srv6_decap' && sl === 0 ? 'Segments Left is 0: this is the final segment.' : `Segments Left is ${sl ?? 'not recorded'}.`);
      }
      else if (code === 'evidence_ends') lines.push('The packet was captured arriving here, but no later capture shows it leaving.');
      else lines.push(step.explanation);
      stops.push({side: 'in', layer: 3, lines});
    }
  }
  if (after?.length) {
    if (!bridge) {
      const inner = after[after.length - 1];
      const lines: string[] = [];
      if (code === 'sent') lines.push(`The device creates an ICMPv6 ${icmpName(journey)} (id ${journey.packet.icmp_id}, sequence ${journey.packet.sequence}) for ${inner.dst}.`);
      else if (code === 'ipv6_forward') {
        lines.push(hopLimitLine(b0, a0), `The packet is sent toward ${a0!.dst}.`);
        const ecmp = equalCostLine(step, a0!.dst);
        if (ecmp) lines.push(ecmp);
      }
      else if (code === 'srv6_encap') lines.push(`A new outer IPv6 header is added: ${a0!.src} → ${a0!.dst}.`,
        `It carries a Segment Routing Header with ${sa?.segments.length} segments. Segments Left = ${sa?.segments_left}, so the active SID is ${a0!.dst}.`,
        ...(sameHeader(before?.[0], inner) ? ['The captured inner packet matches the original packet.'] : []));
      else if (code === 'srv6_end') lines.push(`Segments Left is decremented from ${sb?.segments_left} to ${sa?.segments_left}.`,
        `The destination address becomes the next SID ${a0!.dst}${step.srv6?.next_sid_owner ? ` (${step.srv6.next_sid_owner})` : ''}.`,
        hopLimitLine(b0, a0), ...[equalCostLine(step, a0!.dst)].filter((l): l is string => Boolean(l)));
      else if (code === 'srv6_decap') lines.push('The outer IPv6 header and its Segment Routing Header are removed.', `The original packet ${inner.src} → ${inner.dst} is forwarded.`);
      else lines.push(step.explanation);
      stops.push({side: 'out', layer: 3, lines});
    }
    const eth = step.evidence.egress?.ethernet;
    stops.push({side: 'out', layer: 2, lines: bridge
      ? ['The frame leaves unchanged.']
      : [eth ? `A new Ethernet II header is written: ${eth.src} >> ${eth.dst}.` : 'A new Ethernet II header is written.']});
    stops.push({side: 'out', layer: 1, lines: [`${step.out_interface} sends the frame.`]});
  }
  return stops;
}

// ---------------------------------------------------------------------------
// PDU details (field diagrams) — only fields that were captured get a value
// ---------------------------------------------------------------------------

export interface Field {key: string; label: string; value?: string; span: number; tall?: boolean; active?: boolean}
export interface Section {key: string; title: string; unit: 'bits' | 'bytes'; width: number; rows: Field[][]; note?: string}

const hex = (n: number | null | undefined, width: number) => n == null ? undefined : '0x' + n.toString(16).padStart(width, '0');
const NEXT: Record<number, string> = {43: 'Routing', 41: 'IPv6', 58: 'ICMPv6'};

function ipv6Section(h: Header, key: string, title: string): Section {
  return {key, title, unit: 'bits', width: 32, rows: [
    [{key: `${key}.ver`, label: 'VER', value: '6', span: 4}, {key: `${key}.tc`, label: 'TRAFFIC CLASS', value: hex(h.traffic_class, 2), span: 8},
      {key: `${key}.fl`, label: 'FLOW LABEL', value: hex(h.flow_label, 5), span: 20}],
    [{key: `${key}.plen`, label: 'PAYLOAD LENGTH', value: h.payload_length?.toString(), span: 16},
      {key: `${key}.nh`, label: 'NEXT HEADER', value: h.next_header == null ? undefined : `${h.next_header}${NEXT[h.next_header] ? ` (${NEXT[h.next_header]})` : ''}`, span: 8},
      {key: `${key}.hl`, label: 'HOP LIMIT', value: h.hop_limit?.toString(), span: 8}],
    [{key: `${key}.src`, label: 'SRC IP', value: h.src, span: 32, tall: true}],
    [{key: `${key}.dst`, label: 'DST IP', value: h.dst, span: 32, tall: true}],
  ]};
}

/** Field diagrams for one side of the device (inbound or outbound), outer header first. */
export function pduSections(item: FlowItem, side: 'in' | 'out'): Section[] {
  const {step, journey} = item;
  const headers = side === 'in' ? step.headers.before : step.headers.after;
  const eth = side === 'in' ? step.evidence.ingress?.ethernet : step.evidence.egress?.ethernet;
  if (!headers?.length) return [];
  const sections: Section[] = [{key: 'eth', title: 'Ethernet II', unit: 'bytes', width: 14, rows: [[
    {key: 'eth.dst', label: 'DEST ADDR', value: eth?.dst, span: 6}, {key: 'eth.src', label: 'SRC ADDR', value: eth?.src, span: 6},
    {key: 'eth.type', label: 'TYPE', value: '0x86DD', span: 2}]]}];
  const encapsulated = headers.length > 1;
  headers.forEach((h, i) => {
    const outer = encapsulated && i === 0;
    const key = outer ? 'outer' : 'orig';
    sections.push(ipv6Section(h, key, outer ? 'IPv6 (outer, SRv6)' : encapsulated ? 'IPv6 (inner, original packet)' : 'IPv6'));
    if (h.srh) {
      const srh = h.srh;
      sections.push({key: 'srh', title: 'Segment Routing Header', unit: 'bits', width: 32,
        note: `Segment [${srh.segments_left}] is the active SID (Segments Left = ${srh.segments_left}).`, rows: [
          [{key: 'srh.nh', label: 'NEXT HEADER', span: 8}, {key: 'srh.len', label: 'HDR EXT LEN', value: srh.length ? String(srh.length / 8 - 1) : undefined, span: 8},
            {key: 'srh.type', label: 'ROUTING TYPE', value: '4 (SRH)', span: 8}, {key: 'srh.sl', label: 'SEGMENTS LEFT', value: String(srh.segments_left), span: 8}],
          [{key: 'srh.le', label: 'LAST ENTRY', value: srh.last_entry?.toString(), span: 8}, {key: 'srh.flags', label: 'FLAGS', span: 8},
            {key: 'srh.tag', label: 'TAG', span: 16}],
          ...srh.segments.map((s, j) => [{key: `srh.seg${j}`, label: `SEGMENT LIST [${j}]`, value: s, span: 32, active: j === srh.segments_left}]),
        ]});
    }
  });
  sections.push({key: 'icmp', title: 'ICMPv6', unit: 'bits', width: 32, rows: [
    [{key: 'icmp.type', label: 'TYPE', value: `${icmpType(journey)} (${icmpName(journey)})`, span: 8}, {key: 'icmp.code', label: 'CODE', span: 8},
      {key: 'icmp.sum', label: 'CHECKSUM', span: 16}],
    [{key: 'icmp.id', label: 'ID', value: hex(journey.packet.icmp_id, 4), span: 16}, {key: 'icmp.seq', label: 'SEQ NUMBER', value: String(journey.packet.sequence), span: 16}],
  ]});
  return sections;
}

/** Keys of outbound fields whose value differs from the inbound packet (or that were added here). */
export function changedFields(item: FlowItem): Set<string> {
  const values = (side: 'in' | 'out') => new Map(pduSections(item, side).flatMap(s => s.rows.flat()).map(f => [f.key, f.value]));
  const before = values('in'), after = values('out');
  const changed = new Set<string>();
  if (!before.size) return changed;
  for (const [key, value] of after) if (!before.has(key) ? value !== undefined : before.get(key) !== value) changed.add(key);
  return changed;
}

// ---------------------------------------------------------------------------
// Evidence confidence (Phase 4 step status) — shown, never recomputed here
// ---------------------------------------------------------------------------

export const STATUS_LABEL: Record<Status, string> = {
  corroborated: 'Corroborated', observed: 'Observed', inferred: 'Inferred', unknown: 'Unknown',
};

/** Label and plain-language meaning of a step's evidence status, as recorded by Phase 4. */
export function confidence(step: Step, meanings?: Partial<Record<Status, string>>): {status: Status; label: string; meaning: string} {
  const status: Status = step.status in STATUS_LABEL ? step.status : 'unknown';
  return {status, label: STATUS_LABEL[status], meaning: meanings?.[status] ?? ''};
}
