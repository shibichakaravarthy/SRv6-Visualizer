import type {Device, Link} from './types';

const endpoint = (node: Device) => ['host', 'client', 'server'].includes(node.role);
const compare = (a: Device, b: Device) => a.id.localeCompare(b.id, undefined, {numeric: true});

// Generous spacing so devices and cables stay clearly separated.
const ROW_GAP = 170;      // vertical distance between devices in one column
const COLUMN_GAP = 220;   // horizontal distance between columns
const MESH_GAP = 270;     // extra room where two multi-device columns are fully meshed

/** Hand-arranged layout for this lab (the arrangement chosen in the UI). Values are icon
 * positions in canvas pixels. Used whenever every device of the topology is listed here;
 * any other topology falls back to the automatic closLayout() below. */
const LAB_LAYOUT: Record<string, {x: number; y: number}> = {
  'client1': {x: 0, y: 0}, 'client2': {x: 0, y: 170}, 'client3': {x: 0, y: 340},
  'sw1': {x: 220, y: 170}, 'ce1': {x: 220, y: 340}, 'edge1': {x: 220, y: 510}, 'ids1': {x: 220, y: 680},
  'R1': {x: 445, y: 600}, 'R4': {x: 445, y: 775},
  'R2': {x: 695, y: 510}, 'R3': {x: 695, y: 700}, 'R7': {x: 695, y: 875},
  'R5': {x: 990, y: 430}, 'R6': {x: 990, y: 610}, 'R8': {x: 990, y: 775}, 'R9': {x: 990, y: 945},
  'firewall': {x: 1215, y: 680}, 'edge4': {x: 1215, y: 510}, 'ce2': {x: 1215, y: 340}, 'sw2': {x: 1215, y: 170},
  'backup-server': {x: 1435, y: 0}, 'cloudserver': {x: 1435, y: 170}, 'webserver': {x: 1435, y: 340},
};

/** Default drawing positions: the hand-arranged lab layout when it fits, else the automatic one. */
export function defaultLayout(devices: Device[], links: Link[]): Record<string, {x: number; y: number}> {
  if (devices.every(d => LAB_LAYOUT[d.id])) return Object.fromEntries(devices.map(d => [d.id, LAB_LAYOUT[d.id]]));
  return closLayout(devices, links);
}

type Slot = {nodes: Device[]; run: boolean};

/** Drawing positions only: levels are hop distance from the client side, never inferred links.
 *
 * Devices are grouped by hop distance (BFS level). A chain of single-device levels (e.g.
 * sw1 -> ce1 -> edge1 -> ids1) is drawn as one VERTICAL column instead of many horizontal
 * columns, alternating downward then upward. The result is a compact U-shape that fits the
 * canvas at a readable zoom while keeping wide gaps between devices. */
export function closLayout(devices: Device[], links: Link[]): Record<string, {x: number; y: number}> {
  const known = new Map(devices.map(node => [node.id, node]));
  const neighbors = new Map(devices.map(node => [node.id, new Set<string>()]));
  for (const link of links) {
    if (!known.has(link.source) || !known.has(link.target)) continue;
    neighbors.get(link.source)!.add(link.target);
    neighbors.get(link.target)!.add(link.source);
  }
  // Start from a client-facing boundary, independently of Docker's discovery order.
  const rank = (node: Device) => /client|^pc\d/i.test(node.id) ? 0 : endpoint(node) ? 1 : 2;
  const ordered = [...devices].sort((a, b) => rank(a) - rank(b) || compare(a, b));
  const positions: Record<string, {x: number; y: number}> = {};
  let top = 0;
  for (const root of ordered) {
    if (positions[root.id]) continue;
    const levels = new Map<string, number>([[root.id, 0]]);
    if (endpoint(root)) {  // Hosts on the same access device share the first column.
      for (const access of neighbors.get(root.id)!) {
        for (const peer of neighbors.get(access)!) if (endpoint(known.get(peer)!)) levels.set(peer, 0);
      }
    }
    const queue = [...levels.keys()];
    for (let i = 0; i < queue.length; i++) {
      for (const next of neighbors.get(queue[i])!) {
        if (!levels.has(next)) {levels.set(next, levels.get(queue[i])! + 1); queue.push(next);}
      }
    }
    const byLevel = new Map<number, Device[]>();
    for (const [id, level] of levels) byLevel.set(level, [...(byLevel.get(level) || []), known.get(id)!]);
    const sorted = [...byLevel.keys()].sort((a, b) => a - b).map(l => byLevel.get(l)!.sort(compare));

    // Merge consecutive single-device levels into vertical runs.
    const slots: Slot[] = [];
    for (const column of sorted) {
      const last = slots[slots.length - 1];
      if (column.length === 1 && last?.run) last.nodes.push(column[0]);
      else slots.push({nodes: [...column], run: column.length === 1});
    }
    for (const slot of slots) if (slot.run && slot.nodes.length < 2) slot.run = false;

    const tallest = Math.max(...slots.map(s => s.nodes.length));
    const middle = top + (tallest - 1) * ROW_GAP / 2;
    let x = 0, runCount = 0;
    slots.forEach((slot, i) => {
      if (slot.run) {
        // Alternate direction: first chain goes down, the next one comes back up.
        const down = runCount++ % 2 === 0;
        const span = (slot.nodes.length - 1) * ROW_GAP;
        slot.nodes.forEach((node, j) => {
          positions[node.id] = {x, y: middle - span / 2 + (down ? j : slot.nodes.length - 1 - j) * ROW_GAP};
        });
      } else {
        // Centre a column on the chain end it attaches to, otherwise on the middle line.
        const anchor = [slots[i - 1], slots[i + 1]].find(s => s?.run);
        let centre = middle;
        if (anchor) {
          const linked = anchor.nodes.find(n => slot.nodes.some(m => neighbors.get(m.id)!.has(n.id)));
          if (linked && positions[linked.id]) centre = positions[linked.id].y;
          else if (linked) {
            const down = runCount % 2 === 0, index = anchor.nodes.indexOf(linked);
            const span = (anchor.nodes.length - 1) * ROW_GAP;
            centre = middle - span / 2 + (down ? index : anchor.nodes.length - 1 - index) * ROW_GAP;
          }
        }
        slot.nodes.forEach((node, j) => {
          positions[node.id] = {x, y: centre + (j - (slot.nodes.length - 1) / 2) * ROW_GAP};
        });
      }
      const next = slots[i + 1];
      x += !slot.run && next && !next.run && slot.nodes.length > 1 && next.nodes.length > 1 ? MESH_GAP : COLUMN_GAP;
    });
    top += tallest * ROW_GAP + 200;
  }
  return positions;
}
