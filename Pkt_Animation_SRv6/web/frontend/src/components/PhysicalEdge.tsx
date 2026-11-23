import {BaseEdge, type EdgeProps} from '@xyflow/react';

/** Where a cable plugs in: just on the outside of the round device ring (ring radius is 40 px,
 * see .icon-wrap::before). Every cable ends on the ring, whatever its direction. */
const PORT_RADIUS = 42;
/** Vertical extent of the device-name pill below the icon centre (see .device-name: top 79px, height 22px, centre at 31px). */
const PILL = {top: 48, bottom: 70};

/** A straight cable from ring to ring, with a port dot at both ends.
 * The active cable also shows its interface names next to the ports. */
export function PhysicalEdge(props: EdgeProps) {
  const data = props.data as {active: boolean; visited: boolean; sourcePort: string; targetPort: string;
    fill: {key: string; ms: number; reverse: boolean} | null};
  const dx = props.targetX - props.sourceX, dy = props.targetY - props.sourceY, length = Math.hypot(dx, dy) || 1;
  const ux = dx / length, uy = dy / length;              // unit direction from source to target
  const inset = Math.min(PORT_RADIUS, length / 2 - 1);   // never cross over on very short cables
  const a = {x: props.sourceX + ux * inset, y: props.sourceY + uy * inset};
  const b = {x: props.targetX - ux * inset, y: props.targetY - uy * inset};
  const path = `M ${a.x},${a.y} L ${b.x},${b.y}`;
  const centreLine = {forward: `M ${props.sourceX},${props.sourceY} L ${props.targetX},${props.targetY}`,
    reverse: `M ${props.targetX},${props.targetY} L ${props.sourceX},${props.sourceY}`};
  const state = data.active ? 'active' : data.visited ? 'visited' : '';
  // Interface names sit next to their port, on the side away from the resting envelope (top-right),
  // and slide further along the cable until they no longer cover the device-name pill.
  const flip = (-uy) - ux > 0 ? -1 : 1;
  const nx = -uy * flip, ny = ux * flip, side = 18;
  const place = (port: {x: number; y: number}, dirX: number, dirY: number, sign: number, centre: {x: number; y: number}, name: string) => {
    const pillHalf = name.length * 4.4 + 10;   // approx. half width of the name pill (14px bold text + padding)
    let along = 10, x = 0, y = 0;
    do {
      x = port.x + dirX * along + sign * nx * side; y = port.y + dirY * along + sign * ny * side;
      const rx = x - centre.x, ry = y - centre.y;   // label centre relative to the device centre
      const hitsPill = Math.abs(rx) < pillHalf + 18 && ry > PILL.top - 9 && ry < PILL.bottom + 9;
      if (!hitsPill) break;
      along += 4;
    } while (along < 90);
    return {x, y};
  };
  const labels = data.active ? [
    {...place(a, ux, uy, -1, {x: props.sourceX, y: props.sourceY}, props.source), text: data.sourcePort},
    {...place(b, -ux, -uy, 1, {x: props.targetX, y: props.targetY}, props.target), text: data.targetPort}] : [];
  return <>
    <BaseEdge id={props.id} path={path} className={`cable ${state} ${data.fill ? 'filling' : ''}`} interactionWidth={12}/>
    {/* The cable fills in step with the envelope. Both run centre to centre at constant speed, so the
        fill's head is always right under the envelope (the part inside the rings is hidden by the devices). */}
    {data.fill && <path key={data.fill.key} className="cable-fill" pathLength={1}
      d={data.fill.reverse ? centreLine.reverse : centreLine.forward} style={{animationDuration: `${data.fill.ms}ms`}}/>}
    <circle cx={a.x} cy={a.y} r={4} className={`port-dot ${state}`}/>
    <circle cx={b.x} cy={b.y} r={4} className={`port-dot ${state}`}/>
    {labels.map((l, i) => <g key={i} transform={`translate(${l.x},${l.y})`} className="port-label" pointerEvents="none">
      <rect x="-18" y="-9" width="36" height="18" rx="9"/><text textAnchor="middle" dominantBaseline="central">{l.text}</text></g>)}
  </>;
}
