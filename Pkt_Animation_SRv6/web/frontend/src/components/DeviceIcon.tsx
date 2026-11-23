/** Network-diagram style icons (original inline SVG, no external assets), drawn the way network
 * engineers sketch topologies: router = cylinder with four arrows in an X, switch = flat box with
 * arrows both ways, firewall = brick wall, server = tower, PC = workstation, IDS = sensor appliance. */

export type DeviceKind = 'srv6-edge' | 'router' | 'ce-router' | 'switch' | 'pc' | 'server' | 'firewall' | 'ids';

export const KIND_LABEL: Record<DeviceKind, string> = {
  'srv6-edge': 'SRv6 edge router', 'router': 'Core router', 'ce-router': 'Customer edge router',
  'switch': 'Layer 2 switch', 'pc': 'PC', 'server': 'Server', 'firewall': 'Firewall', 'ids': 'Intrusion detection system',
};

/** Pick an icon from the device role recorded by Phase 4, refined by its name. */
export function deviceKind(id: string, role: string): DeviceKind {
  if (role === 'bridge') return 'switch';
  if (role === 'host') return /server/i.test(id) ? 'server' : 'pc';
  if (/firewall|^fw/i.test(id)) return 'firewall';
  if (/ids|ips/i.test(id)) return 'ids';
  if (/^edge|^pe\d/i.test(id)) return 'srv6-edge';
  if (/^ce\d/i.test(id)) return 'ce-router';
  return 'router';
}

/** A line from (x1,y1) to (x2,y2) with an arrow head at the end. */
function Arrow({x1, y1, x2, y2, color = '#fff'}: {x1: number; y1: number; x2: number; y2: number; color?: string}) {
  const angle = Math.atan2(y2 - y1, x2 - x1), size = 3.6, spread = 0.6;
  const left = `${x2 - size * Math.cos(angle - spread)},${y2 - size * Math.sin(angle - spread)}`;
  const right = `${x2 - size * Math.cos(angle + spread)},${y2 - size * Math.sin(angle + spread)}`;
  return <g stroke={color} strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" fill={color}>
    <line x1={x1} y1={y1} x2={x2} y2={y2}/><polygon points={`${x2},${y2} ${left} ${right}`}/>
  </g>;
}

/** Shared Aero-style finishes: a white gloss from the top and a left-to-right shade that makes
 * flat shapes look rounded. Drawn as transparent overlays on top of each shape. */
function Finish() {
  return <defs>
    <linearGradient id="w7-gloss" x1="0" y1="0" x2="0" y2="1">
      <stop offset="0" stopColor="#fff" stopOpacity=".75"/><stop offset=".55" stopColor="#fff" stopOpacity=".12"/>
      <stop offset="1" stopColor="#fff" stopOpacity="0"/></linearGradient>
    <linearGradient id="w7-shade" x1="0" y1="0" x2="1" y2="0">
      <stop offset="0" stopColor="#fff" stopOpacity=".28"/><stop offset=".45" stopColor="#fff" stopOpacity="0"/>
      <stop offset="1" stopColor="#000" stopOpacity=".25"/></linearGradient>
  </defs>;
}

/** Router: a cylinder seen from above, with two arrows pointing in and two pointing out. */
function Router({top, body, dark}: {top: string; body: string; dark: string}) {
  return <>
    <path d="M5 18v14c0 6.5 12 11 27 11s27-4.5 27-11V18Z" fill={body}/>
    <path d="M5 18v14c0 6.5 12 11 27 11s27-4.5 27-11V18Z" fill="url(#w7-shade)"/>
    <path d="M5 32c0 6.5 12 11 27 11s27-4.5 27-11" fill="none" stroke={dark} strokeWidth="1.2"/>
    <ellipse cx="32" cy="18" rx="27" ry="11" fill={top} stroke={dark} strokeWidth="1.2"/>
    <ellipse cx="32" cy="14.5" rx="22" ry="6.5" fill="url(#w7-gloss)"/>
    <Arrow x1={14} y1={11.5} x2={26} y2={16}/>
    <Arrow x1={50} y1={24.5} x2={38} y2={20}/>
    <Arrow x1={36} y1={15.5} x2={48} y2={11}/>
    <Arrow x1={28} y1={20.5} x2={16} y2={25}/>
  </>;
}

export function DeviceIcon({kind}: {kind: DeviceKind}) {
  return <svg className="equipment-icon" viewBox="0 0 64 48" role="img" aria-label={KIND_LABEL[kind]}>
    <title>{KIND_LABEL[kind]}</title>
    <Finish/>
    {kind === 'router' && <Router top="#4a9be0" body="#1f6db3" dark="#124a7d"/>}
    {kind === 'ce-router' && <Router top="#4fbfae" body="#24897a" dark="#145a50"/>}
    {kind === 'srv6-edge' && <>
      <Router top="#a77ce3" body="#6b35a8" dark="#45206f"/>
      <rect x="21" y="35" width="22" height="9" rx="2" fill="#fff" stroke="#45206f"/>
      <text x="32" y="42" textAnchor="middle" fontSize="7" fontWeight="700" fill="#45206f">SRv6</text>
    </>}
    {kind === 'switch' && <>
      <path d="M4 20 14 10h46L50 20Z" fill="#4a9be0" stroke="#124a7d" strokeWidth="1.2" strokeLinejoin="round"/>
      <path d="M50 20 60 10v16L50 36Z" fill="#124a7d"/>
      <rect x="4" y="20" width="46" height="16" fill="#1f6db3" stroke="#124a7d" strokeWidth="1.2"/>
      <rect x="4" y="20" width="46" height="16" fill="url(#w7-shade)"/>
      <path d="M4 20 14 10h46L50 20Z" fill="url(#w7-gloss)"/>
      <Arrow x1={14} y1={13} x2={44} y2={13}/>
      <Arrow x1={50} y1={17} x2={20} y2={17}/>
      {[10, 16, 22, 28, 34, 40].map(x => <rect key={x} x={x} y="29" width="4" height="3" rx=".5" fill="#9fd0f5"/>)}
    </>}
    {kind === 'firewall' && <>
      <path d="M6 14 14 7h44l-8 7Z" fill="#e8a37a" stroke="#8c3b17" strokeWidth="1"/>
      <path d="M50 14 58 7v30l-8 7Z" fill="#8c3b17"/>
      <rect x="6" y="14" width="44" height="30" fill="#c8552a" stroke="#8c3b17" strokeWidth="1"/>
      <rect x="6" y="14" width="44" height="30" fill="url(#w7-shade)"/>
      <rect x="6" y="14" width="44" height="13" fill="url(#w7-gloss)" opacity=".7"/>
      <path d="M6 21.5h44M6 29h44M6 36.5h44M17 14v7.5M28 14v7.5M39 14v7.5M11.5 21.5V29M22.5 21.5V29M33.5 21.5V29M44.5 21.5V29M17 29v7.5M28 29v7.5M39 29v7.5M11.5 36.5V44M22.5 36.5V44M33.5 36.5V44M44.5 36.5V44"
        stroke="#f6d2bd" strokeWidth="1.4"/>
    </>}
    {kind === 'server' && <>
      <path d="M18 9 24 4h22l-6 5Z" fill="#7d93a6"/>
      <path d="M40 9 46 4v35l-6 5Z" fill="#2a3b4a"/>
      <rect x="18" y="9" width="22" height="35" rx="1.5" fill="#3d5468"/>
      <rect x="18" y="9" width="22" height="35" rx="1.5" fill="url(#w7-shade)"/>
      {[13, 21, 29].map(y => <g key={y}><rect x="21" y={y} width="16" height="6" rx="1" fill="#5f7a90"/>
        <circle cx="24" cy={y + 3} r="1.3" fill="#7ee2a8"/><path d={`M27 ${y + 3}h8`} stroke="#c6d7e2" strokeWidth="1.2"/></g>)}
    </>}
    {kind === 'pc' && <>
      <rect x="8" y="5" width="40" height="27" rx="2.5" fill="#3d5468"/>
      <rect x="11.5" y="8.5" width="33" height="20" rx="1" fill="#8fd0f0"/>
      <path d="M11.5 8.5h33v8c-12 3-21 3-33 0Z" fill="url(#w7-gloss)"/>
      <path d="M14 25 22 17l6 5 9-9 6 6" fill="none" stroke="#fff" strokeOpacity=".7" strokeWidth="1.6"/>
      <path d="M28 32v5" stroke="#3d5468" strokeWidth="4"/>
      <path d="M16 38h24l4 5H12Z" fill="#5f7a90"/>
      <rect x="50" y="14" width="9" height="29" rx="1.5" fill="#3d5468"/><circle cx="54.5" cy="38" r="1.3" fill="#7ee2a8"/>
    </>}
    {kind === 'ids' && <>
      <path d="M4 18 12 11h48l-8 7Z" fill="#5c9cbf" stroke="#173f56" strokeWidth="1"/>
      <path d="M52 18 60 11v20l-8 7Z" fill="#173f56"/>
      <rect x="4" y="18" width="48" height="20" rx="1" fill="#2c5f7c" stroke="#173f56" strokeWidth="1"/>
      <rect x="4" y="18" width="48" height="20" rx="1" fill="url(#w7-shade)"/>
      <path d="M4 18 12 11h48l-8 7Z" fill="url(#w7-gloss)"/>
      <path d="M10 28s5-6.5 11-6.5S32 28 32 28s-5 6.5-11 6.5S10 28 10 28Z" fill="#fff"/>
      <circle cx="21" cy="28" r="3.6" fill="#2c5f7c"/><circle cx="22.2" cy="26.8" r="1.1" fill="#fff"/>
      <text x="42" y="31.5" textAnchor="middle" fontSize="9" fontWeight="800" fill="#fff">IDS</text>
    </>}
  </svg>;
}
