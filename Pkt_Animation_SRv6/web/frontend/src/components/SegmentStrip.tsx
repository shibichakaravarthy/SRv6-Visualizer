import {Check} from 'lucide-react';
import type {FlowItem} from '../journey';
import {srv6View} from '../journey';

/** The SRv6 header of the current packet, drawn like the RFC 8986 notation "DA + (segment list; SL)":
 * the segment list in visiting order, the active segment highlighted, and what this device did. */
export function SegmentStrip({item}: {item?: FlowItem}) {
  if (!item) return null;
  const view = srv6View(item);
  if (!view) return null;   // no SRv6 header on this packet: nothing to show
  return <section className="segment-strip" aria-label="SRv6 header">
    <div className="strip-head">
      <span className={`op ${view.operation.toLowerCase()}`} title="What this device did with the SRv6 header">
        {view.operation}{view.behavior ? <small> {view.behavior}</small> : null}</span>
      <span className="strip-field" title="Destination address of the outer IPv6 header = the active segment">DA <b className="mono">{view.da}</b></span>
      <span className="strip-field" title="Segments Left: how many segments are still to be visited after the active one">SL <b>{view.sl}</b></span>
    </div>
    <ol className="chips" aria-label="Segment list in visiting order">
      {view.segments.map((c, i) => <li key={c.sid + i} className={`chip ${c.state}`}
        title={`${c.sid}${c.owner ? ` · SID of ${c.owner}` : ''} · ${c.state === 'done' ? 'already processed' : c.state === 'active' ? 'active segment (current destination)' : 'still to visit'}`}>
        <span className="n">{c.state === 'done' ? <Check size={11}/> : i + 1}</span>
        <span className="owner">{c.owner ?? '?'}</span><span className="sid mono">{c.sid}</span>
      </li>)}
    </ol>
    <p className="meaning">{view.meaning}</p>
  </section>;
}
