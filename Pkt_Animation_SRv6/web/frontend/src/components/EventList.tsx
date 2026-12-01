import {useEffect, useRef} from 'react';
import type {FlowItem} from '../journey';
import {actionKind, confidence, packetTag, visitNumber} from '../journey';
import type {Status} from '../types';

const ordinal = (n: number) => n === 2 ? '2nd' : n === 3 ? '3rd' : `${n}th`;

/** Packet Tracer-style event list for one ping: request rows then reply rows. Click a row to open its PDU. */
export function EventList({flow, current, onOpen, meanings}: {flow: FlowItem[]; current: number; onOpen: (index: number) => void;
  meanings?: Partial<Record<Status, string>>}) {
  const body = useRef<HTMLDivElement>(null);
  useEffect(() => {
    body.current?.querySelector<HTMLElement>('[aria-current="step"]')?.scrollIntoView({block: 'nearest'});
  }, [current, flow]);
  return <div className="event-list" ref={body}>
    <table>
      <thead><tr><th>Step</th><th>Device</th><th>Event</th><th>Packet</th><th>Evidence</th></tr></thead>
      <tbody>{flow.map((item, i) => {
        const firstReply = item.journey.direction === 'reply' && flow[i - 1]?.journey.direction === 'request';
        return <tr key={item.number} aria-current={i === current ? 'step' : undefined}
          className={`${i === current ? 'current' : ''} ${firstReply ? 'reply-start' : ''}`} onClick={() => onOpen(i)}>
          <td>{item.number}</td>
          <td><button className="row-button" onClick={e => {e.stopPropagation(); onOpen(i);}}>{item.step.node}</button>
            {visitNumber(flow, i) > 1 && <span className="visit-tag" title="This packet reaches this device again">{ordinal(visitNumber(flow, i))} visit</span>}</td>
          <td><span className={`event-kind ${actionKind(item.step)}`}>{item.step.action.label}</span></td>
          <td className={`mono packet-tag ${item.journey.direction}`}>{packetTag(item.journey)}</td>
          <td><EvidenceBadge {...confidence(item.step, meanings)}/></td>
        </tr>;
      })}</tbody>
    </table>
  </div>;
}

/** Small colour-coded label for how well the captures and installed state support a step. */
export function EvidenceBadge({status, label, meaning}: {status: Status; label: string; meaning: string}) {
  return <span className={`confidence ${status}`} title={meaning || label}>{label}</span>;
}
