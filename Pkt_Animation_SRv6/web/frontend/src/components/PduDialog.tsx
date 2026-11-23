import {useEffect, useMemo, useRef, useState} from 'react';
import {ChevronRight} from 'lucide-react';
import type {FlowItem, Section} from '../journey';
import {changedFields, layerStops, osiLayers, pduSections} from '../journey';

type Tab = 'osi' | 'in' | 'out';

/** Packet Tracer-style "PDU Information at Device" window for one event. */
export function PduDialog({item, onClose}: {item: FlowItem; onClose: () => void}) {
  const dialog = useRef<HTMLDialogElement>(null);
  const [tab, setTab] = useState<Tab>('osi');
  const stops = useMemo(() => layerStops(item), [item]);
  const [stop, setStop] = useState(0);
  useEffect(() => {dialog.current?.showModal();}, []);
  const {step, journey} = item;
  const osi = osiLayers(item);
  const current = stops[stop];
  const hasIn = Boolean(step.headers.before?.length), hasOut = Boolean(step.headers.after?.length);
  return <dialog ref={dialog} className="pdu" aria-label={`PDU Information at Device: ${step.node}`} onCancel={onClose}
    onClick={e => {if (e.target === dialog.current) onClose();}}>
    <div className="window active pdu-window">
    <div className="title-bar"><div className="title-bar-text">PDU Information at Device: {step.node}</div>
      <div className="title-bar-controls"><button aria-label="Close" onClick={onClose}/></div></div>
    <div className="window-body pdu-window-body">
    <menu className="pdu-tabs" role="tablist">
      {([['osi', 'OSI Model', true], ['in', 'Inbound PDU Details', hasIn], ['out', 'Outbound PDU Details', hasOut]] as const).map(([key, label, enabled]) =>
        <button key={key} role="tab" aria-selected={tab === key} disabled={!enabled} onClick={() => setTab(key)}>{label}</button>)}
    </menu>
    <div className="pdu-body">
      {tab === 'osi' && <>
        <div className="pdu-info">
          <div>At Device: {step.node}</div>
          <div>Source: {journey.src_node ?? journey.packet.src}</div>
          <div>Destination: {journey.dst_node ?? journey.packet.dst}</div>
        </div>
        <div className="osi">
          {(['in', 'out'] as const).map(side => <div key={side} className="osi-col">
            <h3>{side === 'in' ? 'In Layers' : 'Out Layers'}</h3>
            {[7, 6, 5, 4, 3, 2, 1].map(layer => {
              const text = osi[side][layer - 1];
              const selected = current?.side === side && current.layer === layer;
              const index = stops.findIndex(s => s.side === side && s.layer === layer);
              return <button key={layer} className={`osi-cell ${text ? '' : 'unused'} ${selected ? 'selected' : ''}`}
                disabled={index < 0} onClick={() => setStop(index)}>Layer{text ? ` ${layer}: ${text}` : layer}</button>;
            })}
          </div>)}
          <ChevronRight className="osi-arrow" size={28} aria-hidden/>
        </div>
        <ol className="osi-story" start={1} aria-live="polite">
          {current ? current.lines.map((line, i) => <li key={i}>{line}</li>) : <li>No layer information for this event.</li>}
        </ol>
        <div className="osi-nav">
          <button onClick={() => setStop(s => Math.max(0, s - 1))} disabled={stop === 0}>&lt;&lt; Previous Layer</button>
          <button onClick={() => setStop(s => Math.min(stops.length - 1, s + 1))} disabled={stop >= stops.length - 1}>Next Layer &gt;&gt;</button>
        </div>
      </>}
      {tab !== 'osi' && <PduFormats sections={pduSections(item, tab)} changed={tab === 'out' ? changedFields(item) : new Set()}/>}
    </div>
    </div>
    </div>
  </dialog>;
}

function PduFormats({sections, changed}: {sections: Section[]; changed: Set<string>}) {
  return <div className="pdu-formats">
    <h4>PDU Formats{changed.size ? <span className="changed-key"> · highlighted fields were changed by this device</span> : null}</h4>
    {sections.map(section => <section key={section.key + section.title} className="pdu-section">
      <div className="pdu-section-title"><u>{section.title}</u><span>{section.unit === 'bits' ? 'Bits' : 'Bytes'}</span></div>
      <div className="ruler" style={{gridTemplateColumns: `repeat(${section.width}, 1fr)`}}>
        {(section.unit === 'bits' ? [0, 4, 8, 16, 20, 24] : [0, 4, 8]).map(n =>
          <span key={n} style={{gridColumn: `${n + 1} / span 2`}}>{n}</span>)}
      </div>
      {section.rows.map((row, r) => <div key={r} className="field-row" style={{gridTemplateColumns: `repeat(${section.width}, 1fr)`}}>
        {row.map(f => <div key={f.key} style={{gridColumn: `span ${f.span}`}}
          className={`field ${f.tall ? 'tall' : ''} ${f.active ? 'active' : ''} ${changed.has(f.key) ? 'changed' : ''} ${f.value === undefined ? 'novalue' : ''}`}>
          {f.label}{f.value !== undefined ? `:${f.value}` : ''}</div>)}
      </div>)}
      {section.note && <p className="pdu-note">{section.note}</p>}
    </section>)}
  </div>;
}
