import {useEffect, useMemo, useState} from 'react';
import {Send, Loader2} from 'lucide-react';
import type {Device, Json, Studio} from '../types';

const STAGES: Record<string, string> = {
  routing: 'Checking routing…', capture: 'Capturing and pinging…', parse: 'Reading captures…',
  journeys: 'Reconstructing journeys…', complete: 'Done', error: 'Failed',
};

/** Compact ping composer: runs REAL ICMPv6 pings in the lab through the backend job. */
export function LivePing({devices, onResult}: {devices: Device[]; onResult: (data: Studio) => void}) {
  const endpoints = useMemo(() => devices.filter(d => d.role !== 'bridge')
    .flatMap(d => d.addresses.map(a => ({node: d.id, role: d.role, address: a.address}))), [devices]);
  const hosts = useMemo(() => devices.filter(d => d.role === 'host'), [devices]);
  const [source, setSource] = useState('client1'), [target, setTarget] = useState(''), [count, setCount] = useState(4);
  const [job, setJob] = useState<Json>({stage: 'idle'}), [available, setAvailable] = useState(false);
  const [error, setError] = useState(''), [submitted, setSubmitted] = useState(false), [loaded, setLoaded] = useState<string | null | undefined>(undefined);
  useEffect(() => {
    if (!target) setTarget(endpoints.find(e => e.node === 'webserver')?.address || endpoints.find(e => e.role === 'host')?.address || '');
  }, [endpoints, target]);
  useEffect(() => {
    let cancelled = false;
    const poll = async () => {
      try {
        const response = await fetch('/api/job');
        if (!response.ok) throw new Error('offline');
        const next = await response.json();
        if (cancelled) return;
        setAvailable(true); setJob(next);
        // A job that had already finished before this page opened is only remembered: the page
        // loads the newest saved capture from /api/studio instead. Jobs finishing later are loaded.
        if (loaded === undefined) setLoaded(next.stage === 'complete' ? next.id : null);
        else if (next.stage === 'complete' && next.id !== loaded && (next.dataset || next.dataset_ready)) {
          // The poll omits the large finished dataset; fetch it once for this job.
          const dataset = next.dataset ?? await (await fetch('/api/job?full=1')).json().then((j: Json) => j.id === next.id ? j.dataset : null);
          if (cancelled || !dataset) return;
          setLoaded(next.id); onResult(dataset);
        }
      } catch {if (!cancelled) setAvailable(false);}
    };
    void poll();
    const timer = setInterval(poll, 1500);
    return () => {cancelled = true; clearInterval(timer);};
  }, [loaded, onResult]);
  async function send() {
    setSubmitted(true); setError('');
    try {
      const response = await fetch('/api/ping', {method: 'POST', headers: {'Content-Type': 'application/json'},
        body: JSON.stringify({source, destination: target, count})});
      const result = await response.json();
      if (!response.ok) throw new Error(result.error || 'Unable to start ping');
      setJob(result);
    } catch (e) {setError(e instanceof Error ? e.message : String(e));} finally {setSubmitted(false);}
  }
  const busy = Boolean(job.busy) || submitted;
  const status = error || (job.stage === 'error' ? job.message : busy ? STAGES[job.stage] || 'Working…' :
    available ? 'Live lab ready' : 'Replay only (live server not running)');
  const notReady = (job.checks || []).filter((c: Json) => !c.ready);
  return <form className="ping-bar" aria-label="Ping controls" onSubmit={e => {e.preventDefault(); void send();}}>
    <label>Source<select aria-label="Ping source" value={source} disabled={busy} onChange={e => setSource(e.target.value)}>
      {hosts.map(d => <option key={d.id} value={d.id}>{d.id}</option>)}
      <optgroup label="Routers">{devices.filter(d => d.role === 'router').map(d => <option key={d.id} value={d.id}>{d.id}</option>)}</optgroup>
    </select></label>
    <label>Destination<select aria-label="Ping destination" value={target} disabled={busy} onChange={e => setTarget(e.target.value)}>
      {endpoints.filter(e => e.role === 'host').map(e => <option key={e.address} value={e.address}>{e.node} ({e.address})</option>)}
      <optgroup label="Router addresses">{endpoints.filter(e => e.role === 'router').map(e =>
        <option key={e.address} value={e.address}>{e.node} ({e.address})</option>)}</optgroup>
    </select></label>
    <label>Count<select aria-label="Ping count" value={count} disabled={busy} onChange={e => setCount(Number(e.target.value))}>
      {[1, 2, 3, 4, 5].map(n => <option key={n}>{n}</option>)}</select></label>
    <button type="submit" className="primary" disabled={!available || busy || !source || !target}>
      {busy ? <Loader2 size={15} className="spin"/> : <Send size={15}/>}Ping</button>
    <span className={`job-status ${job.stage === 'error' || error ? 'bad' : ''}`} role="status" title={job.message || ''}>{status}
      {notReady.length > 0 && job.stage === 'error' && <small> ({notReady.length} routers not ready: {notReady.slice(0, 3).map((c: Json) => c.node).join(', ')})</small>}</span>
  </form>;
}
