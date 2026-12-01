import assert from 'node:assert/strict';
import {test} from 'node:test';
import {readFileSync} from 'node:fs';
import {confidence, srv6View, actionBadge, arrivesEncapsulated, changedFields, layerStops, osiLayers, packetTag, pduSections, pingFlow, stepForNode, visitNumber} from './journey.ts';
import type {Studio} from './types.ts';

// A fixed, real SRv6 capture (client1 -> webserver, 4 pings), independent of the latest live ping.
const studio = JSON.parse(readFileSync(new URL('../fixtures/studio-srv6.json', import.meta.url), 'utf8')) as Studio;
const data = studio.journeys;
const flow = pingFlow(data, data.pings[0]);
const find = (code: string) => flow.find(f => f.step.action.code === code)!;

test('one ping is one flow: request steps then reply steps, numbered continuously', () => {
  const ping = data.pings[0];
  const request = data.journeys.find(j => j.id === ping.request)!;
  const reply = data.journeys.find(j => j.id === ping.reply);
  assert.equal(flow.length, request.steps.length + (reply?.steps.length ?? 0));
  assert.deepEqual(flow.map(f => f.number), flow.map((_, i) => i + 1));
  assert.equal(packetTag(flow[0].journey), `Req #${ping.sequence}`);
  if (reply) assert.equal(packetTag(flow.at(-1)!.journey), `Rep #${ping.sequence}`);
});

test('journeys move only between neighbours on declared links', () => {
  const links = new Map(studio.topology.links.map(l => [l.id, l]));
  for (const journey of data.journeys) {
    journey.steps.forEach((step, i) => {
      if (i === 0) return assert.equal(step.link_in, null);
      const link = links.get(step.link_in!.id);
      assert.ok(link, `step ${step.step} uses an undeclared link`);
      assert.deepEqual(new Set([link!.source, link!.target]), new Set([journey.steps[i - 1].node, step.node]));
    });
  }
});

test('OSI layers: sender has no In side, switch stops at layer 2, router reaches layer 3', () => {
  assert.ok(osiLayers(flow[0]).in.every(c => c === null));
  const sw = osiLayers(find('l2_switch'));
  assert.ok(sw.in[1] && sw.in[2] === null);
  const end = find('srv6_end');
  const osi = osiLayers(end);
  assert.match(osi.in[0]!, new RegExp(`Port ${end.step.in_interface}`));
  assert.match(osi.in[2]!, /SRH Segments Left: \d/);
  assert.ok(osi.in.slice(3).every(c => c === null));
});

test('layer stops go up the In side and down the Out side with recorded values', () => {
  const end = find('srv6_end');
  const stops = layerStops(end);
  assert.deepEqual(stops.map(s => `${s.side}${s.layer}`), ['in1', 'in2', 'in3', 'out3', 'out2', 'out1']);
  const out3 = stops.find(s => s.side === 'out' && s.layer === 3)!.lines.join(' ');
  assert.match(out3, new RegExp(`from ${end.step.srv6!.before!.segments_left} to ${end.step.srv6!.after!.segments_left}`));
});

test('PDU details: SRH diagram marks the active segment and outbound changes are flagged', () => {
  const end = find('srv6_end');
  const srh = pduSections(end, 'out').find(s => s.key === 'srh')!;
  const active = srh.rows.flat().filter(f => f.active);
  assert.equal(active.length, 1);
  assert.equal(active[0].value, end.step.headers.after![0].dst);
  const changed = changedFields(end);
  assert.ok(changed.has('srh.sl') && changed.has('outer.dst') && changed.has('outer.hl'));
  assert.ok(!changed.has('orig.src') && !changed.has('icmp.seq'));
  const encap = changedFields(find('srv6_encap'));
  assert.ok(encap.has('outer.dst'), 'the new outer header counts as added');
  assert.deepEqual(pduSections(flow[0], 'in'), []);
});

test('clicking a device picks its latest visit up to the current row', () => {
  const repeated = flow.find((f, i) => flow.findIndex(g => g.step.node === f.step.node) !== i)!;
  const visits = flow.map((f, i) => f.step.node === repeated.step.node ? i : -1).filter(i => i >= 0);
  assert.equal(stepForNode(flow, repeated.step.node, flow.length - 1), visits.at(-1));
  assert.equal(stepForNode(flow, repeated.step.node, visits[0]), visits[0]);
  assert.equal(stepForNode(flow, 'not-a-node', 3), -1);
});

test('repeat visits are counted per packet, and equal-cost paths only when the route lists several', () => {
  const counts = flow.map((_, i) => visitNumber(flow, i));
  flow.forEach((f, i) => {
    const before = flow.slice(0, i).filter(g => g.journey === f.journey && g.step.node === f.step.node).length;
    assert.equal(counts[i], before + 1);
  });
  for (const item of flow) {
    const text = layerStops(item).flatMap(s => s.lines).join(' ');
    const devices: string[] = item.step.evidence.routes.at(-1)?.devices ?? [];
    const mentions = text.includes('equal-cost paths');
    if (mentions) assert.ok(devices.length > 1 && ['ipv6_forward', 'srv6_end'].includes(item.step.action.code));
  }
});

test('arrival badges and envelope colour come from recorded headers', () => {
  const end = find('srv6_end');
  assert.equal(actionBadge(end.step), `SID · SL ${end.step.srv6!.before!.segments_left}→${end.step.srv6!.after!.segments_left}`);
  assert.equal(actionBadge(find('srv6_encap').step), '+ SRv6 header');
  assert.equal(arrivesEncapsulated(flow[0].step), false);
  assert.equal(arrivesEncapsulated(end.step), true);
});

test('with the segment list in physical order, no packet visits a device twice', () => {
  for (const journey of data.journeys) {
    const nodes = journey.steps.map(s => s.node);
    assert.equal(new Set(nodes).size, nodes.length, `${journey.id}: ${nodes.join(' > ')}`);
  }
});

test('SRv6 strip: PUSH, NEXT and POP follow the recorded SRH, segments in visiting order', () => {
  assert.equal(srv6View(flow[0]), null, 'the client sends plain IPv6');
  const push = srv6View(find('srv6_encap'))!;
  assert.equal(push.operation, 'PUSH');
  assert.equal(push.segments[0].state, 'active');
  assert.equal(push.segments[0].sid, push.da);
  assert.ok(push.segments.slice(1).every(c => c.state === 'next'));
  const endItem = find('srv6_end'), next = srv6View(endItem)!;
  assert.equal(next.operation, 'NEXT');
  assert.equal(next.sl, endItem.step.srv6!.after!.segments_left);
  assert.equal(next.segments.find(c => c.state === 'active')!.sid, endItem.step.headers.after![0].dst);
  assert.equal(next.segments.find(c => c.owner === endItem.step.node)!.state, 'done');
  const pop = srv6View(find('srv6_decap'))!;
  assert.equal(pop.operation, 'POP');
  assert.ok(pop.segments.every(c => c.state === 'done'));
  assert.ok(pop.segments.every(c => c.owner), 'every SID owner is known from the recorded routes');
});

/** The same step with no installed-route confirmation (as Phase 4 records when OCP is not matched). */
const unconfirmed = (code: string) => {
  const item = structuredClone(find(code));
  item.step.action.srv6_behavior = null;
  item.step.five_levels.OCP = 'not_found';
  return item;
};

test('SRv6 behaviour names appear only when Phase 4 matched an installed route (audit H3)', () => {
  assert.equal(srv6View(find('srv6_encap'))!.behavior, 'H.Encaps');
  assert.equal(srv6View(find('srv6_end'))!.behavior, 'End');
  assert.equal(srv6View(find('srv6_decap'))!.behavior, 'End.DX6');
  for (const code of ['srv6_encap', 'srv6_end', 'srv6_decap']) {
    const item = unconfirmed(code);
    const view = srv6View(item)!;
    assert.equal(view.behavior, '', `${code} must not invent a behaviour name`);
    assert.match(view.meaning, /No installed SRv6 route/);
    const text = layerStops(item).flatMap(s => s.lines).join(' ');
    assert.doesNotMatch(text, /H\.Encaps|End\.DX6|\(End\)/);
    assert.doesNotMatch(text, /matches an installed|is an installed local/);
  }
  assert.doesNotMatch(srv6View(unconfirmed('srv6_end'))!.meaning, /own SID/);
});

test('"final segment" is stated only when Segments Left was recorded as 0', () => {
  const item = structuredClone(find('srv6_decap'));
  assert.equal(item.step.srv6!.before!.segments_left, 0);
  assert.match(layerStops(item).flatMap(s => s.lines).join(' '), /final segment/);
  item.step.srv6!.before!.segments_left = 2;
  assert.doesNotMatch(layerStops(item).flatMap(s => s.lines).join(' '), /final segment/);
  assert.doesNotMatch(srv6View(item)!.meaning, /Last segment reached/);
});

test('hop limit lines quote both captured values instead of assuming a decrement', () => {
  const hop = find('ipv6_forward');
  const b = hop.step.headers.before![0].hop_limit, a = hop.step.headers.after![0].hop_limit;
  assert.match(layerStops(hop).flatMap(s => s.lines).join(' '), new RegExp(`from ${b} to ${a}`));
});

test('evidence confidence shows the recorded Phase 4 status and its meaning', () => {
  const step = find('srv6_end').step;
  const c = confidence(step, data.status_meaning);
  assert.equal(c.status, step.status);
  assert.equal(c.label, step.status[0].toUpperCase() + step.status.slice(1));
  assert.equal(c.meaning, data.status_meaning![step.status]);
  assert.equal(confidence({...step, status: 'bogus' as never}).status, 'unknown');
});
