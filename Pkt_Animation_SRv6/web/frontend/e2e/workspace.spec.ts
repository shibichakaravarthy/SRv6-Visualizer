import {test, expect, type Page} from '@playwright/test';
import {readFileSync} from 'node:fs';
import {resolve} from 'node:path';

// A fixed, real SRv6 capture (client1 -> webserver, 4 pings) exported by web/backend/main.py.
// The tests serve it through /api/studio so they never depend on whichever ping was captured last.
const studio = JSON.parse(readFileSync(resolve('fixtures/studio-srv6.json'), 'utf8'));
const journeys = studio.journeys.journeys as any[];
const ping1 = studio.journeys.pings[0];
const request1 = journeys.find(j => j.id === ping1.request);
const reply1 = journeys.find(j => j.id === ping1.reply);
const flow1 = [...request1.steps, ...(reply1?.steps ?? [])];
const srv6End = flow1.findIndex((s: any) => s.action.code === 'srv6_end');

async function open(page: Page, data: any = studio, job: any = {stage: 'idle', busy: false}) {
  await page.route('**/api/job', route => route.fulfill({json: job}));
  await page.route('**/api/studio', route => data ? route.fulfill({json: data}) : route.fulfill({status: 404, json: {}}));
  await page.goto('/');
}
const rows = (page: Page) => page.locator('.event-list tbody tr');
const currentRow = (page: Page) => page.locator('.event-list tr[aria-current="step"]');
const pdu = (page: Page) => page.locator('dialog.pdu');

test('topology and one-flow event list with per-step evidence badges, without a status legend', async ({page}) => {
  const errors: string[] = [];
  page.on('pageerror', e => errors.push(e.message));
  page.on('console', m => {if (m.type() === 'error' && !m.text().includes('404')) errors.push(m.text());});
  await open(page);
  await expect(page.getByRole('heading', {name: 'SRv6 Packet Studio'})).toBeVisible();
  await expect(page.locator('.react-flow__node')).toHaveCount(studio.topology.nodes.length);
  await expect(page.locator('.react-flow__edge')).toHaveCount(studio.topology.links.length);
  await expect(page.getByRole('tab', {name: /^Ping #/})).toHaveCount(studio.journeys.pings.length);
  await expect(rows(page)).toHaveCount(flow1.length);           // request + reply in one list
  await expect(rows(page).first()).toContainText('Req #1');
  await expect(rows(page).last()).toContainText('Rep #1');
  await expect(page.getByRole('button', {name: 'Echo Reply'})).toHaveCount(0);
  // One small evidence badge per row (audit H2), but still no status legend or headline.
  await expect(rows(page).locator('.confidence')).toHaveCount(flow1.length);
  await expect(rows(page).first().locator('.confidence')).toHaveText(/^(Corroborated|Observed|Inferred|Unknown)$/);
  await expect(page.locator('.status-dot')).toHaveCount(0);
  await expect(pdu(page)).toHaveCount(0);
  expect(errors).toEqual([]);
  await page.screenshot({path: test.info().outputPath('studio.png'), fullPage: true});
});

test('next/previous keep the event list and highlighted device in sync', async ({page}) => {
  await open(page);
  await page.getByRole('button', {name: 'Next step'}).click();
  await page.getByRole('button', {name: 'Next step'}).click();
  await expect(currentRow(page)).toContainText(flow1[2].node);
  await expect(page.locator('.device.active')).toContainText(flow1[2].node);
  await expect(page.locator('.cable.active')).toHaveCount(1);
  await page.getByRole('button', {name: 'Previous step'}).click();
  await expect(currentRow(page)).toContainText(flow1[1].node);
  await expect(page.getByText(`Step 2 / ${flow1.length}`)).toBeVisible();
});

test('clicking a step opens the PDU window with In/Out layers and a layer walk', async ({page}) => {
  await open(page);
  await rows(page).nth(srv6End).click();
  const step = flow1[srv6End];
  await expect(pdu(page)).toBeVisible();
  await expect(pdu(page)).toContainText(`PDU Information at Device: ${step.node}`);
  await expect(pdu(page)).toContainText('In Layers');
  await expect(pdu(page)).toContainText('Out Layers');
  await expect(pdu(page).locator('.osi-cell.selected')).toContainText(`Layer 1: Port ${step.in_interface}`);
  await expect(pdu(page).locator('.osi-story')).toContainText(`${step.in_interface} receives the frame.`);
  for (let i = 0; i < 3; i++) await pdu(page).getByRole('button', {name: 'Next Layer >>'}).click();
  await expect(pdu(page).locator('.osi-story')).toContainText(
    `Segments Left is decremented from ${step.srv6.before.segments_left} to ${step.srv6.after.segments_left}`);
  await pdu(page).getByRole('button', {name: 'Close'}).click();
  await expect(pdu(page)).toHaveCount(0);
});

test('the PDU window shows the step status and keeps evidence details collapsed', async ({page}) => {
  await open(page);
  await rows(page).nth(srv6End).click();
  const step = flow1[srv6End];
  const label = step.status[0].toUpperCase() + step.status.slice(1);
  await expect(pdu(page).locator('.pdu-info .confidence')).toHaveText(label);
  const details = pdu(page).locator('details.evidence-details');
  await expect(details).not.toHaveAttribute('open', /.*/);
  await expect(details.locator('table.levels')).toBeHidden();
  await details.locator('summary').click();
  await expect(details.locator('table.levels tr')).toHaveCount(5);
  await expect(details).toContainText(`OCP${step.five_levels.OCP}`);
  await expect(details).toContainText(step.explanation);
  await expect(details).toContainText(`${step.evidence.ingress.capture_file} frame ${step.evidence.ingress.frame}`);
});

test('outbound PDU details highlight the fields this device changed', async ({page}) => {
  await open(page);
  await rows(page).nth(srv6End).click();
  await pdu(page).getByRole('tab', {name: 'Outbound PDU Details'}).click();
  const step = flow1[srv6End];
  await expect(pdu(page).locator('.field.changed', {hasText: `SEGMENTS LEFT:${step.srv6.after.segments_left}`})).toHaveCount(1);
  await expect(pdu(page).locator('.field.active', {hasText: step.headers.after[0].dst})).toHaveCount(1);
  await pdu(page).getByRole('tab', {name: 'Inbound PDU Details'}).click();
  await expect(pdu(page).locator('.field.changed')).toHaveCount(0);
  await expect(pdu(page).locator('.field', {hasText: `SEGMENTS LEFT:${step.srv6.before.segments_left}`})).toHaveCount(1);
});

test('sender has no inbound PDU; receiver has no outbound PDU', async ({page}) => {
  await open(page);
  await rows(page).first().click();
  await expect(pdu(page).getByRole('tab', {name: 'Inbound PDU Details'})).toBeDisabled();
  await pdu(page).getByRole('button', {name: 'Close'}).click();
  await rows(page).nth(request1.steps.length - 1).click();
  await expect(pdu(page).getByRole('tab', {name: 'Outbound PDU Details'})).toBeDisabled();
});

test('playback runs from the request into the reply as one flow', async ({page}) => {
  await open(page);
  await rows(page).nth(request1.steps.length - 2).click();
  await pdu(page).getByRole('button', {name: 'Close'}).click();
  await page.getByRole('button', {name: 'Play'}).click();
  await expect(currentRow(page)).toContainText('Rep #1', {timeout: 8000});
  await page.getByRole('button', {name: 'Pause'}).click();
  const text = await page.locator('.step-count').textContent();
  await page.waitForTimeout(2500);
  await expect(page.locator('.step-count')).toHaveText(text!);
});

test('clicking a device on the canvas selects its step without opening the PDU', async ({page}) => {
  await open(page);
  const target = flow1[4];
  await page.locator('.react-flow__node').filter({has: page.locator('.device-name', {hasText: new RegExp(`^${target.node}$`)})}).click();
  await expect(currentRow(page)).toContainText(target.node);
  await expect(pdu(page)).toHaveCount(0);
});

test('the envelope glides continuously along the cable between devices', async ({page}) => {
  await open(page);
  await page.getByRole('button', {name: 'Next step'}).click();
  const xs: number[] = [];
  for (let i = 0; i < 10; i++) {
    xs.push(await page.locator('.mover').evaluate(e => new DOMMatrix(getComputedStyle(e).transform).m41));
    await page.waitForTimeout(110);
  }
  expect(new Set(xs.map(x => Math.round(x))).size).toBeGreaterThan(4);
  const jumps = xs.slice(1).map((x, i) => Math.abs(x - xs[i]));
  expect(Math.max(...jumps)).toBeLessThan(Math.abs(xs.at(-1)! - xs[0]) * 0.6 + 1);
});

test('missing reply evidence is shown as missing, not invented', async ({page}) => {
  const data = structuredClone(studio);
  const ping = data.journeys.pings[0];
  data.journeys.journeys = data.journeys.journeys.filter((j: any) => j.id !== ping.reply);
  ping.reply = null; ping.status = 'no_reply_captured';
  const req = data.journeys.journeys.find((j: any) => j.id === ping.request);
  req.steps = req.steps.slice(0, 7);
  const last = req.steps[6];
  req.steps[6] = {...last, out_interface: null, link_out: null, srv6: null, headers: {...last.headers, after: null},
    evidence: {...last.evidence, egress: null}, action: {code: 'evidence_ends', label: 'Last seen here', srv6_behavior: null},
    explanation: 'The packet was captured arriving here, but no later capture shows it leaving.'};
  req.gaps = [{at: last.node, reason: 'no_departure_captured', detail: `No capture shows ${last.node} sending this packet onward.`}];
  await open(page, data);
  await expect(page.locator('.journey-summary')).toContainText('No reply captured');
  await expect(rows(page)).toHaveCount(7);
  await expect(page.locator('.warnings')).toContainText('1 capture gap');
  await rows(page).last().click();
  await expect(rows(page).last()).toContainText('Last seen here');
  await expect(pdu(page).getByRole('tab', {name: 'Outbound PDU Details'})).toBeDisabled();
  await expect(pdu(page).locator('.osi-story')).toContainText(`${last.in_interface} receives the frame.`);
});

test('a completed live ping replaces the replay with its own journeys', async ({page}) => {
  const live = structuredClone(studio);
  live.journeys.pings = live.journeys.pings.slice(0, 2);
  let job: any = {id: 'job-1', stage: 'capture', busy: true, message: 'capturing'};
  await page.route('**/api/job', route => route.fulfill({json: job}));
  await page.route('**/api/studio', route => route.fulfill({json: studio}));
  await page.goto('/');
  await expect(page.getByRole('tab', {name: /^Ping #/})).toHaveCount(studio.journeys.pings.length);
  job = {id: 'job-1', stage: 'complete', busy: false, dataset: live, message: 'done'};
  await expect(page.getByRole('tab', {name: /^Ping #/})).toHaveCount(2);
  await expect(page.getByRole('button', {name: 'Ping', exact: true})).toBeEnabled();
});

test('a finished job is polled without its dataset, which is fetched once (audit M6)', async ({page}) => {
  const live = structuredClone(studio);
  live.journeys.pings = live.journeys.pings.slice(0, 1);
  let job: any = {id: 'job-2', stage: 'capture', busy: true, message: 'capturing'};
  let fullRequests = 0;
  await page.route(/\/api\/job(\?.*)?$/, route => {
    if (new URL(route.request().url()).searchParams.get('full') === '1') {
      fullRequests++;
      return route.fulfill({json: {...job, dataset: live}});
    }
    return route.fulfill({json: job});
  });
  await page.route('**/api/studio', route => route.fulfill({json: studio}));
  await page.goto('/');
  await expect(page.getByRole('tab', {name: /^Ping #/})).toHaveCount(studio.journeys.pings.length);
  job = {id: 'job-2', stage: 'complete', busy: false, dataset_ready: true, message: 'done'};
  await expect(page.getByRole('tab', {name: /^Ping #/})).toHaveCount(1);
  await page.waitForTimeout(3500);   // two more polls: the dataset must not be fetched again
  expect(fullRequests).toBe(1);
});

test('a job that finished before the page opened does not replace the newest saved capture', async ({page}) => {
  const old = structuredClone(studio);
  old.journeys.pings = old.journeys.pings.slice(0, 1);
  await open(page, studio, {id: 'job-0', stage: 'complete', busy: false, dataset: old, message: 'done'});
  await page.waitForTimeout(2000);
  await expect(page.getByRole('tab', {name: /^Ping #/})).toHaveCount(studio.journeys.pings.length);
});

test('the SRv6 strip shows the segment list, the active segment and what the device did', async ({page}) => {
  await open(page);
  const strip = page.getByLabel('SRv6 header');
  await expect(strip).toHaveCount(0);   // plain IPv6 at the client: no strip
  const encap = flow1.findIndex((s: any) => s.action.code === 'srv6_encap');
  await rows(page).nth(encap).click(); await page.keyboard.press('Escape');
  await expect(strip.locator('.op')).toContainText('PUSH');
  await expect(strip.locator('.chip')).toHaveCount(flow1[encap].headers.after[0].srh.segments.length);
  await expect(strip.locator('.chip.active')).toContainText(flow1[encap].headers.after[0].dst);
  await rows(page).nth(srv6End).click(); await page.keyboard.press('Escape');
  await expect(strip.locator('.op')).toContainText('NEXT');
  await expect(page.locator(`.waypoint.done`).first()).toBeVisible();
});
