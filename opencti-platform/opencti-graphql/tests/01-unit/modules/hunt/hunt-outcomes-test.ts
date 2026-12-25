import { describe, expect, it } from 'vitest';
import { huntItemsOf, huntRunEndOf } from '../../../../src/modules/hunt/huntRun/huntRun-outcomes';
import { buildHuntRequest } from '../../../../src/modules/hunt/huntRun/huntRun-domain';
import { huntSightingId, seenObjectsOf } from '../../../../src/modules/hunt/huntRun/huntRun-sightings';
import type { BasicStoreEntityHuntRun, HuntItemResult, HuntItemVerdict, HuntRunDetails, HuntSourceExecution } from '../../../../src/modules/hunt/huntRun/huntRun-types';
import { HuntExecutionMode, HuntStatus } from '../../../../src/generated/graphql';

const source = (id: string) => ({ entity_id: id, entity_type: 'Indicator', entity_name: `Secret name ${id}` });
const ITEMS = [
  { id: 'value-1', type: 'value', kind: 'ipv4', value: '185.220.101.34', sources: [source('i1')] },
  { id: 'rule-1', type: 'rule', kind: 'sigma', value: 'Secret rule name', content: 'title: x', sources: [source('i2')] },
];
const PLATFORMS = [
  { id: 'edr', name: 'EDR', platform_id: 'p1', kinds: ['ipv4'], languages: ['sigma'] },
  { id: 'siem', name: 'SIEM', platform_id: 'p2', kinds: ['ipv4'], languages: ['spl'] },
];

const answer = (item: string, overrides: Partial<HuntItemResult> = {}) => ({
  item_id: item, status: 'searched', error: null, query: null, link: null, events_count: 0, hosts_count: 0, hosts: [], host_events: [], first_seen: null, last_seen: null, examples: [], ...overrides,
}) as HuntItemResult;
const SEEN = { events_count: 5, hosts_count: 2, hosts: ['host-a', 'host-b'], first_seen: '2026-12-01T00:00:00.000Z', last_seen: '2026-12-02T00:00:00.000Z' };
const execution = (id: string, items: HuntItemResult[], overrides: Partial<HuntSourceExecution> = {}) => ({
  source_id: id, status: 'completed', error: null, duration_ms: 1, retention_days: 30, retention_warning: false, query_language: null, index: null, requests: null, link: null, fields: [], items, ...overrides,
}) as HuntSourceExecution;

const run = (executions: HuntSourceExecution[], options: { status?: HuntStatus; details?: Record<string, unknown>; verdicts?: Array<Partial<HuntItemVerdict>> } = {}) => ({
  internal_id: 'run-id',
  name: 'Secret hunt name',
  hunt_status: options.status ?? HuntStatus.Completed,
  hunt_period_days: 7,
  hunt_period_start: new Date('2026-11-30T00:00:00.000Z'),
  hunt_period_end: new Date('2026-12-07T00:00:00.000Z'),
  hunt_details: JSON.stringify({ items: ITEMS, sources: PLATFORMS, executions, ...options.details }),
  hunt_verdicts: JSON.stringify(options.verdicts ?? []),
}) as unknown as BasicStoreEntityHuntRun;

const valueOutcome = (executions: HuntSourceExecution[], options = {}) => huntItemsOf(run(executions, options))[0].outcome;

describe('Hunt: outcome of an item over its platforms', () => {
  const clean = (id: string) => execution(id, [answer('value-1')]);

  it('should say seen as soon as one platform found it, whatever the others did', () => {
    expect(valueOutcome([execution('edr', [answer('value-1', SEEN)])], { status: HuntStatus.Running })).toBe('seen');
    expect(valueOutcome([execution('edr', [answer('value-1', { ...SEEN, status: 'limit_reached' as never })]), execution('siem', [], { status: 'failed' })])).toBe('seen');
  });

  it('should say pending while a platform has not answered', () => {
    expect(valueOutcome([clean('edr')], { status: HuntStatus.Running })).toBe('pending');
    expect(valueOutcome([], { status: HuntStatus.ToApprove })).toBe('pending');
  });

  it('should say not seen only when every platform searched the whole period', () => {
    expect(valueOutcome([clean('edr'), clean('siem')])).toBe('not_seen');
  });

  it('should say incomplete rather than not seen in every other case', () => {
    const short = execution('siem', [answer('value-1')], { retention_warning: true });
    expect(valueOutcome([clean('edr'), short])).toBe('incomplete'); // keeps less than the period
    expect(valueOutcome([clean('edr'), execution('siem', [answer('value-1', { status: 'limit_reached' as never })])])).toBe('incomplete');
    expect(valueOutcome([clean('edr'), execution('siem', [])])).toBe('incomplete'); // no answer for the item
    expect(valueOutcome([clean('edr'), execution('siem', [], { status: 'failed' })])).toBe('incomplete'); // one platform failed
    expect(valueOutcome([clean('edr')], { status: HuntStatus.Cancelled })).toBe('incomplete'); // stopped before the answer
  });

  it('should say failed when every platform that supports it failed', () => {
    expect(valueOutcome([execution('edr', [], { status: 'failed' }), execution('siem', [answer('value-1', { status: 'failed' as never })])])).toBe('failed');
  });

  it('should say not searched when no platform supports it', () => {
    const noSigma = PLATFORMS.map((platform) => ({ ...platform, languages: [] }));
    expect(huntItemsOf(run([clean('edr'), clean('siem')], { details: { sources: noSigma } }))[1].outcome).toBe('not_searched');
  });

  it('should count a rule that cannot be translated as failed, with its error', () => {
    const [, rule] = huntItemsOf(run([clean('edr'), clean('siem')], { details: { queries: [{ source_id: 'edr', item_id: 'rule-1', query: null, error: 'unknown field' }] } }));
    expect(rule.outcome).toBe('failed');
    expect(rule.searches[0]).toMatchObject({ status: 'failed', error: 'unknown field' });
    expect(rule.searches[1].status).toBe('unsupported');
  });
});

describe('Hunt: end of a run and verdicts', () => {
  const both = (first: Partial<HuntItemResult>, second: Partial<HuntItemResult> = {}) => [
    execution('edr', [answer('value-1', first), answer('rule-1', second)]), execution('siem', [answer('value-1')]),
  ];
  const endOf = (executions: HuntSourceExecution[], verdicts: Array<Partial<HuntItemVerdict>> = []) => huntRunEndOf(huntItemsOf(run(executions, { verdicts })));

  it('should tell complete, partial and failed runs apart', () => {
    expect(endOf(both({}))).toMatchObject({ status: 'completed', matched: 0, verdict: 'inconclusive' });
    expect(endOf(both({}, { status: 'failed' as never })).status).toBe('partial');
    expect(endOf([execution('edr', [], { status: 'failed' }), execution('siem', [], { status: 'failed' })]).status).toBe('failed');
  });

  it('should never call what was not seen benign', () => {
    const items = huntItemsOf(run(both({}), { verdicts: [{ item_id: 'value-1', verdict: 'benign' as never }] }));
    expect(items.map(({ verdict }) => verdict)).toEqual(['inconclusive', 'inconclusive']);
  });

  it('should sum the verdicts up, the worst first', () => {
    const verdict = (item: string, value: string) => ({ item_id: item, verdict: value as never });
    const seen = both(SEEN, SEEN);
    expect(endOf(seen).verdict).toBe('to_review');
    expect(endOf(seen, [verdict('value-1', 'benign')]).verdict).toBe('to_review');
    expect(endOf(seen, [verdict('value-1', 'malicious')]).verdict).toBe('malicious');
    expect(endOf(seen, [verdict('value-1', 'benign'), verdict('rule-1', 'benign')]).verdict).toBe('benign');
    expect(endOf(seen, [verdict('value-1', 'benign'), verdict('rule-1', 'inconclusive')]).verdict).toBe('inconclusive');
  });

  it('should count each host once, and believe a platform that counted more than it lists', () => {
    expect(endOf(both(SEEN, SEEN)).hosts).toBe(2);
    expect(endOf(both({ ...SEEN, hosts_count: 400 }, SEEN)).hosts).toBe(400);
  });
});

describe('Hunt: sighted objects', () => {
  const shared = [
    { ...ITEMS[0], sources: [source('i1'), source('o1')] },
    { id: 'value-2', type: 'value', kind: 'ipv4', value: '203.0.113.7', sources: [source('i1')] },
  ];
  const executions = [execution('edr', [
    answer('value-1', SEEN),
    answer('value-2', { ...SEEN, events_count: 3, hosts: ['host-c'], hosts_count: 1, last_seen: '2026-12-05T00:00:00.000Z' }),
  ])];

  it('should give one sighting per object and platform, for every object of a value', () => {
    const objects = seenObjectsOf(run(executions, { details: { items: shared } }));
    expect(objects.map(({ entityId, platformId, count, hosts }) => [entityId, platformId, count, hosts])).toEqual([['i1', 'p1', 8, 3], ['o1', 'p1', 5, 2]]);
    expect(objects[0].lastSeen.toISOString()).toBe('2026-12-05T00:00:00.000Z');
  });

  it('should clear an object only when all its seen values are benign', () => {
    const benignOf = (...items: string[]) => seenObjectsOf(run(executions, { details: { items: shared }, verdicts: items.map((item_id) => ({ item_id, verdict: 'benign' as never })) })).map(({ benign }) => benign);
    expect(benignOf()).toEqual([false, false]);
    expect(benignOf('value-1')).toEqual([false, true]);
    expect(benignOf('value-1', 'value-2')).toEqual([true, true]);
  });

  it('should always give the same ID to the same object and platform', () => {
    const id = huntSightingId('indicator--1', 'identity--1');
    expect(id).toMatch(/^sighting--[0-9a-f-]{36}$/);
    expect(huntSightingId('indicator--1', 'identity--1')).toBe(id);
    expect(huntSightingId('indicator--1', 'identity--2')).not.toBe(id);
  });
});

describe('Hunt: request sent to a platform', () => {
  const details = {
    items: ITEMS, sources: PLATFORMS, skipped: [], skipped_count: 0, works: [], executions: [], queries: [{ source_id: 'edr', item_id: 'rule-1', query: 'approved query', error: null }],
  } as unknown as HuntRunDetails;

  it('should only ask for translations when preparing', () => {
    const request = buildHuntRequest(run([]), { ...details, queries: [] }, details.sources[0], HuntExecutionMode.Prepare);
    expect(request).toMatchObject({ mode: 'prepare', run_id: 'run-id', values: [], rules: [{ id: 'rule-1', language: 'sigma', content: 'title: x', query: null }] });
  });

  it('should send the approved query, and only what the platform supports', () => {
    const [edr, siem] = details.sources.map((platform) => buildHuntRequest(run([]), details, platform, HuntExecutionMode.Run));
    expect(edr.rules[0].query).toBe('approved query');
    expect(edr.limits).toEqual({ query_seconds: 600, run_seconds: 3600, events_per_query: 10000, examples_per_item: 10 });
    expect(siem.values).toEqual([{ kind: 'ipv4', value: '185.220.101.34' }]);
    expect(siem.rules).toEqual([]);
  });

  it('should not run a rule that could not be translated', () => {
    const failed = { ...details, queries: [{ source_id: 'edr', item_id: 'rule-1', query: null, error: 'no' }] };
    expect(buildHuntRequest(run([]), failed, details.sources[0], HuntExecutionMode.Run).rules).toEqual([]);
  });

  it('should not send the names of the hunt, the rules nor the objects', () => {
    expect(JSON.stringify(buildHuntRequest(run([]), details, details.sources[0], HuntExecutionMode.Run))).not.toContain('Secret');
  });
});
