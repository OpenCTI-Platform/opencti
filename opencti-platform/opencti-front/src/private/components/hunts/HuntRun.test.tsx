import React from 'react';
import { act, screen, within } from '@testing-library/react';
import { Route, Routes } from 'react-router';
import { afterEach, describe, expect, it, vi } from 'vitest';
import testRender, { createMockUserContext } from '../../../utils/tests/test-render';
import HuntRun from './HuntRun';

const search = { source_id: 's1', source_name: 'Falcon', error: null, query: null, link: null, events_count: 0, hosts_count: 0, hosts: [], first_seen: null, last_seen: null, examples: [] };

const item = (id: string, outcome: string, events = 0) => ({
  id,
  type: 'value',
  kind: 'domain',
  value: `${id}.example.org`,
  sources: [{ entity_id: `entity-${id}`, entity_type: 'Domain-Name', entity_name: id }],
  outcome,
  events_count: events,
  hosts_count: events,
  last_seen: null,
  verdict: outcome === 'seen' ? 'to_review' : 'inconclusive',
  verdict_date: null,
  verdict_comment: null,
  verdict_author: null,
  searches: [{ ...search, status: 'searched', events_count: events }],
});

const run = (overrides: Record<string, unknown> = {}) => ({
  id: 'run-1',
  name: 'My hunt',
  hunt_id: 'hunt-1',
  hunt: null,
  created_at: '2026-12-20T10:00:00Z',
  hunt_status: 'completed',
  hunt_period_days: 30,
  hunt_completed_at: '2026-12-20T10:01:00Z',
  hunt_sighting_ids: [],
  hunt_verdict: null,
  hunt_details_deleted_at: null,
  skipped_count: 0,
  skipped: [],
  queries: [],
  sources: [{ id: 's1', name: 'Falcon' }],
  hunt_source_ids: ['s1'],
  hunt_observables_count: 2,
  hunt_rules_count: 0,
  hunt_matched_count: 0,
  hunt_hosts_count: 0,
  inputs: [],
  executions: [],
  items: [],
  ...overrides,
});

const userContext = createMockUserContext({ me: { id: 'me', name: 'analyst', capabilities: [{ name: 'KNOWLEDGE_KNHUNT' }] } });

const renderRun = async (data: ReturnType<typeof run>) => {
  const rendered = testRender(
    <Routes>
      <Route path="/dashboard/hunts/:huntId/runs/:runId" element={<HuntRun />} />
    </Routes>,
    { route: '/dashboard/hunts/hunt-1/runs/run-1', userContext },
  );
  await act(async () => {
    rendered.relayEnv.mock.resolveMostRecentOperation({ data: { huntRun: data } });
  });
  return rendered;
};

const narrowScreen = () => vi.stubGlobal('matchMedia', (query: string) => ({ matches: false, media: query, addEventListener: () => {}, removeEventListener: () => {}, addListener: () => {}, removeListener: () => {} }));

describe('HuntRun', () => {
  afterEach(() => {
    vi.unstubAllGlobals();
  });

  it('should offer to approve and to cancel a run waiting for an approval, with the exact queries', async () => {
    const longQuery = `event_simpleName=DnsRequest | ${'DomainName=very-long.example.org '.repeat(20)}`.trim();
    await renderRun(run({
      hunt_status: 'to_approve',
      items: [{ ...item('rule-1', 'pending'), type: 'rule', kind: 'sigma', value: 'My rule', verdict: null }],
      queries: [
        { source_id: 's1', source_name: 'Falcon', item_id: 'rule-1', query: longQuery, error: null },
        { source_id: 's2', source_name: 'Elastic', item_id: 'rule-1', query: null, error: 'Unmapped field' },
      ],
    }));
    expect(screen.getByRole('button', { name: 'Approve and run' })).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Cancel run' })).toBeInTheDocument();
    expect(screen.getByText(longQuery)).toBeInTheDocument();
    expect(screen.getByText('Unmapped field')).toBeInTheDocument();
  });

  it.each(['preparing', 'running'])('should offer to cancel but not to approve a %s run', async (status) => {
    await renderRun(run({ hunt_status: status }));
    expect(screen.getByRole('button', { name: 'Cancel run' })).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Approve and run' })).not.toBeInTheDocument();
  });

  it.each(['completed', 'partial', 'failed', 'cancelled'])('should offer neither on a %s run', async (status) => {
    await renderRun(run({ hunt_status: status }));
    expect(screen.queryByRole('button', { name: 'Cancel run' })).not.toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Approve and run' })).not.toBeInTheDocument();
  });

  it('should confirm before cancelling', async () => {
    const { user, relayEnv } = await renderRun(run({ hunt_status: 'running' }));
    await user.click(screen.getByRole('button', { name: 'Cancel run' }));
    expect(screen.getByText('Cancel this run?')).toBeInTheDocument();
    expect(relayEnv.mock.getAllOperations().some((operation) => operation.request.node.operation.name === 'HuntRunCancelMutation')).toBe(false);
  });

  it('should not say "not seen" of a run holding an item that was not searched', async () => {
    await renderRun(run({ items: [item('a', 'not_seen'), item('b', 'not_searched')] }));
    expect(screen.getByText('Nothing seen in what could be searched')).toBeInTheDocument();
  });

  it('should group the results, and fold what was not seen', async () => {
    const { user } = await renderRun(run({ items: [item('absent', 'not_seen'), item('broken', 'failed'), item('found', 'seen', 3)] }));
    const headings = within(screen.getByRole('region', { name: 'Results' })).getAllByRole('heading', { level: 2 }).map((heading) => heading.textContent);
    expect(headings).toEqual(['To review 1', 'No clear answer 1']);
    expect(screen.queryByText('absent.example.org')).not.toBeInTheDocument();
    await user.click(screen.getByRole('button', { name: 'Not seen 1' }));
    expect(screen.getByText('absent.example.org')).toBeInTheDocument();
  });

  it('should ask for a verdict only on what was seen, and say what benign does', async () => {
    const { user } = await renderRun(run({ items: [item('found', 'seen', 3), item('broken', 'failed')] }));
    await user.click(screen.getByRole('button', { name: /found\.example\.org/ }));
    expect(screen.getByRole('button', { name: 'Benign' })).toBeInTheDocument();
    expect(screen.getByText(/Benign marks the sighting as a false positive/)).toBeInTheDocument();
  });

  it('should ask for no verdict on what has no answer', async () => {
    const { user } = await renderRun(run({ items: [item('broken', 'failed')] }));
    await user.click(screen.getByRole('button', { name: /broken\.example\.org/ }));
    expect(screen.getByText(/whether it is present is unknown/)).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Benign' })).not.toBeInTheDocument();
  });

  it('should open the first item to review beside the list, with its proof before the verdict, then the next one once judged', async () => {
    const examples = [{ timestamp: null, host: 'host-1', index: 'main', event_id: 'e1', summary: 'invoice.exe started' }];
    const first = item('first', 'seen', 1);
    const items = [{ ...first, searches: [{ ...first.searches[0], examples }] }, item('second', 'seen', 1)];
    const { user, relayEnv } = await renderRun(run({ items }));
    const panel = screen.getByRole('region', { name: 'Details' });
    expect(within(panel).getByRole('heading', { name: 'first.example.org' })).toBeInTheDocument();
    const proof = within(panel).getByText('invoice.exe started');
    const malicious = within(panel).getByRole('button', { name: 'Malicious' });
    expect(proof.compareDocumentPosition(malicious) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy();
    await user.click(malicious);
    const { request } = relayEnv.mock.getMostRecentOperation();
    expect(request.variables).toEqual({ id: 'run-1', input: { item_id: 'first', verdict: 'malicious', comment: null } });
    const judged = { verdict_date: '2026-12-20T11:00:00Z', verdict_comment: null, verdict_author: { id: 'me', name: 'analyst' } };
    await act(async () => {
      relayEnv.mock.resolveMostRecentOperation({ data: { huntRunVerdict: { id: 'run-1', hunt_verdict: 'to_review', items: [{ id: 'first', verdict: 'malicious', ...judged }, { ...judged, id: 'second', verdict: 'to_review', verdict_date: null, verdict_author: null }] } } });
    });
    expect(within(panel).getByRole('heading', { name: 'second.example.org' })).toBeInTheDocument();
    expect(screen.getByRole('heading', { name: 'Reviewed 1' })).toBeInTheDocument();
  });

  it('should send the analyst to the security platform for the events, or give the query when there is no link', async () => {
    const seen = item('found', 'seen', 3);
    const query = '#repo=endpoint | "found.example.org"';
    const linked = { ...seen.searches[0], query, link: 'https://falcon.example/search?q=found' };
    await renderRun(run({ items: [{ ...seen, searches: [linked, { ...linked, source_id: 's2', source_name: 'Splunk', link: null }] }] }));
    const panel = screen.getByRole('region', { name: 'Details' });
    expect(within(panel).getByRole('link', { name: 'Open in Falcon' })).toHaveAttribute('href', linked.link);
    expect(within(panel).queryByRole('link', { name: 'Open in Splunk' })).not.toBeInTheDocument();
    expect(within(panel).getAllByRole('button', { name: 'Copy query' })).toHaveLength(2);
  });

  it('should open the details over the list on a narrow screen, once an item is chosen', async () => {
    narrowScreen();
    const { user } = await renderRun(run({ items: [item('found', 'seen', 3)] }));
    expect(screen.queryByRole('button', { name: 'Benign' })).not.toBeInTheDocument();
    await user.click(screen.getByRole('button', { name: /found\.example\.org/ }));
    expect(within(screen.getByRole('dialog')).getByRole('button', { name: 'Benign' })).toBeInTheDocument();
  });

  it('should list the other runs of the hunt, and run it again', async () => {
    const node = { hunt_status: 'completed', hunt_matched_count: 0, hunt_hosts_count: 0 };
    const hunt = {
      id: 'hunt-1', description: null, hypothesis: null, hunt_period_days: 30, created_at: '2026-12-01T10:00:00Z', createdBy: null, objectMarking: [], objectLabel: [], huntStartsFrom: [], huntLooksFor: [], huntScope: [],
      runs: { edges: [{ node: { ...node, id: 'run-1', created_at: '2026-12-20T10:00:00Z' } }, { node: { ...node, id: 'run-0', created_at: '2026-12-01T10:00:00Z' } }] },
    };
    const { user, relayEnv } = await renderRun(run({ hunt }));
    await user.click(screen.getByRole('button', { name: 'Choose a run' }));
    expect(screen.getAllByRole('menuitem')).toHaveLength(2);
    await user.keyboard('{Escape}');
    await user.click(screen.getByRole('button', { name: 'Run again' }));
    const { request } = relayEnv.mock.getMostRecentOperation();
    expect(request.node.operation.name).toBe('useHuntRerunMutation');
    expect(request.variables).toEqual({ id: 'run-1' });
  });

  it('should say the details were deleted instead of showing empty results', async () => {
    await renderRun(run({ hunt_details_deleted_at: '2026-12-21T10:00:00Z', hunt_matched_count: 0 }));
    expect(screen.getByText('The details of this run were deleted')).toBeInTheDocument();
    expect(screen.getByText(/The summary and the sightings remain/)).toBeInTheDocument();
    expect(screen.queryByRole('region', { name: 'Results' })).not.toBeInTheDocument();
    expect(screen.queryByText(/It was not seen|None of the/)).not.toBeInTheDocument();
  });
});
