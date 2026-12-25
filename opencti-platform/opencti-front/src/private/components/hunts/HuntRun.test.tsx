import React from 'react';
import { act, screen } from '@testing-library/react';
import { Route, Routes } from 'react-router';
import { describe, expect, it } from 'vitest';
import testRender, { createMockUserContext } from '../../../utils/tests/test-render';
import HuntRun from './HuntRun';

const search = { source_id: 's1', source_name: 'Falcon', error: null, query: null, link: null, events_count: 0, hosts_count: 0, hosts: [], host_events: [], first_seen: null, last_seen: null, examples: [] };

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

describe('HuntRun', () => {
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

  it('should ask for a verdict only on what was seen, and say what benign does', async () => {
    const { user } = await renderRun(run({ hunt_matched_count: 1, items: [item('seen', 'seen', 3), item('other', 'not_seen')] }));
    await user.click(screen.getByRole('button', { name: 'Details of other.example.org' }));
    expect(screen.queryByRole('radio', { name: 'Benign' })).not.toBeInTheDocument();
    await user.click(screen.getByRole('button', { name: 'Details of seen.example.org' }));
    expect(screen.getByRole('radio', { name: 'Benign' })).toBeInTheDocument();
    expect(screen.getByText(/Benign marks the sighting as a false positive/)).toBeInTheDocument();
  });

  it('should say the details were deleted instead of showing empty results', async () => {
    await renderRun(run({ hunt_details_deleted_at: '2026-12-21T10:00:00Z', hunt_matched_count: 0 }));
    expect(screen.getByText('The details of this run were deleted')).toBeInTheDocument();
    expect(screen.getByText(/The summary and the sightings remain/)).toBeInTheDocument();
    expect(screen.queryByText('What was hunted')).not.toBeInTheDocument();
    expect(screen.queryByText(/It was not seen|None of the/)).not.toBeInTheDocument();
  });
});
