import React from 'react';
import { act, screen, waitFor } from '@testing-library/react';
import { describe, expect, it } from 'vitest';
import testRender, { createMockUserContext } from '../../../utils/tests/test-render';
import HuntRuns from './HuntRuns';
import { huntRunsFiltersOf } from './huntRunsFilters';

const node = (id: string) => ({
  id,
  hunt_id: 'hunt-1',
  name: `Run ${id}`,
  created_at: '2026-12-20T10:00:00Z',
  hunt_status: 'completed',
  hunt_period_days: 30,
  hunt_verdict: 'inconclusive',
  hunt_observables_count: 2,
  hunt_rules_count: 0,
  hunt_matched_count: 0,
  hunt_hosts_count: 0,
  hunt_source_ids: ['s1'],
  sources: [{ id: 's1', name: 'Falcon' }],
});

const page = (id: string) => ({
  data: {
    huntRuns: { pageInfo: { endCursor: `after-${id}`, globalCount: 60 }, edges: [{ node: node(id) }] },
    huntSources: [{ id: 's1', name: 'Falcon' }],
  },
});

describe('HuntRuns', () => {
  it('should ask the server for the next page from the cursor of the current one', async () => {
    const userContext = createMockUserContext({ me: { id: 'me', name: 'analyst', capabilities: [{ name: 'KNOWLEDGE_KNHUNT' }] } });
    const { relayEnv, user } = testRender(<HuntRuns />, { userContext });
    const listOperations = () => relayEnv.mock.getAllOperations().filter((operation) => operation.request.node.operation.name === 'HuntRunsQuery');
    await act(async () => {
      listOperations().forEach((operation) => relayEnv.mock.resolve(operation, page('1')));
    });
    expect(screen.getByText('Run 1')).toBeInTheDocument();
    await user.click(screen.getByRole('button', { name: /next page/i }));
    await waitFor(() => expect(listOperations().at(-1)?.request.variables.after).toBe('after-1'));
  });

  it('should only say nothing was seen of runs that ended their search', () => {
    expect(huntRunsFiltersOf({ status: 'any', result: 'nothing_seen', verdict: 'any' }).filters.map(({ key, values }) => [key[0], values])).toEqual([
      ['hunt_latest', ['true']],
      ['hunt_status', ['completed', 'partial']],
      ['hunt_matched_count', ['0']],
    ]);
  });

  it('should list each hunt once, by its latest run', () => {
    expect(huntRunsFiltersOf({ status: 'any', result: 'any', verdict: 'any' }).filters).toMatchObject([{ key: ['hunt_latest'], values: ['true'] }]);
  });

  it('should only look for a verdict on hunts that saw something', () => {
    expect(huntRunsFiltersOf({ status: 'any', result: 'any', verdict: 'inconclusive' }).filters).toMatchObject([
      { key: ['hunt_latest'] },
      { key: ['hunt_verdict'], values: ['inconclusive'] },
      { key: ['hunt_matched_count'], values: ['0'], operator: 'gt' },
    ]);
  });
});
