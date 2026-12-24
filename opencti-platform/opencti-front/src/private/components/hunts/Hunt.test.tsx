import React from 'react';
import { act, screen } from '@testing-library/react';
import { Route, Routes } from 'react-router';
import { describe, expect, it } from 'vitest';
import testRender, { createMockUserContext } from '../../../utils/tests/test-render';
import Hunt from './Hunt';

const hunt = {
  id: 'hunt-1',
  name: 'Suspicious domains',
  description: null,
  hypothesis: null,
  hunt_period_days: 30,
  created_at: '2026-12-20T10:00:00Z',
  createdBy: null,
  objectMarking: [],
  objectLabel: [],
  huntStartsFrom: [],
  huntLooksFor: [],
  huntScope: [],
};

const renderHunt = async (capabilities: string[], data: Record<string, unknown>) => {
  const userContext = createMockUserContext({ me: { id: 'me', name: 'reader', capabilities: capabilities.map((name) => ({ name })) } });
  const rendered = testRender(
    <Routes>
      <Route path="/dashboard/hunts/:huntId" element={<Hunt />} />
    </Routes>,
    { route: '/dashboard/hunts/hunt-1', userContext },
  );
  const { variables } = rendered.relayEnv.mock.getMostRecentOperation().request;
  await act(async () => {
    rendered.relayEnv.mock.resolveMostRecentOperation({ data: { hunt: data } });
  });
  return { ...rendered, variables };
};

describe('Hunt', () => {
  it('should show the hunt without asking for its runs to a user who cannot hunt', async () => {
    const { variables } = await renderHunt(['KNOWLEDGE'], hunt);
    expect(variables.canSeeRuns).toBe(false);
    expect(screen.getAllByText('Suspicious domains').length).toBeGreaterThan(0);
    expect(screen.queryByRole('heading', { name: 'Runs' })).not.toBeInTheDocument();
    expect(screen.queryByRole('link', { name: 'Threat hunting' })).not.toBeInTheDocument();
  });

  it('should list the runs to a user who can hunt', async () => {
    const { variables } = await renderHunt(['KNOWLEDGE', 'KNOWLEDGE_KNHUNT'], { ...hunt, runs: { pageInfo: { globalCount: 0 }, edges: [] } });
    expect(variables.canSeeRuns).toBe(true);
    expect(screen.getByRole('heading', { name: /Runs/ })).toBeInTheDocument();
  });
});
