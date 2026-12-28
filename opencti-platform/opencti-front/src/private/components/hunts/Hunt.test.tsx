import React from 'react';
import { act, screen } from '@testing-library/react';
import { Route, Routes, useParams } from 'react-router';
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

const RunPage = () => <>{`Page of ${useParams().runId}`}</>;

const renderHunt = async (capabilities: string[], data: Record<string, unknown>) => {
  const userContext = createMockUserContext({ me: { id: 'me', name: 'reader', capabilities: capabilities.map((name) => ({ name })) } });
  const rendered = testRender(
    <Routes>
      <Route path="/dashboard/hunts/:huntId" element={<Hunt />} />
      <Route path="/dashboard/hunts/:huntId/runs/:runId" element={<RunPage />} />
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
    expect(screen.queryByRole('link', { name: 'Threat hunting' })).not.toBeInTheDocument();
  });

  it('should show a hunt without any run, and hide the empty fields', async () => {
    const { variables } = await renderHunt(['KNOWLEDGE', 'KNOWLEDGE_KNHUNT'], { ...hunt, runs: { edges: [] } });
    expect(variables.canSeeRuns).toBe(true);
    expect(screen.getByText('Time range')).toBeInTheDocument();
    expect(screen.queryByText('Hypothesis')).not.toBeInTheDocument();
  });

  it('should open the latest run', async () => {
    await renderHunt(['KNOWLEDGE', 'KNOWLEDGE_KNHUNT'], { ...hunt, runs: { edges: [{ node: { id: 'run-2' } }] } });
    expect(screen.getByText('Page of run-2')).toBeInTheDocument();
  });
});
