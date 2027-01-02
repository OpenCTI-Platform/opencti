import React from 'react';
import { act, screen } from '@testing-library/react';
import { describe, expect, it } from 'vitest';
import testRender, { createMockUserContext } from '../../../utils/tests/test-render';
import HuntButton from './HuntButton';

const renderButton = async (lastRun: Record<string, unknown> | null, capability = 'KNOWLEDGE_KNHUNT') => {
  const userContext = createMockUserContext({
    me: { id: 'me', name: 'analyst', capabilities: [{ name: capability }] },
    settings: { platform_feature_flags: [{ id: 'THREAT_HUNTING', enable: true }] },
  });
  const rendered = testRender(<HuntButton entityId="report-1" />, { userContext });
  if (capability === 'KNOWLEDGE_KNHUNT') {
    await act(async () => {
      rendered.relayEnv.mock.resolveMostRecentOperation({ data: { huntRunLast: lastRun } });
    });
  }
  return rendered;
};

const run = { id: 'run-1', hunt_id: 'hunt-1', created_at: '2026-12-20T10:00:00Z', hunt_status: 'completed', hunt_matched_count: 0, hunt_input_ids: ['report-1'], saw: false };

describe('HuntButton', () => {
  it('should offer to hunt what was never hunted', async () => {
    await renderButton(null);
    expect(screen.getByRole('button', { name: 'Hunt' })).toBeInTheDocument();
  });

  it('should give the answer of a hunt that found something, and open it', async () => {
    await renderButton({ ...run, hunt_matched_count: 4 });
    expect(screen.getByRole('link', { name: '4 seen in last hunt' })).toHaveAttribute('href', '/dashboard/hunts/hunt-1/runs/run-1');
  });

  it('should tell that the entity itself was seen, by a hunt launched from elsewhere, and open its result', async () => {
    await renderButton({ ...run, hunt_matched_count: 4, hunt_input_ids: ['report-2'], saw: true });
    expect(screen.getByRole('link', { name: 'Seen in last hunt' })).toHaveAttribute('href', '/dashboard/hunts/hunt-1/runs/run-1?entity=report-1');
  });

  it('should not take what a hunt launched from elsewhere saw for the entity', async () => {
    await renderButton({ ...run, hunt_matched_count: 4, hunt_input_ids: ['report-2'] });
    expect(screen.getByRole('button', { name: 'Hunt' })).toBeInTheDocument();
  });

  it.each([['to_approve', 'Hunt to approve'], ['running', 'Hunt running']])('should open a hunt that is %s', async (status, name) => {
    await renderButton({ ...run, hunt_status: status, hunt_matched_count: null });
    expect(screen.getByRole('link', { name })).toBeInTheDocument();
  });

  it.each(['completed', 'partial', 'failed', 'cancelled'])('should still offer to hunt after a %s hunt that found nothing', async (status) => {
    await renderButton({ ...run, hunt_status: status });
    expect(screen.getByRole('button', { name: 'Hunt' })).toBeInTheDocument();
  });

  it('should show nothing without the right to hunt', async () => {
    await renderButton(null, 'KNOWLEDGE');
    expect(screen.queryByRole('button')).not.toBeInTheDocument();
  });
});
