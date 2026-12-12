import { act } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { MESSAGING$ } from '../../../../relay/environment';
import { testRenderHook } from '../../../../utils/tests/test-render';
import useCreateInvestigationFromSelection from './useCreateInvestigationFromSelection';

const { navigate } = vi.hoisted(() => ({
  navigate: vi.fn(),
}));

vi.mock('react-router', async (importOriginal) => ({
  ...(await importOriginal<typeof import('react-router')>()),
  useNavigate: () => navigate,
}));

const renderCreation = () => testRenderHook(() => useCreateInvestigationFromSelection());

describe('useCreateInvestigationFromSelection', () => {
  beforeEach(() => {
    vi.useFakeTimers({ toFake: ['Date'] });
    vi.setSystemTime(new Date('2026-09-07T12:34:56.000Z'));
    vi.clearAllMocks();
  });

  afterEach(() => {
    vi.useRealTimers();
  });

  it('creates a timestamped investigation containing the supplied entities', () => {
    const { relayEnv, hook } = renderCreation();

    act(() => hook.result.current.createInvestigation(['entity--1', 'relationship--2']));

    expect(relayEnv.mock.getMostRecentOperation().request.variables).toEqual({
      input: {
        type: 'investigation',
        name: 'Investigation 2026-09-07T12:34:56.000Z',
        investigated_entities_ids: ['entity--1', 'relationship--2'],
        refresh_interval: null,
      },
    });
  });

  it('opens the newly created investigation', () => {
    const { relayEnv, hook } = renderCreation();

    act(() => hook.result.current.createInvestigation(['entity--1']));
    act(() => relayEnv.mock.resolveMostRecentOperation({ data: { workspaceAdd: { id: 'workspace--1' } } }));

    expect(navigate).toHaveBeenCalledWith('/dashboard/workspaces/investigations/workspace--1');
  });

  it('is creating while the mutation is in flight', () => {
    const { relayEnv, hook } = renderCreation();

    expect(hook.result.current.creating).toBe(false);
    act(() => hook.result.current.createInvestigation(['entity--1']));
    expect(hook.result.current.creating).toBe(true);

    act(() => relayEnv.mock.resolveMostRecentOperation({ data: { workspaceAdd: { id: 'workspace--1' } } }));
    expect(hook.result.current.creating).toBe(false);
  });

  it('reports a failed creation once, stays on the page and can be retried', () => {
    // The messenger debounces what it shows, so each message sent to it is counted
    const notify = vi.spyOn(MESSAGING$.messages, 'next');
    const { relayEnv, hook } = renderCreation();

    act(() => hook.result.current.createInvestigation(['entity--1']));
    act(() => relayEnv.mock.rejectMostRecentOperation(
      Object.assign(new Error('Forbidden'), { res: { errors: [{ message: 'Forbidden' }] } }),
    ));

    expect(notify).toHaveBeenCalledTimes(1);
    expect(notify).toHaveBeenCalledWith([expect.objectContaining({ type: 'error', text: 'Forbidden' })]);
    expect(navigate).not.toHaveBeenCalled();
    expect(hook.result.current.creating).toBe(false);
    notify.mockRestore();
  });
});
