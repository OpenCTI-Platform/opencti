import { describe, it, expect, vi, beforeEach } from 'vitest';
import React, { ReactNode } from 'react';
import { renderHook } from '@testing-library/react';
import { GraphQLTaggedNode } from 'relay-runtime';
import useApiMutation from './useApiMutation';
import * as useDeferredCreationModule from './useDeferredCreation';
import { BulkCreationFeedback, CreationFeedbackContext } from './useCreationFeedback';
import { MESSAGING$ } from '../../relay/environment';

// ── Relay mocks ──────────────────────────────────────────────────────────────

const mockCommit = vi.fn();
vi.mock('react-relay', async () => {
  const actual = await vi.importActual('react-relay');
  return {
    ...actual,
    useMutation: () => [mockCommit, false],
  };
});

// ── Silence MESSAGING$ side-effects ─────────────────────────────────────────

vi.mock('../../relay/environment', () => ({
  MESSAGING$: { notifyError: vi.fn(), notifyRelayError: vi.fn(), notifyCustomRelayError: vi.fn(), notifySuccess: vi.fn() },
  relayErrorHandling: vi.fn(),
}));

// ── Helpers ──────────────────────────────────────────────────────────────────

const fakeQuery = (rootField: string) => ({ kind: 'Request', operation: { selections: [{ kind: 'LinkedField', name: rootField }] } }) as unknown as GraphQLTaggedNode;

/** Render the hook and return the commit function. */
const renderCommit = (rootField = 'malwareAdd') => {
  const { result } = renderHook(() => useApiMutation(fakeQuery(rootField)));
  const [commit] = result.current;
  return commit;
};

// ── Tests ────────────────────────────────────────────────────────────────────

describe('useApiMutation – normal mode (isDeferredMode = false)', () => {
  beforeEach(() => {
    vi.clearAllMocks();
    vi.spyOn(useDeferredCreationModule, 'useDeferredCreation').mockReturnValue({
      isDeferredMode: false,
      captureInput: vi.fn(),
      registerPending: vi.fn(),
      getPending: vi.fn(),
    });
  });

  it('delegates to the real commit when not in deferred mode', () => {
    const commit = renderCommit();
    const args = { variables: { input: { name: 'Test' } }, onCompleted: vi.fn() };

    commit(args as Parameters<typeof commit>[0]);

    expect(mockCommit).toHaveBeenCalledOnce();
    expect(args.onCompleted).not.toHaveBeenCalled(); // called by relay, not by us
  });
});

describe('useApiMutation – deferred mode (isDeferredMode = true)', () => {
  const captureInput = vi.fn();

  beforeEach(() => {
    vi.clearAllMocks();
    vi.spyOn(useDeferredCreationModule, 'useDeferredCreation').mockReturnValue({
      isDeferredMode: true,
      captureInput,
      registerPending: vi.fn(),
      getPending: vi.fn(),
    });
  });

  it('does NOT call the real commit', () => {
    const commit = renderCommit();
    commit({ variables: { input: { name: 'Intercepted' } } } as Parameters<typeof commit>[0]);

    expect(mockCommit).not.toHaveBeenCalled();
  });

  it('captures variables.input for SDO-style mutations', () => {
    const commit = renderCommit();
    const inputData = { name: 'New Malware', is_family: true };

    commit({ variables: { input: inputData } } as Parameters<typeof commit>[0]);

    expect(captureInput).toHaveBeenCalledWith(inputData);
  });

  it('captures full variables for SCO-style flat mutations (no input key)', () => {
    const commit = renderCommit();
    const scoVariables = { type: 'IPv4-Addr', IPv4Addr: { value: '1.2.3.4' } };

    commit({ variables: scoVariables } as Parameters<typeof commit>[0]);

    expect(captureInput).toHaveBeenCalledWith(scoVariables);
  });

  it('calls onCompleted with an empty response to close the form', () => {
    const commit = renderCommit();
    const onCompleted = vi.fn();

    commit({ variables: { input: { name: 'Test' } }, onCompleted } as Parameters<typeof commit>[0]);

    expect(onCompleted).toHaveBeenCalledWith({}, null);
  });

  it('sends a mutation that does not create anything, such as Ask AI, without capturing it', () => {
    const commit = renderCommit('aiFixSpelling');
    const onCompleted = vi.fn();

    commit({ variables: { id: 'x', content: 'txt' }, onCompleted } as Parameters<typeof commit>[0]);

    expect(mockCommit).toHaveBeenCalledOnce();
    expect(captureInput).not.toHaveBeenCalled();
    expect(onCompleted).not.toHaveBeenCalled(); // called by relay, not by us
  });

  it('does not throw when onCompleted is absent', () => {
    const commit = renderCommit();
    expect(() => {
      commit({ variables: { input: { name: 'Test' } } } as Parameters<typeof commit>[0]);
    }).not.toThrow();
  });
});

describe('useApiMutation – creation feedback silenced by a bulk creation of a container panel', () => {
  beforeEach(() => {
    vi.clearAllMocks();
    vi.spyOn(useDeferredCreationModule, 'useDeferredCreation').mockReturnValue({
      isDeferredMode: false,
      captureInput: vi.fn(),
      registerPending: vi.fn(),
      getPending: vi.fn(),
    });
    // Complete every mutation at once
    mockCommit.mockImplementation((config: { onCompleted: (r: unknown, e: null) => void }) => config.onCompleted({}, null));
  });

  // Inside a container's add panel, whose bulk creation is active or not
  const renderPanelCommit = (rootField: string, bulkActive: boolean) => {
    const bulkCreation = { isActive: () => bulkActive } as BulkCreationFeedback;
    const inPanel = ({ children }: { children: ReactNode }) => React.createElement(CreationFeedbackContext.Provider, { value: { bulkCreation } }, children);
    const { result } = renderHook(() => useApiMutation(fakeQuery(rootField), undefined, { successMessage: 'Done' }), { wrapper: inPanel });
    return result.current[0];
  };

  it('does not notify the success message of a creation mutation during a bulk creation', () => {
    const commit = renderPanelCommit('malwareAdd', true);
    commit({ variables: { input: { name: 'Silenced' } } } as Parameters<typeof commit>[0]);

    expect(MESSAGING$.notifySuccess).not.toHaveBeenCalled();
  });

  it('notifies the success message of a single creation', () => {
    const commit = renderPanelCommit('malwareAdd', false);
    commit({ variables: { input: { name: 'Shown' } } } as Parameters<typeof commit>[0]);

    expect(MESSAGING$.notifySuccess).toHaveBeenCalledWith('Done');
  });

  it('still notifies the success message of a non-creation mutation during a bulk creation', () => {
    const commit = renderPanelCommit('malwareEdit', true);
    commit({ variables: { id: 'm1' } } as Parameters<typeof commit>[0]);

    expect(MESSAGING$.notifySuccess).toHaveBeenCalledOnce();
  });
});
