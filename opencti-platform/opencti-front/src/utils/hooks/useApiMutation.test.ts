import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import React, { ReactNode } from 'react';
import { renderHook } from '@testing-library/react';
import { GraphQLTaggedNode } from 'relay-runtime';
import useApiMutation from './useApiMutation';
import * as useDeferredCreationModule from './useDeferredCreation';
import { CreationFeedbackContext } from './useCreationFeedback';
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

describe('useApiMutation – creation confirmed by a container panel', () => {
  beforeEach(() => {
    vi.useFakeTimers();
    vi.clearAllMocks();
    vi.spyOn(useDeferredCreationModule, 'useDeferredCreation').mockReturnValue({
      isDeferredMode: false,
      captureInput: vi.fn(),
      registerPending: vi.fn(),
      getPending: vi.fn(),
    });
  });
  afterEach(() => {
    vi.useRealTimers();
  });

  // Inside a container's add panel, which confirms the creation of `m1` only
  const renderPanelCommit = (rootField: string) => {
    mockCommit.mockImplementation((config: { onCompleted: (r: unknown, e: null) => void }) => config.onCompleted({ [rootField]: { id: 'm1' } }, null));
    const confirmsCreation = (id: string) => id === 'm1';
    const inPanel = ({ children }: { children: ReactNode }) => React.createElement(CreationFeedbackContext.Provider, { value: { confirmsCreation } }, children);
    const { result } = renderHook(() => useApiMutation(fakeQuery(rootField), undefined, { successMessage: 'Done' }), { wrapper: inPanel });
    return result.current[0];
  };

  it('does not notify the success message of a creation the panel confirms', () => {
    const commit = renderPanelCommit('malwareAdd');
    commit({ variables: { input: { name: 'm1' } } } as Parameters<typeof commit>[0]);
    vi.runAllTimers();

    expect(MESSAGING$.notifySuccess).not.toHaveBeenCalled();
  });

  it('notifies the success message of a creation the panel does not confirm, e.g. from a field of the form', () => {
    mockCommit.mockImplementation((config: { onCompleted: (r: unknown, e: null) => void }) => config.onCompleted({ externalReferenceAdd: { id: 'r1' } }, null));
    const inPanel = ({ children }: { children: ReactNode }) => React.createElement(
      CreationFeedbackContext.Provider,
      { value: { confirmsCreation: (id: string) => id === 'm1' } },
      children,
    );
    const { result } = renderHook(() => useApiMutation(fakeQuery('externalReferenceAdd'), undefined, { successMessage: 'Done' }), { wrapper: inPanel });
    const commit = result.current[0];
    commit({ variables: { input: { source_name: 'r1' } } } as Parameters<typeof commit>[0]);
    vi.runAllTimers();

    expect(MESSAGING$.notifySuccess).toHaveBeenCalledWith('Done');
  });

  it('notifies the success message of a non-creation mutation at once', () => {
    const commit = renderPanelCommit('malwareEdit');
    commit({ variables: { id: 'm1' } } as Parameters<typeof commit>[0]);

    expect(MESSAGING$.notifySuccess).toHaveBeenCalledOnce();
  });
});
