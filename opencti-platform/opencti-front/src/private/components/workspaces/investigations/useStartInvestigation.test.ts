import { beforeEach, describe, expect, it, vi } from 'vitest';
import { renderHook } from '@testing-library/react';
import useStartInvestigation from './useStartInvestigation';

type CommitConfig = {
  variables: unknown;
  onCompleted: (response: { workspaceAdd: { id: string } | null }, errors?: readonly { message: string }[] | null) => void;
  onError?: (error: Error) => void;
};

const mocks = vi.hoisted(() => ({
  commit: vi.fn<(config: CommitConfig) => void>(),
  inFlight: false,
  navigate: vi.fn(),
  notifyError: vi.fn(),
  onError: vi.fn(),
  granted: true,
  draft: null as unknown,
}));

vi.mock('react-router', () => ({ useNavigate: () => mocks.navigate }));
vi.mock('../../../../utils/hooks/useApiMutation', () => ({ default: () => [mocks.commit, mocks.inFlight] }));
vi.mock('../../../../utils/hooks/useGranted', () => ({ default: () => mocks.granted, INVESTIGATION_INUPDATE: 'INVESTIGATION_INUPDATE' }));
vi.mock('../../../../utils/hooks/useDraftContext', () => ({ default: () => mocks.draft }));
vi.mock('../../../../relay/environment', () => ({ MESSAGING$: { notifyError: mocks.notifyError } }));
vi.mock('../../../../components/i18n', () => ({ useFormatter: () => ({ t_i18n: (key: string) => (key === 'entity_Investigation' ? 'Investigation' : key) }) }));

describe('useStartInvestigation', () => {
  beforeEach(() => {
    mocks.commit.mockReset();
    mocks.navigate.mockReset();
    mocks.notifyError.mockReset();
    mocks.onError.mockReset();
    mocks.inFlight = false;
    mocks.granted = true;
    mocks.draft = null;
  });

  const start = (name = 'Investigation of Emotet', description?: string) => {
    const { result } = renderHook(() => useStartInvestigation());
    result.current.startInvestigation?.(name, ['malware--1'], description, mocks.onError);
    return mocks.commit.mock.calls[0][0];
  };

  it('creates the investigation with its description, and without one when it is blank', () => {
    expect(start('Emotet review', 'Seen in **two** campaigns').variables).toEqual({
      input: { type: 'investigation', name: 'Emotet review', investigated_entities_ids: ['malware--1'], description: 'Seen in **two** campaigns' },
    });
    mocks.commit.mockReset();
    expect(start('Emotet review', '  ').variables).toEqual({
      input: { type: 'investigation', name: 'Emotet review', investigated_entities_ids: ['malware--1'] },
    });
  });

  it('names the investigation after an entity of one character with its type, the platform taking two at least', () => {
    expect(start('X').variables).toEqual({
      input: { type: 'investigation', name: 'Investigation X', investigated_entities_ids: ['malware--1'] },
    });
  });

  it('counts an emoji as one character, as the platform does', () => {
    expect(start('🔎').variables).toEqual({
      input: { type: 'investigation', name: 'Investigation 🔎', investigated_entities_ids: ['malware--1'] },
    });
  });

  it('creates the investigation with the entities and opens it', () => {
    const config = start();
    expect(config.variables).toEqual({
      input: { type: 'investigation', name: 'Investigation of Emotet', investigated_entities_ids: ['malware--1'] },
    });
    config.onCompleted({ workspaceAdd: { id: 'workspace-1' } }, null);
    expect(mocks.navigate).toHaveBeenCalledWith('/dashboard/workspaces/investigations/workspace-1');
    expect(mocks.notifyError).not.toHaveBeenCalled();
  });

  it('passes the neighbors to add to the investigation it opens', () => {
    const { result } = renderHook(() => useStartInvestigation());
    const expandNeighbors = { sourceIds: ['malware--1'], entityTypes: ['Malware'], relationshipTypes: ['uses'] };
    result.current.startInvestigation?.('Emotet review', ['malware--1'], undefined, undefined, expandNeighbors);
    mocks.commit.mock.calls[0][0].onCompleted({ workspaceAdd: { id: 'workspace-1' } }, null);
    expect(mocks.navigate).toHaveBeenCalledWith('/dashboard/workspaces/investigations/workspace-1', { state: { expandNeighbors } });
  });

  it('does not navigate with pending neighbors if creation returns no workspace', () => {
    const { result } = renderHook(() => useStartInvestigation());
    result.current.startInvestigation?.('Review', ['malware--1'], undefined, undefined, { sourceIds: ['malware--1'], entityTypes: ['Indicator'], relationshipTypes: [] });
    mocks.commit.mock.calls[0][0].onCompleted({ workspaceAdd: null }, null);
    expect(mocks.navigate).not.toHaveBeenCalled();
  });

  it('tells the user why the investigation was not created and stays on the page', () => {
    const config = start();
    config.onCompleted({ workspaceAdd: null }, [{ message: 'You are not allowed to do this.' }]);
    expect(mocks.notifyError).toHaveBeenCalledWith('You are not allowed to do this.');
    expect(mocks.onError).toHaveBeenCalledWith('You are not allowed to do this.');
    expect(mocks.navigate).not.toHaveBeenCalled();
  });

  it('gives the reason of a rejected creation, from the platform or else from the error', () => {
    const config = start();
    config.onError?.(Object.assign(new Error('Request failed'), { res: { errors: [{ message: 'Must be at least 2 characters in length' }] } }));
    expect(mocks.onError).toHaveBeenLastCalledWith('Must be at least 2 characters in length');
    config.onError?.(new Error('Network unreachable'));
    expect(mocks.onError).toHaveBeenLastCalledWith('Network unreachable');
    expect(mocks.navigate).not.toHaveBeenCalled();
  });

  it('keeps the default error handling for the graph, which asks for no reason', () => {
    const { result } = renderHook(() => useStartInvestigation());
    result.current.startInvestigation?.('Investigation of Emotet', ['malware--1']);
    expect(mocks.commit.mock.calls[0][0].onError).toBeUndefined();
  });

  it('says when the investigation is being created', () => {
    mocks.inFlight = true;
    expect(renderHook(() => useStartInvestigation()).result.current.creating).toBe(true);
  });

  it('offers nothing to users who may not investigate or work in a draft', () => {
    mocks.granted = false;
    expect(renderHook(() => useStartInvestigation()).result.current.startInvestigation).toBeNull();
    mocks.granted = true;
    mocks.draft = { id: 'draft-1' };
    expect(renderHook(() => useStartInvestigation()).result.current.startInvestigation).toBeNull();
  });
});
