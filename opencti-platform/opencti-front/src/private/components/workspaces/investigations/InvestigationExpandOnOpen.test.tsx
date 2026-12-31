import React from 'react';
import { act, render } from '@testing-library/react';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { ObjectToParse } from '../../../../components/graph/utils/useGraphParser';
import InvestigationExpandOnOpen from './InvestigationExpandOnOpen';

const mocks = vi.hoisted(() => ({
  location: { pathname: '/dashboard/workspaces/investigations/inv-1', search: '', hash: '', state: null as unknown },
  navigate: vi.fn(),
  expand: vi.fn(),
  onExpand: vi.fn(),
  graph: { rawObjects: [] as unknown[], readOnly: false },
  notifyWarning: vi.fn(),
  setLinearProgress: vi.fn(),
}));

vi.mock('react-router', () => ({ useLocation: () => mocks.location, useNavigate: () => mocks.navigate }));
vi.mock('../../../../components/graph/GraphContext', () => ({ useGraphContext: () => mocks.graph }));
vi.mock('../../../../components/graph/utils/useGraphExpansion', () => ({
  default: (onExpand: unknown) => {
    mocks.onExpand(onExpand);
    return { expand: mocks.expand };
  },
}));
vi.mock('../../../../components/graph/utils/useGraphInteractions', () => ({ default: () => ({ setLinearProgress: mocks.setLinearProgress }) }));
vi.mock('../../../../relay/environment', () => ({ MESSAGING$: { notifyWarning: mocks.notifyWarning } }));
vi.mock('../../../../components/i18n', () => ({ useFormatter: () => ({ t_i18n: (key: string) => key }) }));

const objects = [{ id: 'malware-1' }, { id: 'rel-1' }, { id: 'tool-1' }] as ObjectToParse[];
const neighbors = { sourceIds: ['malware-1', 'rel-1'], entityTypes: ['Indicator'], relationshipTypes: [] };
const onExpand = vi.fn();

// Resolves the running expansion when asked
const pendingExpansion = () => {
  let finish = () => {};
  mocks.expand.mockImplementation(() => new Promise<boolean>((resolve) => {
    finish = () => resolve(true);
  }));
  return () => act(async () => finish());
};

const leavingIsQuestioned = () => {
  const event = new Event('beforeunload', { cancelable: true });
  window.dispatchEvent(event);
  return event.defaultPrevented;
};

describe('InvestigationExpandOnOpen', () => {
  beforeEach(() => {
    mocks.location.pathname = '/dashboard/workspaces/investigations/inv-1';
    mocks.location.state = { expandNeighbors: neighbors };
    mocks.graph = { rawObjects: [], readOnly: false };
    mocks.navigate.mockReset();
    mocks.expand.mockReset().mockResolvedValue(true);
    mocks.notifyWarning.mockReset();
    mocks.setLinearProgress.mockReset();
  });

  it('adds the chosen neighbors of the selection once the graph holds every object, and only once', async () => {
    const { rerender } = render(<InvestigationExpandOnOpen onExpand={onExpand} />);
    // The toolbar cannot start an expansion of its own meanwhile
    expect(mocks.setLinearProgress).toHaveBeenCalledWith(true);
    // Loaded, but the graph takes the objects one render later
    rerender(<InvestigationExpandOnOpen objects={objects} onExpand={onExpand} />);
    expect(mocks.expand).not.toHaveBeenCalled();

    mocks.graph = { rawObjects: objects, readOnly: false };
    rerender(<InvestigationExpandOnOpen objects={objects} onExpand={onExpand} />);
    expect(mocks.expand).toHaveBeenCalledWith(['malware-1', 'rel-1'], ['Indicator'], []);
    expect(mocks.onExpand).toHaveBeenCalledWith(onExpand);
    // Forgotten at once: a reload or a return to the page adds nothing again
    expect(mocks.navigate).toHaveBeenCalledWith(
      { pathname: '/dashboard/workspaces/investigations/inv-1', search: '', hash: '' },
      { replace: true, state: null },
    );

    rerender(<InvestigationExpandOnOpen objects={[...objects]} onExpand={onExpand} />);
    mocks.graph = { rawObjects: [...objects], readOnly: false };
    rerender(<InvestigationExpandOnOpen objects={mocks.graph.rawObjects as ObjectToParse[]} onExpand={onExpand} />);
    await act(async () => {});
    expect(mocks.expand).toHaveBeenCalledTimes(1);
  });

  it('keeps the expansion through a switch to Matrix while loading without replaying it on Back', async () => {
    const graphPath = mocks.location.pathname;
    const { rerender } = render(<InvestigationExpandOnOpen onExpand={onExpand} />);
    expect(mocks.navigate).toHaveBeenCalledWith(
      { pathname: graphPath, search: '', hash: '' },
      { replace: true, state: null },
    );
    mocks.location.pathname = `${graphPath}/matrix`;
    mocks.location.state = null;
    rerender(<InvestigationExpandOnOpen onExpand={onExpand} />);
    expect(mocks.expand).not.toHaveBeenCalled();

    mocks.graph = { rawObjects: objects, readOnly: false };
    rerender(<InvestigationExpandOnOpen objects={objects} onExpand={onExpand} />);
    await act(async () => {});
    expect(mocks.expand).toHaveBeenCalledWith(['malware-1', 'rel-1'], ['Indicator'], []);
    expect(mocks.navigate).toHaveBeenCalledTimes(1);
    mocks.location.pathname = graphPath;
    rerender(<InvestigationExpandOnOpen objects={objects} onExpand={onExpand} />);
    expect(mocks.expand).toHaveBeenCalledTimes(1);
    expect(mocks.notifyWarning).not.toHaveBeenCalled();
  });

  it('clears the leave warning after a failed expansion and does not retry it', async () => {
    mocks.expand.mockResolvedValue(false);
    mocks.graph = { rawObjects: objects, readOnly: false };
    const { rerender, unmount } = render(<InvestigationExpandOnOpen objects={objects} onExpand={onExpand} />);
    await act(async () => {});
    expect(leavingIsQuestioned()).toBe(false);
    rerender(<InvestigationExpandOnOpen onExpand={onExpand} />);
    rerender(<InvestigationExpandOnOpen objects={objects} onExpand={onExpand} />);
    expect(mocks.expand).toHaveBeenCalledTimes(1);
    unmount();
    expect(mocks.notifyWarning).not.toHaveBeenCalled();
  });

  it('adds nothing to an investigation opened without neighbors to add', () => {
    mocks.location.state = null;
    mocks.graph = { rawObjects: objects, readOnly: false };
    const { unmount } = render(<InvestigationExpandOnOpen objects={objects} onExpand={onExpand} />);
    expect(mocks.expand).not.toHaveBeenCalled();
    expect(mocks.navigate).not.toHaveBeenCalled();
    expect(mocks.setLinearProgress).not.toHaveBeenCalled();
    expect(leavingIsQuestioned()).toBe(false);
    unmount();
    expect(mocks.notifyWarning).not.toHaveBeenCalled();
  });

  it('adds nothing to an investigation the user cannot change, and forgets the neighbors', () => {
    mocks.graph = { rawObjects: objects, readOnly: true };
    const { unmount } = render(<InvestigationExpandOnOpen objects={objects} onExpand={onExpand} />);
    expect(mocks.expand).not.toHaveBeenCalled();
    expect(mocks.navigate).toHaveBeenCalledWith(expect.anything(), { replace: true, state: null });
    expect(mocks.setLinearProgress).toHaveBeenLastCalledWith(false);
    expect(leavingIsQuestioned()).toBe(false);
    unmount();
    expect(mocks.notifyWarning).not.toHaveBeenCalled();
  });

  it('asks before the page is left or reloaded, only while the neighbors are being added', async () => {
    const finish = pendingExpansion();
    mocks.graph = { rawObjects: objects, readOnly: false };
    render(<InvestigationExpandOnOpen objects={objects} onExpand={onExpand} />);
    expect(leavingIsQuestioned()).toBe(true);

    await finish();
    expect(leavingIsQuestioned()).toBe(false);
  });

  it('says the neighbors were not added when the investigation is left before the end', () => {
    pendingExpansion();
    mocks.graph = { rawObjects: objects, readOnly: false };
    const { unmount } = render(<InvestigationExpandOnOpen objects={objects} onExpand={onExpand} />);
    unmount();
    expect(mocks.notifyWarning).toHaveBeenCalledWith('The neighbors were not added: the investigation was left before the end');
    expect(leavingIsQuestioned()).toBe(false);
  });

  it('asks before leaving, and says so once left, while the objects are still loading', () => {
    const { unmount } = render(<InvestigationExpandOnOpen onExpand={onExpand} />);
    expect(mocks.expand).not.toHaveBeenCalled();
    expect(leavingIsQuestioned()).toBe(true);
    unmount();
    expect(mocks.notifyWarning).toHaveBeenCalledWith('The neighbors were not added: the investigation was left before the end');
  });

  it('says nothing when the investigation is left after the end', async () => {
    const finish = pendingExpansion();
    mocks.graph = { rawObjects: objects, readOnly: false };
    const { unmount } = render(<InvestigationExpandOnOpen objects={objects} onExpand={onExpand} />);
    await finish();
    unmount();
    expect(mocks.notifyWarning).not.toHaveBeenCalled();
  });
});
