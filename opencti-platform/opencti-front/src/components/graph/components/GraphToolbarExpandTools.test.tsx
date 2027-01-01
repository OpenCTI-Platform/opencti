import React from 'react';
import { act, screen } from '@testing-library/react';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import testRender from '../../../utils/tests/test-render';
import { graphNode } from '../../../utils/tests/graphTestData';
import GraphToolbarExpandTools from './GraphToolbarExpandTools';

const mocks = vi.hoisted(() => ({
  dialogContent: vi.fn(),
  fetchQuery: vi.fn(),
  resetFilters: vi.fn(),
  onInvestigationExpand: vi.fn(),
  setLinearProgress: vi.fn(),
  setExpandProgress: vi.fn(),
  notifyError: vi.fn(),
  notifySuccess: vi.fn(),
  showLinearProgress: false,
  expandProgress: undefined as number | undefined,
}));

vi.mock('@filigran/design-system', async (importOriginal) => ({
  ...(await importOriginal<typeof import('@filigran/design-system')>()),
  Dialog: ({ open, children }: { open: boolean; children: React.ReactNode }) => (open ? <>{children}</> : null),
  DialogContent: ({ children }: { children: React.ReactNode }) => <>{children}</>,
  DialogTitle: ({ children }: { children: React.ReactNode }) => <>{children}</>,
}));

vi.mock('@components/workspaces/investigations/InvestigationExpandDialogContent', () => ({
  default: (props: Record<string, unknown>) => {
    mocks.dialogContent(props);
    return null;
  },
}));

vi.mock('@components/workspaces/investigations/utils/useInvestigationState', () => ({
  useInvestigationState: () => ({ containsExpandOp: () => false }),
}));

vi.mock('@components/workspaces/investigations/dialog/InvestigationRollBackExpandDialog', () => ({ default: () => null }));

vi.mock('../../../relay/environment', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../../../relay/environment')>()),
  fetchQuery: mocks.fetchQuery,
  MESSAGING$: { notifyError: mocks.notifyError, notifySuccess: mocks.notifySuccess },
}));

vi.mock('../GraphContext', () => ({
  useGraphContext: () => ({
    graphData: { nodes: [], links: [] },
    rawObjects: [],
    expandProgress: mocks.expandProgress,
    setExpandProgress: mocks.setExpandProgress,
    graphState: {
      selectedNodes: [graphNode({ id: 'malware' })],
      selectedLinks: [],
      isExpandOpen: true,
      showLinearProgress: mocks.showLinearProgress,
    },
  }),
}));

vi.mock('../utils/useGraphInteractions', () => ({
  default: () => ({
    setLinearProgress: mocks.setLinearProgress,
    setIsExpandOpen: vi.fn(),
    resetFilters: mocks.resetFilters,
  }),
}));

const relationships = {
  stixRelationships: {
    pageInfo: { endCursor: null, hasNextPage: false },
    edges: [{ node: { id: 'uses', from: { id: 'malware' }, to: { id: 'actor' } } }],
  },
};

const submitExpand = async (resetFilters: boolean) => {
  const { calls } = mocks.dialogContent.mock;
  const { onSubmit } = calls[calls.length - 1][0];
  await act(() => onSubmit(
    {
      entity_types: [{ label: 'Intrusion-Set', value: 'Intrusion-Set' }],
      relationship_types: [],
      reset_filters: resetFilters,
    },
    { resetForm: vi.fn() },
  ));
};

const renderExpand = () => testRender(<GraphToolbarExpandTools onInvestigationExpand={mocks.onInvestigationExpand} />);

describe('GraphToolbarExpandTools', () => {
  beforeEach(() => {
    vi.clearAllMocks();
    mocks.showLinearProgress = false;
    mocks.expandProgress = undefined;
    mocks.fetchQuery.mockReturnValue({ toPromise: () => Promise.resolve(relationships) });
  });

  it('resets the graph filters after the expand when Reset filters is on', async () => {
    renderExpand();

    await submitExpand(true);

    expect(mocks.onInvestigationExpand).toHaveBeenCalledWith([relationships.stixRelationships.edges[0].node, { id: 'actor' }], expect.any(AbortSignal));
    expect(mocks.resetFilters).toHaveBeenCalledTimes(1);
    expect(mocks.resetFilters.mock.invocationCallOrder[0]).toBeGreaterThan(mocks.onInvestigationExpand.mock.invocationCallOrder[0]);
    expect(mocks.notifySuccess).toHaveBeenCalledWith('All neighbors have been added');
    expect(mocks.setExpandProgress).toHaveBeenLastCalledWith(undefined);
  });

  it('keeps the graph filters when Reset filters is off', async () => {
    renderExpand();

    await submitExpand(false);

    expect(mocks.onInvestigationExpand).toHaveBeenCalled();
    expect(mocks.resetFilters).not.toHaveBeenCalled();
  });

  it('closes the dialog as soon as the expansion starts', async () => {
    let resolveQuery: (data: unknown) => void = () => {};
    mocks.fetchQuery.mockReturnValue({
      toPromise: () => new Promise((resolve) => {
        resolveQuery = resolve;
      }),
    });
    const resetForm = vi.fn();
    renderExpand();
    const { calls } = mocks.dialogContent.mock;

    const expansion = calls[calls.length - 1][0].onSubmit(
      { entity_types: [], relationship_types: [{ label: 'uses', value: 'uses' }], reset_filters: false },
      { resetForm },
    );

    expect(resetForm).toHaveBeenCalledTimes(1);
    expect(mocks.onInvestigationExpand).not.toHaveBeenCalled();
    await act(async () => {
      resolveQuery(relationships);
      await expansion;
    });
    expect(mocks.onInvestigationExpand).toHaveBeenCalled();
    expect(resetForm).toHaveBeenCalledTimes(1);
  });

  it('keeps the dialog open when no type is ticked', async () => {
    const resetForm = vi.fn();
    renderExpand();
    const { calls } = mocks.dialogContent.mock;

    await act(() => calls[calls.length - 1][0].onSubmit(
      { entity_types: [], relationship_types: [], reset_filters: false },
      { resetForm },
    ));

    expect(resetForm).not.toHaveBeenCalled();
    expect(mocks.fetchQuery).not.toHaveBeenCalled();
  });

  it('clears the progress and reports the error when a query fails', async () => {
    mocks.fetchQuery.mockReturnValue({ toPromise: () => Promise.reject(new Error('Network error')) });
    renderExpand();

    const outcome = await submitExpand(true).then(() => 'resolved', () => 'rejected');

    expect(mocks.setLinearProgress).toHaveBeenLastCalledWith(false);
    expect(mocks.setExpandProgress).toHaveBeenLastCalledWith(undefined);
    expect(mocks.notifyError).toHaveBeenCalledWith('Adding neighbors failed');
    expect(mocks.notifySuccess).not.toHaveBeenCalled();
    expect(mocks.onInvestigationExpand).not.toHaveBeenCalled();
    expect(mocks.resetFilters).not.toHaveBeenCalled();
    expect(outcome).toBe('resolved');
  });

  it('disables Expand while an expansion runs', () => {
    mocks.showLinearProgress = true;
    renderExpand();

    expect(screen.getByRole('button', { name: 'Expand the selected entities' })).toHaveAttribute('aria-disabled', 'true');
  });

  it('keeps Expand disabled while an expansion runs, even once something else cleared the linear progress', () => {
    mocks.expandProgress = 40;
    renderExpand();

    expect(screen.getByRole('button', { name: 'Expand the selected entities' })).toHaveAttribute('aria-disabled', 'true');
    expect(mocks.dialogContent).not.toHaveBeenCalled();
  });

  it('keeps the dialog closed while an expansion runs', () => {
    mocks.showLinearProgress = true;
    renderExpand();

    expect(mocks.dialogContent).not.toHaveBeenCalled();
  });
});
