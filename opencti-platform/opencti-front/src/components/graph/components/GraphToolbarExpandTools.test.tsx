import React from 'react';
import { act, screen } from '@testing-library/react';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import testRender from '../../../utils/tests/test-render';
import { graphNode } from '../../../utils/tests/graphTestData';
import GraphToolbarExpandTools, { expandRelationshipsQuery } from './GraphToolbarExpandTools';

const mocks = vi.hoisted(() => ({
  dialogContent: vi.fn(),
  fetchQuery: vi.fn(),
  resetFilters: vi.fn(),
  onInvestigationExpand: vi.fn(),
  setLinearProgress: vi.fn(),
  notifyError: vi.fn(),
  showLinearProgress: false,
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
  MESSAGING$: { notifyError: mocks.notifyError },
}));

vi.mock('../GraphContext', () => ({
  useGraphContext: () => ({
    graphData: { nodes: [], links: [] },
    rawObjects: [],
    graphState: {
      selectedNodes: [graphNode({ id: 'malware' })],
      selectedLinks: [],
      isExpandOpen: true,
      showLinearProgress: mocks.showLinearProgress,
    },
  }),
}));

vi.mock('../utils/useGraphInteractions', () => ({
  default: () => ({ setLinearProgress: mocks.setLinearProgress, setIsExpandOpen: vi.fn(), resetFilters: mocks.resetFilters }),
}));

const relationships = { stixRelationships: { edges: [{ node: { id: 'uses', from: { id: 'malware' }, to: { id: 'actor' } } }] } };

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
    mocks.fetchQuery.mockReturnValue({ toPromise: () => Promise.resolve(relationships) });
  });

  it('resets the graph filters after the expand when Reset filters is on', async () => {
    renderExpand();

    await submitExpand(true);

    expect(mocks.onInvestigationExpand).toHaveBeenCalledWith([relationships.stixRelationships.edges[0].node, { id: 'actor' }]);
    expect(mocks.resetFilters).toHaveBeenCalledTimes(1);
    expect(mocks.resetFilters.mock.invocationCallOrder[0]).toBeGreaterThan(mocks.onInvestigationExpand.mock.invocationCallOrder[0]);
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
    expect(mocks.notifyError).toHaveBeenCalledTimes(1);
    expect(mocks.onInvestigationExpand).not.toHaveBeenCalled();
    expect(mocks.resetFilters).not.toHaveBeenCalled();
    expect(outcome).toBe('resolved');
  });

  it('disables Expand while an expansion runs', () => {
    mocks.showLinearProgress = true;
    renderExpand();

    expect(screen.getByRole('button', { name: 'Expand the selected entities' })).toHaveAttribute('aria-disabled', 'true');
  });

  it('keeps the dialog closed while an expansion runs', () => {
    mocks.showLinearProgress = true;
    renderExpand();

    expect(mocks.dialogContent).not.toHaveBeenCalled();
  });

  describe('the expand query', () => {
    interface Selection {
      kind: string;
      name?: string;
      type?: string;
      selections?: readonly Selection[];
    }

    const linkedField = (selections: readonly Selection[] | undefined, name: string) => {
      return (selections ?? []).find((s) => s.kind === 'LinkedField' && s.name === name);
    };

    // The fields selected on an endpoint whatever its type: the ones of fragments on a single type are left out.
    const fieldsOfEveryType = (selections: readonly Selection[] | undefined): Selection[] => {
      return (selections ?? []).flatMap((s) => {
        if (s.kind !== 'InlineFragment') return [s];
        return ['StixObject', 'BasicObject'].includes(s.type ?? '') ? fieldsOfEveryType(s.selections) : [];
      });
    };

    // Read from the reader AST, which holds what the graph receives: a fragment spread without
    // `@relay(mask: false)` there is a masked reference, its fields only in the normalization AST.
    const endpoint = (side: 'from' | 'to') => {
      const { fragment } = expandRelationshipsQuery as unknown as { fragment: Selection };
      const node = ['stixRelationships', 'edges', 'node'].reduce<Selection | undefined>(
        (parent, name) => linkedField(parent?.selections, name),
        fragment,
      );
      return linkedField(node?.selections, side);
    };

    // An endpoint without its representative is drawn "Unknown", as the narratives reached
    // through the `to` side of a relationship were (#16992).
    it.each(['from', 'to'] as const)('fetches the representative of the %s endpoint whatever its type', (side) => {
      const representative = linkedField(fieldsOfEveryType(endpoint(side)?.selections), 'representative');

      expect(representative?.selections?.map((s) => s.name) ?? []).toContain('main');
    });
  });
});
