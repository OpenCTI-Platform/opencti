import React, { ComponentProps } from 'react';
import { fireEvent, screen, waitFor } from '@testing-library/react';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import testRender, { createMockUserContext } from '../../../../utils/tests/test-render';
import StartInvestigationFromSelection from './StartInvestigationFromSelection';
import type { InvestigationExpandTypeOptionsProps, KnownLink } from './InvestigationExpandDialogContent';

const mocks = vi.hoisted(() => ({
  startInvestigation: vi.fn(),
  creating: false,
  fetchQuery: vi.fn(),
  handleError: vi.fn(),
  countedIds: [] as string[],
  knownLinks: [] as KnownLink[],
}));

// The neighbor counts come from the platform: one type of target here.
vi.mock('./InvestigationExpandDialogContent', () => ({
  InvestigationExpandTypeOptions: ({ selectedIds, links, children }: InvestigationExpandTypeOptionsProps) => {
    mocks.countedIds = selectedIds;
    mocks.knownLinks = links;
    return children([{ label: 'Malware (3)', value: 'Malware' }], []);
  },
}));

// Like the real hook: nothing to start in a draft
vi.mock('./useStartInvestigation', async () => {
  const { default: useDraftContext } = await import('../../../../utils/hooks/useDraftContext');
  return {
    default: () => ({ startInvestigation: useDraftContext() ? null : mocks.startInvestigation, creating: mocks.creating }),
  };
});

vi.mock('../../../../relay/environment', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../../../../relay/environment')>()),
  fetchQuery: mocks.fetchQuery,
  handleError: mocks.handleError,
}));

// Like Relay's fetchQuery: the result comes later, and never once unsubscribed
interface Observer {
  start?: (subscription: { unsubscribe: () => void }) => void;
  next: (data: unknown) => void;
  complete?: () => void;
  error: (error: Error) => void;
}
const platformAnswer = (data: unknown, failure?: Error) => ({
  subscribe: (observer: Observer) => {
    const subscription = { unsubscribe: vi.fn() };
    observer.start?.(subscription);
    setTimeout(() => {
      if (subscription.unsubscribe.mock.calls.length > 0) return;
      if (failure) {
        observer.error(failure);
        return;
      }
      observer.next(data);
      observer.complete?.();
    });
    return subscription;
  },
});

const userContext = (draftContext: unknown = null) => createMockUserContext({ me: { id: 'user-1', capabilities: [{ name: 'BYPASS' }], draftContext }, schema: { scrs: [{ id: 'uses', label: 'uses' }] } });

const button = (props: Partial<ComponentProps<typeof StartInvestigationFromSelection>> = {}, draftContext: unknown = null) => {
  const { user, unmount } = testRender(
    <StartInvestigationFromSelection
      selectedElements={{
        'tool-1': { id: 'tool-1', entity_type: 'Tool', name: 'Cobalt Strike' } as never,
        'rel-1': { id: 'rel-1', from: { id: 'malware-1' }, to: { id: 'tool-1' } },
      }}
      selectAll={false}
      numberOfSelectedElements={2}
      maxNumberOfElements={1000}
      {...props}
    />,
    { userContext: userContext(draftContext) },
  );
  return { startButton: screen.getByRole('button', { name: 'Start an investigation' }), user, unmount };
};

// The investigation is created from the dialog, with the default name unless it was changed
const addInDialog = async () => {
  fireEvent.click(await screen.findByTestId('start-investigation-add'));
};

describe('StartInvestigationFromSelection', () => {
  beforeEach(() => {
    mocks.startInvestigation.mockReset();
    mocks.fetchQuery.mockReset();
    mocks.handleError.mockReset();
    mocks.creating = false;
  });

  it('starts an investigation with the selection, the ends of its relationships and the Knowledge tab entity', async () => {
    fireEvent.click(button({ knowledgeEntityId: 'intrusion-set-1' }).startButton);
    expect(mocks.startInvestigation).not.toHaveBeenCalled();
    await addInDialog();

    const [name, ids] = mocks.startInvestigation.mock.lastCall ?? [];
    expect(name).toMatch(/^Cobalt Strike \+1 \(.+\)$/);
    expect(ids).toEqual(['tool-1', 'rel-1', 'malware-1', 'intrusion-set-1']);
    expect(mocks.fetchQuery).not.toHaveBeenCalled();
  });

  it('fetches the selected elements of the list on select all, the deselected ones being filtered out by the platform', async () => {
    mocks.fetchQuery.mockReturnValue(platformAnswer({
      elements: {
        edges: [
          { node: { id: 'malware-1' } },
          { node: { id: 'rel-1', from: { id: 'malware-1' }, to: { id: 'tool-9' } } },
          // a label of the list comes back without an id
          { node: {} },
        ],
      },
      firstElement: { edges: [{ node: { representative: { main: 'Emotet' } } }] },
    }));

    fireEvent.click(button({
      selectAll: true,
      selectedElements: {},
      deSelectedElements: { 'malware-2': {} },
      numberOfSelectedElements: 2,
      search: 'emo',
      filters: { mode: 'and', filters: [{ id: 'f-1', key: 'entity_type', values: ['Malware'], operator: 'eq', mode: 'or' }], filterGroups: [] },
    }).startButton);

    await addInDialog();
    expect(mocks.fetchQuery.mock.lastCall?.[1]).toEqual({
      count: 2,
      search: 'emo',
      filters: {
        mode: 'and',
        filters: [{ key: ['internal_id'], values: ['malware-2'], operator: 'not_eq', mode: 'and' }],
        filterGroups: [{ mode: 'and', filters: [{ key: ['entity_type'], values: ['Malware'], operator: 'eq', mode: 'or' }], filterGroups: [] }],
      },
      entitiesOnly: false,
    });
    const [name, ids] = mocks.startInvestigation.mock.lastCall ?? [];
    expect(name).toMatch(/^Emotet \+1 \(.+\)$/);
    expect(ids).toEqual(['malware-1', 'rel-1', 'tool-9']);
  });

  describe('with rows selected with Shift, which come without the ends of the relationships', () => {
    const malware = { id: 'malware-1', entity_type: 'Malware' };
    const tool = { id: 'tool-1', entity_type: 'Tool' };
    const selectedElements = {
      'rel-1': { id: 'rel-1', entity_type: 'uses', from: malware, to: tool, representative: { main: 'Emotet uses Cobalt Strike' } } as never,
      'rel-2': { id: 'rel-2', entity_type: 'uses' },
      'sighting-1': { id: 'sighting-1' },
      'rel-3': { id: 'rel-3', entity_type: 'uses' },
    };

    it('fetches those only, and keeps the order and the name of the selection', async () => {
      mocks.fetchQuery.mockReturnValue(platformAnswer({
        elements: {
          edges: [
            { node: { id: 'sighting-1', entity_type: 'stix-sighting-relationship', from: { id: 'indicator-1', entity_type: 'Indicator' }, to: { id: 'organization-1', entity_type: 'Organization' } } },
            { node: { id: 'rel-2', entity_type: 'uses', from: { id: 'intrusion-set-1', entity_type: 'Intrusion-Set' }, to: tool } },
          ],
        },
      }));
      fireEvent.click(button({ selectedElements, numberOfSelectedElements: 4, search: 'emo', knowledgeEntityId: 'intrusion-set-1' }).startButton);
      fireEvent.click(await screen.findByRole('checkbox', { name: 'Include first neighbors' }));

      expect(mocks.fetchQuery).toHaveBeenCalledTimes(1);
      expect(mocks.fetchQuery.mock.lastCall?.[1]).toEqual({
        count: 3,
        filters: { mode: 'and', filters: [{ key: ['internal_id'], values: ['rel-2', 'sighting-1', 'rel-3'], operator: 'eq', mode: 'or' }], filterGroups: [] },
        entitiesOnly: false,
      });
      // The neighbors of the Knowledge tab's entity stay out, now that it is a known end
      expect(mocks.countedIds).toEqual(['rel-1', 'malware-1', 'tool-1', 'rel-2', 'sighting-1', 'indicator-1', 'organization-1', 'rel-3']);
      expect(mocks.knownLinks.map(({ id }) => id)).toEqual(['rel-1', 'rel-2', 'sighting-1']);
      fireEvent.click(screen.getByRole('checkbox', { name: 'Malware (3)' }));
      await addInDialog();
      const [name, ids] = mocks.startInvestigation.mock.lastCall ?? [];
      expect(name).toMatch(/^Emotet uses Cobalt Strike \+3 \(.+\)$/);
      expect(ids).toEqual(['rel-1', 'malware-1', 'tool-1', 'rel-2', 'intrusion-set-1', 'sighting-1', 'indicator-1', 'organization-1', 'rel-3']);
    });

    it('starts nothing when they cannot be fetched, says why and can be clicked again', async () => {
      const failure = new Error('Search failed');
      mocks.fetchQuery.mockReturnValue(platformAnswer(null, failure));
      const { startButton } = button({ selectedElements, numberOfSelectedElements: 4 });
      fireEvent.click(startButton);

      expect(startButton).toBeDisabled();
      await waitFor(() => expect(mocks.handleError).toHaveBeenCalledWith(failure));
      expect(screen.queryByTestId('start-investigation-dialog')).toBeNull();
      await waitFor(() => expect(startButton).toBeEnabled());
    });
  });

  it('fetches with the query of the list on a Knowledge tab, which makes up for the entities the platform drops', async () => {
    mocks.fetchQuery
      .mockReturnValueOnce(platformAnswer({
        entities: { edges: [{ node: { id: 'malware-1' } }, { node: { id: 'tool-1' } }] },
        firstEntity: { edges: [{ node: { representative: { main: 'Emotet' } } }] },
      }))
      .mockReturnValueOnce(platformAnswer({ stixCoreRelationships: { edges: [], pageInfo: { endCursor: null, hasNextPage: false } } }));
    const regardingOf = { key: 'regardingOf', values: [{ key: 'id', values: ['intrusion-set-1'] }] as never, operator: 'eq', mode: 'and' };

    fireEvent.click(button({
      selectAll: true,
      selectedElements: {},
      numberOfSelectedElements: 2,
      knowledgeEntityId: 'intrusion-set-1',
      filters: { mode: 'and', filters: [regardingOf], filterGroups: [] },
    }).startButton);

    await addInDialog();
    expect(mocks.fetchQuery.mock.calls[0][1]).toMatchObject({ count: 2, entitiesOnly: true });
    const [name, ids] = mocks.startInvestigation.mock.lastCall ?? [];
    expect(name).toMatch(/^Emotet \+1 \(.+\)$/);
    expect(ids).toEqual(['malware-1', 'tool-1', 'intrusion-set-1']);
  });

  describe('on a Knowledge tab Entities view', () => {
    const knowledgeTabFilters = {
      mode: 'and',
      filters: [{ key: 'regardingOf', values: [{ key: 'id', values: ['intrusion-set-1'] }, { key: 'relationship_type', values: ['uses'] }] as never, operator: 'eq', mode: 'and' }],
      filterGroups: [],
    };
    const links = (ids: string[], endCursor: string | null = null) => platformAnswer({
      stixCoreRelationships: { edges: ids.map((id) => ({ node: { id } })), pageInfo: { endCursor, hasNextPage: !!endCursor } },
    });
    const knowledgeTabButton = () => button({
      selectedElements: { 'tool-1': { id: 'tool-1', entity_type: 'Tool', name: 'Cobalt Strike' } as never, 'malware-2': { id: 'malware-2', entity_type: 'Malware' } },
      knowledgeEntityId: 'intrusion-set-1',
      filters: knowledgeTabFilters,
    });

    it('leaves the neighbors of the tab entity out, though the investigation holds it', async () => {
      mocks.fetchQuery.mockReturnValueOnce(links(['link-1']));
      fireEvent.click(button({
        selectedElements: {
          'tool-1': { id: 'tool-1', entity_type: 'Tool', name: 'Cobalt Strike' } as never,
          'rel-1': { id: 'rel-1', from: { id: 'intrusion-set-1' }, to: { id: 'malware-1' } },
        },
        knowledgeEntityId: 'intrusion-set-1',
        filters: knowledgeTabFilters,
      }).startButton);
      fireEvent.click(await screen.findByRole('checkbox', { name: 'Include first neighbors' }));
      fireEvent.click(screen.getByRole('checkbox', { name: 'Malware (3)' }));
      await addInDialog();

      const [, ids, , , neighbors] = mocks.startInvestigation.mock.lastCall ?? [];
      expect(ids).toEqual(['tool-1', 'rel-1', 'intrusion-set-1', 'malware-1', 'link-1']);
      expect(mocks.countedIds).toEqual(['tool-1', 'rel-1', 'malware-1']);
      expect(neighbors.sourceIds).toEqual(['tool-1', 'rel-1', 'malware-1']);
    });

    it('leaves the relationships the investigation starts with out of the counts', async () => {
      const intrusionSet = { id: 'intrusion-set-1', entity_type: 'Intrusion-Set' };
      const tool = { id: 'tool-1', entity_type: 'Tool' };
      const malware = { id: 'malware-1', entity_type: 'Malware' };
      mocks.fetchQuery.mockReturnValueOnce(platformAnswer({
        stixCoreRelationships: {
          edges: [{ node: { id: 'link-1', entity_type: 'uses', from: intrusionSet, to: tool } }],
          pageInfo: { endCursor: null, hasNextPage: false },
        },
      }));
      fireEvent.click(button({
        selectedElements: { 'tool-1': tool, 'rel-1': { id: 'rel-1', entity_type: 'uses', from: malware, to: tool } },
        knowledgeEntityId: 'intrusion-set-1',
        filters: knowledgeTabFilters,
      }).startButton);
      fireEvent.click(await screen.findByRole('checkbox', { name: 'Include first neighbors' }));

      expect(mocks.knownLinks).toEqual([
        { id: 'rel-1', entity_type: 'uses', source: malware, target: tool },
        { id: 'link-1', entity_type: 'uses', source: intrusionSet, target: tool },
      ]);
    });

    it('adds the relationships between the tab entity and the selection, of the types the tab lists, page after page', async () => {
      mocks.fetchQuery.mockReturnValueOnce(links(['rel-1'], 'cursor-1')).mockReturnValueOnce(links(['rel-2']));

      fireEvent.click(knowledgeTabButton().startButton);

      await addInDialog();
      expect(mocks.fetchQuery.mock.calls[0][1]).toEqual({
        count: 500,
        after: undefined,
        filters: {
          mode: 'and',
          filters: [
            { key: ['fromOrToId'], values: ['intrusion-set-1'], operator: 'eq', mode: 'or' },
            { key: ['fromOrToId'], values: ['tool-1', 'malware-2'], operator: 'eq', mode: 'or' },
            { key: ['relationship_type'], values: ['uses'], operator: 'eq', mode: 'or' },
          ],
          filterGroups: [],
        },
      });
      expect(mocks.fetchQuery.mock.calls[1][1]).toMatchObject({ after: 'cursor-1' });
      const [name, ids] = mocks.startInvestigation.mock.lastCall ?? [];
      expect(name).toMatch(/^Cobalt Strike \+1 \(.+\)$/);
      expect(ids).toEqual(['tool-1', 'malware-2', 'rel-1', 'rel-2', 'intrusion-set-1']);
    });

    it('reports a failed search of the relationships, starts nothing and can be clicked again', async () => {
      const failure = new Error('Search failed');
      mocks.fetchQuery.mockReturnValue(platformAnswer(null, failure));

      const { startButton } = knowledgeTabButton();
      fireEvent.click(startButton);

      expect(startButton).toBeDisabled();
      await waitFor(() => expect(mocks.handleError).toHaveBeenCalledWith(failure));
      expect(mocks.startInvestigation).not.toHaveBeenCalled();
      await waitFor(() => expect(startButton).toBeEnabled());
    });
  });

  it('keeps the list filters as they are on select all when nothing was deselected', async () => {
    mocks.fetchQuery.mockReturnValue(platformAnswer({ elements: { edges: [{ node: { id: 'malware-1' } }] }, firstElement: { edges: [] } }));

    fireEvent.click(button({ selectAll: true, selectedElements: {}, numberOfSelectedElements: 1 }).startButton);

    await addInDialog();
    expect(mocks.fetchQuery.mock.lastCall?.[1]).toEqual({ count: 1, search: undefined, filters: undefined, entitiesOnly: false });
    expect(mocks.startInvestigation.mock.lastCall?.[0]).toMatch(/^Investigation \(.+\)$/);
  });

  it.each([
    ['only elements an investigation cannot hold', { elements: { edges: [{ node: {} }] }, firstElement: { edges: [] } }],
    ['no data', null],
  ])('starts nothing on select all when the platform returns %s', async (_case, response) => {
    mocks.fetchQuery.mockReturnValue(platformAnswer(response));

    const { startButton } = button({ selectAll: true, selectedElements: {}, numberOfSelectedElements: 1 });
    fireEvent.click(startButton);

    await waitFor(() => expect(startButton).toBeEnabled());
    expect(mocks.fetchQuery).toHaveBeenCalled();
    expect(screen.queryByTestId('start-investigation-dialog')).toBeNull();
  });

  it('reports a failed select all and can be clicked again', async () => {
    const failure = new Error('Search failed');
    mocks.fetchQuery.mockReturnValue(platformAnswer(null, failure));

    const { startButton } = button({ selectAll: true, selectedElements: {}, numberOfSelectedElements: 3 });
    fireEvent.click(startButton);

    await waitFor(() => expect(mocks.handleError).toHaveBeenCalledWith(failure));
    expect(mocks.startInvestigation).not.toHaveBeenCalled();
    await waitFor(() => expect(startButton).toBeEnabled());
  });

  it('starts nothing once the list is left during a select all', async () => {
    const answer = platformAnswer({ elements: { edges: [{ node: { id: 'malware-1' } }] }, firstElement: { edges: [] } });
    const subscribe = vi.spyOn(answer, 'subscribe');
    mocks.fetchQuery.mockReturnValue(answer);

    const { startButton, unmount } = button({ selectAll: true, selectedElements: {}, numberOfSelectedElements: 1 });
    fireEvent.click(startButton);
    unmount();

    // The answer would have come by now
    await new Promise((resolve) => {
      setTimeout(resolve);
    });
    expect(subscribe.mock.results[0].value.unsubscribe).toHaveBeenCalled();
    expect(mocks.startInvestigation).not.toHaveBeenCalled();
  });

  it('cannot be started from more elements than the limit, and says why', async () => {
    const { startButton, user } = button({ numberOfSelectedElements: 1001 });

    expect(startButton).toBeDisabled();
    await user.hover(startButton.parentElement as HTMLElement);
    expect((await screen.findAllByText('An investigation can be started from 1000 elements at most')).length).toBeGreaterThan(0);
  });

  it('is not available in a draft, and says why', async () => {
    const { startButton, user } = button({}, { id: 'draft-1', name: 'Draft' });

    expect(startButton).toBeDisabled();
    await user.hover(startButton.parentElement as HTMLElement);
    expect((await screen.findAllByText('Not available in draft')).length).toBeGreaterThan(0);
  });

  it('creates the investigation with the name and the description written in the dialog', async () => {
    fireEvent.click(button().startButton);
    const name = await screen.findByRole('textbox', { name: /Name/ });
    fireEvent.change(name, { target: { value: 'Cobalt Strike review' } });
    fireEvent.change(screen.getByRole('textbox', { name: /Description/ }), { target: { value: 'Seen in **two** campaigns' } });
    await addInDialog();

    expect(mocks.startInvestigation).toHaveBeenCalledWith('Cobalt Strike review', ['tool-1', 'rel-1', 'malware-1'], 'Seen in **two** campaigns', expect.any(Function), undefined);
  });

  it('counts the neighbors around the selection and the ends of its relationships, and passes the chosen types', async () => {
    fireEvent.click(button().startButton);
    fireEvent.click(await screen.findByRole('checkbox', { name: 'Include first neighbors' }));
    const malware = screen.getByRole('checkbox', { name: 'Malware (3)' });
    fireEvent.click(malware);
    fireEvent.change(screen.getByRole('textbox', { name: /Name/ }), { target: { value: 'New investigation' } });
    expect(malware).toBeChecked();
    fireEvent.click(malware);
    expect(malware).not.toBeChecked();
    expect(screen.getByRole('button', { name: 'Add' })).toBeDisabled();
    fireEvent.click(malware);
    await addInDialog();

    expect(mocks.countedIds).toEqual(['tool-1', 'rel-1', 'malware-1']);
    expect(mocks.startInvestigation).toHaveBeenCalledWith(
      expect.any(String),
      ['tool-1', 'rel-1', 'malware-1'],
      '',
      expect.any(Function),
      { sourceIds: ['tool-1', 'rel-1', 'malware-1'], entityTypes: ['Malware'], relationshipTypes: [] },
    );
  });

  it.each([[99, false], [100, true]])('with %i selected relationships, warns about the data volume: %s', async (count, warned) => {
    const relationships = Array.from({ length: count }, (_, i) => [`rel-${i}`, { id: `rel-${i}`, from: { id: `malware-${i}` }, to: { id: `tool-${i}` } }]);
    fireEvent.click(button({ selectedElements: Object.fromEntries(relationships), numberOfSelectedElements: count }).startButton);
    fireEvent.click(await screen.findByRole('checkbox', { name: 'Include first neighbors' }));
    fireEvent.click(screen.getByRole('checkbox', { name: 'Malware (3)' }));

    expect(screen.queryAllByText(/it may slow down the investigation/)).toHaveLength(warned ? 1 : 0);
  });

  it('creates nothing when the dialog is cancelled, and proposes the default name again when started again', async () => {
    const { startButton } = button();
    fireEvent.click(startButton);
    fireEvent.change(await screen.findByRole('textbox', { name: /Name/ }), { target: { value: 'Discarded name' } });
    fireEvent.click(screen.getByRole('button', { name: 'Cancel' }));

    await waitFor(() => expect(screen.queryByTestId('start-investigation-dialog')).toBeNull());
    expect(mocks.startInvestigation).not.toHaveBeenCalled();
    fireEvent.click(startButton);
    const nameAgain = await screen.findByRole('textbox', { name: /Name/ }) as HTMLInputElement;
    expect(nameAgain.value).toMatch(/^Cobalt Strike \+1 \(.+\)$/);
  });

  it('keeps the dialog open after a failed creation, says why, and lets it be retried', async () => {
    mocks.startInvestigation.mockImplementationOnce((_name, _ids, _description, onError) => onError('You are not allowed to do this.'));
    fireEvent.click(button().startButton);
    await addInDialog();

    expect(screen.getByTestId('start-investigation-dialog')).toBeInTheDocument();
    expect(screen.getByRole('alert')).toHaveTextContent('You are not allowed to do this.');
    await addInDialog();
    expect(mocks.startInvestigation).toHaveBeenCalledTimes(2);
    expect(screen.queryByRole('alert')).not.toBeInTheDocument();
  });

  it('forgets a failed creation once the dialog is cancelled', async () => {
    mocks.startInvestigation.mockImplementationOnce((_name, _ids, _description, onError) => onError('You are not allowed to do this.'));
    const { startButton } = button();
    fireEvent.click(startButton);
    await addInDialog();
    fireEvent.click(screen.getByRole('button', { name: 'Cancel' }));

    fireEvent.click(startButton);
    await screen.findByTestId('start-investigation-dialog');
    expect(screen.queryByRole('alert')).not.toBeInTheDocument();
  });

  it('cannot be started twice while the investigation is being created', () => {
    mocks.creating = true;
    expect(button().startButton).toBeDisabled();
  });
});
