import React, { ComponentProps } from 'react';
import { fireEvent, screen, waitFor } from '@testing-library/react';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import testRender, { createMockUserContext } from '../../../../utils/tests/test-render';
import StartInvestigationFromSelection from './StartInvestigationFromSelection';

const mocks = vi.hoisted(() => ({
  startInvestigation: vi.fn(),
  creating: false,
  fetchQuery: vi.fn(),
  handleError: vi.fn(),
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
  complete: () => void;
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
      observer.complete();
    });
    return subscription;
  },
});

const userContext = (draftContext: unknown = null) => createMockUserContext({ me: { id: 'user-1', capabilities: [{ name: 'BYPASS' }], draftContext } });

const button = (props: Partial<ComponentProps<typeof StartInvestigationFromSelection>> = {}, draftContext: unknown = null) => {
  const { user, unmount } = testRender(
    <StartInvestigationFromSelection
      selectedElements={{
        'tool-1': { id: 'tool-1', name: 'Cobalt Strike' } as never,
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

describe('StartInvestigationFromSelection', () => {
  beforeEach(() => {
    mocks.startInvestigation.mockReset();
    mocks.fetchQuery.mockReset();
    mocks.handleError.mockReset();
    mocks.creating = false;
  });

  it('starts an investigation with the selection, the ends of its relationships and the Knowledge tab entity', () => {
    fireEvent.click(button({ knowledgeEntityId: 'intrusion-set-1' }).startButton);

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

    await waitFor(() => expect(mocks.startInvestigation).toHaveBeenCalled());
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

  it('fetches with the query of the list on a Knowledge tab, which makes up for the entities the platform drops', async () => {
    mocks.fetchQuery.mockReturnValue(platformAnswer({
      entities: { edges: [{ node: { id: 'malware-1' } }, { node: { id: 'tool-1' } }] },
      firstEntity: { edges: [{ node: { representative: { main: 'Emotet' } } }] },
    }));
    const regardingOf = { key: 'regardingOf', values: [{ key: 'id', values: ['intrusion-set-1'] }] as never, operator: 'eq', mode: 'and' };

    fireEvent.click(button({
      selectAll: true,
      selectedElements: {},
      numberOfSelectedElements: 2,
      knowledgeEntityId: 'intrusion-set-1',
      filters: { mode: 'and', filters: [regardingOf], filterGroups: [] },
    }).startButton);

    await waitFor(() => expect(mocks.startInvestigation).toHaveBeenCalled());
    expect(mocks.fetchQuery.mock.lastCall?.[1]).toMatchObject({ count: 2, entitiesOnly: true });
    const [name, ids] = mocks.startInvestigation.mock.lastCall ?? [];
    expect(name).toMatch(/^Emotet \+1 \(.+\)$/);
    expect(ids).toEqual(['malware-1', 'tool-1', 'intrusion-set-1']);
  });

  it('keeps the list filters as they are on select all when nothing was deselected', async () => {
    mocks.fetchQuery.mockReturnValue(platformAnswer({ elements: { edges: [{ node: { id: 'malware-1' } }] }, firstElement: { edges: [] } }));

    fireEvent.click(button({ selectAll: true, selectedElements: {}, numberOfSelectedElements: 1 }).startButton);

    await waitFor(() => expect(mocks.startInvestigation).toHaveBeenCalled());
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
    expect(mocks.startInvestigation).not.toHaveBeenCalled();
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

  it('cannot be started twice while the investigation is being created', () => {
    mocks.creating = true;
    expect(button().startButton).toBeDisabled();
  });
});
