import React, { useState } from 'react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { act, screen } from '@testing-library/react';
import testRender, { createMockUserContext } from '../../../utils/tests/test-render';
import { UserContext } from '../../../utils/hooks/useAuth';
import NewsFeedToastManager from './NewsFeedToastManager';
import { NewsFeedToastData } from './NewsFeedToastItem';

const HUB_URL = 'https://hub.filigran.io';

interface CapturedSubscription {
  subscription: unknown;
  onNext: (data: unknown) => void;
  dispose: ReturnType<typeof vi.fn>;
}

const capturedSubscriptions: CapturedSubscription[] = [];

interface PendingFetch {
  variables: unknown;
  resolve: (data: unknown) => void;
  reject: (error: Error) => void;
}

const pendingFetches: PendingFetch[] = [];

vi.mock('../../../relay/environment', () => ({
  fetchQuery: (_query: unknown, variables: unknown) => ({
    toPromise: () => new Promise((resolve, reject) => {
      pendingFetches.push({ variables, resolve, reject });
    }),
  }),
  requestSubscription: ({ subscription, onNext }: { subscription: unknown; onNext: (data: unknown) => void }) => {
    const dispose = vi.fn();
    capturedSubscriptions.push({ subscription, onNext, dispose });
    return { dispose };
  },
}));

vi.mock('./NewsFeedToastItem', () => ({
  __esModule: true,
  NEWS_FEED_TOAST_WIDTH: 450,
  default: ({ item }: { item: NewsFeedToastData }) => (
    <div data-testid="toast-item">{item.title}</div>
  ),
}));

/**
 * Subscriptions are registered in mount order: news feed item added, then deleted.
 * The manager only registers them when it is enabled.
 */
const emitAdded = (item: Partial<NewsFeedToastData> & { id: string }) => act(() => {
  capturedSubscriptions[0].onNext({
    newsFeedItemAdded: {
      title: `Title of ${item.id}`,
      news_feed_type: 'RESOURCE_CUSTOM_DASHBOARD',
      metadata: [],
      ...item,
    },
  });
});

const emitDeleted = (id: string | null) => act(() => {
  capturedSubscriptions[1].onNext({ newsFeedItemDeleted: id });
});

const RESOURCE_TYPE = 'RESOURCE_CUSTOM_DASHBOARD';

// The type of the unread item at the given position in the response, a resource by default.
type UnreadTypeOf = (index: number) => string;

const unreadResponse = (ids: string[], typeOf: UnreadTypeOf = () => RESOURCE_TYPE) => ({
  myNewsFeeds: {
    edges: ids.map((id, index) => ({
      node: { id, title: `Unread ${id}`, news_feed_type: typeOf(index), metadata: [] },
    })),
  },
});

/** The unread items fetch is the first (and only) one of a mount, it stays pending until resolved. */
const resolveUnread = async (ids: string[], fetchIndex = 0, typeOf?: UnreadTypeOf) => {
  await act(async () => {
    pendingFetches[fetchIndex].resolve(unreadResponse(ids, typeOf));
  });
};

const unreadIds = (count: number) => Array.from({ length: count }, (_, i) => `item-${i}`);

const rejectUnread = async (fetchIndex = 0) => {
  await act(async () => {
    pendingFetches[fetchIndex].reject(new Error('network error'));
  });
};

const DISMISSED_KEY = (userId: string) => `news-feed-dismissed-toasts-${userId}`;
const storedDismissedIds = (userId: string) => JSON.parse(localStorage.getItem(DISMISSED_KEY(userId)) ?? '[]');

const ENABLED_SETTINGS = {
  id: 'settings-id-1',
  xtm_hub_registration_status: 'registered',
  platform_xtmhub_url: HUB_URL,
};

const renderManager = (options?: { settings?: Record<string, unknown>; me?: Record<string, unknown> }) => testRender(
  <NewsFeedToastManager />,
  {
    userContext: createMockUserContext({
      settings: options?.settings ?? ENABLED_SETTINGS,
      me: options?.me ?? { id: 'user-1' },
    }),
  },
);

describe('NewsFeedToastManager', () => {
  beforeEach(() => {
    capturedSubscriptions.length = 0;
    pendingFetches.length = 0;
    localStorage.clear();
  });

  it('renders nothing when the platform is not registered', () => {
    const { container } = renderManager({ settings: { ...ENABLED_SETTINGS, xtm_hub_registration_status: 'not_registered' } });
    expect(container).toBeEmptyDOMElement();
  });

  it('renders nothing when the user unsubscribed from all news feed types', () => {
    const { container } = renderManager({ me: { id: 'user-1', unsubscribed_news_feed_types: ['*'] } });
    expect(container).toBeEmptyDOMElement();
  });

  it('does not subscribe when it is disabled', () => {
    renderManager({ settings: { ...ENABLED_SETTINGS, xtm_hub_registration_status: 'not_registered' } });
    expect(capturedSubscriptions).toHaveLength(0);
  });

  it('does not fetch the unread news feed items when it is disabled', () => {
    renderManager({ settings: { ...ENABLED_SETTINGS, xtm_hub_registration_status: 'not_registered' } });
    renderManager({ me: { id: 'user-1', unsubscribed_news_feed_types: ['*'] } });
    expect(pendingFetches).toHaveLength(0);
  });

  it('subscribes to added and deleted news feed items when it is enabled', () => {
    renderManager();
    expect(capturedSubscriptions).toHaveLength(2);
  });

  it('renders nothing while no news feed item has been received', () => {
    const { container } = renderManager();
    expect(container).toBeEmptyDOMElement();
  });

  it('renders a toast when a news feed item is received', () => {
    renderManager();
    emitAdded({ id: 'item-1', title: 'Brand new dashboard' });
    expect(screen.getByText('Brand new dashboard')).toBeInTheDocument();
  });

  it('ignores a payload without a news feed item', () => {
    const { container } = renderManager();
    act(() => capturedSubscriptions[0].onNext({}));
    expect(container).toBeEmptyDOMElement();
  });

  it('deduplicates news feed items sharing the same id', () => {
    renderManager();
    emitAdded({ id: 'item-1' });
    emitAdded({ id: 'item-1' });
    expect(screen.getAllByTestId('toast-item')).toHaveLength(1);
  });

  it('removes the toast of a deleted news feed item', () => {
    renderManager();
    emitAdded({ id: 'item-1' });
    emitAdded({ id: 'item-2' });
    emitDeleted('item-1');
    expect(screen.getAllByTestId('toast-item')).toHaveLength(1);
    expect(screen.getByText('Title of item-2')).toBeInTheDocument();
  });

  it('keeps the toasts when the deleted id is unknown', () => {
    renderManager();
    emitAdded({ id: 'item-1' });
    emitDeleted('item-unknown');
    expect(screen.getAllByTestId('toast-item')).toHaveLength(1);
  });

  it('keeps the toasts when the deleted id is null', () => {
    renderManager();
    emitAdded({ id: 'item-1' });
    emitDeleted(null);
    expect(screen.getAllByTestId('toast-item')).toHaveLength(1);
  });

  it('displays at most five toasts', () => {
    renderManager();
    for (let i = 0; i < 7; i += 1) {
      emitAdded({ id: `item-${i}` });
    }
    expect(screen.getAllByTestId('toast-item')).toHaveLength(5);
  });

  it('displays the number of hidden news feed items', () => {
    renderManager();
    for (let i = 0; i < 7; i += 1) {
      emitAdded({ id: `item-${i}` });
    }
    expect(screen.getByText('(+2) Click to view all the new resources on the Hub')).toBeInTheDocument();
  });

  it('links the overflow banner to the hub application', () => {
    renderManager();
    for (let i = 0; i < 7; i += 1) {
      emitAdded({ id: `item-${i}` });
    }
    expect(screen.getByRole('link', { name: 'View all on XTM Hub' })).toHaveAttribute('href', `${HUB_URL}/app`);
  });

  describe('overflow banner of the blogposts', () => {
    const emitMany = (types: string[]) => types.forEach((type, i) => emitAdded({ id: `item-${i}`, news_feed_type: type }));

    it('does not talk about the resources of the hub when only blogposts are hidden', () => {
      renderManager();
      emitMany(Array(7).fill('BLOG_POST'));
      expect(screen.getByText('(+2) Click to view all the new blogposts')).toBeInTheDocument();
      expect(screen.queryByText(/new resources on the Hub/)).not.toBeInTheDocument();
    });

    it('links the banner to the Filigran blog when only blogposts are hidden', () => {
      renderManager();
      emitMany(Array(7).fill('BLOG_POST'));
      const url = new URL(screen.getByRole('link', { name: 'See all' }).getAttribute('href') as string);
      expect(url.origin).toBe('https://filigran.io');
      expect(url.pathname).toBe('/blog');
      expect(url.searchParams.get('utm_source')).toBe('settings-id-1');
      expect(url.searchParams.get('utm_content')).toBe('see_all');
      expect(url.searchParams.has('platform_id')).toBe(false);
    });

    it('displays the blog banner even when the hub url is not configured', () => {
      renderManager({ settings: { id: 'settings-id-1', xtm_hub_registration_status: 'registered' } });
      emitMany(Array(7).fill('BLOG_POST'));
      expect(screen.getByText('(+2) Click to view all the new blogposts')).toBeInTheDocument();
    });

    it('uses a neutral message when blogposts and resources are hidden together', () => {
      renderManager();
      emitMany([...Array(5).fill('RESOURCE_PLAYBOOK'), 'BLOG_POST', 'RESOURCE_PLAYBOOK']);
      expect(screen.getByText('(+2) Click to view all the new items')).toBeInTheDocument();
      expect(screen.getByRole('link', { name: 'View all' })).toHaveAttribute('href', `${HUB_URL}/app`);
    });

    it('keeps the hub message when only resources are hidden', () => {
      renderManager();
      emitMany([...Array(5).fill('BLOG_POST'), 'RESOURCE_PLAYBOOK', 'RESOURCE_PLAYBOOK']);
      expect(screen.getByText('(+2) Click to view all the new resources on the Hub')).toBeInTheDocument();
    });
  });

  it('does not display the overflow banner when the hub url is not configured', () => {
    renderManager({ settings: { id: 'settings-id-1', xtm_hub_registration_status: 'registered' } });
    for (let i = 0; i < 7; i += 1) {
      emitAdded({ id: `item-${i}` });
    }
    expect(screen.queryByRole('link', { name: 'View all on XTM Hub' })).not.toBeInTheDocument();
  });

  it('does not display the overflow banner when all the toasts are visible', () => {
    renderManager();
    emitAdded({ id: 'item-1' });
    expect(screen.queryByRole('link', { name: 'View all on XTM Hub' })).not.toBeInTheDocument();
  });

  it('removes every toast when dismissing all of them', async () => {
    const { user, container } = renderManager();
    emitAdded({ id: 'item-1' });
    emitAdded({ id: 'item-2' });
    await user.click(screen.getByRole('button', { name: 'Dismiss all' }));
    expect(container).toBeEmptyDOMElement();
  });

  it('does not bring back the queued toasts when the notifications are enabled again', () => {
    let setUnsubscribed: (value: boolean) => void = () => {};
    const Harness = () => {
      const [unsubscribed, setValue] = useState(false);
      setUnsubscribed = setValue;
      return (
        <UserContext.Provider
          value={createMockUserContext({
            settings: ENABLED_SETTINGS,
            me: { id: 'user-1', unsubscribed_news_feed_types: unsubscribed ? ['*'] : [] },
          })}
        >
          <NewsFeedToastManager />
        </UserContext.Provider>
      );
    };
    const { container } = testRender(<Harness />);
    emitAdded({ id: 'item-1', title: 'Stale blogpost', news_feed_type: 'BLOG_POST' });
    expect(screen.getByText('Stale blogpost')).toBeInTheDocument();

    act(() => setUnsubscribed(true));
    expect(container).toBeEmptyDOMElement();

    act(() => setUnsubscribed(false));
    expect(screen.queryByText('Stale blogpost')).not.toBeInTheDocument();
    expect(container).toBeEmptyDOMElement();
  });

  describe('unread news feed items at load', () => {
    afterEach(() => {
      vi.restoreAllMocks();
    });

    it('fetches the first 50 unread news feed items, newest first', () => {
      renderManager();
      expect(pendingFetches).toHaveLength(1);
      expect(pendingFetches[0].variables).toEqual({
        count: 50,
        filters: {
          mode: 'and',
          filters: [{ key: ['is_read'], values: ['false'], operator: 'eq', mode: 'or' }],
          filterGroups: [],
        },
      });
    });

    it('renders a toast for each unread news feed item', async () => {
      renderManager();
      await resolveUnread(['item-1', 'item-2']);
      expect(screen.getByText('Unread item-1')).toBeInTheDocument();
      expect(screen.getByText('Unread item-2')).toBeInTheDocument();
    });

    it('renders nothing when there is no unread news feed item', async () => {
      const { container } = renderManager();
      await resolveUnread([]);
      expect(container).toBeEmptyDOMElement();
    });

    it('counts the unread news feed items in the overflow banner', async () => {
      renderManager();
      await resolveUnread(Array.from({ length: 7 }, (_, i) => `item-${i}`));
      expect(screen.getAllByTestId('toast-item')).toHaveLength(5);
      expect(screen.getByText('(+2) Click to view all the new resources on the Hub')).toBeInTheDocument();
    });

    describe('overflow banner when the first page of unread items is full', () => {
      it('does not claim an exact count when the query returns the 50 items it asked for', async () => {
        renderManager();
        await resolveUnread(unreadIds(50));
        expect(screen.getAllByTestId('toast-item')).toHaveLength(5);
        expect(screen.getByText('(45+) Click to view all the new resources on the Hub')).toBeInTheDocument();
        expect(screen.queryByText('(+45) Click to view all the new resources on the Hub')).not.toBeInTheDocument();
      });

      it('keeps the exact count when the query returns fewer items than asked for', async () => {
        renderManager();
        await resolveUnread(unreadIds(49));
        expect(screen.getByText('(+44) Click to view all the new resources on the Hub')).toBeInTheDocument();
      });

      it('uses the lower bound for the blogposts banner', async () => {
        renderManager();
        await resolveUnread(unreadIds(50), 0, () => 'BLOG_POST');
        expect(screen.getByText('(45+) Click to view all the new blogposts')).toBeInTheDocument();
      });

      it('uses the lower bound for the banner of mixed items', async () => {
        renderManager();
        await resolveUnread(unreadIds(50), 0, (index) => (index % 2 === 0 ? 'BLOG_POST' : RESOURCE_TYPE));
        expect(screen.getByText('(45+) Click to view all the new items')).toBeInTheDocument();
      });

      it('gives the exact count back once the toasts are dismissed and only live items overflow', async () => {
        const { user } = renderManager();
        await resolveUnread(unreadIds(50));
        await user.click(screen.getByRole('button', { name: 'Dismiss all' }));
        for (let i = 0; i < 7; i += 1) {
          emitAdded({ id: `live-${i}` });
        }
        expect(screen.getByText('(+2) Click to view all the new resources on the Hub')).toBeInTheDocument();
      });
    });

    it('fetches the unread items again at each load', async () => {
      const first = renderManager();
      await resolveUnread(['item-1']);
      first.unmount();

      renderManager();
      expect(pendingFetches).toHaveLength(2);
      await resolveUnread(['item-1'], 1);
      expect(screen.getByText('Unread item-1')).toBeInTheDocument();
    });

    it('stores the ids of the dismissed toasts, the queued ones included', async () => {
      const { user } = renderManager();
      await resolveUnread(Array.from({ length: 7 }, (_, i) => `item-${i}`));
      emitAdded({ id: 'item-live' });
      await user.click(screen.getByRole('button', { name: 'Dismiss all' }));
      expect(storedDismissedIds('user-1')).toEqual([...Array.from({ length: 7 }, (_, i) => `item-${i}`), 'item-live']);
    });

    it('does not toast again the dismissed items at the next load', async () => {
      const first = renderManager();
      await resolveUnread(['item-1', 'item-2']);
      await first.user.click(screen.getByRole('button', { name: 'Dismiss all' }));
      first.unmount();

      const { container } = renderManager();
      await resolveUnread(['item-1', 'item-2'], 1);
      expect(container).toBeEmptyDOMElement();
    });

    it('toasts only the new items once the others were dismissed', async () => {
      const first = renderManager();
      await resolveUnread(['item-1']);
      await first.user.click(screen.getByRole('button', { name: 'Dismiss all' }));
      first.unmount();

      renderManager();
      await resolveUnread(['item-2', 'item-1'], 1);
      expect(screen.getByText('Unread item-2')).toBeInTheDocument();
      expect(screen.queryByText('Unread item-1')).not.toBeInTheDocument();
    });

    it('does not toast an item dismissed in another tab while the fetch was pending', async () => {
      const { container } = renderManager();
      localStorage.setItem(DISMISSED_KEY('user-1'), JSON.stringify(['item-1']));
      await resolveUnread(['item-1']);
      expect(container).toBeEmptyDOMElement();
    });

    it('still toasts the items received by the subscription after a dismissal', async () => {
      const { user } = renderManager();
      emitAdded({ id: 'item-1' });
      await user.click(screen.getByRole('button', { name: 'Dismiss all' }));
      emitAdded({ id: 'item-2' });
      expect(screen.getByText('Title of item-2')).toBeInTheDocument();
    });

    it('keeps the dismissed items of each user apart', async () => {
      const first = renderManager();
      await resolveUnread(['item-1']);
      await first.user.click(screen.getByRole('button', { name: 'Dismiss all' }));
      first.unmount();

      renderManager({ me: { id: 'user-2' } });
      await resolveUnread(['item-1'], 1);
      expect(screen.getByText('Unread item-1')).toBeInTheDocument();
      expect(storedDismissedIds('user-1')).toEqual(['item-1']);
      expect(storedDismissedIds('user-2')).toEqual([]);
    });

    it('keeps only the 200 most recent dismissed ids', async () => {
      localStorage.setItem(DISMISSED_KEY('user-1'), JSON.stringify(Array.from({ length: 200 }, (_, i) => `old-${i}`)));
      const { user } = renderManager();
      emitAdded({ id: 'item-new' });
      await user.click(screen.getByRole('button', { name: 'Dismiss all' }));
      const stored = storedDismissedIds('user-1');
      expect(stored).toHaveLength(200);
      expect(stored[0]).toBe('old-1');
      expect(stored[199]).toBe('item-new');
    });

    it('ignores a corrupted list of dismissed ids', async () => {
      localStorage.setItem(DISMISSED_KEY('user-1'), '{not json');
      renderManager();
      await resolveUnread(['item-1']);
      expect(screen.getByText('Unread item-1')).toBeInTheDocument();
    });

    it('drops the unread items of a type the user unsubscribed from', async () => {
      renderManager({ me: { id: 'user-1', unsubscribed_news_feed_types: ['BLOG_POST'] } });
      await act(async () => {
        pendingFetches[0].resolve({
          myNewsFeeds: {
            edges: [
              { node: { id: 'blog-1', title: 'Unread blog-1', news_feed_type: 'BLOG_POST', metadata: [] } },
              { node: { id: 'res-1', title: 'Unread res-1', news_feed_type: 'RESOURCE_PLAYBOOK', metadata: [] } },
              { node: { id: 'blog-2', title: 'Unread blog-2', news_feed_type: 'BLOG_POST', metadata: [] } },
            ],
          },
        });
      });
      expect(screen.getAllByTestId('toast-item')).toHaveLength(1);
      expect(screen.getByText('Unread res-1')).toBeInTheDocument();
    });

    it('deduplicates an unread item already received by the subscription', async () => {
      renderManager();
      emitAdded({ id: 'item-1', title: 'Unread item-1' });
      await resolveUnread(['item-1', 'item-2']);
      expect(screen.getAllByTestId('toast-item')).toHaveLength(2);
    });

    it('keeps the items received by the subscription while the fetch is pending', async () => {
      renderManager();
      emitAdded({ id: 'item-new', title: 'Just created' });
      await resolveUnread(['item-1']);
      expect(screen.getByText('Just created')).toBeInTheDocument();
      expect(screen.getByText('Unread item-1')).toBeInTheDocument();
    });

    it('does not bring back an item deleted before the fetch resolved', async () => {
      renderManager();
      emitDeleted('item-1');
      await resolveUnread(['item-1', 'item-2']);
      expect(screen.queryByText('Unread item-1')).not.toBeInTheDocument();
      expect(screen.getByText('Unread item-2')).toBeInTheDocument();
    });

    it('removes an unread item deleted after the fetch resolved', async () => {
      renderManager();
      await resolveUnread(['item-1', 'item-2']);
      emitDeleted('item-1');
      expect(screen.queryByText('Unread item-1')).not.toBeInTheDocument();
      expect(screen.getByText('Unread item-2')).toBeInTheDocument();
    });

    it('does not bring back the toasts dismissed before the fetch resolved', async () => {
      const { user, container } = renderManager();
      emitAdded({ id: 'item-new' });
      await user.click(screen.getByRole('button', { name: 'Dismiss all' }));
      await resolveUnread(['item-1']);
      expect(container).toBeEmptyDOMElement();
    });

    it('counts the items fetched after "Dismiss all" as dismissed', async () => {
      const first = renderManager();
      emitAdded({ id: 'item-new' });
      await first.user.click(screen.getByRole('button', { name: 'Dismiss all' }));
      await resolveUnread(['item-1']);
      expect(storedDismissedIds('user-1')).toEqual(['item-new', 'item-1']);
      first.unmount();

      const { container } = renderManager();
      await resolveUnread(['item-1'], 1);
      expect(container).toBeEmptyDOMElement();
    });

    it('does not store nor render when the manager unmounted before the fetch resolved', async () => {
      const { unmount } = renderManager();
      unmount();
      await resolveUnread(['item-1']);
      expect(localStorage.getItem(DISMISSED_KEY('user-1'))).toBeNull();
      expect(screen.queryByText('Unread item-1')).not.toBeInTheDocument();
    });

    it('does not render the fetched items when the manager got disabled before the fetch resolved', async () => {
      let setUnsubscribed: (value: boolean) => void = () => {};
      const Harness = () => {
        const [unsubscribed, setValue] = useState(false);
        setUnsubscribed = setValue;
        return (
          <UserContext.Provider
            value={createMockUserContext({
              settings: ENABLED_SETTINGS,
              me: { id: 'user-1', unsubscribed_news_feed_types: unsubscribed ? ['*'] : [] },
            })}
          >
            <NewsFeedToastManager />
          </UserContext.Provider>
        );
      };
      const { container } = testRender(<Harness />);
      act(() => setUnsubscribed(true));
      await resolveUnread(['item-1']);
      expect(container).toBeEmptyDOMElement();
    });

    it('still renders the toasts and dismisses them when the local storage throws', async () => {
      vi.spyOn(Storage.prototype, 'getItem').mockImplementation(() => {
        throw new Error('storage unavailable');
      });
      vi.spyOn(Storage.prototype, 'setItem').mockImplementation(() => {
        throw new Error('storage unavailable');
      });
      const { user, container } = renderManager();
      await resolveUnread(['item-1']);
      expect(screen.getByText('Unread item-1')).toBeInTheDocument();
      await user.click(screen.getByRole('button', { name: 'Dismiss all' }));
      expect(container).toBeEmptyDOMElement();
    });

    it('does not crash nor hide the unread items of the next load when the fetch fails', async () => {
      const { user, container } = renderManager();
      await rejectUnread();
      expect(container).toBeEmptyDOMElement();
      emitAdded({ id: 'item-live' });
      await user.click(screen.getByRole('button', { name: 'Dismiss all' }));
      expect(storedDismissedIds('user-1')).toEqual(['item-live']);
    });

    it('toasts the unread items on the next load after a failed fetch', async () => {
      const first = renderManager();
      await rejectUnread();
      first.unmount();
      renderManager();
      await resolveUnread(['item-1'], 1);
      expect(screen.getByText('Unread item-1')).toBeInTheDocument();
    });
  });

  it('disposes the subscriptions on unmount', () => {
    const { unmount } = renderManager();
    unmount();
    expect(capturedSubscriptions[0].dispose).toHaveBeenCalled();
    expect(capturedSubscriptions[1].dispose).toHaveBeenCalled();
  });
});
