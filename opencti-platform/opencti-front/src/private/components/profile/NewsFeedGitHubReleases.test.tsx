import React from 'react';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { act, screen, within } from '@testing-library/react';
import testRender, { createMockUserContext } from '../../../utils/tests/test-render';
import NewsFeedGitHubReleases, { MAX_RELEASES, NewsFeedReleasesCount } from './NewsFeedGitHubReleases';

const HUB_URL = 'https://hub.filigran.io';
const SETTINGS_ID = 'settings-id-1';
const USER_ID = 'user-1';

const mockLoadQuery = vi.fn();
const mockCommitMarkAllAsRead = vi.fn();
const mockUsePreloadedQuery = vi.fn();
const mockUseQueryLoading = vi.fn();

let subscriptionCallbacks: (() => void)[] = [];

vi.mock('react-relay', async (importOriginal) => {
  const actual = await importOriginal<typeof import('react-relay')>();
  return {
    ...actual,
    usePreloadedQuery: (...args: unknown[]) => mockUsePreloadedQuery(...args),
    useMutation: () => [mockCommitMarkAllAsRead, false],
    useSubscription: (config: { onNext: () => void }) => {
      subscriptionCallbacks.push(config.onNext);
    },
  };
});

vi.mock('../../../utils/hooks/useQueryLoading', () => ({
  useQueryLoadingWithLoadQuery: (...args: unknown[]) => mockUseQueryLoading(...args),
}));

const githubRelease = (id: string, version: string, metadata: { key: string; value: string }[] = [{ key: 'url_path', value: `redirect/news-feed/${id}` }]) => ({
  node: {
    id,
    title: `OpenCTI ${version}`,
    news_feed_type: 'GITHUB_RELEASE',
    metadata: [...metadata, { key: 'product_version', value: version }],
    creation_date: '2026-10-14T10:00:00.000Z',
  },
});

const productRelease = (id: string, title: string, versions: string[]) => ({
  node: {
    id,
    title,
    news_feed_type: 'PRODUCT_RELEASE',
    metadata: [{ key: 'url_path', value: `redirect/news-feed/${id}` }, { key: 'product_versions', value: JSON.stringify(versions) }],
    creation_date: '2026-10-15T10:00:00.000Z',
  },
});

const renderReleases = (edges: unknown[] = [], githubReleaseCount = 0) => {
  mockUsePreloadedQuery.mockReturnValue({ myNewsFeeds: { edges }, githubReleases: { pageInfo: { globalCount: githubReleaseCount } } });
  return testRender(<NewsFeedGitHubReleases />, {
    userContext: createMockUserContext({
      me: { id: USER_ID },
      settings: { id: SETTINGS_ID, platform_xtmhub_url: HUB_URL },
    }),
  });
};

const lastQueryVariables = () => mockUseQueryLoading.mock.calls.at(-1)?.[1];

const expectHubLink = (link: HTMLElement, path: string) => {
  const url = new URL(link.getAttribute('href') as string);
  expect(url.origin).toBe(HUB_URL);
  expect(url.pathname).toBe(path);
  expect(link).toHaveAttribute('target', '_blank');
  expect(link).toHaveAttribute('rel', 'noopener noreferrer');
};

describe('NewsFeedGitHubReleases', () => {
  beforeEach(() => {
    vi.clearAllMocks();
    subscriptionCallbacks = [];
    mockUseQueryLoading.mockReturnValue([{ fake: 'query-ref' }, mockLoadQuery]);
  });

  it('displays a loader instead of the releases while the query is not ready', () => {
    mockUseQueryLoading.mockReturnValue([null, mockLoadQuery]);
    renderReleases([githubRelease('gh-1', '7.261014.0')]);
    expect(screen.queryByTestId('news-feed-github-release')).not.toBeInTheDocument();
  });

  it('loads the newest product and GitHub releases of the connected user, at most MAX_RELEASES', () => {
    renderReleases();
    const variables = lastQueryVariables();
    expect(variables).toEqual(expect.objectContaining({ count: MAX_RELEASES, search: null, orderBy: 'creation_date', orderMode: 'desc' }));
    expect(variables.filters.filters).toContainEqual(expect.objectContaining({ key: 'entity_type', values: ['NewsFeedItem'] }));
    expect(variables.filters.filters).toContainEqual(expect.objectContaining({ key: 'user_id', values: [USER_ID] }));
    expect(variables.filters.filters).toContainEqual(expect.objectContaining({ key: 'news_feed_type', values: ['PRODUCT_RELEASE', 'GITHUB_RELEASE'], operator: 'eq' }));
  });

  it('counts the GitHub releases of the connected user only', () => {
    renderReleases();
    const { githubReleaseFilters } = lastQueryVariables();
    expect(githubReleaseFilters.filters).toContainEqual(expect.objectContaining({ key: 'user_id', values: [USER_ID] }));
    expect(githubReleaseFilters.filters).toContainEqual(expect.objectContaining({ key: 'news_feed_type', values: ['GITHUB_RELEASE'], operator: 'eq' }));
  });

  it('searches the releases when the search is submitted, and stops when it is cleared', async () => {
    const { user } = renderReleases();
    const search = screen.getByRole('searchbox', { name: 'Search' });
    await user.type(search, ' 7.26 {Enter}');
    expect(lastQueryVariables().search).toBe('7.26');
    await user.click(screen.getByRole('button', { name: 'Clear search' }));
    expect(lastQueryVariables().search).toBeNull();
  });

  it('stops searching when the search is emptied with the keyboard', async () => {
    const { user } = renderReleases();
    const search = screen.getByRole('searchbox', { name: 'Search' });
    await user.type(search, '7.26{Enter}');
    expect(lastQueryVariables().search).toBe('7.26');
    await user.clear(search);
    expect(lastQueryVariables().search).toBeNull();
  });

  it('groups the GitHub releases under the product release that lists their version, after the ungrouped ones', () => {
    renderReleases([
      githubRelease('gh-3', '7.261030.0'),
      productRelease('pr-1', 'October release', ['7.261014.0', '7.261001.0']),
      githubRelease('gh-2', '7.261014.0'),
      githubRelease('gh-1', '7.261001.0'),
    ]);
    const rows = screen.getAllByTestId(/^news-feed-(github|product)-release$/);
    expect(rows.map((row) => row.textContent)).toEqual([
      expect.stringContaining('7.261030.0'),
      expect.stringContaining('October release'),
      expect.stringContaining('7.261014.0'),
      expect.stringContaining('7.261001.0'),
    ]);
    const group = screen.getByTestId('news-feed-product-release').parentElement as HTMLElement;
    expect(within(group).getAllByTestId('news-feed-github-release')).toHaveLength(2);
  });

  it('separates the GitHub releases of a block by a line, except after the last one', () => {
    renderReleases([githubRelease('gh-2', '7.261014.0'), githubRelease('gh-1', '7.261001.0')]);
    const [first, last] = screen.getAllByTestId('news-feed-github-release');
    expect(first).toHaveClass('border-b');
    expect(last).not.toHaveClass('border-b');
  });

  it('renders a product release with its type, title and a link to the release in the Hub', () => {
    renderReleases([productRelease('pr-1', 'October release', [])]);
    const row = screen.getByTestId('news-feed-product-release');
    expect(within(row).getByText('Product release')).toBeInTheDocument();
    expect(within(row).getByText('October release')).toBeInTheDocument();
    expectHubLink(within(row).getByRole('link', { name: 'Open in XTM Hub' }), '/redirect/news-feed/pr-1');
  });

  it('renders a GitHub release with its type, and its version and action as links through the hub redirect', () => {
    renderReleases([githubRelease('gh-1', '7.260309.0-lts.8')]);
    const row = screen.getByTestId('news-feed-github-release');
    expect(within(row).getByText('GitHub release')).toBeInTheDocument();
    expectHubLink(within(row).getByRole('link', { name: '7.260309.0-lts.8' }), '/redirect/news-feed/gh-1');
    expectHubLink(within(row).getByRole('link', { name: 'Open the GitHub release' }), '/redirect/news-feed/gh-1');
  });

  it('renders the version as plain text, and no action, when a GitHub release has no url path', () => {
    renderReleases([githubRelease('gh-1', '7.261014.0', [])]);
    const row = screen.getByTestId('news-feed-github-release');
    expect(within(row).getByText('7.261014.0')).toBeInTheDocument();
    expect(within(row).queryByRole('link')).not.toBeInTheDocument();
  });

  it('displays a message when no release has been received', () => {
    renderReleases([]);
    expect(screen.getByText('No release has been received yet')).toBeInTheDocument();
  });

  it('displays the search empty state when a search has no result', async () => {
    const { user } = renderReleases([]);
    await user.type(screen.getByRole('searchbox', { name: 'Search' }), 'nothing{Enter}');
    expect(screen.getByText('No results for "nothing"')).toBeInTheDocument();
    expect(screen.queryByText('No release has been received yet')).not.toBeInTheDocument();
  });

  it('displays the number of GitHub releases next to the search, not the product releases', () => {
    renderReleases([productRelease('pr-1', 'October release', ['7.261014.0']), githubRelease('gh-1', '7.261014.0')], 1);
    expect(screen.getByText('1 news release')).toBeInTheDocument();
  });

  it('displays the total of the GitHub releases, not only the loaded ones', () => {
    renderReleases([githubRelease('gh-1', '7.261014.0')], 150);
    expect(screen.getByText('150 news releases')).toBeInTheDocument();
  });

  it('renders the date of each release', () => {
    renderReleases([productRelease('pr-1', 'October release', ['7.261014.0']), githubRelease('gh-1', '7.261014.0')]);
    const product = screen.getByTestId('news-feed-product-release').querySelector('time');
    const github = screen.getByTestId('news-feed-github-release').querySelector('time');
    expect(product).toHaveAttribute('dateTime', '2026-10-15T10:00:00.000Z');
    expect(product?.textContent).not.toBe('');
    expect(github).toHaveAttribute('dateTime', '2026-10-14T10:00:00.000Z');
    expect(github?.textContent).not.toBe('');
  });

  it.each([
    [0, '0 news releases'],
    [1, '1 news release'],
    [14, '14 news releases'],
  ])('counts %s releases as "%s"', (count, expected) => {
    testRender(<NewsFeedReleasesCount count={count} />);
    expect(screen.getByText(expected)).toBeInTheDocument();
  });

  it('renders a "See all releases" link to the GitHub releases page, without the hub redirect, even while loading', () => {
    mockUseQueryLoading.mockReturnValue([null, mockLoadQuery]);
    renderReleases();
    const link = screen.getByRole('link', { name: 'See all releases' });
    expect(link).toHaveAttribute('href', 'https://github.com/OpenCTI-Platform/opencti/releases');
    expect(link).toHaveAttribute('target', '_blank');
    expect(link).toHaveAttribute('rel', 'noopener noreferrer');
  });

  it('marks the releases as read on mount', () => {
    renderReleases();
    expect(mockCommitMarkAllAsRead).toHaveBeenCalledOnce();
    expect(mockCommitMarkAllAsRead).toHaveBeenCalledWith({ variables: {} });
  });

  it('marks the releases as read when one arrives while the tab is open', () => {
    renderReleases();
    mockCommitMarkAllAsRead.mockClear();
    act(() => subscriptionCallbacks[0]());
    expect(mockCommitMarkAllAsRead).toHaveBeenCalledOnce();
  });

  it('does not mark anything as read when a news feed item is deleted', () => {
    renderReleases();
    mockCommitMarkAllAsRead.mockClear();
    act(() => subscriptionCallbacks[1]());
    expect(mockCommitMarkAllAsRead).not.toHaveBeenCalled();
  });

  it.each([
    [0, 'added'],
    [1, 'deleted'],
  ])('refreshes the list when a news feed item is %s', (callbackIndex) => {
    renderReleases();
    act(() => subscriptionCallbacks[callbackIndex]());
    expect(mockLoadQuery).toHaveBeenCalledWith(expect.anything(), { fetchPolicy: 'network-only' });
  });
});
