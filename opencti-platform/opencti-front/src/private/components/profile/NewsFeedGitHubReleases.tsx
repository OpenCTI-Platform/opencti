import { Icon, Paper, SearchField, Text, Tooltip, TooltipContent, TooltipTrigger } from '@filigran/design-system';
import { IntegrationInstructionsOutlined, SensorsOutlined } from '@mui/icons-material';
import Button from '@common/button/Button';
import IconButton from '@common/button/IconButton';
import React, { FunctionComponent, Suspense, useCallback, useEffect, useMemo, useState } from 'react';
import { graphql, PreloadedQuery, useMutation, usePreloadedQuery, useSubscription } from 'react-relay';
import DataTableSearchEmptyState from '../../../components/dataGrid/components/DataTableSearchEmptyState';
import { useFormatter } from '../../../components/i18n';
import Loader, { LoaderVariant } from '../../../components/Loader';
import useAuth from '../../../utils/hooks/useAuth';
import { useQueryLoadingWithLoadQuery } from '../../../utils/hooks/useQueryLoading';
import { useXTMHubResourceLink } from '../../../utils/hooks/useXTMHubResourceLink';
import { getNewsFeedMetadataValue, GITHUB_RELEASES_URL, groupNewsFeedReleases, NEWS_FEED_GITHUB_RELEASE_TYPE, NEWS_FEED_RELEASE_TYPES } from '../../../utils/NewsFeed';
import type { NewsFeedGitHubReleasesQuery, NewsFeedGitHubReleasesQuery$data, NewsFeedGitHubReleasesQuery$variables } from './__generated__/NewsFeedGitHubReleasesQuery.graphql';

export const MAX_RELEASES = 100;

const newsFeedGitHubReleasesQuery = graphql`
  query NewsFeedGitHubReleasesQuery(
    $count: Int!
    $search: String
    $orderBy: NewsFeedItemsOrdering
    $orderMode: OrderingMode
    $filters: FilterGroup
    $githubReleaseFilters: FilterGroup
  ) {
    myNewsFeeds(
      first: $count
      search: $search
      orderBy: $orderBy
      orderMode: $orderMode
      filters: $filters
    ) {
      edges {
        node {
          id
          title
          news_feed_type
          metadata {
            key
            value
          }
          creation_date
        }
      }
    }
    githubReleases: myNewsFeeds(
      first: 1
      search: $search
      filters: $githubReleaseFilters
    ) {
      pageInfo {
        globalCount
      }
    }
  }
`;

const newsFeedGitHubReleasesItemSubscription = graphql`
  subscription NewsFeedGitHubReleasesSubscription {
    newsFeedItem {
      id
    }
  }
`;

const newsFeedGitHubReleasesItemDeletedSubscription = graphql`
  subscription NewsFeedGitHubReleasesDeletedSubscription {
    newsFeedItemDeleted
  }
`;

const newsFeedGitHubReleasesMarkAllAsReadMutation = graphql`
  mutation NewsFeedGitHubReleasesMarkAllAsReadMutation {
    markAllNewsFeedItemsAsRead(category: GITHUB_RELEASE)
  }
`;

type NewsFeedRelease = NonNullable<NonNullable<NonNullable<NewsFeedGitHubReleasesQuery$data['myNewsFeeds']>['edges'][number]>['node']>;

const NewsFeedReleaseLink: FunctionComponent<{ href?: string; label: string }> = ({ href, label }) => {
  if (!href) return null;
  return (
    <IconButton
      component="a"
      href={href}
      target="_blank"
      rel="noopener noreferrer"
      size="default"
      aria-label={label}
      tooltip={label}
    >
      <Icon name="external-link" />
    </IconButton>
  );
};

const NewsFeedGitHubReleaseVersion: FunctionComponent<{ release: NewsFeedRelease; href?: string }> = ({ release, href }) => {
  const version = getNewsFeedMetadataValue(release.metadata, 'product_version');
  if (!version) return null;
  if (!href) {
    return <Text as="span" variant="title-xs" className="underline whitespace-nowrap">{version}</Text>;
  }
  return (
    <Text
      as="a"
      variant="title-xs"
      className="underline whitespace-nowrap text-default-primary"
      href={href}
      target="_blank"
      rel="noopener noreferrer"
    >
      {version}
    </Text>
  );
};

const NewsFeedGitHubReleaseRow: FunctionComponent<{ release: NewsFeedRelease; isLast: boolean }> = ({ release, isLast }) => {
  const { t_i18n, ftdt } = useFormatter();
  const href = useXTMHubResourceLink(getNewsFeedMetadataValue(release.metadata, 'url_path'));
  return (
    <div
      data-testid="news-feed-github-release"
      className={`flex items-center justify-between gap-4 rounded-sm pr-2${isLast ? '' : ' border-b border-elevation-subtle-soft'}`}
    >
      <div className="flex items-center gap-4 min-w-0">
        <IntegrationInstructionsOutlined className="text-filigran-brand-primary" />
        <Text variant="content-base" className="whitespace-nowrap">{t_i18n('GITHUB_RELEASE')}</Text>
        <NewsFeedGitHubReleaseVersion release={release} href={href} />
        <Text as="time" variant="content-base" className="whitespace-nowrap" dateTime={release.creation_date}>
          {ftdt(release.creation_date, 'long')}
        </Text>
      </div>
      <NewsFeedReleaseLink href={href} label={t_i18n('Open the GitHub release')} />
    </div>
  );
};

const NewsFeedGitHubReleaseRows: FunctionComponent<{ releases: NewsFeedRelease[] }> = ({ releases }) => (
  <div className="flex flex-col">
    {releases.map((release, index) => (
      <NewsFeedGitHubReleaseRow key={release.id} release={release} isLast={index === releases.length - 1} />
    ))}
  </div>
);

const NewsFeedProductReleaseRow: FunctionComponent<{ release: NewsFeedRelease }> = ({ release }) => {
  const { t_i18n, ftdt } = useFormatter();
  const href = useXTMHubResourceLink(getNewsFeedMetadataValue(release.metadata, 'url_path'));
  return (
    <Paper data-testid="news-feed-product-release" elevation={1} padding={0}>
      <div className="flex items-center gap-4 pr-2">
        <div className="flex items-center justify-center shrink-0 size-12">
          <SensorsOutlined className="text-filigran-brand-primary" />
        </div>
        <div className="flex items-center gap-6 py-2 min-w-0 flex-1">
          <Text variant="content-base" className="text-default-secondary whitespace-nowrap">{t_i18n('PRODUCT_RELEASE')}</Text>
          <Tooltip>
            <TooltipTrigger asChild>
              <Text as="span" variant="title-xs" className="truncate">{release.title}</Text>
            </TooltipTrigger>
            <TooltipContent>{release.title}</TooltipContent>
          </Tooltip>
          <Text as="time" variant="content-base" className="whitespace-nowrap" dateTime={release.creation_date}>
            {ftdt(release.creation_date, 'long')}
          </Text>
        </div>
        <NewsFeedReleaseLink href={href} label={t_i18n('Open in XTM Hub')} />
      </div>
    </Paper>
  );
};

export const NewsFeedReleasesCount: FunctionComponent<{ count: number }> = ({ count }) => {
  const { t_i18n } = useFormatter();
  const label = count === 1
    ? t_i18n('1 news release')
    : t_i18n('{count} news releases', { values: { count } });
  return (
    <Text variant="content-base" className="whitespace-nowrap">
      {label}
    </Text>
  );
};

interface NewsFeedGitHubReleasesComponentProps {
  queryRef: PreloadedQuery<NewsFeedGitHubReleasesQuery>;
  search: string;
  onNewItem: () => void;
  onCount: (count: number) => void;
}

const NewsFeedGitHubReleasesComponent: FunctionComponent<NewsFeedGitHubReleasesComponentProps> = ({
  queryRef,
  search,
  onNewItem,
  onCount,
}) => {
  const { t_i18n } = useFormatter();
  const data = usePreloadedQuery<NewsFeedGitHubReleasesQuery>(newsFeedGitHubReleasesQuery, queryRef);

  const [commitMarkAllAsRead] = useMutation(newsFeedGitHubReleasesMarkAllAsReadMutation);
  useEffect(() => {
    commitMarkAllAsRead({ variables: {} });
  }, [commitMarkAllAsRead]);

  const subConfig = useMemo(() => ({
    subscription: newsFeedGitHubReleasesItemSubscription,
    variables: {},
    onNext: () => {
      commitMarkAllAsRead({ variables: {} });
      onNewItem();
    },
  }), [commitMarkAllAsRead, onNewItem]);
  useSubscription(subConfig);

  const deletedSubConfig = useMemo(() => ({
    subscription: newsFeedGitHubReleasesItemDeletedSubscription,
    variables: {},
    onNext: () => onNewItem(),
  }), [onNewItem]);
  useSubscription(deletedSubConfig);

  const releases = (data.myNewsFeeds?.edges ?? []).flatMap((edge) => (edge?.node ? [edge.node] : []));
  const { ungrouped, groups } = groupNewsFeedReleases(releases);

  const githubReleaseCount = data.githubReleases?.pageInfo.globalCount ?? 0;
  useEffect(() => {
    onCount(githubReleaseCount);
  }, [onCount, githubReleaseCount]);

  return (
    <>
      {releases.length === 0 && (search ? (
        <DataTableSearchEmptyState rawSearchTerm={search} />
      ) : (
        <Text variant="content-base" className="text-default-secondary">{t_i18n('No release has been received yet')}</Text>
      ))}
      {ungrouped.length > 0 && <NewsFeedGitHubReleaseRows releases={ungrouped} />}
      {groups.map(({ productRelease, githubReleases }) => (
        <div key={productRelease.id} className="flex flex-col gap-4">
          <NewsFeedProductReleaseRow release={productRelease} />
          {githubReleases.length > 0 && (
            <div className="pl-8">
              <NewsFeedGitHubReleaseRows releases={githubReleases} />
            </div>
          )}
        </div>
      ))}
    </>
  );
};

const NewsFeedGitHubReleases: FunctionComponent = () => {
  const { me } = useAuth();
  const { t_i18n } = useFormatter();
  const [search, setSearch] = useState('');
  const [count, setCount] = useState(0);

  const queryVariables = useMemo(() => {
    const typeFilters = (types: string[]) => ({
      mode: 'and',
      filters: [
        { key: 'entity_type', values: ['NewsFeedItem'], operator: 'eq', mode: 'or' },
        { key: 'user_id', values: [me.id], operator: 'eq', mode: 'or' },
        { key: 'news_feed_type', values: types, operator: 'eq', mode: 'or' },
      ],
      filterGroups: [],
    });
    return {
      count: MAX_RELEASES,
      search: search || null,
      orderBy: 'creation_date',
      orderMode: 'desc',
      filters: typeFilters(NEWS_FEED_RELEASE_TYPES),
      githubReleaseFilters: typeFilters([NEWS_FEED_GITHUB_RELEASE_TYPE]),
    } as unknown as NewsFeedGitHubReleasesQuery$variables;
  }, [me.id, search]);

  const [queryRef, loadQuery] = useQueryLoadingWithLoadQuery<NewsFeedGitHubReleasesQuery>(
    newsFeedGitHubReleasesQuery,
    queryVariables,
  );

  const handleNewItem = useCallback(() => {
    loadQuery(queryVariables, { fetchPolicy: 'network-only' });
  }, [loadQuery, queryVariables]);

  return (
    <div className="flex flex-col gap-4">
      <div className="flex items-center justify-between gap-4">
        <SearchField
          size="md"
          placeholder={t_i18n('Search...')}
          aria-label={t_i18n('Search')}
          clearLabel={t_i18n('Clear search')}
          onSubmit={(value) => setSearch(value.trim())}
          onChange={(event) => {
            if (!event.target.value.trim()) setSearch('');
          }}
          onClear={() => setSearch('')}
          autoComplete="off"
        />
        <NewsFeedReleasesCount count={count} />
      </div>
      {queryRef ? (
        <Suspense fallback={<Loader variant={LoaderVariant.inElement} />}>
          <NewsFeedGitHubReleasesComponent queryRef={queryRef} search={search} onNewItem={handleNewItem} onCount={setCount} />
        </Suspense>
      ) : (
        <Loader variant={LoaderVariant.inElement} />
      )}
      <div className="flex justify-end">
        <Button
          variant="secondary"
          component="a"
          href={GITHUB_RELEASES_URL}
          target="_blank"
          rel="noopener noreferrer"
        >
          {t_i18n('See all releases')}
        </Button>
      </div>
    </div>
  );
};

export default NewsFeedGitHubReleases;
