import React, { FunctionComponent, useCallback, useEffect, useRef, useState } from 'react';
import { graphql } from 'react-relay';
import { fetchQuery, requestSubscription } from '../../../relay/environment';
import { Box, IconButton, Tooltip, Typography } from '@mui/material';
import { Close, OpenInNewOutlined } from '@mui/icons-material';
import { useTheme } from '@mui/material/styles';
import useAuth from '../../../utils/hooks/useAuth';
import NewsFeedToastItem, { NewsFeedToastData, NEWS_FEED_TOAST_WIDTH } from './NewsFeedToastItem';
import { useFormatter } from '../../../components/i18n';
import { buildNewsFeedBlogSeeAllUrl, NEWS_FEED_BLOG_POST_TYPE, UNREAD_TOASTS_SESSION_KEY_PREFIX } from '../../../utils/NewsFeed';
import type { Theme } from '../../../components/Theme';
import type { NewsFeedToastManagerSubscription, NewsFeedToastManagerSubscription$data } from './__generated__/NewsFeedToastManagerSubscription.graphql';
import type { NewsFeedToastManagerDeleteSubscription, NewsFeedToastManagerDeleteSubscription$data } from './__generated__/NewsFeedToastManagerDeleteSubscription.graphql';
import type { NewsFeedToastManagerUnreadQuery, NewsFeedToastManagerUnreadQuery$variables } from './__generated__/NewsFeedToastManagerUnreadQuery.graphql';

const newsFeedToastSubscription = graphql`
  subscription NewsFeedToastManagerSubscription {
    newsFeedItemAdded {
      id
      title
      news_feed_type
      metadata {
        key
        value
      }
    }
  }
`;

const newsFeedToastDeleteSubscription = graphql`
  subscription NewsFeedToastManagerDeleteSubscription {
    newsFeedItemDeleted
  }
`;

const newsFeedToastUnreadQuery = graphql`
  query NewsFeedToastManagerUnreadQuery($count: Int!, $filters: FilterGroup) {
    myNewsFeeds(first: $count, orderBy: creation_date, orderMode: desc, filters: $filters) {
      edges {
        node {
          id
          title
          news_feed_type
          metadata {
            key
            value
          }
        }
      }
    }
  }
`;

const MAX_VISIBLE_TOASTS = 5;
const MAX_UNREAD_TOASTS_FETCHED = 50;
const UNREAD_FILTERS: NewsFeedToastManagerUnreadQuery$variables['filters'] = {
  mode: 'and',
  filters: [{ key: ['is_read'], values: ['false'], operator: 'eq', mode: 'or' }],
  filterGroups: [],
};

// The session storage can be unavailable or throw (private mode, blocked storage), the toasts must not depend on it.
const hasShownUnreadToasts = (key: string): boolean => {
  try {
    return sessionStorage.getItem(key) === 'true';
  } catch (_) {
    return false;
  }
};

const markUnreadToastsShown = (key: string) => {
  try {
    sessionStorage.setItem(key, 'true');
  } catch (_) {
    // nothing to do, the unread items will be shown again on the next load
  }
};

const NewsFeedToastManager: FunctionComponent = () => {
  const { me, settings } = useAuth();
  const { t_i18n } = useFormatter();
  const theme = useTheme<Theme>();
  const [toasts, setToasts] = useState<NewsFeedToastData[]>([]);
  // Ids of the news feed items deleted while the unread items are being fetched, the fetch must not bring them back.
  const deletedIdsRef = useRef<Set<string>>(new Set());
  // Set by "Dismiss all", the unread items still being fetched must not bring the toasts back.
  const isDismissedAllRef = useRef(false);

  const isXTMHubRegistered = settings.xtm_hub_registration_status === 'registered';
  const isAllNewsFeedUnsubscribed = me.unsubscribed_news_feed_types?.includes('*') ?? false;
  const isEnabled = isXTMHubRegistered && !isAllNewsFeedUnsubscribed;

  const handleNewsFeedItem = useCallback((data: NewsFeedToastManagerSubscription$data | null | undefined) => {
    if (!data?.newsFeedItemAdded) return;
    const { id, title, news_feed_type, metadata } = data.newsFeedItemAdded;
    setToasts((prev) => {
      if (prev.some((t) => t.id === id)) return prev; // deduplicate
      return [...prev, { id, title, news_feed_type, metadata }];
    });
  }, []);

  const handleNewsFeedItemDeleted = useCallback((data: NewsFeedToastManagerDeleteSubscription$data | null | undefined) => {
    const deletedId = data?.newsFeedItemDeleted;
    if (!deletedId) return;
    deletedIdsRef.current.add(deletedId);
    setToasts((prev) => prev.filter((t) => t.id !== deletedId));
  }, []);

  useEffect(() => {
    if (!isEnabled) return undefined;
    const sub = requestSubscription<NewsFeedToastManagerSubscription>({
      subscription: newsFeedToastSubscription,
      variables: {},
      onNext: handleNewsFeedItem,
    });
    return () => sub.dispose();
  }, [isEnabled, handleNewsFeedItem]);

  useEffect(() => {
    if (!isEnabled) return undefined;
    const sub = requestSubscription<NewsFeedToastManagerDeleteSubscription>({
      subscription: newsFeedToastDeleteSubscription,
      variables: {},
      onNext: handleNewsFeedItemDeleted,
    });
    return () => sub.dispose();
  }, [isEnabled, handleNewsFeedItemDeleted]);

  useEffect(() => {
    if (!isEnabled) return undefined;
    const unsubscribedTypes = me.unsubscribed_news_feed_types ?? [];
    const sessionKey = `${UNREAD_TOASTS_SESSION_KEY_PREFIX}-${me.id}`;
    if (hasShownUnreadToasts(sessionKey)) return undefined;
    let isCancelled = false;
    deletedIdsRef.current.clear();
    isDismissedAllRef.current = false;
    fetchQuery<NewsFeedToastManagerUnreadQuery>(
      newsFeedToastUnreadQuery,
      { count: MAX_UNREAD_TOASTS_FETCHED, filters: UNREAD_FILTERS },
    ).toPromise().then((data) => {
      if (isCancelled) return;
      markUnreadToastsShown(sessionKey);
      if (isDismissedAllRef.current) return;
      const items = (data?.myNewsFeeds?.edges ?? [])
        .map((edge) => edge.node)
        .filter((node) => !deletedIdsRef.current.has(node.id) && !unsubscribedTypes.includes(node.news_feed_type));
      if (items.length === 0) return;
      setToasts((prev) => [
        ...prev,
        ...items.filter((item) => !prev.some((t) => t.id === item.id)),
      ]);
    }).catch(() => {
      // the unread items will be shown on the next load, the subscriptions are not impacted
    });
    return () => {
      isCancelled = true;
    };
  // The unsubscribed types are deliberately not a dependency: only read when the fetch starts, a change of `me` must not restart it.
  }, [isEnabled, me.id]);

  // The queued toasts must not come back, as if they were new, once the notifications are enabled again.
  useEffect(() => {
    if (!isEnabled) setToasts([]);
  }, [isEnabled]);

  const handleDismissAll = useCallback(() => {
    isDismissedAllRef.current = true;
    setToasts([]);
  }, []);

  if (!isEnabled || toasts.length === 0) return null;

  const xtmHubUrl = settings?.platform_xtmhub_url ?? '';
  const visibleToasts = toasts.slice(0, MAX_VISIBLE_TOASTS);
  const hiddenCount = toasts.length - visibleToasts.length;
  const hiddenToasts = toasts.slice(MAX_VISIBLE_TOASTS);
  const isOnlyBlogPostHidden = hiddenToasts.length > 0 && hiddenToasts.every((t) => t.news_feed_type === NEWS_FEED_BLOG_POST_TYPE);
  const isOnlyResourceHidden = hiddenToasts.every((t) => t.news_feed_type !== NEWS_FEED_BLOG_POST_TYPE);
  // The blogposts live on the Filigran blog, the resources on the XTM Hub.
  const hubLibraryLink = xtmHubUrl ? `${xtmHubUrl}/app` : undefined;
  const overflowLink = isOnlyBlogPostHidden ? buildNewsFeedBlogSeeAllUrl(settings?.id, xtmHubUrl) : hubLibraryLink;
  let overflowMessage = t_i18n('(+{count}) Click to view all the new items', { values: { count: hiddenCount } });
  let overflowTooltip = t_i18n('View all');
  if (isOnlyBlogPostHidden) {
    overflowMessage = t_i18n('(+{count}) Click to view all the new blogposts', { values: { count: hiddenCount } });
    overflowTooltip = t_i18n('See all');
  } else if (isOnlyResourceHidden) {
    overflowMessage = t_i18n('(+{count}) Click to view all the new resources on the Hub', { values: { count: hiddenCount } });
    overflowTooltip = t_i18n('View all on XTM Hub');
  }

  const glassStyle = {
    backgroundColor: `${theme.palette.primary.main}22`,
    backdropFilter: 'blur(8px)',
    border: `1px solid ${theme.palette.primary.main}44`,
    borderRadius: '8px',
    boxShadow: 4,
  } as const;

  return (
    <Box
      sx={{
        position: 'fixed',
        top: 80,
        right: 20,
        // zIndex below the Ariane sidebar so toasts slide underneath it when open
        zIndex: 1190,
        display: 'flex',
        flexDirection: 'column',
        gap: 1,
        pointerEvents: 'none',
        '& > *': { pointerEvents: 'all' },
      }}
    >
      {/* Dismiss-all button */}
      <Box sx={{ display: 'flex', justifyContent: 'flex-end' }}>
        <Tooltip title={t_i18n('Dismiss all')}>
          <IconButton
            onClick={handleDismissAll}
            aria-label={t_i18n('Dismiss all')}
            color="primary"
            sx={{ ...glassStyle, padding: '10px' }}
          >
            <Close sx={{ fontSize: 14, strokeWidth: 2, stroke: 'currentColor' }} />
          </IconButton>
        </Tooltip>
      </Box>

      {/* Toast items */}
      {visibleToasts.map((toast) => (
        <NewsFeedToastItem key={toast.id} item={toast} />
      ))}

      {/* Overflow banner */}
      {hiddenCount > 0 && overflowLink && (
        <Box
          sx={{
            ...glassStyle,
            padding: theme.spacing(1),
            display: 'flex',
            alignItems: 'center',
            gap: theme.spacing(1.5),
            width: NEWS_FEED_TOAST_WIDTH,
          }}
        >
          <Typography variant="caption" sx={{ fontWeight: 700, flex: 1, color: 'primary.main', ml: 1 }}>
            {overflowMessage}
          </Typography>
          <Tooltip title={overflowTooltip}>
            <IconButton
              component="a"
              href={overflowLink}
              target="_blank"
              rel="noopener noreferrer"
              size="small"
              color="primary"
              aria-label={overflowTooltip}
            >
              <OpenInNewOutlined fontSize="small" />
            </IconButton>
          </Tooltip>
        </Box>
      )}
    </Box>
  );
};

export default NewsFeedToastManager;
