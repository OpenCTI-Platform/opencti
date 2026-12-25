import {
  ArticleOutlined,
  InsertChartOutlined,
  InsightsOutlined,
  IntegrationInstructionsOutlined,
  LibraryBooksOutlined,
  NotificationsOutlined,
  SensorsOutlined,
} from '@mui/icons-material';
import type { ElementType } from 'react';

export const GITHUB_RELEASES_URL = 'https://github.com/OpenCTI-Platform/opencti/releases';

const DEFAULT_LINK_LABEL = 'Open in XTM Hub';

interface NewsFeedTypeDefinition {
  icon: ElementType;
  label: string;
  linkLabel?: string;
}

export const NEWS_FEED_BLOG_POST_TYPE = 'BLOG_POST';
export const NEWS_FEED_GITHUB_RELEASE_TYPE = 'GITHUB_RELEASE';
export const NEWS_FEED_PRODUCT_RELEASE_TYPE = 'PRODUCT_RELEASE';
export const NEWS_FEED_RELEASE_TYPES = [NEWS_FEED_PRODUCT_RELEASE_TYPE, NEWS_FEED_GITHUB_RELEASE_TYPE];

const NEWS_FEED_TYPE_MAP: Record<string, NewsFeedTypeDefinition> = {
  RESOURCE_CUSTOM_DASHBOARD: { icon: InsertChartOutlined, label: 'New Custom Dashboard' },
  RESOURCE_PLAYBOOK: { icon: LibraryBooksOutlined, label: 'New Playbook' },
  RESOURCE_CUSTOM_VIEW: { icon: InsightsOutlined, label: 'New Custom View' },
  RESOURCE_INTEGRATION: { icon: IntegrationInstructionsOutlined, label: 'New Integration' },
  [NEWS_FEED_BLOG_POST_TYPE]: { icon: ArticleOutlined, label: 'Blogpost' },
  GITHUB_RELEASE: { icon: IntegrationInstructionsOutlined, label: 'New GitHub release', linkLabel: 'Open the GitHub release' },
  [NEWS_FEED_PRODUCT_RELEASE_TYPE]: { icon: SensorsOutlined, label: 'New product release' },
};

export const isKnownNewsFeedType = (type: string): boolean =>
  Object.prototype.hasOwnProperty.call(NEWS_FEED_TYPE_MAP, type);

export const getNewsFeedIcon = (type: string): ElementType =>
  NEWS_FEED_TYPE_MAP[type]?.icon ?? NotificationsOutlined;

export const getNewsFeedLabel = (type: string): string | undefined =>
  NEWS_FEED_TYPE_MAP[type]?.label;

export const getNewsFeedLinkLabel = (type: string): string =>
  (isKnownNewsFeedType(type) ? NEWS_FEED_TYPE_MAP[type].linkLabel : undefined) ?? DEFAULT_LINK_LABEL;

type NewsFeedMetadata = readonly ({ readonly key: string; readonly value: string | null | undefined } | null | undefined)[] | null | undefined;

export const getNewsFeedMetadataValue = (metadata: NewsFeedMetadata, key: string): string | undefined => {
  const value = metadata?.find((m) => m?.key === key)?.value;
  return value ? value : undefined;
};

/**
 * `author_names` is a JSON array of names serialized as a string by the Hub.
 * Anything that is not a JSON array (invalid JSON, an object, a string...) gives no author.
 */
export const parseNewsFeedAuthorNames = (rawAuthorNames?: string | null): string[] => {
  if (!rawAuthorNames) return [];
  try {
    const parsed: unknown = JSON.parse(rawAuthorNames);
    if (!Array.isArray(parsed)) return [];
    return parsed
      .filter((name): name is string => typeof name === 'string')
      .map((name) => name.trim())
      .filter((name) => name.length > 0);
  } catch (_) {
    return [];
  }
};

export const parseNewsFeedProductVersions = (rawProductVersions?: string | null): string[] => {
  if (!rawProductVersions) return [];
  try {
    const parsed: unknown = JSON.parse(rawProductVersions);
    if (!Array.isArray(parsed)) return [];
    return parsed.filter((version): version is string => typeof version === 'string' && version.length > 0);
  } catch (_) {
    return [];
  }
};

interface NewsFeedReleaseItem {
  readonly news_feed_type: string;
  readonly metadata: NewsFeedMetadata;
}

interface NewsFeedReleaseGroup<T extends NewsFeedReleaseItem> {
  productRelease: T;
  githubReleases: T[];
}

export const groupNewsFeedReleases = <T extends NewsFeedReleaseItem>(items: readonly T[]) => {
  const githubReleases = items.filter((item) => item.news_feed_type === NEWS_FEED_GITHUB_RELEASE_TYPE);
  const grouped = new Set<T>();
  const groups: NewsFeedReleaseGroup<T>[] = items
    .filter((item) => item.news_feed_type === NEWS_FEED_PRODUCT_RELEASE_TYPE)
    .map((productRelease) => {
      const versions = parseNewsFeedProductVersions(getNewsFeedMetadataValue(productRelease.metadata, 'product_versions'));
      const groupGithubReleases = githubReleases.filter((githubRelease) => {
        const version = getNewsFeedMetadataValue(githubRelease.metadata, 'product_version');
        return !grouped.has(githubRelease) && version !== undefined && versions.includes(version);
      });
      groupGithubReleases.forEach((githubRelease) => grouped.add(githubRelease));
      return { productRelease, githubReleases: groupGithubReleases };
    });
  return {
    ungrouped: githubReleases.filter((githubRelease) => !grouped.has(githubRelease)),
    groups,
  };
};

/** `read_minutes` is serialized as a string by the Hub, only a positive integer is displayed. */
export const parseNewsFeedReadMinutes = (rawReadMinutes?: string | null): number | undefined => {
  if (!rawReadMinutes || !/^\d+$/.test(rawReadMinutes.trim())) return undefined;
  const minutes = Number(rawReadMinutes);
  return minutes > 0 ? minutes : undefined;
};

const FILIGRAN_BLOG_URL = 'https://filigran.io/blog';
const FILIGRAN_STAGING_BLOG_URL = 'https://staging.filigran.io/blog';

/**
 * Link of the "See all" button of the blogposts: the Filigran blog (staging blog when the platform is
 * linked to a staging XTM Hub), tagged with the UTM of the news feed. No `platform_id`: this link
 * does not go through the Hub redirect, so it has no redirect telemetry.
 */
export const buildNewsFeedBlogSeeAllUrl = (platformId?: string | null, xtmHubUrl?: string | null): string => {
  let isStaging = false;
  try {
    isStaging = !!xtmHubUrl && /(^|\.)staging\./.test(new URL(xtmHubUrl).hostname);
  } catch (_) {
    // malformed hub url, fallback on the production blog
  }
  const url = new URL(isStaging ? FILIGRAN_STAGING_BLOG_URL : FILIGRAN_BLOG_URL);
  if (platformId) url.searchParams.append('utm_source', platformId);
  url.searchParams.append('utm_medium', 'newsfeed');
  url.searchParams.append('utm_campaign', 'blog_posts');
  url.searchParams.append('utm_content', 'see_all');
  return url.toString();
};

// The ids of the toasts dismissed with "Dismiss all" are stored per user, so an item already dismissed is not
// toasted again at the next load (reload, new tab, new login) while the new items still are.
export const DISMISSED_TOASTS_STORAGE_KEY_PREFIX = 'news-feed-dismissed-toasts';
export const MAX_DISMISSED_TOASTS_STORED = 200;

const dismissedToastsKey = (userId: string) => `${DISMISSED_TOASTS_STORAGE_KEY_PREFIX}-${userId}`;

// The storage can be unavailable or throw (private mode, blocked storage), the toasts must not depend on it.
export const getDismissedToastIds = (userId: string): string[] => {
  try {
    const parsed: unknown = JSON.parse(localStorage.getItem(dismissedToastsKey(userId)) ?? '[]');
    return Array.isArray(parsed) ? parsed.filter((id): id is string => typeof id === 'string') : [];
  } catch (_) {
    return [];
  }
};

// Only the most recent ids are kept, the list must not grow without bound.
export const addDismissedToastIds = (userId: string, ids: string[]) => {
  if (ids.length === 0) return;
  try {
    const merged = [...new Set([...getDismissedToastIds(userId), ...ids])].slice(-MAX_DISMISSED_TOASTS_STORED);
    localStorage.setItem(dismissedToastsKey(userId), JSON.stringify(merged));
  } catch (_) {
    // nothing to do, the items will be toasted again on the next load
  }
};
