import type { AuthContext, AuthUser } from '../../../../types/user';
import { ENTITY_TYPE_NEWS_FEED_ITEM, NEWS_FEED_NUMBER, type BasicStoreEntityNewsFeedItem, type StoreEntityNewsFeedItem } from './news-feed-types';
import { NewsFeedItemType, type NewsFeedAddInput } from './news-feed-types';
import { createInternalObject } from '../../../../domain/internalObject';
import { addFilter } from '../../../../utils/filtering/filtering-utils';
import { fullEntitiesList, pageEntitiesConnection } from '../../../../database/middleware-loader';
import { elCount, elPaginate } from '../../../../database/engine';
import { READ_INDEX_INTERNAL_OBJECTS } from '../../../../database/utils';
import { FilterMode, FilterOperator, NewsFeedCategory, type QueryMyNewsFeedsArgs } from '../../../../generated/graphql';
import { notify } from '../../../../database/redis';
import { deleteElementById, patchAttribute } from '../../../../database/middleware';
import { BUS_TOPICS, logApp } from '../../../../config/conf';
import { ALREADY_DELETED_ERROR } from '../../../../config/errors';
import { promiseMap } from '../../../../utils/promiseUtils';

// Blogposts, GitHub releases and resources are read independently: each one has its own tab in the news feed page.
const categoryFilters = (category?: NewsFeedCategory | null) => {
  if (category === NewsFeedCategory.BlogPost) {
    return [{ key: ['news_feed_type'], values: [NewsFeedItemType.BLOG_POST] }];
  }
  if (category === NewsFeedCategory.GithubRelease) {
    return [{ key: ['news_feed_type'], values: [NewsFeedItemType.GITHUB_RELEASE, NewsFeedItemType.PRODUCT_RELEASE] }];
  }
  if (category === NewsFeedCategory.Resource) {
    return [
      { key: ['news_feed_type'], values: [NewsFeedItemType.BLOG_POST], operator: FilterOperator.NotEq },
      { key: ['news_feed_type'], values: [NewsFeedItemType.GITHUB_RELEASE], operator: FilterOperator.NotEq },
      { key: ['news_feed_type'], values: [NewsFeedItemType.PRODUCT_RELEASE], operator: FilterOperator.NotEq },
    ];
  }
  return [];
};

export const myUnreadNewsFeedsCount = (context: AuthContext, user: AuthUser, userId?: string | null, category?: NewsFeedCategory | null) => {
  const queryFilters = {
    mode: FilterMode.And,
    filters: [
      { key: 'user_id', values: [userId ?? user.id] },
      { key: 'is_read', values: [false] },
      ...categoryFilters(category),
    ],
    filterGroups: [],
  };
  const queryArgs = { filters: queryFilters, types: [ENTITY_TYPE_NEWS_FEED_ITEM] };
  return elCount(context, user, READ_INDEX_INTERNAL_OBJECTS, queryArgs);
};

export const myUnreadNewsFeedsCounts = async (context: AuthContext, user: AuthUser, userId: string) => {
  const [blogPostCount, resourceCount, githubReleaseCount] = await Promise.all([
    myUnreadNewsFeedsCount(context, user, userId, NewsFeedCategory.BlogPost),
    myUnreadNewsFeedsCount(context, user, userId, NewsFeedCategory.Resource),
    myUnreadNewsFeedsCount(context, user, userId, NewsFeedCategory.GithubRelease),
  ]);
  return {
    count: blogPostCount + resourceCount + githubReleaseCount,
    blog_post_count: blogPostCount,
    resource_count: resourceCount,
    github_release_count: githubReleaseCount,
    user_id: userId,
  };
};

const notifyUnreadNewsFeedsCount = async (context: AuthContext, user: AuthUser, userId: string) => {
  const payload = await myUnreadNewsFeedsCounts(context, user, userId);
  await notify(BUS_TOPICS[NEWS_FEED_NUMBER].EDIT_TOPIC, payload, user);
};

export const myNewsFeedsFind = (context: AuthContext, user: AuthUser, opts: QueryMyNewsFeedsArgs) => {
  const queryFilters = addFilter(opts.filters, 'user_id', user.id);
  const queryArgs = { ...opts, filters: queryFilters };
  return pageEntitiesConnection<BasicStoreEntityNewsFeedItem>(context, user, [ENTITY_TYPE_NEWS_FEED_ITEM], queryArgs);
};

const NEWS_FEED_CLEANUP_BATCH_SIZE = 1500;
const NEWS_FEED_CLEANUP_CONCURRENCY = 5;

export const addNewsFeed = async (context: AuthContext, user: AuthUser, input: NewsFeedAddInput) => {
  const newsFeedToCreate = {
    news_feed_item_id: input.news_feed_item_id,
    title: input.title,
    news_feed_type: input.news_feed_type,
    metadata: input.metadata ?? [],
    creation_date: input.creation_date,
    user_id: input.user_id,
    is_read: input.is_read ?? false,
    tags: input.tags ?? [],
  };
  const created = await createInternalObject<StoreEntityNewsFeedItem>(context, user, newsFeedToCreate, ENTITY_TYPE_NEWS_FEED_ITEM);
  await notifyUnreadNewsFeedsCount(context, user, created.user_id);
  return created;
};

const findNewsFeedByExternalId = async (context: AuthContext, user: AuthUser, userId: string, newsFeedItemId: string) => {
  const queryFilters = {
    mode: FilterMode.And,
    filters: [
      { key: ['user_id'], values: [userId] },
      { key: ['news_feed_item_id'], values: [newsFeedItemId] },
    ],
    filterGroups: [],
  };
  const existing = await fullEntitiesList<BasicStoreEntityNewsFeedItem>(context, user, [ENTITY_TYPE_NEWS_FEED_ITEM], { filters: queryFilters });
  return existing[0];
};

export const upsertNewsFeed = async (context: AuthContext, user: AuthUser, input: NewsFeedAddInput) => {
  const existing = await findNewsFeedByExternalId(context, user, input.user_id, input.news_feed_item_id);
  if (!existing) {
    return addNewsFeed(context, user, input);
  }

  // The type is never patched: it decides the tab (resource or blogpost) in which the item is counted
  // as unread, and changing it here would leave the published counts stale.
  const patch = {
    title: input.title,
    tags: input.tags ?? [],
    metadata: input.metadata ?? [],
    creation_date: input.creation_date,
  };
  const { element } = await patchAttribute<StoreEntityNewsFeedItem>(context, user, existing.id, ENTITY_TYPE_NEWS_FEED_ITEM, patch);
  await notify(BUS_TOPICS[ENTITY_TYPE_NEWS_FEED_ITEM].EDIT_TOPIC, element, user);
  return element;
};

export const deleteNewsFeedItemsByExternalId = async (context: AuthContext, user: AuthUser, newsFeedItemId: string): Promise<number> => {
  const queryFilters = {
    mode: FilterMode.And,
    filters: [{ key: ['news_feed_item_id'], values: [newsFeedItemId] }],
    filterGroups: [],
  };
  const toDelete = await fullEntitiesList<BasicStoreEntityNewsFeedItem>(context, user, [ENTITY_TYPE_NEWS_FEED_ITEM], { filters: queryFilters });
  const impactedUsers = new Set<string>();
  await promiseMap(toDelete, async (item) => {
    impactedUsers.add(item.user_id);
    await deleteElementById(context, user, item.id, ENTITY_TYPE_NEWS_FEED_ITEM);
    await notify(BUS_TOPICS[ENTITY_TYPE_NEWS_FEED_ITEM].DELETE_TOPIC, item, user);
  }, 5);

  await promiseMap(Array.from(impactedUsers), (userId) => notifyUnreadNewsFeedsCount(context, user, userId), 5);

  return toDelete.length;
};

export const markAllNewsFeedItemsAsRead = async (context: AuthContext, user: AuthUser, category?: NewsFeedCategory | null): Promise<boolean> => {
  const queryFilters = {
    mode: FilterMode.And,
    filters: [
      { key: ['user_id'], values: [user.id] },
      { key: ['is_read'], values: [false] },
      ...categoryFilters(category),
    ],
    filterGroups: [],
  };
  const unreadItems = await fullEntitiesList<BasicStoreEntityNewsFeedItem>(context, user, [ENTITY_TYPE_NEWS_FEED_ITEM], { filters: queryFilters });
  await promiseMap(unreadItems, (item) => patchAttribute(context, user, item.id, ENTITY_TYPE_NEWS_FEED_ITEM, { is_read: true }), 5);
  await notifyUnreadNewsFeedsCount(context, user, user.id);
  return true;
};

export const cleanOldNewsFeedItems = async (
  context: AuthContext,
  user: AuthUser,
  cutoffDate: Date,
): Promise<number> => {
  const filters = {
    mode: FilterMode.And,
    filters: [
      {
        key: ['creation_date'],
        values: [cutoffDate.toISOString()],
        operator: FilterOperator.Lt,
      },
      // The creation date of a blogpost is its publication date, it can be older than the cutoff while the post is
      // still live: only the XTM Hub removes the blogposts (when it drops them).
      { key: ['news_feed_type'], values: [NewsFeedItemType.BLOG_POST], operator: FilterOperator.NotEq },
    ],
    filterGroups: [],
  };

  let totalDeleted = 0;

  while (true) {
    const result = await elPaginate(context, user, READ_INDEX_INTERNAL_OBJECTS, {
      filters,
      types: [ENTITY_TYPE_NEWS_FEED_ITEM],
      first: NEWS_FEED_CLEANUP_BATCH_SIZE,
    }) as any;

    if (!result.edges || result.edges.length === 0) {
      break;
    }

    await promiseMap(
      result.edges,
      async (edge: any) => {
        try {
          await deleteElementById(
            context,
            user,
            edge.node.internal_id,
            ENTITY_TYPE_NEWS_FEED_ITEM,
          );
          totalDeleted += 1;
        } catch (err: any) {
          if (err?.extensions?.code !== ALREADY_DELETED_ERROR) {
            logApp.error('[XTMH] Failed to delete news feed item during cleanup', {
              cause: err,
              id: edge.node.internal_id,
            });
          }
        }
      },
      NEWS_FEED_CLEANUP_CONCURRENCY,
    );

    if (result.edges.length < NEWS_FEED_CLEANUP_BATCH_SIZE) {
      break;
    }
  }

  return totalDeleted;
};
