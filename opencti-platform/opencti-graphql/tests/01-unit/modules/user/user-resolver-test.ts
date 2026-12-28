import { beforeEach, describe, expect, it, vi } from 'vitest';

const loadCreatorMock = vi.hoisted(() => vi.fn());
const getEntitiesMapFromCacheMock = vi.hoisted(() => vi.fn());
vi.mock('../../../../src/database/members', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../../../../src/database/members')>()),
  loadCreator: loadCreatorMock,
}));
vi.mock('../../../../src/database/cache', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../../../../src/database/cache')>()),
  getEntitiesMapFromCache: getEntitiesMapFromCacheMock,
}));

import userResolvers from '../../../../src/modules/user/user-resolver';
import { findUserLoginHistory } from '../../../../src/modules/user/user-login-history';
import { ENTITY_TYPE_USER } from '../../../../src/modules/user/user-types';
import { ENTITY_TYPE_GROUP } from '../../../../src/schema/internalObject';
import { SYSTEM_USER } from '../../../../src/utils/access';

type FieldResolver<R> = (parent: unknown, args: unknown, context: unknown, info: unknown) => R;

const resolveField = <R>(resolver: unknown, parent: unknown, context: unknown = {}): R => {
  return (resolver as FieldResolver<R>)(parent, {}, context, {});
};

vi.mock('../../../../src/modules/user/user-login-history', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../../../../src/modules/user/user-login-history')>()),
  findUserLoginHistory: vi.fn(async () => []),
}));

const meUserResolvers = userResolvers.MeUser as Record<string, unknown>;
const memberResolvers = userResolvers.Member as Record<string, unknown>;
const sourceObjectResolvers = userResolvers.EffectiveConfidenceLevelSourceObject as Record<string, unknown>;
const userFieldResolvers = userResolvers.User as Record<string, unknown>;

describe('User resolvers', () => {
  beforeEach(() => {
    loadCreatorMock.mockReset();
    getEntitiesMapFromCacheMock.mockReset();
  });

  describe('creator', () => {
    it.each([
      { creator_id: 'creator-id', expectedId: 'creator-id' },
      { creator_id: ['creator-id', 'another-creator-id'], expectedId: 'creator-id' },
    ])('should resolve the first creator id from $creator_id', async ({ creator_id, expectedId }) => {
      const creator = { id: expectedId, name: 'Creator' };
      const context = { user: { id: 'viewer-id' } };
      getEntitiesMapFromCacheMock.mockResolvedValue(new Map([[expectedId, creator]]));
      loadCreatorMock.mockResolvedValue(creator);

      await expect(resolveField(userFieldResolvers.creator, { creator_id }, context)).resolves.toBe(creator);
      expect(loadCreatorMock).toHaveBeenCalledWith(context, context.user, expectedId);
    });

    it.each([undefined, []])('should return null when creator_id is empty', async (creator_id) => {
      await expect(resolveField(userFieldResolvers.creator, { creator_id }, { user: { id: 'viewer-id' } })).resolves.toBeNull();
      expect(loadCreatorMock).not.toHaveBeenCalled();
    });

    it('should return null when the creator is no longer in the user cache', async () => {
      getEntitiesMapFromCacheMock.mockResolvedValue(new Map());

      await expect(resolveField(
        userFieldResolvers.creator,
        { creator_id: 'deleted-creator-id' },
        { user: { id: 'viewer-id' } },
      )).resolves.toBeNull();
      expect(loadCreatorMock).not.toHaveBeenCalled();
    });

    it('should resolve internal users without looking them up in the user cache', async () => {
      const creator = { id: SYSTEM_USER.id, name: SYSTEM_USER.name };
      const context = { user: { id: 'viewer-id' } };
      loadCreatorMock.mockResolvedValue(creator);

      await expect(resolveField(userFieldResolvers.creator, { creator_id: SYSTEM_USER.id }, context)).resolves.toBe(creator);
      expect(getEntitiesMapFromCacheMock).not.toHaveBeenCalled();
      expect(loadCreatorMock).toHaveBeenCalledWith(context, context.user, SYSTEM_USER.id);
    });
  });

  describe('MeUser preferences defaults', () => {
    it('should fall back on defaults when preferences are not set', () => {
      expect(resolveField(meUserResolvers.language, {})).toEqual('auto');
      expect(resolveField(meUserResolvers.unit_system, {})).toEqual('auto');
      expect(resolveField(meUserResolvers.date_format, {})).toEqual('auto');
      expect(resolveField(meUserResolvers.time_format, {})).toEqual('auto');
      expect(resolveField(meUserResolvers.submenu_show_icons, {})).toEqual(false);
      expect(resolveField(meUserResolvers.submenu_auto_collapse, {})).toEqual(true);
      expect(resolveField(meUserResolvers.monochrome_labels, {})).toEqual(false);
      expect(resolveField(meUserResolvers.unsubscribed_news_feed_types, {})).toEqual([]);
    });

    it('should expose the stored preferences when they are set', () => {
      expect(resolveField(meUserResolvers.language, { language: 'fr-fr' })).toEqual('fr-fr');
      expect(resolveField(meUserResolvers.unit_system, { unit_system: 'Metric' })).toEqual('Metric');
      expect(resolveField(meUserResolvers.date_format, { date_format: 'iso' })).toEqual('iso');
      expect(resolveField(meUserResolvers.time_format, { time_format: 'seconds' })).toEqual('seconds');
      expect(resolveField(meUserResolvers.submenu_show_icons, { submenu_show_icons: true })).toEqual(true);
      expect(resolveField(meUserResolvers.submenu_auto_collapse, { submenu_auto_collapse: false })).toEqual(false);
      expect(resolveField(meUserResolvers.monochrome_labels, { monochrome_labels: true })).toEqual(true);
      expect(resolveField(meUserResolvers.unsubscribed_news_feed_types, { unsubscribed_news_feed_types: ['alert'] })).toEqual(['alert']);
    });
  });

  describe('MeUser login history', () => {
    it('should read the logins of the authenticated user, never of the resolved user', async () => {
      // A mutation such as otpUserDeactivation(id) resolves a MeUser of another user (B):
      // the login history must still be the one of the caller (A)
      const caller = { id: 'user-a' };
      const resolvedUser = { id: 'user-b', entity_type: ENTITY_TYPE_USER };
      const context = { user: caller };
      await resolveField(meUserResolvers.login_history, resolvedUser, context);
      expect(findUserLoginHistory).toHaveBeenCalledTimes(1);
      expect(findUserLoginHistory).toHaveBeenCalledWith(context, caller);
    });
  });

  describe('Member', () => {
    it('should expose the name of a member that is not a user', () => {
      const group = { id: 'group-id', name: 'Group name', entity_type: ENTITY_TYPE_GROUP };
      expect(resolveField(memberResolvers.name, group, { user: { id: 'other-id' } })).toEqual('Group name');
    });

    it('should expose the name of a user looking at themselves', () => {
      const self = { id: 'user-id', name: 'John Doe', entity_type: ENTITY_TYPE_USER };
      expect(resolveField(memberResolvers.name, self, { user: { id: 'user-id' } })).toEqual('John Doe');
    });

    it('should not resolve a confidence level for a member that is not a user', () => {
      const group = { id: 'group-id', name: 'Group name', entity_type: ENTITY_TYPE_GROUP };
      expect(resolveField(memberResolvers.effective_confidence_level, group)).toBeNull();
    });
  });

  describe('EffectiveConfidenceLevelSourceObject', () => {
    it('should resolve the type from the entity type', () => {
      const resolveType = sourceObjectResolvers.__resolveType as (obj: unknown) => string;
      expect(resolveType({ entity_type: ENTITY_TYPE_USER })).toEqual('User');
      expect(resolveType({ entity_type: ENTITY_TYPE_GROUP })).toEqual('Group');
    });

    it('should fall back to Unknown without an entity type', () => {
      const resolveType = sourceObjectResolvers.__resolveType as (obj: unknown) => string;
      expect(resolveType({})).toEqual('Unknown');
    });
  });
});
