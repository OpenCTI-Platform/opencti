import { describe, expect, it } from 'vitest';
import { buildActivityNotificationData, isLiveActivity, resolveActivitySourceUser } from '../../../src/manager/activityManager';
import type { ResolvedTrigger } from '../../../src/manager/notificationManager';
import { INGESTION_HEALTH_MANAGER_USER, SETTINGS_SECURITYACTIVITY, SETTINGS_SET_ACCESSES, SYSTEM_USER, VIRTUAL_ORGANIZATION_ADMIN } from '../../../src/utils/access';
import type { AuthUser } from '../../../src/types/user';

const buildResolvedTrigger = (trigger_type: string, trigger_scope: string, authorized_authorities?: string[]): ResolvedTrigger => {
  return {
    users: [],
    trigger: {
      internal_id: 'test-trigger-id',
      name: 'Test trigger',
      trigger_type,
      trigger_scope,
      notifiers: [],
      restricted_members: [],
      authorized_authorities: authorized_authorities ?? (trigger_scope === 'activity' ? [SETTINGS_SECURITYACTIVITY] : [SETTINGS_SET_ACCESSES, VIRTUAL_ORGANIZATION_ADMIN]),
    },
  } as unknown as ResolvedTrigger;
};

describe('Activity manager - isLiveActivity', () => {
  it('should return true for a live activity trigger', () => {
    const trigger = buildResolvedTrigger('live', 'activity');
    expect(isLiveActivity(trigger)).toBe(true);
  });

  it('should return false for a live knowledge trigger', () => {
    const trigger = buildResolvedTrigger('live', 'knowledge');
    expect(isLiveActivity(trigger)).toBe(false);
  });

  it('should return false for a live internal trigger', () => {
    const trigger = buildResolvedTrigger('live', 'internal');
    expect(isLiveActivity(trigger)).toBe(false);
  });

  it('should return false for a digest trigger with activity scope', () => {
    const trigger = buildResolvedTrigger('digest', 'activity');
    expect(isLiveActivity(trigger)).toBe(false);
  });

  it('should return false for a digest trigger with knowledge scope', () => {
    const trigger = buildResolvedTrigger('digest', 'knowledge');
    expect(isLiveActivity(trigger)).toBe(false);
  });

  it('should return false for a live activity trigger converted from a knowledge trigger', () => {
    const trigger = buildResolvedTrigger('live', 'activity', [SETTINGS_SET_ACCESSES, VIRTUAL_ORGANIZATION_ADMIN]);
    expect(isLiveActivity(trigger)).toBe(false);
  });

  it('should return false for a live activity trigger without authorities', () => {
    const trigger = buildResolvedTrigger('live', 'activity', []);
    expect(isLiveActivity(trigger)).toBe(false);
  });
});

describe('Activity manager - resolveActivitySourceUser', () => {
  const platformUser = { id: 'platform-user-id', name: 'Platform user' } as AuthUser;
  const platformUsers = new Map([[platformUser.id, platformUser]]);

  it('should resolve an internal user absent from the users cache', () => {
    expect(resolveActivitySourceUser(INGESTION_HEALTH_MANAGER_USER.id, platformUsers)?.name).toBe('INGESTION HEALTH MANAGER');
  });

  it('should resolve a platform user from the users cache', () => {
    expect(resolveActivitySourceUser(platformUser.id, platformUsers)).toBe(platformUser);
  });

  it('should resolve the system user when the event has no user', () => {
    expect(resolveActivitySourceUser(undefined, platformUsers)).toBe(SYSTEM_USER);
  });
});

describe('Activity manager - buildActivityNotificationData', () => {
  it('should give the entity name as representative', () => {
    const data = buildActivityNotificationData({ id: 'connector-id', entity_name: 'AlienVault' });
    expect(data.representative).toEqual({ main: 'AlienVault', secondary: '' });
    expect(data.id).toBe('connector-id');
  });

  it('should keep the data unchanged without entity name', () => {
    const data = { id: 'user-id' };
    expect(buildActivityNotificationData(data)).toBe(data);
  });
});
