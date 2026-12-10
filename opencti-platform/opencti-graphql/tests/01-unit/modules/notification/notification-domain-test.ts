import { beforeEach, describe, expect, it, vi } from 'vitest';
import { triggerActivityDelete, triggerActivityEdit, triggerKnowledgeDelete, triggerKnowledgeEdit } from '../../../../src/modules/notification/notification-domain';
import type { BasicStoreEntityTrigger } from '../../../../src/modules/notification/notification-types';
import { ADMIN_USER, testContext } from '../../../utils/testQuery';

const { mockStoreLoadById } = vi.hoisted(() => ({
  mockStoreLoadById: vi.fn(),
}));

vi.mock('../../../../src/database/middleware-loader', async (importOriginal) => {
  const originalModule = await importOriginal<typeof import('../../../../src/database/middleware-loader')>();
  return {
    ...originalModule,
    storeLoadById: mockStoreLoadById,
  };
});

const TRIGGER_ID = 'trigger-id';
const buildTrigger = (trigger_scope: string): BasicStoreEntityTrigger => ({
  id: TRIGGER_ID,
  internal_id: TRIGGER_ID,
  name: 'trigger',
  trigger_type: 'live',
  trigger_scope,
  restricted_members: [],
} as unknown as BasicStoreEntityTrigger);

const knowledgeFilters = JSON.stringify({ mode: 'and', filters: [{ key: ['entity_type'], values: ['Report'], operator: 'eq', mode: 'or' }], filterGroups: [] });

describe('Notification domain - trigger edition and deletion restrictions', () => {
  beforeEach(() => {
    mockStoreLoadById.mockReset();
  });

  it('should refuse to edit the attributes that define the trigger scope, type or recipients', async () => {
    await expect(triggerKnowledgeEdit(testContext, ADMIN_USER, TRIGGER_ID, [{ key: 'trigger_scope', value: ['activity'] }]))
      .rejects.toThrowError('Trigger attributes cannot be edited');
    await expect(triggerKnowledgeEdit(testContext, ADMIN_USER, TRIGGER_ID, [{ key: 'recipients', value: ['user-id'] }]))
      .rejects.toThrowError('Trigger attributes cannot be edited');
    await expect(triggerActivityEdit(testContext, ADMIN_USER, TRIGGER_ID, [{ key: 'authorized_authorities', value: ['KNOWLEDGE'] }]))
      .rejects.toThrowError('Trigger attributes cannot be edited');
    expect(mockStoreLoadById).not.toHaveBeenCalled();
  });

  it('should refuse to edit or delete a trigger through the mutations of another scope', async () => {
    mockStoreLoadById.mockResolvedValue(buildTrigger('knowledge'));
    await expect(triggerActivityEdit(testContext, ADMIN_USER, TRIGGER_ID, [{ key: 'name', value: ['new name'] }]))
      .rejects.toThrowError('You are not allowed to do this.');
    await expect(triggerActivityDelete(testContext, ADMIN_USER, TRIGGER_ID)).rejects.toThrowError('You are not allowed to do this.');
    mockStoreLoadById.mockResolvedValue(buildTrigger('activity'));
    await expect(triggerKnowledgeEdit(testContext, ADMIN_USER, TRIGGER_ID, [{ key: 'name', value: ['new name'] }]))
      .rejects.toThrowError('You are not allowed to do this.');
    await expect(triggerKnowledgeDelete(testContext, ADMIN_USER, TRIGGER_ID)).rejects.toThrowError('You are not allowed to do this.');
  });

  it('should refuse to edit or delete a trigger that does not exist', async () => {
    mockStoreLoadById.mockResolvedValue(undefined);
    await expect(triggerKnowledgeEdit(testContext, ADMIN_USER, TRIGGER_ID, [{ key: 'name', value: ['new name'] }]))
      .rejects.toThrowError('You are not allowed to do this.');
    await expect(triggerActivityDelete(testContext, ADMIN_USER, TRIGGER_ID)).rejects.toThrowError('You are not allowed to do this.');
  });

  it('should validate the filters of an activity live trigger against the activity events', async () => {
    mockStoreLoadById.mockResolvedValue(buildTrigger('activity'));
    // entity_type is a knowledge filter key, not compatible with the activity events
    await expect(triggerActivityEdit(testContext, ADMIN_USER, TRIGGER_ID, [{ key: 'filters', value: [knowledgeFilters] }]))
      .rejects.toThrowError();
  });

  it('should validate the filters of a knowledge live trigger against the stix match', async () => {
    mockStoreLoadById.mockResolvedValue(buildTrigger('knowledge'));
    const activityFilters = JSON.stringify({ mode: 'and', filters: [{ key: ['event_scope'], values: ['login'], operator: 'eq', mode: 'or' }], filterGroups: [] });
    await expect(triggerKnowledgeEdit(testContext, ADMIN_USER, TRIGGER_ID, [{ key: 'filters', value: [activityFilters] }]))
      .rejects.toThrowError();
  });
});
