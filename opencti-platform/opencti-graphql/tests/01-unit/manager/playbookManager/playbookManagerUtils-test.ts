import { describe, expect, it, vi } from 'vitest';
import {
  buildFilterEventContext,
  buildPlaybookSkippedEvent,
  isDebugPlaybook,
  isFilterKeyInGroup,
  isEventCreateRelationship,
  isEventInPirRelationship,
  isEventUpdateOnEntity,
  isPlaybookInDebugList,
  isValidEventType,
  PlaybookSkipReason,
  StreamDataEventTypeEnum,
} from '../../../../src/manager/playbookManager/playbookManagerUtils';
import * as stixRelationship from '../../../../src/schema/stixRelationship';
import { RELATION_IN_PIR } from '../../../../src/schema/internalRelationship';
import type { StreamDataEvent } from '../../../../src/types/event';

describe('playbookManagerUtils', () => {
  describe('buildFilterEventContext', () => {
    it('should extract changed attribute names from update event context', () => {
      const updateEvent = {
        context: {
          changes: [
            { field: 'Report--objectMarking' },
            { field: 'Report--confidence' },
          ],
        },
      } as any;
      const result = buildFilterEventContext(updateEvent);
      expect(result).toEqual({ changedAttributes: ['objectMarking', 'confidence'] });
    });

    it('should deduplicate changed attributes', () => {
      const updateEvent = {
        context: {
          changes: [
            { field: 'Report--confidence' },
            { field: 'Indicator--confidence' },
          ],
        },
      } as any;
      const result = buildFilterEventContext(updateEvent);
      expect(result).toEqual({ changedAttributes: ['confidence'] });
    });

    it('should handle fields without EntityType prefix', () => {
      const updateEvent = {
        context: {
          changes: [
            { field: 'simpleField' },
          ],
        },
      } as any;
      const result = buildFilterEventContext(updateEvent);
      expect(result).toEqual({ changedAttributes: ['simpleField'] });
    });

    it('should return empty changedAttributes when no changes', () => {
      const updateEvent = { context: { changes: [] } } as any;
      const result = buildFilterEventContext(updateEvent);
      expect(result).toEqual({ changedAttributes: [] });
    });

    it('should return empty changedAttributes when context is undefined', () => {
      const updateEvent = { context: undefined } as any;
      const result = buildFilterEventContext(updateEvent);
      expect(result).toEqual({ changedAttributes: [] });
    });

    // A custom field change is a change of the custom_field_values attribute,
    // each changed value being a CustomFieldValue JSON holding the custom field name
    const customFieldValue = (field_name: string, value: Record<string, unknown>) => ({ raw: JSON.stringify({ field_id: `${field_name}-id`, field_name, ...value }) });

    it('should add the names of the changed custom fields', () => {
      const updateEvent = {
        context: {
          changes: [
            {
              field: 'Report--custom_field_values',
              changes_added: [customFieldValue('x_opencti_cf_review_date', { date_value: '2026-12-07T00:00:00.000Z' })],
              changes_removed: [customFieldValue('x_opencti_cf_review_date', { date_value: '2026-01-01T00:00:00.000Z' })],
            },
          ],
        },
      } as any;
      const result = buildFilterEventContext(updateEvent);
      expect(result).toEqual({ changedAttributes: ['custom_field_values', 'x_opencti_cf_review_date'] });
    });

    it('should add the names of custom fields set for the first time or removed', () => {
      const updateEvent = {
        context: {
          changes: [
            { field: 'Report--description' },
            {
              field: 'Report--custom_field_values',
              changes_added: [customFieldValue('x_opencti_cf_review_note', { string_value: 'ok' })],
              changes_removed: [customFieldValue('x_opencti_cf_review_date', { date_value: '2026-01-01T00:00:00.000Z' })],
            },
          ],
        },
      } as any;
      const result = buildFilterEventContext(updateEvent);
      expect(result).toEqual({ changedAttributes: ['description', 'custom_field_values', 'x_opencti_cf_review_note', 'x_opencti_cf_review_date'] });
    });

    it('should ignore custom field values that do not hold a custom field name', () => {
      const updateEvent = {
        context: {
          changes: [
            {
              field: 'Report--custom_field_values',
              changes_added: [{ raw: JSON.stringify({ string_value: 'no name' }) }],
            },
          ],
        },
      } as any;
      const result = buildFilterEventContext(updateEvent);
      expect(result).toEqual({ changedAttributes: ['custom_field_values'] });
    });
  });

  describe('isValidEventType', () => {
    it('should return true when evenType is correct and corresponding event in configuration is true', () => {
      const result = isValidEventType('create', { create: true });
      expect(result).toBeTruthy();
    });

    it('should return false when evenType is correct but corresponding event in configuration is false', () => {
      const result = isValidEventType('create', { create: false });
      expect(result).toBeFalsy();
    });
  });

  describe('isEventInPirRelationship', () => {
    it('should return true when scope is internal, data relationship type is relation in pir, and isStixRelation is true', () => {
      vi.spyOn(stixRelationship, 'isStixRelation').mockReturnValue(true);
      const streamEventMock = {
        scope: 'internal',
        data: {
          relationship_type: RELATION_IN_PIR,
        },
      } as unknown as StreamDataEvent;
      const result = isEventInPirRelationship(streamEventMock);
      expect(result).toBeTruthy();
    });

    it('should return false when scope is not internal, but the rest is correct', async () => {
      vi.spyOn(stixRelationship, 'isStixRelation').mockReturnValue(true);
      const streamEventMock = {
        scope: 'external',
        data: {
          relationship_type: RELATION_IN_PIR,
        },
      } as unknown as StreamDataEvent;
      const result = await isEventInPirRelationship(streamEventMock);
      expect(result).toBeFalsy();
    });

    it('should return false when data relationship type is not a relation in pir, but the rest is correct', async () => {
      vi.spyOn(stixRelationship, 'isStixRelation').mockReturnValue(true);
      const streamEventMock = {
        scope: 'internal',
        data: {
          relationship_type: 'random-relationship-type',
        },
      } as unknown as StreamDataEvent;
      const result = await isEventInPirRelationship(streamEventMock);
      expect(result).toBeFalsy();
    });

    it('should return false when isStixRelation is false, but the rest is correct', async () => {
      vi.spyOn(stixRelationship, 'isStixRelation').mockReturnValue(false);
      const streamEventMock = {
        scope: 'internal',
        data: {
          relationship_type: RELATION_IN_PIR,
        },
      } as unknown as StreamDataEvent;
      const result = await isEventInPirRelationship(streamEventMock);
      expect(result).toBeFalsy();
    });
  });

  describe('isEventUpdateOnEntity', () => {
    it('should return true when event type is update and data is not a stix relation', () => {
      vi.spyOn(stixRelationship, 'isStixRelation').mockReturnValue(false);
      const streamEventMock = {
        type: 'update',
        data: {},
      } as unknown as StreamDataEvent;
      const result = isEventUpdateOnEntity(streamEventMock);
      expect(result).toBeTruthy();
    });

    it('should return false when event type is not update, but data is not a stix relation', () => {
      vi.spyOn(stixRelationship, 'isStixRelation').mockReturnValue(false);
      const streamEventMock = {
        type: 'create',
        data: {},
      } as unknown as StreamDataEvent;
      const result = isEventUpdateOnEntity(streamEventMock);
      expect(result).toBeFalsy();
    });

    it('should return false when data is a stix relation, but event type is update', () => {
      vi.spyOn(stixRelationship, 'isStixRelation').mockReturnValue(true);
      const streamEventMock = {
        type: 'update',
        data: {},
      } as unknown as StreamDataEvent;
      const result = isEventUpdateOnEntity(streamEventMock);
      expect(result).toBeFalsy();
    });
  });

  describe('isEventCreateRelationship', () => {
    it('should return true if event scope is external, if event data is a stix relationship, and if the type af the event is create', () => {
      vi.spyOn(stixRelationship, 'isStixRelation').mockReturnValue(true);

      const streamEventMock = {
        type: StreamDataEventTypeEnum.CREATE,
        scope: 'external',
      } as unknown as StreamDataEvent;

      const result = isEventCreateRelationship(streamEventMock);

      expect(result).toBe(true);
    });

    it('should return false if all conditions are not met: not a stix relationship', () => {
      vi.spyOn(stixRelationship, 'isStixRelation').mockReturnValue(false);

      const streamEventMock = {
        type: StreamDataEventTypeEnum.CREATE,
        scope: 'external',
      } as unknown as StreamDataEvent;

      const result = isEventCreateRelationship(streamEventMock);

      expect(result).toBe(false);
    });

    it('should return false if all conditions are not met: not an external event', () => {
      vi.spyOn(stixRelationship, 'isStixRelation').mockReturnValue(true);

      const streamEventMock = {
        type: StreamDataEventTypeEnum.CREATE,
        scope: 'internal',
      } as unknown as StreamDataEvent;

      const result = isEventCreateRelationship(streamEventMock);

      expect(result).toBe(false);
    });

    it('should return false if all conditions are not met: not a create type event', () => {
      vi.spyOn(stixRelationship, 'isStixRelation').mockReturnValue(true);

      const streamEventMock = {
        type: StreamDataEventTypeEnum.DELETE,
        scope: 'external',
      } as unknown as StreamDataEvent;

      const result = isEventCreateRelationship(streamEventMock);

      expect(result).toBe(false);
    });
  });

  describe('isPlaybookInDebugList', () => {
    it('should return true for a playbook id listed in the debug list', () => {
      expect(isPlaybookInDebugList(['playbook-a'], 'playbook-a')).toBe(true);
    });

    it('should return false for a playbook id not listed in the debug list', () => {
      expect(isPlaybookInDebugList(['playbook-a'], 'playbook-b')).toBe(false);
    });

    it('should return true for any playbook id when the debug list holds the * wildcard', () => {
      expect(isPlaybookInDebugList(['*'], 'playbook-b')).toBe(true);
    });

    it('should return false for an empty debug list', () => {
      expect(isPlaybookInDebugList([], 'playbook-a')).toBe(false);
    });
  });

  describe('isDebugPlaybook', () => {
    it('should be off when the config list does not name the playbook', () => {
      expect(isDebugPlaybook('playbook-not-in-config-list')).toBe(false);
    });
  });

  describe('isFilterKeyInGroup', () => {
    it('should find a key in the filters or in a nested group', () => {
      expect(isFilterKeyInGroup({ filters: [{ key: ['entity_type'] }], filterGroups: [] }, 'entity_type')).toBe(true);
      expect(isFilterKeyInGroup({ filters: [], filterGroups: [{ filters: [{ key: 'entity_type' }], filterGroups: [] }] }, 'entity_type')).toBe(true);
    });

    it('should be false without the key or without a group', () => {
      expect(isFilterKeyInGroup({ filters: [{ key: ['objectMarking'] }], filterGroups: [] }, 'entity_type')).toBe(false);
      expect(isFilterKeyInGroup(null, 'entity_type')).toBe(false);
    });
  });

  describe('buildPlaybookSkippedEvent', () => {
    const data = {
      id: 'report--4f5c0b7a-0000-4000-8000-000000000001',
      type: 'report',
      name: 'Weekly report',
      extensions: { 'extension-definition--ea279b3e-5c71-4632-ac08-831c66a786ba': { type: 'Report' } },
    } as any;
    const eventId = '1765463000000-0';
    const markingFilter = { key: ['objectMarking'], operator: 'not_has_changed', values: [], mode: 'or' } as any;
    const typeFilter = { key: ['entity_type'], operator: 'eq', values: ['Report'], mode: 'or' } as any;

    it('should return null when the event starts the playbook', () => {
      const result = buildPlaybookSkippedEvent({ eventId, eventType: 'update', data, isValidEvent: true, explanation: { matched: true }, entityTypeScoped: true });
      expect(result).toBeNull();
    });

    it('should record a filter mismatch with the key and the operator of the first false filter', () => {
      const result = buildPlaybookSkippedEvent({
        eventId,
        eventType: 'update',
        data,
        isValidEvent: true,
        explanation: { matched: false, filter: markingFilter },
        entityTypeScoped: true,
      });
      expect(result).toEqual({
        event_id: eventId,
        event_date: new Date(1765463000000).toISOString(),
        event_type: 'update',
        entity_id: data.id,
        entity_type: 'Report',
        entity_name: 'Weekly report',
        reason: PlaybookSkipReason.FILTER_MISMATCH,
        filter_key: 'objectMarking',
        filter_operator: 'not_has_changed',
        object_marking_refs: [],
        granted_refs: [],
        authorized_members: [],
      });
    });

    it('should keep the access fields of the element, so the list is read back by the reader access', () => {
      const marked = {
        ...data,
        object_marking_refs: ['marking-definition--red'],
        extensions: { 'extension-definition--ea279b3e-5c71-4632-ac08-831c66a786ba': { type: 'Report', granted_refs: ['identity--org'], authorized_members: [{ id: 'user-a', access_right: 'view' }] } },
      } as any;
      const result = buildPlaybookSkippedEvent({ eventId, eventType: 'update', data: marked, isValidEvent: true, explanation: { matched: false, filter: markingFilter }, entityTypeScoped: true });
      expect(result?.object_marking_refs).toEqual(['marking-definition--red']);
      expect(result?.granted_refs).toEqual(['identity--org']);
      expect(result?.authorized_members).toEqual([{ id: 'user-a', access_right: 'view' }]);
    });

    it('should name an observable by its representative value, not by a name it does not have', () => {
      const observable = {
        id: 'ipv4-addr--4f5c0b7a-0000-4000-8000-000000000002',
        type: 'ipv4-addr',
        value: '198.51.100.7',
        extensions: { 'extension-definition--ea279b3e-5c71-4632-ac08-831c66a786ba': { type: 'IPv4-Addr' } },
      } as any;
      const result = buildPlaybookSkippedEvent({ eventId, eventType: 'update', data: observable, isValidEvent: true, explanation: { matched: false, filter: markingFilter }, entityTypeScoped: true });
      expect(result?.entity_name).toBe('198.51.100.7');
    });

    it('should record an event type the entry does not listen to', () => {
      const result = buildPlaybookSkippedEvent({ eventId, eventType: 'delete', data, isValidEvent: false, explanation: { matched: true }, entityTypeScoped: true });
      expect(result?.reason).toBe(PlaybookSkipReason.EVENT_TYPE_DISABLED);
      expect(result?.filter_key).toBeNull();
    });

    it('should not record an event type the entry does not listen to when the entry does not constrain the entity type', () => {
      const result = buildPlaybookSkippedEvent({ eventId, eventType: 'update', data, isValidEvent: false, explanation: { matched: true }, entityTypeScoped: false });
      expect(result).toBeNull();
    });

    it('should still record a filter mismatch when the entry does not constrain the entity type', () => {
      const result = buildPlaybookSkippedEvent({ eventId, eventType: 'update', data, isValidEvent: true, explanation: { matched: false, filter: markingFilter }, entityTypeScoped: false });
      expect(result?.reason).toBe(PlaybookSkipReason.FILTER_MISMATCH);
    });

    it('should not record an entity outside the entity types of the entry', () => {
      const result = buildPlaybookSkippedEvent({
        eventId,
        eventType: 'update',
        data,
        isValidEvent: true,
        explanation: { matched: false, filter: typeFilter },
        entityTypeScoped: true,
      });
      expect(result).toBeNull();
    });
  });
});
