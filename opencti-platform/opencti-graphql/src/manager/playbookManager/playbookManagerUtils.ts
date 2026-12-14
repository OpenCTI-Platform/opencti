import type { ChangeValue, StreamDataEvent, StreamDataEventType, UpdateEvent } from '../../types/event';
import { RELATION_IN_PIR } from '../../schema/internalRelationship';
import { isStixRelation } from '../../schema/stixRelationship';
import conf from '../../config/conf';
import type { FilterEventContext } from '../../utils/filtering/boolean-logic-engine';
import { customFieldValues } from '../../schema/attribute-definition';

export enum StreamDataEventTypeEnum {
  UPDATE = 'update',
  DELETE = 'delete',
  CREATE = 'create',
}

interface EventConfig {
  create?: boolean;
  create_rel?: boolean;
  update?: boolean;
  delete?: boolean;
}

/** The wildcard entry of `playbook_manager:debug_id_list` that turns on the debug logs of every playbook. */
export const PLAYBOOK_DEBUG_ALL = '*';

/** True when the playbook is in the debug list, by its id or through the `*` wildcard. */
export const isPlaybookInDebugList = (debugList: string[], id: string) => {
  return debugList.includes(PLAYBOOK_DEBUG_ALL) || debugList.includes(id);
};

const PLAYBOOK_DEBUG_ID_LIST: string[] = conf.get('playbook_manager:debug_id_list') || [];
export const isDebugPlaybook = (id: string) => {
  return isPlaybookInDebugList(PLAYBOOK_DEBUG_ID_LIST, id);
};

export const isValidEventType = (eventType: StreamDataEventType, configuration: EventConfig) => {
  const {
    update,
    create,
    create_rel,
    delete: deletion,
  } = configuration;

  let validEventType = false;
  if (eventType === StreamDataEventTypeEnum.CREATE && create === true) validEventType = true;
  if (eventType === StreamDataEventTypeEnum.CREATE && create_rel === true) validEventType = true;
  if (eventType === StreamDataEventTypeEnum.UPDATE && update === true) validEventType = true;
  if (eventType === StreamDataEventTypeEnum.DELETE && deletion === true) validEventType = true;

  return validEventType;
};

// The name of the custom field of a changed custom_field_values value (a CustomFieldValue as JSON), if any
const getChangedCustomFieldName = (value: ChangeValue): string[] => {
  const { field_name } = JSON.parse(value.raw);
  return typeof field_name === 'string' ? [field_name] : [];
};

/**
 * Build a FilterEventContext from an UpdateEvent.
 * Extracts the changed attribute names from context.changes.
 *
 * The changes[].field format is "EntityType--attributeName" (e.g., "Report--objectMarking").
 * We extract the attribute name part which is used as the changed attribute identifier.
 * All custom fields are stored in the custom_field_values attribute: for a change of this attribute,
 * the names of the changed custom fields (e.g., "x_opencti_cf_review_date") are added too, as they are their filter keys.
 */
export const buildFilterEventContext = (updateEvent: UpdateEvent): FilterEventContext => {
  const changedFields = (updateEvent.context?.changes ?? []).flatMap((change) => {
    const parts = change.field.split('--');
    const attributeName = parts.length > 1 ? parts[1] : change.field;
    if (attributeName !== customFieldValues.name) {
      return [attributeName];
    }
    const changedValues = [...(change.changes_added ?? []), ...(change.changes_removed ?? [])];
    return [attributeName, ...changedValues.flatMap(getChangedCustomFieldName)];
  });
  return { changedAttributes: [...new Set(changedFields)] };
};

/**
 * Checks if an event is about a relationship in-pir.
 * @param eventData The event.
 * @returns True if the event concerns a relationship in-pir.
 */
export const isEventInPirRelationship = (eventData: StreamDataEvent) => {
  const { data, scope } = eventData;
  return scope === 'internal' && isStixRelation(data) && data.relationship_type === RELATION_IN_PIR;
};

/**
 * Checks if an event is an update on an entity.
 * @param eventData The event.
 * @returns True if the event is an update of entity.
 */
export const isEventUpdateOnEntity = (eventData: StreamDataEvent) => {
  const { data, type } = eventData;
  return type === StreamDataEventTypeEnum.UPDATE && !isStixRelation(data);
};

/**
 * Checks if an event is a relationship creation.
 * @param eventData The event.
 * @returns True if the event is a relationship creation.
 */
export const isEventCreateRelationship = (eventData: StreamDataEvent) => {
  const { data, scope, type } = eventData;
  return scope === 'external' && isStixRelation(data) && type === StreamDataEventTypeEnum.CREATE;
};
