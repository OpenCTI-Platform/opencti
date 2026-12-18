import { schemaAttributesDefinition } from '../../schema/schema-attributes';
import { schemaRelationsRefDefinition } from '../../schema/schema-relationsRef';
import { STIX_CORE_RELATIONSHIPS } from '../../schema/stixCoreRelationship';
import { SPECIAL_FILTER_KEYS_WHOSE_VALUE_TO_RESOLVE, WORKFLOW_ROLE_FILTER } from '../../utils/filtering/filtering-constants';
import type { WorkflowDefinitionData } from './types/workflow-types';

type IdMapper = (id: string) => string;

type Fields = Record<string, unknown>;

const ANY_STATE = '*';

const MAX_FILTER_DEPTH = 32;

const isFields = (value: unknown): value is Fields => typeof value === 'object' && value !== null && !Array.isArray(value);

// A nested filter value (regardingOf) holds its ids under the `id` key
const mapIds = (values: unknown, mapId: IdMapper): unknown => (Array.isArray(values) ? values.map((value) => {
  if (typeof value === 'string') {
    return mapId(value);
  }
  return isFields(value) && value.key === 'id' ? { ...value, values: mapIds(value.values, mapId) } : value;
}) : values);

// The filter keys whose values are ids, as the filter representatives resolve them
const idFilterKeys = () => new Set<string>([
  ...schemaRelationsRefDefinition.getAllInputNames(),
  ...STIX_CORE_RELATIONSHIPS,
  ...schemaAttributesDefinition.getIdAttributeNames(),
  ...SPECIAL_FILTER_KEYS_WHOSE_VALUE_TO_RESOLVE,
  WORKFLOW_ROLE_FILTER,
]);

const mapFilterGroup = (group: unknown, mapId: IdMapper, keys: Set<string>, depth = 0): unknown => {
  if (!isFields(group) || depth > MAX_FILTER_DEPTH) {
    return group;
  }
  const isIdFilter = (filter: Fields) => (Array.isArray(filter.key) ? filter.key : [filter.key]).some((key) => typeof key === 'string' && keys.has(key));
  return {
    ...group,
    ...(Array.isArray(group.filters) ? {
      filters: group.filters.map((filter) => (isFields(filter) && isIdFilter(filter) ? { ...filter, values: mapIds(filter.values, mapId) } : filter)),
    } : {}),
    ...(Array.isArray(group.filterGroups) ? { filterGroups: group.filterGroups.map((child) => mapFilterGroup(child, mapId, keys, depth + 1)) } : {}),
  };
};

const mapMember = (member: unknown, mapId: IdMapper) => {
  if (!isFields(member)) {
    return member;
  }
  return {
    ...member,
    ...(typeof member.id === 'string' ? { id: mapId(member.id) } : {}),
    ...(member.groups_restriction_ids !== undefined ? { groups_restriction_ids: mapIds(member.groups_restriction_ids, mapId) } : {}),
  };
};

// The values of a bulk action are ids, unless it edits an attribute
const mapBulkAction = (action: unknown, mapId: IdMapper) => {
  if (!isFields(action) || !isFields(action.context) || action.context.type === 'ATTRIBUTE' || action.context.values === undefined) {
    return action;
  }
  return { ...action, context: { ...action.context, values: mapIds(action.context.values, mapId) } };
};

// Only the parameters that hold ids: a free text parameter (the message of a log) is kept as it is
const mapParams = (type: string, params: unknown, mapId: IdMapper) => {
  if (!isFields(params)) {
    return params;
  }
  if (type === 'updateAuthorizedMembers' && Array.isArray(params.authorized_members)) {
    return { ...params, authorized_members: params.authorized_members.map((member) => mapMember(member, mapId)) };
  }
  if (type === 'shareRequestedEntities' && params.organizations !== undefined) {
    return { ...params, organizations: mapIds(params.organizations, mapId) };
  }
  if (type === 'asyncBulkAction' && Array.isArray(params.actions)) {
    return { ...params, actions: params.actions.map((action) => mapBulkAction(action, mapId)) };
  }
  return params;
};

const mapState = (state: string | null | undefined, mapStatus: IdMapper) => (typeof state === 'string' && state !== ANY_STATE ? mapStatus(state) : state);

const mapActions = <T extends { type: string; params?: unknown }>(actions: T[] | undefined, mapId: IdMapper) => actions?.map((action) => (
  action.params === undefined ? action : { ...action, params: mapParams(action.type, action.params, mapId) }
));

// The status templates of the states, and the ids of the actions and the conditions, mapped
export const mapWorkflowReferences = (definition: WorkflowDefinitionData, mapStatus: IdMapper, mapId: IdMapper): WorkflowDefinitionData => {
  const keys = idFilterKeys();
  return {
    ...definition,
    initialState: mapState(definition.initialState, mapStatus) as string,
    ...(definition.states ? {
      states: definition.states.map((state) => ({
        ...state,
        ...(state.statusId !== undefined ? { statusId: mapState(state.statusId, mapStatus) as string } : {}),
        ...(state.onEnter ? { onEnter: mapActions(state.onEnter, mapId) } : {}),
        ...(state.onExit ? { onExit: mapActions(state.onExit, mapId) } : {}),
      })),
    } : {}),
    transitions: (definition.transitions ?? []).map((transition) => ({
      ...transition,
      from: Array.isArray(transition.from) ? transition.from.map((from) => mapState(from, mapStatus) as string) : mapState(transition.from, mapStatus) as string,
      to: mapState(transition.to, mapStatus) as string | null,
      ...(transition.asyncActions ? { asyncActions: mapActions(transition.asyncActions, mapId) } : {}),
      ...(transition.syncActions ? { syncActions: mapActions(transition.syncActions, mapId) } : {}),
      ...(transition.conditions ? {
        conditions: { ...transition.conditions, filters: mapFilterGroup(transition.conditions.filters, mapId, keys) } as typeof transition.conditions,
      } : {}),
    })),
  };
};

export const collectWorkflowReferences = (definition: WorkflowDefinitionData, isReference: (value: string) => boolean) => {
  const statusIds = new Set<string>();
  const otherIds = new Set<string>();
  mapWorkflowReferences(
    definition,
    (id) => {
      if (isReference(id)) statusIds.add(id);
      return id;
    },
    (id) => {
      if (isReference(id)) otherIds.add(id);
      return id;
    },
  );
  return { statusIds, otherIds };
};
