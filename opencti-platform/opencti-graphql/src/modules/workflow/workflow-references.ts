import type { WorkflowDefinitionData } from './types/workflow-types';

type IdMapper = (id: string) => string;

const ANY_STATE = '*';

const isFilter = (value: Record<string, unknown>) => 'key' in value && 'values' in value;

// The id of a filter is a key of the editor, not a reference
const mapValues = (value: unknown, mapId: IdMapper, depth = 0): unknown => {
  if (depth > 32 || value === null || value === undefined) {
    return value;
  }
  if (typeof value === 'string') {
    return mapId(value);
  }
  if (Array.isArray(value)) {
    return value.map((child) => mapValues(child, mapId, depth + 1));
  }
  if (typeof value === 'object') {
    const record = value as Record<string, unknown>;
    const filter = isFilter(record);
    return Object.fromEntries(Object.entries(record).map(([key, child]) => [key, filter && key === 'id' ? child : mapValues(child, mapId, depth + 1)]));
  }
  return value;
};

const mapState = (state: string | null | undefined, mapStatus: IdMapper) => (typeof state === 'string' && state !== ANY_STATE ? mapStatus(state) : state);

const mapActions = <T extends { params?: unknown }>(actions: T[] | undefined, mapId: IdMapper) => actions?.map((action) => (
  action.params === undefined ? action : { ...action, params: mapValues(action.params, mapId) }
));

// The status templates of the states, and every other id of the actions and the conditions, mapped
export const mapWorkflowReferences = (definition: WorkflowDefinitionData, mapStatus: IdMapper, mapId: IdMapper): WorkflowDefinitionData => ({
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
    ...(transition.conditions ? { conditions: mapValues(transition.conditions, mapId) as typeof transition.conditions } : {}),
  })),
});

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
