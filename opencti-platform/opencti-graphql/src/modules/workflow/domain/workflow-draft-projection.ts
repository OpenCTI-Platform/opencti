import * as R from 'ramda';
import { fullEntitiesList } from '../../../database/middleware-loader';
import { FilterMode } from '../../../generated/graphql';
import { ENTITY_TYPE_DRAFT_WORKSPACE } from '../../draftWorkspace/draftWorkspace-types';
import { ENTITY_TYPE_WORKFLOW_INSTANCE } from '../types/workflow-types';
import { ENTITY_TYPE_STATUS } from '../../../schema/internalObject';
import type { BasicStoreEntity, BasicWorkflowStatus } from '../../../types/store';
import type { AuthContext, AuthUser } from '../../../types/user';
import { resolveProjectionScope } from './workflow-projection';

// The lookup builds one clause per id: half the 1024 floor of the search clause limit.
export const PROJECTION_LOOKUP_BATCH_SIZE = 500;
// The update is one terms clause, so a batch only bounds the size of each update task.
export const PROJECTION_UPDATE_BATCH_SIZE = 10000;

interface DraftWorkflowInstance extends BasicStoreEntity {
  entity_id: string;
  currentState?: string;
  scope?: string;
}

interface DraftStatusProjection {
  statusIdByDraftId: Record<string, string>;
  previousStatusIdByDraftId: Record<string, string>;
}

const findInstancesOfDrafts = async (context: AuthContext, user: AuthUser, draftIds: string[]): Promise<DraftWorkflowInstance[]> => {
  const instances: DraftWorkflowInstance[] = [];
  for (const ids of R.splitEvery(PROJECTION_LOOKUP_BATCH_SIZE, draftIds)) {
    const batch = await fullEntitiesList<DraftWorkflowInstance>(context, user, [ENTITY_TYPE_WORKFLOW_INSTANCE], {
      filters: { mode: FilterMode.And, filters: [{ key: ['entity_id'], values: ids }], filterGroups: [] },
    });
    instances.push(...batch);
  }
  return instances;
};

const buildProjectionUpdate = (draftIds: string[], projection: DraftStatusProjection): object => ({
  script: {
    params: {
      statusIdByDraftId: R.pick(draftIds, projection.statusIdByDraftId),
      previousStatusIdByDraftId: R.pick(draftIds, projection.previousStatusIdByDraftId),
    },
    source: `
      def id = ctx._source.internal_id;
      def current = ctx._source.x_opencti_workflow_id == null ? '' : ctx._source.x_opencti_workflow_id;
      if (current == params.previousStatusIdByDraftId[id]) {
        ctx._source.x_opencti_workflow_id = params.statusIdByDraftId[id];
      } else {
        ctx.op = 'noop';
      }
    `,
  },
  query: {
    bool: {
      must: [
        { term: { 'entity_type.keyword': { value: ENTITY_TYPE_DRAFT_WORKSPACE } } },
        { terms: { 'internal_id.keyword': draftIds } },
      ],
    },
  },
});

/**
 * Projects the workflow state of every draft onto `x_opencti_workflow_id`: the Status of the current
 * state of its instance, or of the initial state for a draft without instance (or without state).
 * Drafts hold a status only once something projected it, so this runs when the DraftWorkspace
 * workflow is published (existing drafts are in its initial state) and from the migration that
 * introduced the projection. Only the drafts that hold another status are updated.
 *
 * The update only touches a draft that still holds the status read here (a concurrent transition wins).
 *
 * `update` runs the update by query, so that the migration can wait for its task and a publication
 * can not. Returns the number of drafts updated.
 */
export const projectDraftWorkflowStatuses = async (
  context: AuthContext,
  user: AuthUser,
  initialState: string | null | undefined,
  update: (body: object) => Promise<unknown>,
): Promise<{ updated: number; total: number }> => {
  const statuses = await fullEntitiesList<BasicWorkflowStatus>(context, user, [ENTITY_TYPE_STATUS], {
    filters: { mode: FilterMode.And, filters: [{ key: ['type'], values: [ENTITY_TYPE_DRAFT_WORKSPACE] }], filterGroups: [] },
  });
  const statusIdOf = new Map(statuses.map((status) => [`${status.scope}|${status.template_id}`, status.id]));
  const drafts = await fullEntitiesList<any>(context, user, [ENTITY_TYPE_DRAFT_WORKSPACE]);
  const instances = await findInstancesOfDrafts(context, user, drafts.map((draft) => draft.internal_id));
  const instanceOf = new Map(instances.map((instance) => [instance.entity_id, instance]));

  const statusIdByDraftId: Record<string, string> = {};
  // Status each draft held when read: the update only applies if it still holds it, so a transition
  // (or another publication) committed since the snapshot is never overwritten with an older status.
  const previousStatusIdByDraftId: Record<string, string> = {};
  for (let i = 0; i < drafts.length; i += 1) {
    const draft = drafts[i];
    const instance = instanceOf.get(draft.internal_id);
    const state = instance?.currentState ?? initialState;
    const statusId = state ? statusIdOf.get(`${resolveProjectionScope(instance?.scope)}|${state}`) : undefined;
    if (statusId && draft.x_opencti_workflow_id !== statusId) {
      statusIdByDraftId[draft.internal_id] = statusId;
      previousStatusIdByDraftId[draft.internal_id] = draft.x_opencti_workflow_id ?? '';
    }
  }
  const draftIds = Object.keys(statusIdByDraftId);
  for (const ids of R.splitEvery(PROJECTION_UPDATE_BATCH_SIZE, draftIds)) {
    await update(buildProjectionUpdate(ids, { statusIdByDraftId, previousStatusIdByDraftId }));
  }
  return { updated: draftIds.length, total: drafts.length };
};
