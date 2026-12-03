import type { AuthContext } from '../types/user';
import type { BaseEvent, CreatedRef, StreamDataEvent } from '../types/event';
import type { BasicStoreObject } from '../types/store';
import { STIX_EXT_OCTI } from '../types/stix-2-1-extensions';
import { ABSTRACT_STIX_OBJECT, ABSTRACT_STIX_RELATIONSHIP, CONNECTOR_INTERNAL_ENRICHMENT } from '../schema/general';
import { ENTITY_TYPE_USER } from '../schema/internalObject';
import { isStixMetaObject } from '../schema/stixMetaObject';
import { RELATION_CREATED_BY, RELATION_EXTERNAL_REFERENCE, RELATION_KILL_CHAIN_PHASE, RELATION_OBJECT_LABEL, RELATION_OBJECT_MARKING } from '../schema/stixRefRelationship';
import { redisAddWorkTouchedElements, redisGetWork, redisGetWorkTouchedElements } from './redis';
import { internalFindByIds } from './middleware-loader';
import { SYSTEM_USER } from '../utils/access';
import { logApp } from '../config/conf';
import { type BasicStoreEntityWorkspace, ENTITY_TYPE_WORKSPACE, WORK_INVESTIGATION_STATUS_DONE, WORK_INVESTIGATION_STATUS_TO_REVIEW } from '../modules/workspace/workspace-types';

/**
 * Tell whether a created ref is to record: it must start or end on the enriched entity, and not point
 * to a user, as the investigation expand leaves the refs to users out.
 */
const isTrackedRef = (ref: CreatedRef, enrichedEntityId: string | null) => {
  return !!enrichedEntityId
    && (ref.fromId === enrichedEntityId || ref.toId === enrichedEntityId)
    && ref.toType !== ENTITY_TYPE_USER;
};

/**
 * Record the element of a create / update stream event into the touched elements of the current work,
 * when it is an enrichment triggered from an investigation, together with the refs created with it
 * that concern the enriched entity (see isTrackedRef). Refs have no stream event of their own.
 * Never throws: tracking must not make a knowledge write fail.
 * @param createdRefs the ref relationships created with the event element
 */
export const trackWorkTouchedElement = async (context: AuthContext, event: BaseEvent, createdRefs: CreatedRef[] = []) => {
  const { workId, trackWorkTouchedIds, enrichedEntityId } = context;
  const shouldTrack = trackWorkTouchedIds && enrichedEntityId && workId;
  if (!shouldTrack || (event.type !== 'create' && event.type !== 'update')) {
    return;
  }
  try {
    const elementId = (event as StreamDataEvent).data?.extensions?.[STIX_EXT_OCTI]?.id;
    if (!elementId) {
      return;
    }
    const refIds = createdRefs
      .filter((ref) => isTrackedRef(ref, enrichedEntityId))
      .map((ref) => ref.internal_id);
    // The enriched entity always fits: the run outcome reads its absence as no change
    await redisAddWorkTouchedElements(workId, [elementId, ...refIds], { reservedId: enrichedEntityId });
  } catch (err) {
    logApp.warn('[WORK] Unable to track touched element', { workId, cause: err });
  }
};

// The Redis set only grows, so a smaller list comes from a stale concurrent completion and is not written.
const TOUCHED_IDS_COMPLETION_SCRIPT = `
  if (ctx._source.touched_ids == null || params.touched_ids.size() >= ctx._source.touched_ids.size()) { ctx._source.touched_ids = params.touched_ids; }`;

// DONE never overwrites the TO_REVIEW that a concurrent completion of the same work may have written.
const INVESTIGATION_STATUS_SCRIPTS: Record<string, string> = {
  [WORK_INVESTIGATION_STATUS_TO_REVIEW]: `
  ctx._source.investigation_status = params.investigation_status;`,
  [WORK_INVESTIGATION_STATUS_DONE]: `
  if (ctx._source.investigation_status == null) { ctx._source.investigation_status = params.investigation_status; }`,
};

// Refs shown as properties of the enriched entity, not on the graph.
const PROPERTY_REF_TYPES = [RELATION_OBJECT_LABEL, RELATION_OBJECT_MARKING, RELATION_CREATED_BY, RELATION_EXTERNAL_REFERENCE, RELATION_KILL_CHAIN_PHASE];

type CompletedWork = {
  internal_id: string;
  event_type?: string;
  investigation_id?: string;
  investigation_status?: string;
  touched_ids?: string[];
};

const isPropertyRef = (element: BasicStoreObject) => PROPERTY_REF_TYPES.includes(element.entity_type);

// Read as system: the worker completing the work may not be a member of the investigation.
const hasSomethingNewForGraph = async (context: AuthContext, work: CompletedWork, touchedIds: string[]) => {
  if (touchedIds.length === 0) {
    return false;
  }
  const investigations = await internalFindByIds<BasicStoreEntityWorkspace>(context, SYSTEM_USER, [work.investigation_id as string], {
    type: ENTITY_TYPE_WORKSPACE,
    baseData: true,
    baseFields: ['investigated_entities_ids'],
  }) as BasicStoreEntityWorkspace[];
  const onGraph = new Set(investigations[0]?.investigated_entities_ids ?? []);
  const offGraph = touchedIds.filter((id) => !onGraph.has(id));
  if (offGraph.length === 0) {
    return false;
  }
  const { enriched_entity_id: enrichedEntityId } = await redisGetWork(work.internal_id);
  const candidateIds = offGraph.filter((id) => id !== enrichedEntityId);
  if (candidateIds.length === 0) {
    return false;
  }
  // The enriched entity comes in the same lookup: the ref ids it returns by default include its author
  const elements = await internalFindByIds<BasicStoreObject>(context, SYSTEM_USER, enrichedEntityId ? [...candidateIds, enrichedEntityId] : candidateIds, {
    type: [ABSTRACT_STIX_OBJECT, ABSTRACT_STIX_RELATIONSHIP],
    baseData: true,
  }) as BasicStoreObject[];
  const enriched = elements.find((element) => element.internal_id === enrichedEntityId) as Record<string, unknown> | undefined;
  // What the enriched entity points to through a property ref, such as its author, is a property too
  const propertyIds = new Set(PROPERTY_REF_TYPES.flatMap((type) => [enriched?.[type] ?? []].flat()));
  return elements.some((element) => element.internal_id !== enrichedEntityId
    && !isStixMetaObject(element.entity_type) && !isPropertyRef(element) && !propertyIds.has(element.internal_id));
};

// A later completion only checks the newly touched ids: the earlier ones were already reviewed.
const decideReviewStatus = async (context: AuthContext, work: CompletedWork, touchedIds: string[]) => {
  const isFirstCompletion = !work.investigation_status;
  const persistedIds = new Set(work.touched_ids ?? []);
  const newIds = isFirstCompletion ? touchedIds : touchedIds.filter((id) => !persistedIds.has(id));
  if (!isFirstCompletion && newIds.length === 0) {
    return undefined;
  }
  try {
    if (await hasSomethingNewForGraph(context, work, newIds)) {
      return WORK_INVESTIGATION_STATUS_TO_REVIEW;
    }
  } catch (err) {
    logApp.warn('[WORK] Unable to tell whether an enrichment brought something new', { workId: work.internal_id, cause: err });
    return WORK_INVESTIGATION_STATUS_TO_REVIEW;
  }
  return isFirstCompletion ? WORK_INVESTIGATION_STATUS_DONE : undefined;
};

/**
 * Build the painless fragment and params to append to the update that completes an enrichment work.
 * The fragment replaces the persisted ids with the ids read from Redis unless they are fewer (see TOUCHED_IDS_COMPLETION_SCRIPT)
 * and sets the investigation status that decideReviewStatus returns, if any (see INVESTIGATION_STATUS_SCRIPTS).
 * Empty for any other kind of work.
 * @param work the work as loaded before the update, with its investigation fields and persisted touched ids
 */
export const buildEnrichmentCompletion = async (context: AuthContext, work: CompletedWork) => {
  const trackWorkTouchedIds = work.event_type === CONNECTOR_INTERNAL_ENRICHMENT && !!work.investigation_id;
  if (!trackWorkTouchedIds) {
    return { source: '', params: {} };
  }
  const touched = await redisGetWorkTouchedElements(work.internal_id);
  const status = await decideReviewStatus(context, work, touched.touched_ids);
  if (!status) {
    return { source: TOUCHED_IDS_COMPLETION_SCRIPT, params: { ...touched } };
  }
  return {
    source: TOUCHED_IDS_COMPLETION_SCRIPT + INVESTIGATION_STATUS_SCRIPTS[status],
    params: { ...touched, investigation_status: status },
  };
};
