/*
Copyright (c) 2021-2025 Filigran SAS

This file is part of the OpenCTI Enterprise Edition ("EE") and is
licensed under the OpenCTI Enterprise Edition License (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

https://github.com/OpenCTI-Platform/opencti/blob/master/LICENSE

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
*/

import * as R from 'ramda';
import type { AuthContext, AuthUser } from '../../types/user';
import {
  type EntityOptions,
  internalLoadById,
  pageEntitiesConnection,
  pageRelationsConnection,
  type RelationOptions,
  storeLoadById,
  topRelationsList,
} from '../../database/middleware-loader';
import { type BasicStoreEntityPir, type BasicStoreRelationPir, ENTITY_TYPE_PIR, type PirExplanation, pirDecisionsLockId, type StoreEntityPir } from './pir-types';
import {
  type EditInput,
  FilterMode,
  type MemberAccessInput,
  type PirAddInput,
  type PirFlagElementInput,
  type PirRescan,
  PirRescanStatus,
  type PirUnflagElementInput,
  type QueryPirLogsArgs,
  type QueryPirRelationshipsArgs,
  type QueryPirRelationshipsDistributionArgs,
  type QueryPirRelationshipsMultiTimeSeriesArgs,
} from '../../generated/graphql';
import { createEntity, createRelation, deleteRelationsByFromAndTo, distributionRelations, patchAttribute, timeSeriesRelations } from '../../database/middleware';
import { publishUserAction } from '../../listener/UserActionListener';
import { notify } from '../../database/redis';
import { BUS_TOPICS, logApp } from '../../config/conf';
import { deleteInternalObject, editInternalObject } from '../../domain/internalObject';
import type { BasicStoreCommon, BasicStoreObject } from '../../types/store';
import { RELATION_OBJECT } from '../../schema/stixRefRelationship';
import { arePirExplanationsUnchanged, computePirScore, extractPirReferencedIds, parsePir, replacePirExplanations, serializePir, updatePirInformationOnEntity } from './pir-utils';
import { toLegacyFlagExplanations } from './pir-legacy';
import { getPirWithAccessCheck } from './pir-checkPirAccess';
import { validatePirCriteria } from './pir-validation';
import { ForbiddenAccess, FunctionalError, LockTimeoutError, TYPE_LOCK_ERROR } from '../../config/errors';
import { ABSTRACT_STIX_REF_RELATIONSHIP, ENTITY_TYPE_CONTAINER } from '../../schema/general';
import { addDynamicFromAndToToFilters, addFilter, isFilterGroupNotEmpty } from '../../utils/filtering/filtering-utils';
import { validateFilterGroupForStixMatch } from '../../utils/filtering/filtering-stix/stix-filtering';
import { INSTANCE_DYNAMIC_REGARDING_OF, INSTANCE_REGARDING_OF, OBJECT_CONTAINS_FILTER, RELATION_TYPE_SUBFILTER } from '../../utils/filtering/filtering-constants';
import { checkEnterpriseEdition } from '../../enterprise-edition/ee';
import { editAuthorizedMembers } from '../../utils/authorizedMembers';
import { isBypassUser, MEMBER_ACCESS_ALL, MEMBER_ACCESS_RIGHT_ADMIN, MEMBER_ACCESS_RIGHT_VIEW, PIR_MANAGER_USER } from '../../utils/access';
import { RELATION_IN_PIR } from '../../schema/internalRelationship';
import { READ_INDEX_HISTORY } from '../../database/utils';
import { ENTITY_TYPE_HISTORY, ENTITY_TYPE_PIR_HISTORY } from '../../schema/internalObject';
import { elPaginate, type PaginateOpts } from '../../database/engine';
import { registerConnectorQueues, unregisterConnector } from '../connector/connector-rabbitmq';
import { lockResources } from '../../lock/master-lock';
import type { LogConnection } from '../../types/log';
import type { PirRescanState } from './rescan/pir-rescan-types';
import { newPirRescanState, parsePirRescanState, serializePirRescanState } from './rescan/pir-rescan-state';
import { pirRescanPeriodStart } from './rescan/pir-rescan-period';

export const findById = async (context: AuthContext, user: AuthUser, id: string) => {
  await checkEnterpriseEdition(context);
  return storeLoadById<BasicStoreEntityPir>(context, user, id, ENTITY_TYPE_PIR);
};

export const findPirPaginated = async (context: AuthContext, user: AuthUser, opts?: EntityOptions<BasicStoreEntityPir>) => {
  await checkEnterpriseEdition(context);
  return pageEntitiesConnection<BasicStoreEntityPir>(context, user, [ENTITY_TYPE_PIR], opts);
};

export const findPirRelationPaginated = async (
  context: AuthContext,
  user: AuthUser,
  opts: QueryPirRelationshipsArgs,
) => {
  const { pirId } = opts;
  if (!pirId) {
    throw FunctionalError('You should provide a Pir ID since in-pir relationships can only be fetch for a given PIR.', { pirId });
  }
  await getPirWithAccessCheck(context, user, pirId);
  return pageRelationsConnection<BasicStoreRelationPir>(context, user, RELATION_IN_PIR, { ...R.dissoc('pirId', opts), toId: [pirId] } as RelationOptions<BasicStoreRelationPir>);
};

export const pirRelationshipsDistribution = async (
  context: AuthContext,
  user: AuthUser,
  opts: QueryPirRelationshipsDistributionArgs,
) => {
  // check for PIR
  const relationship_type = [RELATION_IN_PIR];
  const { pirId } = opts;
  if (!pirId) {
    throw FunctionalError('You should provide exactly a Pir ID since in-pir relationships distribution can only be fetch for a given PIR.', { pirId });
  }
  await getPirWithAccessCheck(context, user, pirId);
  // build args
  const args = { ...R.dissoc('pirId', opts), relationship_type, toId: [pirId] };
  const filters = addDynamicFromAndToToFilters(args);
  const fullArgs = { ...args, filters };
  return distributionRelations(context, user, fullArgs as unknown as any) as unknown as any;
};

export const pirRelationshipsMultiTimeSeries = async (
  context: AuthContext,
  user: AuthUser,
  opts: QueryPirRelationshipsMultiTimeSeriesArgs,
) => {
  const relationship_type = [RELATION_IN_PIR];
  if (!opts.timeSeriesParameters) {
    return [];
  }
  return Promise.all(opts.timeSeriesParameters.map(async (timeSeriesParameter) => {
    const { pirId } = timeSeriesParameter;
    await getPirWithAccessCheck(context, user, pirId);

    const filters = addDynamicFromAndToToFilters(timeSeriesParameter);
    const fullArgs = { ...R.dissoc('pirId', timeSeriesParameter), filters };
    return { data: await timeSeriesRelations(context, user, { ...opts, relationship_type, toId: [pirId], ...fullArgs } as unknown as any) };
  }));
};

export const findPirHistory = async (context: AuthContext, user: AuthUser, args: QueryPirLogsArgs) => {
  const { pirId } = args;
  await getPirWithAccessCheck(context, user, pirId);
  const filters = addFilter(args.filters, 'context_data.pir_ids', pirId);
  const finalArgs = {
    ...args,
    filters,
    orderBy: args.orderBy ?? 'timestamp',
    orderMode: args.orderMode ?? 'desc',
    types: [ENTITY_TYPE_PIR_HISTORY, ENTITY_TYPE_HISTORY],
  };
  return await elPaginate(context, user, READ_INDEX_HISTORY, finalArgs as PaginateOpts) as LogConnection;
};

export const findPirContainers = async (
  context: AuthContext,
  user: AuthUser,
  pir: BasicStoreEntityPir,
  opts?: EntityOptions<BasicStoreObject>,
) => {
  await checkEnterpriseEdition(context);
  // fetch the ids referenced by the rules of every criterion
  const pirReferencedIds = extractPirReferencedIds(parsePir(pir));
  // fetch the containers containing those ids or containing flagged entities ids
  const flaggedEntitiesFilter = {
    mode: FilterMode.And,
    filters: [{
      key: [INSTANCE_REGARDING_OF],
      values: [
        { key: RELATION_TYPE_SUBFILTER, values: [RELATION_IN_PIR] },
        { key: 'id', values: [pir.id] },
      ],
    }],
    filterGroups: [],
  };
  const containsFilter = {
    mode: FilterMode.Or,
    filters: [
      // a filter without value is invalid: skipped when the rules reference no id
      ...(pirReferencedIds.length > 0
        ? [{
            key: [OBJECT_CONTAINS_FILTER],
            values: pirReferencedIds,
          }]
        : []),
      {
        key: [INSTANCE_DYNAMIC_REGARDING_OF],
        values: [
          { key: RELATION_TYPE_SUBFILTER, values: [RELATION_OBJECT] },
          { key: 'dynamic', values: [flaggedEntitiesFilter] },
        ],
      },
    ],
    filterGroups: [],
  };
  const filters = opts?.filters && isFilterGroupNotEmpty(opts.filters)
    ? {
        mode: FilterMode.And,
        filters: [],
        filterGroups: [containsFilter, opts.filters],
      }
    : containsFilter;
  return pageEntitiesConnection(context, user, [ENTITY_TYPE_CONTAINER], { ...opts, filters });
};

export const pirAdd = async (context: AuthContext, user: AuthUser, input: PirAddInput) => {
  await checkEnterpriseEdition(context);
  // Criteria must be valid before anything else is checked or created
  await validatePirCriteria(context, user, input.pir_type, input.pir_criteria);
  // Pir filters are evaluated on stream events, they must be compatible with stix matching
  await validateFilterGroupForStixMatch(context, user, input.pir_filters);
  // -- create Pir --
  // The live stream is read from the creation of the PIR, the past is covered by its scan (none with 0 rescan days).
  // created_at is set while the PIR is stored, a few milliseconds after this date.
  const creationDate = new Date();
  const rescan = input.pir_rescan_days > 0
    ? newPirRescanState(
        pirRescanPeriodStart({
          created_at: creationDate,
          pir_rescan_days: input.pir_rescan_days,
        }),
        creationDate,
      )
    : null;
  const authorized_members = input.authorized_members ?? [
    {
      id: user.id,
      access_right: MEMBER_ACCESS_RIGHT_ADMIN,
    },
    {
      id: MEMBER_ACCESS_ALL,
      access_right: MEMBER_ACCESS_RIGHT_VIEW,
    },
  ];
  const finalInput = {
    ...serializePir(input),
    lastEventId: `${creationDate.getTime()}-0`,
    ...(rescan ? { pir_rescan: serializePirRescanState(rescan) } : {}),
    authorized_members,
  };
  const created: BasicStoreEntityPir = await createEntity(
    context,
    user,
    finalInput,
    ENTITY_TYPE_PIR,
  );
  const pirId = created.internal_id;

  await publishUserAction({
    user,
    event_type: 'mutation',
    event_scope: 'create',
    event_access: 'administration',
    message: `creates Pir \`${created.name}\``,
    context_data: { id: pirId, entity_type: ENTITY_TYPE_PIR, input: finalInput },
  });
  // create rabbit queue for pir
  await registerConnectorQueues(pirId, `Pir ${pirId} queue`, 'internal', 'pir');
  // notify the Pir creation
  return notify(BUS_TOPICS[ENTITY_TYPE_PIR].ADDED_TOPIC, created, user);
};

export const deletePir = async (context: AuthContext, user: AuthUser, pirId: string) => {
  await checkEnterpriseEdition(context);
  // remove the Pir rabbit queue
  try {
    await unregisterConnector(pirId);
  } catch (e) {
    logApp.error('[OPENCTI] Error while unregistering Pir connector', { cause: e });
  }
  // delete the Pir
  return deleteInternalObject(context, user, pirId, ENTITY_TYPE_PIR);
};

export const updatePir = async (context: AuthContext, user: AuthUser, pirId: string, input: EditInput[], opts: { auditLogEnabled?: boolean } = {}) => {
  await checkEnterpriseEdition(context);
  const allowedKeys = ['lastEventId', 'name', 'description'];
  const keys = input.map((i) => i.key);
  if (keys.some((k) => !allowedKeys.includes(k))) {
    throw FunctionalError('Error while updating the PIR, invalid or forbidden key.', { pirId });
  }
  return editInternalObject<StoreEntityPir>(context, user, pirId, ENTITY_TYPE_PIR, input, opts);
};

// The statuses of a rescan state, as exposed in the API.
const PIR_RESCAN_STATUSES: Record<PirRescanState['status'], PirRescanStatus> = {
  pending: PirRescanStatus.Pending,
  running: PirRescanStatus.Running,
  completed: PirRescanStatus.Completed,
  failed: PirRescanStatus.Failed,
};

/**
 * Give the rescan of a PIR as exposed in the API: its state without the resume cursor nor the retry bookkeeping.
 *
 * @param pir The PIR, as stored.
 * @returns The rescan, null when the PIR has never been scanned.
 */
export const findPirRescan = (pir: BasicStoreEntityPir): PirRescan | null => {
  const state = parsePirRescanState(pir);
  if (!state) {
    return null;
  }

  const {
    after: _after,
    failures: _failures,
    retry_at: _retryAt,
    status,
    ...exposed
  } = state;

  return {
    ...exposed,
    status: PIR_RESCAN_STATUSES[status],
  };
};

/**
 * Save the state of the scan of a PIR, as the PIR manager: only pir_rescan is written, without audit log, like the
 * live cursor (lastEventId). Like any update of the PIR, it emits an update event (the PIR cache is refreshed) and does
 * not take the lock of the decisions of the PIR (pirDecisionsLockId), so it never waits on a decisions write.
 *
 * @param context To call internal stuff.
 * @param pirId The id of the PIR.
 * @param state The state to save.
 */
export const savePirRescanState = async (
  context: AuthContext,
  pirId: string,
  state: PirRescanState,
): Promise<void> => {
  await editInternalObject<StoreEntityPir>(
    context,
    PIR_MANAGER_USER,
    pirId,
    ENTITY_TYPE_PIR,
    [{ key: 'pir_rescan', value: [serializePirRescanState(state)] }],
    { auditLogEnabled: false },
  );
};

/**
 * Write the explanations of an in-pir relationship, and the score of the source for the PIR: the relationship
 * is created when it does not exist, deleted when no explanation is left.
 *
 * @param context To be able to call engine.
 * @param user User making the request.
 * @param pir The PIR.
 * @param sourceId The id of the flagged source.
 * @param inPirRel The current in-pir relationship between the source and the PIR, if any.
 * @param explanations The explanations to store.
 * @param lockIds Already locked ids: the source and the decisions of the PIR.
 */
const writePirExplanations = async (
  context: AuthContext,
  user: AuthUser,
  pir: BasicStoreEntityPir,
  sourceId: string,
  inPirRel: BasicStoreRelationPir | undefined,
  explanations: PirExplanation[],
  lockIds: string[],
) => {
  if (inPirRel && arePirExplanationsUnchanged(inPirRel.pir_explanation, explanations)) {
    // nothing changed: do not rewrite the relationship nor move the score date of the entity
    return;
  }

  if (explanations.length === 0) {
    if (inPirRel) {
      // nothing left: delete the in-pir relationship between source and PIR
      await deleteRelationsByFromAndTo(context, user, sourceId, pir.id, RELATION_IN_PIR, ABSTRACT_STIX_REF_RELATIONSHIP);
      await updatePirInformationOnEntity(context, user, sourceId, pir.id, 0);
    }
    return;
  }

  // The ids the relationship write must not lock: the ones already locked, and the PIR, which nobody locks here. The
  // PIR itself is not locked, its decisions are: that keeps its deletion out. Locking the PIR would make the write
  // wait on any update of the PIR (its stream cursor among them).
  const idsNotToLock = [...lockIds, pir.id];
  const pirScore = computePirScore(pir, explanations);
  if (inPirRel) {
    await patchAttribute(context, user, inPirRel.id, RELATION_IN_PIR, { pir_explanation: explanations, pir_score: pirScore }, { locks: idsNotToLock });
  } else {
    const addRelationshipInput = {
      relationship_type: RELATION_IN_PIR,
      fromId: sourceId,
      toId: pir.id,
      pir_explanation: explanations,
      pir_score: pirScore,
    };
    await createRelation(context, user, addRelationshipInput, { locks: idsNotToLock });
  }
  await updatePirInformationOnEntity(context, user, sourceId, pir.id, pirScore);
};

/**
 * Add the dependencies of explanations to the current explanations: the dependencies of a criterion
 * already explained are kept, the ones of the new explanations are added unless their element is already there.
 *
 * @param current Explanations currently stored on the in-pir relationship.
 * @param adding Explanations holding the dependencies to add.
 * @returns The merged explanations.
 */
const addPirDependencies = (current: PirExplanation[], adding: PirExplanation[]): PirExplanation[] => {
  const merged = adding.map((explanation) => {
    const existing = current.find((e) => e.criterion.id === explanation.criterion.id);
    const existingDependencies = existing?.dependencies ?? [];
    const existingElementIds = existingDependencies.map((dependency) => dependency.element_id);
    return {
      criterion: explanation.criterion,
      dependencies: [
        ...existingDependencies,
        ...explanation.dependencies.filter((dependency) => !existingElementIds.includes(dependency.element_id)),
      ],
    };
  });
  return replacePirExplanations(current, merged, []);
};

/**
 * Remove the dependency on an element from every explanation, the explanations left without dependency are dropped.
 *
 * @param current Explanations currently stored on the in-pir relationship.
 * @param elementId The id of the element no longer matching.
 * @returns The explanations without the element.
 */
const removePirDependency = (current: PirExplanation[], elementId: string): PirExplanation[] => {
  return current
    .map((explanation) => ({
      ...explanation,
      dependencies: explanation.dependencies.filter((dependency) => dependency.element_id !== elementId),
    }))
    .filter((explanation) => explanation.dependencies.length > 0);
};

/**
 * Flag a source for a PIR: the explanations replace the ones of the same criteria on the
 * in-pir relationship between the source and the PIR, which is created when it does not exist.
 * The other criteria keep their explanations. Nothing happens if the source no longer exists.
 * The explanations of criteria the PIR does not have are ignored.
 *
 * A message queued by the previous version (a relationship and the filters of the criteria it matched,
 * without explanations) is still accepted: the relationship is added as dependency to the criteria found.
 *
 * @param context To be able to call engine.
 * @param user User making the request.
 * @param pirStandardId The standard ID of the PIR matched by the source.
 * @param input The source id and one explanation per re-checked matching criterion.
 * @returns The id of the PIR.
 */
export const pirFlagElement = async (
  context: AuthContext,
  user: AuthUser,
  pirStandardId: string,
  input: PirFlagElementInput,
) => {
  // check rights
  if (!isBypassUser(user)) {
    throw ForbiddenAccess();
  }
  const pir = await getPirWithAccessCheck(context, user, pirStandardId);

  const {
    sourceId,
    explanations: explanationInputs,
    relationshipId,
    matchingCriteria,
  } = input;
  const isLegacy = !explanationInputs && !!relationshipId && !!matchingCriteria;
  if (!explanationInputs && !isLegacy) {
    throw FunctionalError('PIR flag input must have explanations', { pirId: pir.id });
  }

  const criterionIds = new Set(pir.pir_criteria.map(({ id }) => id));
  const knownExplanations = (explanationInputs ?? []).filter((explanation) => criterionIds.has(explanation.criterion_id));
  const unknownCount = (explanationInputs ?? []).length - knownExplanations.length;
  if (unknownCount > 0) {
    logApp.warn('[PIR] Flag message with criteria not found', { pirId: pir.id, count: unknownCount });
    if (knownExplanations.length === 0) {
      return pir.id;
    }
  }
  let replacing: PirExplanation[] = knownExplanations.map((explanation) => ({
    criterion: { id: explanation.criterion_id },
    dependencies: explanation.dependencies,
  }));
  if (isLegacy) {
    const legacy = toLegacyFlagExplanations(parsePir(pir), input);
    if (legacy.unmatched > 0) {
      logApp.warn('[PIR] Flag message of the previous format with criteria not found', { pirId: pir.id, count: legacy.unmatched });
    }
    if (legacy.explanations.length === 0) {
      return pir.id;
    }
    replacing = legacy.explanations;
  }

  // The source may have been deleted since the explanations were computed. This check is done
  // before locking too: the lock of an entity deleted in the last seconds is refused.
  if (!await internalLoadById<BasicStoreCommon>(context, user, sourceId)) {
    return pir.id;
  }

  // lock resources
  let lock;
  // The decisions of the PIR are locked, not the PIR: an update of the PIR does not wait on this write, and a
  // deletion of the PIR waits for it.
  const lockIds = [sourceId, pirDecisionsLockId(pir.id)];
  try {
    // Try to get the lock in redis
    lock = await lockResources(lockIds);

    // The source may also have been deleted while waiting for the lock
    const source = await internalLoadById<BasicStoreCommon>(context, user, sourceId);
    if (!source) {
      return pir.id;
    }

    const inPirRels = await topRelationsList<BasicStoreRelationPir>(context, user, RELATION_IN_PIR, { fromId: sourceId, toId: pir.id });
    const inPirRel = inPirRels[0];
    const current = inPirRel?.pir_explanation ?? [];
    const explanations = isLegacy
      ? addPirDependencies(current, replacing)
      : replacePirExplanations(current, replacing, []);
    await writePirExplanations(context, user, pir, sourceId, inPirRel, explanations, lockIds);
  } catch (err: any) {
    if (err.name === TYPE_LOCK_ERROR) {
      throw LockTimeoutError({ inputIds: lockIds });
    }
    throw err;
  } finally {
    if (lock) await lock.unlock();
  }

  return pir.id;
};

/**
 * Unflag a source for some criteria of a PIR: their explanations are dropped from the in-pir
 * relationship between the source and the PIR. The relationship is deleted when no explanation
 * is left. Nothing happens if the source has no in-pir relationship with the PIR.
 *
 * A message queued by the previous version (a relationship, without criteria) is still accepted:
 * the dependency on this relationship is removed from every explanation.
 *
 * @param context To be able to call engine.
 * @param user User making the request.
 * @param pirStandardId The standard ID of the PIR.
 * @param input The source id and the ids of the criteria that no longer match.
 * @returns The id of the PIR.
 */
export const pirUnflagElement = async (
  context: AuthContext,
  user: AuthUser,
  pirStandardId: string,
  input: PirUnflagElementInput,
) => {
  if (!isBypassUser(user)) {
    throw ForbiddenAccess();
  }
  const pir = await getPirWithAccessCheck(context, user, pirStandardId);

  const {
    sourceId,
    criterionIds,
    relationshipId,
  } = input;
  if (!criterionIds && !relationshipId) {
    throw FunctionalError('PIR unflag input must have criterionIds', { pirId: pir.id });
  }

  // The source may have been deleted, and with it its in-pir relationships. This check is done
  // before locking: the lock of an entity deleted in the last seconds is refused.
  if (!await internalLoadById<BasicStoreCommon>(context, user, sourceId)) {
    return pir.id;
  }

  // lock resources
  let lock;
  // The decisions of the PIR are locked, not the PIR: an update of the PIR does not wait on this write, and a
  // deletion of the PIR waits for it.
  const lockIds = [sourceId, pirDecisionsLockId(pir.id)];
  try {
    // Try to get the lock in redis
    lock = await lockResources(lockIds);

    const inPirRels = await topRelationsList<BasicStoreRelationPir>(context, user, RELATION_IN_PIR, { fromId: sourceId, toId: pir.id });
    if (inPirRels.length === 0) {
      return pir.id;
    }

    const inPirRel = inPirRels[0];
    const explanations = criterionIds
      ? replacePirExplanations(inPirRel.pir_explanation, [], criterionIds)
      : removePirDependency(inPirRel.pir_explanation, relationshipId as string);
    await writePirExplanations(context, user, pir, sourceId, inPirRel, explanations, lockIds);
  } catch (err: any) {
    if (err.name === TYPE_LOCK_ERROR) {
      throw LockTimeoutError({ inputIds: lockIds });
    }
    throw err;
  } finally {
    if (lock) await lock.unlock();
  }

  return pir.id;
};

export const pirEditAuthorizedMembers = async (
  context: AuthContext,
  user: AuthUser,
  pirId: string,
  input: MemberAccessInput[],
) => {
  await checkEnterpriseEdition(context);
  const args = {
    entityId: pirId,
    input,
    requiredCapabilities: ['PIRAPI_PIRUPDATE'],
    entityType: ENTITY_TYPE_PIR,
    busTopicKey: ENTITY_TYPE_PIR,
  };
  // @ts-expect-error TODO improve busTopicKey types to avoid this
  return editAuthorizedMembers(context, user, args);
};
