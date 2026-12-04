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
import { type BasicStoreEntityPir, type BasicStoreRelationPir, ENTITY_TYPE_PIR, type PirExplanation, type StoreEntityPir } from './pir-types';
import {
  type EditInput,
  FilterMode,
  type MemberAccessInput,
  type PirAddInput,
  type PirCriterionInput,
  type PirFlagElementInput,
  PirType,
  type PirUnflagElementInput,
  type PirUpdateInput,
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
import {
  computePirScore,
  extractPirReferencedIds,
  keepCurrentPirExplanations,
  parsePir,
  replacePirExplanations,
  serializePir,
  serializePirCriteria,
  updatePirInformationOnEntity,
} from './pir-utils';
import { validatePirCriteria } from './pir-validation';
import { buildPirEditHistoryEntry, pirChangedFields, writePirHistoryEntry } from './pir-history';
import { getPirWithAccessCheck } from './pir-checkPirAccess';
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
      {
        key: [OBJECT_CONTAINS_FILTER],
        values: pirReferencedIds,
      },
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

const assertUniqueIds = (ids: (string | null | undefined)[], message: string) => {
  const sent = ids.filter((id): id is string => !!id);
  if (new Set(sent).size !== sent.length) {
    throw FunctionalError(message);
  }
};

/**
 * Refuse criteria sent with the same criterion id, or with the same scoring rule id, twice.
 *
 * @param criteria The criteria sent.
 */
const assertPirCriteriaIdsUnique = (criteria: PirCriterionInput[]) => {
  assertUniqueIds(criteria.map((c) => c.id), 'Criterion ids must be unique');
  assertUniqueIds(criteria.flatMap((c) => (c.scoring_rules ?? []).map((r) => r.id)), 'Scoring rule ids must be unique');
};

const computeRescanStartDate = (now: number, rescanDays: number) => new Date(now - (rescanDays * 24 * 3600 * 1000)).toISOString();

export const pirAdd = async (context: AuthContext, user: AuthUser, input: PirAddInput) => {
  await checkEnterpriseEdition(context);
  assertPirCriteriaIdsUnique(input.pir_criteria);
  // Criteria rules are checked structurally, rules filters can be evaluated by the engine.
  await validatePirCriteria(context, user, input.pir_criteria);
  // Pir filters are evaluated on stream events, they must be compatible with stix matching
  await validateFilterGroupForStixMatch(context, user, input.pir_filters);
  // -- create Pir --
  // The live engine starts at the creation of the PIR, the past is covered by the rescan (if any).
  const creationTime = Date.now();
  const rescanStartDate = computeRescanStartDate(creationTime, input.pir_rescan_days);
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
    lastEventId: `${creationTime}-0`,
    ...(input.pir_rescan_days > 0 ? { pir_rescan: serializePirRescanState(newPirRescanState(rescanStartDate)) } : {}),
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

/**
 * Load a PIR from the database, with the rights of the user.
 *
 * @param context To be able to call engine.
 * @param user User making the request.
 * @param pirId The id of the PIR.
 * @returns The stored PIR.
 */
const loadPirForRescan = async (context: AuthContext, user: AuthUser, pirId: string) => {
  await checkEnterpriseEdition(context);
  const pir = await storeLoadById<BasicStoreEntityPir>(context, user, pirId, ENTITY_TYPE_PIR);
  if (!pir) {
    throw FunctionalError('No PIR found', { pirId });
  }

  return pir;
};

/**
 * Run a function while holding the configuration lock of a PIR, serialising the writes of its rescan state.
 * The lock is keyed on the internal id of the PIR, whichever id the caller sent, and is not the PIR id itself:
 * the write of an attribute takes that lock. The PIR is read again once the lock is held.
 *
 * @param context To be able to call engine.
 * @param user User making the request.
 * @param pirId The id of the PIR, internal or standard.
 * @param run The function, given the PIR read under the lock.
 * @returns What the function returns.
 */
const withPirConfigurationLock = async <T>(
  context: AuthContext,
  user: AuthUser,
  pirId: string,
  run: (pir: BasicStoreEntityPir) => Promise<T>,
): Promise<T> => {
  const { internal_id } = await loadPirForRescan(context, user, pirId);
  let lock;
  try {
    lock = await lockResources([`pir-configuration-${internal_id}`]);
    return await run(await loadPirForRescan(context, user, internal_id));
  } finally {
    if (lock) await lock.unlock();
  }
};

/**
 * Update the configuration of a PIR: name, description, look-back period and criteria.
 * An edit of the criteria or of the period re-checks the flagged entities in a new rescan.
 *
 * @param context To be able to call engine.
 * @param user User making the request.
 * @param id The id of the PIR.
 * @param input The fields to update, the absent ones are kept.
 * @returns The updated PIR.
 */
export const updatePirConfiguration = async (context: AuthContext, user: AuthUser, id: string, input: PirUpdateInput) => {
  await checkEnterpriseEdition(context);
  // Access check on the cached PIR, the state is read again once the lock is held.
  await getPirWithAccessCheck(context, user, id);
  assertPirCriteriaIdsUnique(input.pir_criteria ?? []);
  if (input.pir_criteria) {
    await validatePirCriteria(context, user, input.pir_criteria);
  }
  return withPirConfigurationLock(context, user, id, async (pir) => {
    const rescan = parsePirRescanState(pir);
    if (rescan?.status === 'pending' || rescan?.status === 'running') {
      throw FunctionalError('The PIR is checking its look-back period, update it once the check finishes', { pirId: id });
    }
    const edits: EditInput[] = [];
    // The form sends the name and description on every save: only a changed value is an edit (and a history field).
    if (input.name !== undefined && input.name !== null && input.name !== pir.name) {
      edits.push({ key: 'name', value: [input.name] });
    }
    if (input.description !== undefined && (input.description ?? '') !== (pir.description ?? '')) {
      edits.push({ key: 'description', value: [input.description] });
    }
    let rescanNeeded = false;
    if (input.pir_criteria) {
      const criteria = serializePirCriteria(input.pir_criteria);
      if (pir.pir_type === PirType.ThreatLandscape) {
        const types = (list: { subject_types: string[] }[]) => [...new Set(list.flatMap((c) => c.subject_types))].sort();
        if (!R.equals(types(criteria), types(pir.pir_criteria))) {
          throw FunctionalError("Flagged entity types can't be changed for this PIR type", { pirId: id });
        }
      }
      if (!R.equals(JSON.parse(JSON.stringify(criteria)), JSON.parse(JSON.stringify(pir.pir_criteria)))) {
        rescanNeeded = true;
        edits.push({ key: 'pir_criteria', value: criteria });
      }
    }
    if (input.pir_rescan_days !== undefined && input.pir_rescan_days !== null && input.pir_rescan_days !== pir.pir_rescan_days) {
      rescanNeeded = true;
      edits.push({ key: 'pir_rescan_days', value: [input.pir_rescan_days] });
    }
    if (rescanNeeded) {
      // Re-check what is flagged and rescan the look-back period (start = now when it is 0), in the same write.
      const days = input.pir_rescan_days ?? pir.pir_rescan_days;
      const state = newPirRescanState(computeRescanStartDate(Date.now(), days), 'recheck');
      edits.push({ key: 'pir_rescan', value: [serializePirRescanState(state)] });
    }
    if (edits.length === 0) {
      return pir;
    }
    const updated = await editInternalObject<StoreEntityPir>(context, user, id, ENTITY_TYPE_PIR, edits);
    // The history of the PIR tells what the edit changed.
    const changedFields = pirChangedFields(edits.map(({ key }) => key));
    if (changedFields.length > 0) {
      const name = input.name ?? pir.name;
      // The edit is applied: a failed history write is logged, not returned as an error.
      try {
        await writePirHistoryEntry(context, buildPirEditHistoryEntry({ ...pir, name }, user.id, changedFields, new Date()));
      } catch (err) {
        logApp.error('[PIR-POC] Edit history entry not written', { cause: err, pirId: id });
      }
    }
    return updated;
  });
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

/**
 * Write the rescan state of a PIR.
 *
 * @param context To be able to call engine.
 * @param user User making the request.
 * @param pirId The id of the PIR.
 * @param state The state to store.
 * @param opts Audit log options.
 * @returns The updated PIR.
 */
const writePirRescanState = (
  context: AuthContext,
  user: AuthUser,
  pirId: string,
  state: PirRescanState,
  opts: { auditLogEnabled?: boolean } = {},
) => editInternalObject<StoreEntityPir>(
  context,
  user,
  pirId,
  ENTITY_TYPE_PIR,
  [{ key: 'pir_rescan', value: [serializePirRescanState(state)] }],
  opts,
);

/**
 * Request a rescan of a PIR. It is refused while another one is pending or running.
 * With recheck_flagged, the rescan also re-checks every entity the PIR flags against its criteria and unflags what
 * no longer matches in the period (after an edit of the criteria); without, it only adds flags.
 *
 * @param context To be able to call engine.
 * @param user User making the request.
 * @param pirId The id of the PIR.
 * @param options options.start_date: start of the period to rescan (ISO date), null or absent for no period;
 * options.recheck_flagged: re-check and unflag the flagged entities.
 * @returns The updated PIR.
 */
export const requestPirRescan = async (
  context: AuthContext,
  user: AuthUser,
  pirId: string,
  options: { start_date?: string | null; recheck_flagged: boolean },
) => {
  return withPirConfigurationLock(context, user, pirId, async (pir) => {
    const current = parsePirRescanState(pir);
    if (current?.status === 'pending' || current?.status === 'running') {
      throw FunctionalError('A rescan is already pending or running for this PIR', { pirId });
    }

    return writePirRescanState(
      context,
      user,
      pirId,
      newPirRescanState(options.start_date ?? null, options.recheck_flagged ? 'recheck' : 'flag'),
    );
  });
};

/**
 * Cancel the pending or running rescan of a PIR.
 *
 * @param context To be able to call engine.
 * @param user User making the request.
 * @param pirId The id of the PIR.
 * @returns The updated PIR.
 */
export const cancelPirRescan = async (
  context: AuthContext,
  user: AuthUser,
  pirId: string,
) => {
  return withPirConfigurationLock(context, user, pirId, async (pir) => {
    const current = parsePirRescanState(pir);
    if (current?.status !== 'pending' && current?.status !== 'running') {
      throw FunctionalError('No rescan to cancel for this PIR', { pirId });
    }

    return writePirRescanState(
      context,
      user,
      pirId,
      {
        ...current,
        status: 'cancelled',
        ended_at: new Date().toISOString(),
      },
    );
  });
};

/**
 * Save the progress of the rescan of a PIR, as the PIR manager, without audit log.
 *
 * @param context To be able to call engine.
 * @param pirId The id of the PIR.
 * @param state The state to store.
 * @returns The updated PIR.
 */
export const savePirRescanState = (
  context: AuthContext,
  pirId: string,
  state: PirRescanState,
) => writePirRescanState(
  context,
  PIR_MANAGER_USER,
  pirId,
  state,
  { auditLogEnabled: false },
);

/**
 * Flag a source for a PIR: the explanations replace the ones of the same criteria on the
 * in-pir relationship between the source and the PIR, which is created when it does not exist.
 * The other criteria keep their explanations. Nothing happens if the source no longer exists.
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

  const { sourceId, explanations: explanationInputs } = input;
  const replacing: PirExplanation[] = explanationInputs.map((explanation) => ({
    criterion: { id: explanation.criterion_id },
    dependencies: explanation.dependencies,
    scoring_rule_ids: explanation.scoring_rule_ids ?? [],
  }));

  // The source may have been deleted since the explanations were computed. This check is done
  // before locking too: the lock of an entity deleted in the last seconds is refused.
  if (!await internalLoadById<BasicStoreCommon>(context, user, sourceId)) {
    return pir.id;
  }

  // lock resources
  let lock;
  const lockIds = [sourceId, pir.id];
  try {
    // Try to get the lock in redis
    lock = await lockResources(lockIds);

    // The source may also have been deleted while waiting for the lock
    const source = await internalLoadById<BasicStoreCommon>(context, user, sourceId);
    if (!source) {
      return pir.id;
    }

    const inPirRels = await topRelationsList<BasicStoreRelationPir>(context, user, RELATION_IN_PIR, { fromId: sourceId, toId: pir.id });
    // The criteria and scoring rules removed by an edit since the decision was taken are dropped.
    if (inPirRels.length === 0) {
      const created = keepCurrentPirExplanations(pir, replacing);
      if (created.length === 0) {
        return pir.id;
      }
      // create the in-pir relationship
      const pirScore = computePirScore(pir, source.entity_type, created);
      const addRelationshipInput = {
        relationship_type: RELATION_IN_PIR,
        fromId: sourceId,
        toId: pir.id,
        pir_explanation: created,
        pir_score: pirScore,
      };
      await createRelation(context, user, addRelationshipInput, { locks: lockIds });
      await updatePirInformationOnEntity(context, user, sourceId, pir.id, pirScore);
    } else {
      // replace the explanations of the criteria re-checked
      const inPirRel = inPirRels[0];
      const explanations = keepCurrentPirExplanations(pir, replacePirExplanations(inPirRel.pir_explanation, replacing, []));
      if (explanations.length === 0) {
        await deleteRelationsByFromAndTo(context, user, sourceId, pir.id, RELATION_IN_PIR, ABSTRACT_STIX_REF_RELATIONSHIP);
        await updatePirInformationOnEntity(context, user, sourceId, pir.id, 0);
        return pir.id;
      }
      const pirScore = computePirScore(pir, source.entity_type, explanations);
      await patchAttribute(context, user, inPirRel.id, RELATION_IN_PIR, { pir_explanation: explanations, pir_score: pirScore }, { locks: lockIds });
      await updatePirInformationOnEntity(context, user, sourceId, pir.id, pirScore);
    }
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

  const { sourceId, criterionIds } = input;

  // The source may have been deleted, and with it its in-pir relationships. This check is done
  // before locking: the lock of an entity deleted in the last seconds is refused.
  const source = await internalLoadById<BasicStoreCommon>(context, user, sourceId);
  if (!source) {
    return pir.id;
  }

  // lock resources
  let lock;
  const lockIds = [sourceId, pir.id];
  try {
    // Try to get the lock in redis
    lock = await lockResources(lockIds);

    const inPirRels = await topRelationsList<BasicStoreRelationPir>(context, user, RELATION_IN_PIR, { fromId: sourceId, toId: pir.id });
    if (inPirRels.length === 0) {
      return pir.id;
    }

    const inPirRel = inPirRels[0];
    const explanations = keepCurrentPirExplanations(pir, replacePirExplanations(inPirRel.pir_explanation, [], criterionIds));
    if (explanations.length === 0) {
      // nothing left: delete the in-pir relationship between source and PIR
      await deleteRelationsByFromAndTo(context, user, sourceId, pir.id, RELATION_IN_PIR, ABSTRACT_STIX_REF_RELATIONSHIP);
      await updatePirInformationOnEntity(context, user, sourceId, pir.id, 0);
    } else {
      const pirScore = computePirScore(pir, source.entity_type, explanations);
      await patchAttribute(context, user, inPirRel.id, RELATION_IN_PIR, { pir_explanation: explanations, pir_score: pirScore }, { locks: lockIds });
      await updatePirInformationOnEntity(context, user, sourceId, pir.id, pirScore);
    }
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
