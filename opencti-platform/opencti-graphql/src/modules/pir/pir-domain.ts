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
import { type EntityOptions, pageEntitiesConnection, pageRelationsConnection, type RelationOptions, storeLoadById } from '../../database/middleware-loader';
import { type BasicStoreEntityPir, type BasicStoreRelationPir, ENTITY_TYPE_PIR, type StoreEntityPir } from './pir-types';
import {
  type EditInput,
  FilterMode,
  type MemberAccessInput,
  type PirAddInput,
  type PirRescan,
  PirRescanStatus,
  type QueryPirLogsArgs,
  type QueryPirRelationshipsArgs,
  type QueryPirRelationshipsDistributionArgs,
  type QueryPirRelationshipsMultiTimeSeriesArgs,
} from '../../generated/graphql';
import { createEntity, distributionRelations, timeSeriesRelations } from '../../database/middleware';
import { publishUserAction } from '../../listener/UserActionListener';
import { notify } from '../../database/redis';
import { BUS_TOPICS, CUSTOM_PIR_FEATURE_FLAG, logApp } from '../../config/conf';
import { deleteInternalObject, editInternalObject } from '../../domain/internalObject';
import type { BasicStoreObject } from '../../types/store';
import { RELATION_OBJECT } from '../../schema/stixRefRelationship';
import { extractPirReferencedIds, parsePir, serializePir } from './pir-utils';
import { getPirWithAccessCheck } from './pir-checkPirAccess';
import { validatePirCriteria } from './pir-validation';
import { FunctionalError } from '../../config/errors';
import { ENTITY_TYPE_CONTAINER } from '../../schema/general';
import { addDynamicFromAndToToFilters, addFilter, isFilterGroupNotEmpty } from '../../utils/filtering/filtering-utils';
import { validateFilterGroupForStixMatch } from '../../utils/filtering/filtering-stix/stix-filtering';
import { INSTANCE_DYNAMIC_REGARDING_OF, INSTANCE_REGARDING_OF, OBJECT_CONTAINS_FILTER, RELATION_TYPE_SUBFILTER } from '../../utils/filtering/filtering-constants';
import { checkEnterpriseEdition } from '../../enterprise-edition/ee';
import { editAuthorizedMembers } from '../../utils/authorizedMembers';
import { enforceEnableFeatureFlag, MEMBER_ACCESS_ALL, MEMBER_ACCESS_RIGHT_ADMIN, MEMBER_ACCESS_RIGHT_VIEW, PIR_MANAGER_USER } from '../../utils/access';
import { RELATION_IN_PIR } from '../../schema/internalRelationship';
import { READ_INDEX_HISTORY } from '../../database/utils';
import { ENTITY_TYPE_HISTORY, ENTITY_TYPE_PIR_HISTORY } from '../../schema/internalObject';
import { elPaginate, type PaginateOpts } from '../../database/engine';
import { registerConnectorQueues, unregisterConnector } from '../connector/connector-rabbitmq';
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
  if (input.pir_type === 'THREAT_CUSTOM') {
    enforceEnableFeatureFlag(CUSTOM_PIR_FEATURE_FLAG);
  }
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
