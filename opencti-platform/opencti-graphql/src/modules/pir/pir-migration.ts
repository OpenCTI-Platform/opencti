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

import type { AuthContext, AuthUser } from '../../types/user';
import type { FilterGroup } from '../../generated/graphql';
import { logMigration } from '../../config/conf';
import { BULK_TIMEOUT, elBulk, ES_RETRY_ON_CONFLICT } from '../../database/engine';
import { patchAttribute } from '../../database/middleware';
import { fullEntitiesList, fullRelationsList, internalFindByIds } from '../../database/middleware-loader';
import { purgeConnectorQueues } from '../connector/connector-rabbitmq';
import { extractEntityRepresentativeName } from '../../database/entity-representative';
import { RELATION_IN_PIR } from '../../schema/internalRelationship';
import type { BasicStoreObject } from '../../types/store';
import { type BasicStoreEntityPir, type BasicStoreRelationPir, ENTITY_TYPE_PIR, type ParsedPir, type PirCriterion } from './pir-types';
import { parsePir } from './pir-utils';
import { newPirRescanState, serializePirRescanState } from './rescan/pir-rescan-state';
import { pirRescanPeriodStart } from './rescan/pir-rescan-period';
import { convertLegacyCriterion, convertLegacyExplanations, extractLegacyTargetIds, isLegacyCriterion, legacyCriterionName } from './pir-legacy';

const message = '[MIGRATION] PIR criteria as rules';
const rescanMessage = '[MIGRATION] PIR rescan after upgrade';

/**
 * Parse stored filters, or return nothing when they are not a filter group.
 *
 * @param filters The filters, as stored (a JSON string).
 * @returns The filter group, null when it cannot be read.
 */
const parseFilterGroup = (filters: string): FilterGroup | null => {
  try {
    const parsed = JSON.parse(filters);
    return typeof parsed === 'object' && parsed !== null && Array.isArray(parsed.filters) ? parsed as FilterGroup : null;
  } catch {
    return null;
  }
};

/**
 * Parse a PIR for the migration of its flags. A criterion whose rules cannot all be read loses its rules: no
 * explanation is matched against it.
 *
 * @param pir The PIR, criteria already converted.
 * @returns The parsed PIR.
 */
const parsePirForMigration = (pir: BasicStoreEntityPir): ParsedPir => {
  return parsePir({
    ...pir,
    pir_criteria: pir.pir_criteria.map((criterion) => (criterion.rules.every((rule) => parseFilterGroup(rule.filters))
      ? criterion
      : {
          ...criterion,
          rules: [],
        })),
  });
};

/**
 * Resolve the names of the targets of the criteria of the previous version, in one query.
 *
 * @param context The context.
 * @param user The user reading the targets.
 * @param targetIds The ids of the targets.
 * @returns The names, by every id of each target found.
 */
const resolveTargetNames = async (context: AuthContext, user: AuthUser, targetIds: string[]): Promise<Map<string, string>> => {
  const targets = await internalFindByIds<BasicStoreObject>(context, user, targetIds, {
    toMap: true,
    mapWithAllIds: true,
  }) as unknown as Record<string, BasicStoreObject>;

  return new Map(Object.entries(targets).map(([id, target]) => [id, extractEntityRepresentativeName(target)]));
};

/**
 * Convert the criteria of the previous version of a PIR, named after their relationship type and the names of
 * their targets. The criteria already holding rules are kept as they are.
 *
 * @param context The context.
 * @param user The user reading the targets.
 * @param pir The PIR, as stored.
 * @returns The criteria to store.
 */
const convertPirCriteria = async (context: AuthContext, user: AuthUser, pir: BasicStoreEntityPir): Promise<PirCriterion[]> => {
  const criteria: unknown[] = pir.pir_criteria;
  const legacyCriteria = criteria.map((criterion, index) => {
    if (!isLegacyCriterion(criterion)) {
      return null;
    }
    const filters = parseFilterGroup(criterion.filters);
    if (!filters) {
      logMigration.warn(`${message} > ${pir.id}: the filters of criterion ${index + 1} cannot be read, they are kept as they are`);
    }
    return {
      criterion,
      filters,
    };
  });

  const targetIds = legacyCriteria.flatMap((legacy) => (legacy?.filters ? extractLegacyTargetIds(legacy.filters) : []));
  const targetNames = await resolveTargetNames(context, user, [...new Set(targetIds)]);

  return criteria.map((criterion, index) => {
    const legacy = legacyCriteria[index];
    if (!legacy) {
      return criterion as PirCriterion;
    }
    const name = legacy.filters
      ? legacyCriterionName(legacy.filters, targetNames, index + 1)
      : `Criterion ${index + 1}`;
    return convertLegacyCriterion(legacy.criterion, pir.pir_type, name);
  });
};

/**
 * Convert the explanations of the in-pir relationships of a PIR stored by the previous version, page by page.
 * A relationship whose explanations all hold a criterion id is left alone. Only the explanations are rewritten: the
 * scores stay as they are.
 *
 * The explanations written by the PIR manager are copies of the criteria of the PIR, which could not be edited, so
 * each one finds its criterion. The others (written by a call to pirFlagElement with criteria the PIR does not have,
 * altered by hand, or explaining a criterion whose filters cannot be read) are dropped with a warning; the score of
 * their flag is the one the next evaluation of the PIR rewrites.
 *
 * @param context The context.
 * @param user The user writing the changes.
 * @param pir The PIR, criteria already converted.
 * @returns The number of relationships rewritten, and of explanations dropped.
 */
const migratePirFlags = async (
  context: AuthContext,
  user: AuthUser,
  pir: BasicStoreEntityPir,
): Promise<{ flags: number; dropped: number }> => {
  const parsedPir = parsePirForMigration(pir);
  let flags = 0;
  let dropped = 0;

  /**
   * Convert one page of in-pir relationships, the updates written in one bulk.
   *
   * @param relationships The page.
   * @returns Nothing, once the page is written.
   */
  const migratePage = async (relationships: BasicStoreRelationPir[]) => {
    const conversions = relationships.flatMap((relationship) => {
      const converted = convertLegacyExplanations(parsedPir, relationship.pir_explanation);

      return converted
        ? [{
            relationship,
            converted,
          }]
        : [];
    });
    if (conversions.length === 0) {
      return;
    }

    const bulkOperations = conversions.flatMap(({
      relationship,
      converted,
    }) => {
      flags += 1;
      dropped += converted.dropped;
      if (converted.dropped > 0) {
        logMigration.warn(`${message} > ${pir.id}: ${converted.dropped} explanations of the flag of ${relationship.fromId} match no criterion, they are dropped`);
      }

      return [
        {
          update: {
            _index: relationship._index,
            _id: relationship.internal_id,
            retry_on_conflict: ES_RETRY_ON_CONFLICT,
          },
        },
        { doc: { pir_explanation: converted.explanations } },
      ];
    });

    await elBulk(context, {
      refresh: true,
      timeout: BULK_TIMEOUT,
      body: bulkOperations,
    });
  };
  await fullRelationsList<BasicStoreRelationPir>(context, user, RELATION_IN_PIR, {
    toId: pir.id,
    callback: migratePage,
  });

  return {
    flags,
    dropped,
  };
};

/**
 * Migrate the PIRs stored by the previous version: each criterion { filters, weight } becomes a named criterion made
 * of one relationship rule, and the explanations of the in-pir relationships, copies of the criteria, become
 * criterion ids. Idempotent: a PIR whose criteria all hold rules is counted as skipped, and its in-pir relationships
 * are still read, so that a run interrupted after the criteria were written completes the explanations.
 *
 * @param context The context.
 * @param user The user writing the changes.
 * @returns The number of PIRs migrated and skipped, of in-pir relationships rewritten, and of
 * explanations dropped because their criterion was not found.
 */
export const migratePirCriteriaAsRules = async (
  context: AuthContext,
  user: AuthUser,
): Promise<{ pirs: number; skipped: number; flags: number; dropped: number }> => {
  const pirs = await fullEntitiesList<BasicStoreEntityPir>(context, user, [ENTITY_TYPE_PIR]);
  const result = {
    pirs: 0,
    skipped: 0,
    flags: 0,
    dropped: 0,
  };

  for (const pir of pirs) {
    const criteria: unknown[] = pir.pir_criteria;
    const legacyCount = criteria.filter(isLegacyCriterion).length;
    let migratedPir = pir;
    if (legacyCount === 0) {
      result.skipped += 1;
    } else {
      const pirCriteria = await convertPirCriteria(context, user, pir);
      await patchAttribute(context, user, pir.id, ENTITY_TYPE_PIR, { pir_criteria: pirCriteria });
      migratedPir = {
        ...pir,
        pir_criteria: pirCriteria,
      };
      result.pirs += 1;
    }

    const {
      flags,
      dropped,
    } = await migratePirFlags(context, user, migratedPir);
    result.flags += flags;
    result.dropped += dropped;
    logMigration.info(`${message} > ${pir.id}: ${legacyCount} criteria, ${flags} flags, ${dropped} explanations dropped`);
  }

  return result;
};

/**
 * Request a scan of every PIR after an upgrade: each PIR gets a pending scan, even without rescan days, and
 * the messages its stream consumer left in the queues are purged, the scan reads the Elasticsearch state instead.
 * The live cursor (lastEventId) is left untouched. A queue that cannot be purged is logged, the migration goes on.
 *
 * @param context The context.
 * @param user The user writing the changes.
 * @returns The number of PIRs set to be scanned.
 */
export const migratePirRescanAfterUpgrade = async (context: AuthContext, user: AuthUser): Promise<number> => {
  const pirs = await fullEntitiesList<BasicStoreEntityPir>(context, user, [ENTITY_TYPE_PIR]);

  for (const pir of pirs) {
    const state = newPirRescanState(pirRescanPeriodStart(pir));
    await patchAttribute(context, user, pir.id, ENTITY_TYPE_PIR, { pir_rescan: serializePirRescanState(state) });
    try {
      await purgeConnectorQueues({ id: pir.id });
    } catch (error) {
      logMigration.warn(`${rescanMessage} > ${pir.id}: the queues cannot be purged: ${error instanceof Error ? error.message : error}`);
    }
  }

  return pirs.length;
};
