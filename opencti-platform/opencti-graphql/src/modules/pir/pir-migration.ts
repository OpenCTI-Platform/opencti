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
import { BULK_TIMEOUT, elBulk, elDeleteElements, ES_RETRY_ON_CONFLICT } from '../../database/engine';
import { deleteElementById, patchAttribute } from '../../database/middleware';
import { fullEntitiesList, fullRelationsList, internalFindByIds } from '../../database/middleware-loader';
import { extractEntityRepresentativeName } from '../../database/entity-representative';
import { RELATION_IN_PIR } from '../../schema/internalRelationship';
import type { BasicStoreObject } from '../../types/store';
import { type BasicStoreEntityPir, type BasicStoreRelationPir, ENTITY_TYPE_PIR, type PirCriterion } from './pir-types';
import { computePirScore, parsePir, updatePirInformationOnEntity } from './pir-utils';
import { convertLegacyCriterion, convertLegacyExplanations, extractLegacyTargetIds, isLegacyCriterion, legacyCriterionName } from './pir-legacy';

const message = '[MIGRATION] PIR criteria as rules';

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
  const legacyCriteria = criteria.map((criterion) => (isLegacyCriterion(criterion)
    ? {
        criterion,
        filters: JSON.parse(criterion.filters) as FilterGroup,
      }
    : null));

  const targetIds = legacyCriteria.flatMap((legacy) => (legacy ? extractLegacyTargetIds(legacy.filters) : []));
  const targetNames = await resolveTargetNames(context, user, [...new Set(targetIds)]);

  return criteria.map((criterion, index) => {
    const legacy = legacyCriteria[index];
    if (!legacy) {
      return criterion as PirCriterion;
    }
    const name = legacyCriterionName(legacy.filters, targetNames, index + 1);
    return convertLegacyCriterion(legacy.criterion, pir.pir_type, name);
  });
};

/**
 * Convert the explanations of the in-pir relationships of a PIR stored by the previous version, page by page.
 * A relationship whose explanations all hold a criterion id is left alone. The score is recomputed, and written
 * on the source when it changes. A relationship left without explanation loses its score on the source first, then
 * is deleted: a run interrupted in between finds the relationship again. A relationship whose source no longer exists
 * is deleted, nothing is written on the source.
 *
 * @param context The context.
 * @param user The user writing the changes.
 * @param pir The PIR, criteria already converted.
 * @returns The number of relationships rewritten or deleted, and of explanations dropped.
 */
const migratePirFlags = async (
  context: AuthContext,
  user: AuthUser,
  pir: BasicStoreEntityPir,
): Promise<{ flags: number; dropped: number }> => {
  const parsedPir = parsePir(pir);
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
    const sources = await internalFindByIds<BasicStoreObject>(
      context,
      user,
      [...new Set(conversions.map(({ relationship }) => relationship.fromId))],
      {
        baseData: true,
        toMap: true,
      },
    ) as unknown as Record<string, BasicStoreObject>;

    const bulkOperations: object[] = [];
    for (const {
      relationship,
      converted,
    } of conversions) {
      flags += 1;
      dropped += converted.dropped;

      if (!sources[relationship.fromId]) {
        // The platform deletes such an invalid relationship the same way when it loads it.
        await elDeleteElements(context, user, [relationship]);
        continue;
      }

      if (converted.explanations.length === 0) {
        await updatePirInformationOnEntity(context, user, relationship.fromId, pir.id, 0);
        await deleteElementById(context, user, relationship.internal_id, RELATION_IN_PIR);
        continue;
      }

      const pirScore = computePirScore(parsedPir, converted.explanations);
      bulkOperations.push(
        {
          update: {
            _index: relationship._index,
            _id: relationship.internal_id,
            retry_on_conflict: ES_RETRY_ON_CONFLICT,
          },
        },
        {
          doc: {
            pir_explanation: converted.explanations,
            pir_score: pirScore,
          },
        },
      );
      if (pirScore !== relationship.pir_score) {
        await updatePirInformationOnEntity(context, user, relationship.fromId, pir.id, pirScore);
      }
    }

    if (bulkOperations.length > 0) {
      await elBulk(context, {
        refresh: true,
        timeout: BULK_TIMEOUT,
        body: bulkOperations,
      });
    }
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
 * @returns The number of PIRs migrated and skipped, of in-pir relationships rewritten or deleted, and of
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
