import { CASE_NUMBERING_FEATURE_FLAG, isFeatureEnabled } from '../../../config/conf';
import { backfillShortIds, countUnnumbered } from '../../../database/short-id-backfill';
import { SHORT_ID_PREFIXES } from '../../../database/short-id';
import type { AuthContext } from '../../../types/user';
import { DATA_SANITY_MANAGER_USER } from '../../../utils/access';
import type { ImpactedElementsMap, SanityOperationRunOutput } from '../dataSanity-operations';

const BATCH_SIZE = 1000;

export const SHORT_ID_BACKFILL_TYPES = Object.keys(SHORT_ID_PREFIXES);

const buildOutput = (detail: ImpactedElementsMap): SanityOperationRunOutput => {
  return { impact: { total: Object.values(detail).reduce((total, count) => total + count, 0), detail } };
};

/**
 * Estimation: number of entities without short ID, per entity type.
 */
export const shortIdBackfillDryRun = async (context: AuthContext): Promise<SanityOperationRunOutput> => {
  const detail: ImpactedElementsMap = {};
  if (isFeatureEnabled(CASE_NUMBERING_FEATURE_FLAG)) {
    for (let i = 0; i < SHORT_ID_BACKFILL_TYPES.length; i += 1) {
      const type = SHORT_ID_BACKFILL_TYPES[i];
      const count = await countUnnumbered(context, DATA_SANITY_MANAGER_USER, type);
      if (count > 0) {
        detail[type] = count;
      }
    }
  }
  return buildOutput(detail);
};

/**
 * Give a short ID to the entities that have none, see short-id-backfill.ts.
 * Once every entity is numbered, a pass only counts the entities without short ID.
 */
export const shortIdBackfill = async (context: AuthContext, signal?: AbortSignal): Promise<SanityOperationRunOutput> => {
  const detail: ImpactedElementsMap = {};
  if (isFeatureEnabled(CASE_NUMBERING_FEATURE_FLAG)) {
    const results = await backfillShortIds(context, DATA_SANITY_MANAGER_USER, { batchSize: BATCH_SIZE, signal });
    SHORT_ID_BACKFILL_TYPES.forEach((type) => {
      const numbered = results[SHORT_ID_PREFIXES[type]]?.numbered ?? 0;
      if (numbered > 0) {
        detail[type] = numbered;
      }
    });
  }
  return buildOutput(detail);
};
