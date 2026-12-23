import { caseSensitiveDuplicatedId, caseSensitiveDuplicatedIdDryRun } from './operations/caseSensitiveDuplicatedId';
import { INFERRED_STANDARD_ID_TYPES, inferredRelationshipStandardId, inferredRelationshipStandardIdDryRun } from './operations/inferredRelationshipStandardId';
import { SHORT_ID_BACKFILL_TYPES, shortIdBackfill, shortIdBackfillDryRun } from './operations/shortIdBackfill';
import type { AuthContext } from '../../types/user';
import { ENTITY_TYPE_ATTACK_PATTERN, ENTITY_TYPE_COURSE_OF_ACTION } from '../../schema/stixDomainObject';

// - run_once: runs until it has been executed once, then only on request (force_run).
// - periodic: runs at every pass of the manager, under the lock of the manager.
// Later we will have 'on_demand' or 'live' scripts.
export type ExecutionType = 'run_once' | 'periodic';
// Map of entity_type or relation_type to the number of impacted elements
export type ImpactedElementsMap = Record<string, number>;

export interface SanityOperationRunOutput {
  impact: {
    total: number;
    detail: ImpactedElementsMap; // detailed estimated impacted elements per entity/relation type
  };
}

export interface SanityOperation {
  identifier: string; // unique name to identify the sanity operation
  execution_type: ExecutionType;
  eligibleEntityTypes: string[];

  // dry run: returns estimated impact without modifying data, this function should be fast to run.
  dryRun: (context: AuthContext) => Promise<SanityOperationRunOutput>;

  // actual run: applies the operation and returns impact.
  // A periodic operation can have none: its passes then call dryRun. It must check the signal (lock of the manager lost) between its batches.
  operationRun?: (context: AuthContext, signal?: AbortSignal) => Promise<SanityOperationRunOutput>;

  // Description of the operations that will be displayed on UI
  description: string;
  // Human-readable short name
  display_name: string;
}

/*
  Hard coded list of available operations
 */
const CASE_SENSITIVE_DUPLICATED_ID_ENTITY_TYPES = [ENTITY_TYPE_ATTACK_PATTERN, ENTITY_TYPE_COURSE_OF_ACTION];

const SANITY_OPERATIONS: SanityOperation[] = [
  {
    identifier: 'caseSensitiveDuplicatedId',
    dryRun: caseSensitiveDuplicatedIdDryRun(CASE_SENSITIVE_DUPLICATED_ID_ENTITY_TYPES),
    operationRun: caseSensitiveDuplicatedId(CASE_SENSITIVE_DUPLICATED_ID_ENTITY_TYPES),
    execution_type: 'run_once',
    description: 'Find attack pattern or course of action that are duplicated when ignoring case and merge duplicates.',
    display_name: 'Case sensitive Duplicated ID',
    eligibleEntityTypes: CASE_SENSITIVE_DUPLICATED_ID_ENTITY_TYPES,
  },
  {
    identifier: 'inferredRelationshipStandardId',
    dryRun: inferredRelationshipStandardIdDryRun,
    operationRun: inferredRelationshipStandardId,
    execution_type: 'run_once',
    description: 'Rewrite the standard_id of inferred relationships and sightings from their internal_id, so that they never share the STIX ID of a direct relationship.',
    display_name: 'Inferred relationship standard ID',
    eligibleEntityTypes: INFERRED_STANDARD_ID_TYPES,
  },
  {
    identifier: 'shortIdBackfill',
    dryRun: shortIdBackfillDryRun,
    operationRun: shortIdBackfill,
    execution_type: 'periodic',
    description: 'Give a short ID to the cases, tasks, reports, groupings and incidents that have none, oldest created first.',
    display_name: 'Short ID backfill',
    eligibleEntityTypes: SHORT_ID_BACKFILL_TYPES,
  },
];

export const sanityOperationList = () => {
  return SANITY_OPERATIONS;
};
