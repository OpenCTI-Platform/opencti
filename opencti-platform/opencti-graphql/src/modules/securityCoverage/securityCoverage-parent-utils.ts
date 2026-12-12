import { RELATION_HAS_COVERED } from '../../schema/stixCoreRelationship';
import { ENTITY_TYPE_SECURITY_COVERAGE } from './securityCoverage-types';
import { ENTITY_TYPE_SECURITY_COVERAGE_RESULT, RELATION_RESULT_OF } from './securityCoverageResult/securityCoverageResult-types';

export interface CoverageParent {
  id: string;
  type: string;
}

/**
 * Get the element to update when a coverage element is updated:
 * - a has-covered relationship updates its Security Coverage Result,
 * - a Security Coverage Result updates its Security Coverage.
 * Updating the parent this way updates the next one in turn.
 *
 * @param instance The element that was just updated.
 * @returns The parent to update, or undefined.
 */
export const getCoverageParentToUpdate = (instance: Record<string, any>): CoverageParent | undefined => {
  if (instance.entity_type === RELATION_HAS_COVERED && instance.fromType === ENTITY_TYPE_SECURITY_COVERAGE_RESULT) {
    return { id: instance.fromId, type: ENTITY_TYPE_SECURITY_COVERAGE_RESULT };
  }
  if (instance.entity_type === ENTITY_TYPE_SECURITY_COVERAGE_RESULT && instance[RELATION_RESULT_OF]) {
    return { id: instance[RELATION_RESULT_OF], type: ENTITY_TYPE_SECURITY_COVERAGE };
  }
  return undefined;
};
