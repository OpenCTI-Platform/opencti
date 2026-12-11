import { describe, expect, it } from 'vitest';
import { getCoverageParentToUpdate } from '../../../../src/modules/securityCoverage/securityCoverage-parent-utils';
import { ENTITY_TYPE_SECURITY_COVERAGE } from '../../../../src/modules/securityCoverage/securityCoverage-types';
import { ENTITY_TYPE_SECURITY_COVERAGE_RESULT, RELATION_RESULT_OF } from '../../../../src/modules/securityCoverage/securityCoverageResult/securityCoverageResult-types';
import { RELATION_HAS_COVERED, RELATION_RELATED_TO } from '../../../../src/schema/stixCoreRelationship';
import { ENTITY_TYPE_ATTACK_PATTERN } from '../../../../src/schema/stixDomainObject';

describe('getCoverageParentToUpdate', () => {
  it('should return the result of a has-covered relationship', () => {
    const hasCovered = { entity_type: RELATION_HAS_COVERED, fromId: 'result-id', fromType: ENTITY_TYPE_SECURITY_COVERAGE_RESULT };
    expect(getCoverageParentToUpdate(hasCovered)).toEqual({ id: 'result-id', type: ENTITY_TYPE_SECURITY_COVERAGE_RESULT });
  });
  it('should return the coverage of a result', () => {
    const result = { entity_type: ENTITY_TYPE_SECURITY_COVERAGE_RESULT, [RELATION_RESULT_OF]: 'coverage-id' };
    expect(getCoverageParentToUpdate(result)).toEqual({ id: 'coverage-id', type: ENTITY_TYPE_SECURITY_COVERAGE });
  });
  it('should return nothing for a has-covered that does not start from a result', () => {
    const hasCovered = { entity_type: RELATION_HAS_COVERED, fromId: 'coverage-id', fromType: ENTITY_TYPE_SECURITY_COVERAGE };
    expect(getCoverageParentToUpdate(hasCovered)).toBeUndefined();
  });
  it('should return nothing for a result without coverage', () => {
    expect(getCoverageParentToUpdate({ entity_type: ENTITY_TYPE_SECURITY_COVERAGE_RESULT })).toBeUndefined();
  });
  it('should return nothing for other elements', () => {
    expect(getCoverageParentToUpdate({ entity_type: RELATION_RELATED_TO, fromId: 'result-id', fromType: ENTITY_TYPE_SECURITY_COVERAGE_RESULT })).toBeUndefined();
    expect(getCoverageParentToUpdate({ entity_type: ENTITY_TYPE_SECURITY_COVERAGE })).toBeUndefined();
    expect(getCoverageParentToUpdate({ entity_type: ENTITY_TYPE_ATTACK_PATTERN })).toBeUndefined();
  });
});
