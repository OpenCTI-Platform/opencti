import { RELATION_SUBNARRATIVE_OF, RELATION_USES } from '../../schema/stixCoreRelationship';
import buildRelationToRelationRule from '../relationToRelationBuilder';
import def from './ParentNarrativeUseDefinition';
import { ENTITY_TYPE_NARRATIVE } from '../../modules/narrative/narrative-types';

/**
 * Rule: If Entity A uses Narrative B, If Narrative B is a sub-narrative of Narrative C,
 * Then Entity A uses Narrative C
 *
 * Pattern:
 * - A uses B (leftType)
 * - B subnarrative-of C (rightType)
 * - Result: A uses C (creationType)
 */
const ParentNarrativeUseRule = buildRelationToRelationRule(def, {
  leftType: RELATION_USES,
  rightType: RELATION_SUBNARRATIVE_OF,
  creationType: RELATION_USES,
  rightTypesTo: [ENTITY_TYPE_NARRATIVE],
});

export default ParentNarrativeUseRule;
