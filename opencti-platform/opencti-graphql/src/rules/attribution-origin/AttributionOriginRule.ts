import { RELATION_ATTRIBUTED_TO, RELATION_LOCATED_AT, RELATION_ORIGINATES_FROM } from '../../schema/stixCoreRelationship';
import {
  ENTITY_TYPE_CAMPAIGN,
  ENTITY_TYPE_INCIDENT,
  ENTITY_TYPE_INTRUSION_SET,
  ENTITY_TYPE_LOCATION_CITY,
  ENTITY_TYPE_LOCATION_COUNTRY,
  ENTITY_TYPE_LOCATION_POSITION,
  ENTITY_TYPE_LOCATION_REGION,
} from '../../schema/stixDomainObject';
import { ENTITY_TYPE_LOCATION_ADMINISTRATIVE_AREA } from '../../modules/administrativeArea/administrativeArea-types';
import buildRelationToRelationRule from '../relationToRelationBuilder';
import def from './AttributionOriginDefinition';

/**
 * Rule: If Entity A is attributed to Threat actor B, If Threat actor B is located at Location C,
 * Then Entity A originates from Location C
 *
 * Pattern:
 * - A attributed-to B (leftType)
 * - B located-at C (rightType)
 * - Result: A originates-from C (creationType)
 */
const AttributionOriginRule = buildRelationToRelationRule(def, {
  leftType: RELATION_ATTRIBUTED_TO,
  rightType: RELATION_LOCATED_AT,
  creationType: RELATION_ORIGINATES_FROM,
  leftTypesFrom: [ENTITY_TYPE_INTRUSION_SET, ENTITY_TYPE_CAMPAIGN, ENTITY_TYPE_INCIDENT],
  rightTypesTo: [
    ENTITY_TYPE_LOCATION_REGION,
    ENTITY_TYPE_LOCATION_COUNTRY,
    ENTITY_TYPE_LOCATION_ADMINISTRATIVE_AREA,
    ENTITY_TYPE_LOCATION_CITY,
    ENTITY_TYPE_LOCATION_POSITION,
  ],
});

export default AttributionOriginRule;
