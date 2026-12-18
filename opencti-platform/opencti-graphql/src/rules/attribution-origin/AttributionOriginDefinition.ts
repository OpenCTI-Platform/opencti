import { RELATION_ATTRIBUTED_TO, RELATION_LOCATED_AT } from '../../schema/stixCoreRelationship';
import {
  ENTITY_TYPE_CAMPAIGN,
  ENTITY_TYPE_INCIDENT,
  ENTITY_TYPE_INTRUSION_SET,
  ENTITY_TYPE_LOCATION_CITY,
  ENTITY_TYPE_LOCATION_COUNTRY,
  ENTITY_TYPE_LOCATION_POSITION,
  ENTITY_TYPE_LOCATION_REGION,
  ENTITY_TYPE_THREAT_ACTOR_GROUP,
} from '../../schema/stixDomainObject';
import type { RuleDefinition } from '../../types/rules';
import { ENTITY_TYPE_THREAT_ACTOR_INDIVIDUAL } from '../../modules/threatActorIndividual/threatActorIndividual-types';
import { ENTITY_TYPE_LOCATION_ADMINISTRATIVE_AREA } from '../../modules/administrativeArea/administrativeArea-types';

const id = 'attribution_origin';
const name = 'Origin propagation via attribution';
const description = 'Propagate an origin from a threat actor to the entities attributed to it.';
const category = 'Parent-child propagation';
const display = {
  if: [
    {
      source: 'Entity A',
      source_color: '#ff9800',
      relation: 'relationship_attributed-to',
      target: 'Threat actor B',
      target_color: '#4caf50',
    },
    {
      source: 'Threat actor B',
      source_color: '#4caf50',
      relation: 'relationship_located-at',
      target: 'Location C',
      target_color: '#00bcd4',
    },
  ],
  then: [
    {
      action: 'CREATE',
      relation: 'relationship_originates-from',
      source: 'Entity A',
      source_color: '#ff9800',
      target: 'Location C',
      target_color: '#00bcd4',
    },
  ],
};

const ATTRIBUTED_ENTITY_TYPES = [ENTITY_TYPE_INTRUSION_SET, ENTITY_TYPE_CAMPAIGN, ENTITY_TYPE_INCIDENT];
const THREAT_ACTOR_TYPES = [ENTITY_TYPE_THREAT_ACTOR_GROUP, ENTITY_TYPE_THREAT_ACTOR_INDIVIDUAL];
const LOCATION_TYPES = [
  ENTITY_TYPE_LOCATION_REGION,
  ENTITY_TYPE_LOCATION_COUNTRY,
  ENTITY_TYPE_LOCATION_ADMINISTRATIVE_AREA,
  ENTITY_TYPE_LOCATION_CITY,
  ENTITY_TYPE_LOCATION_POSITION,
];

// For rescan
const scan = {
  types: [RELATION_ATTRIBUTED_TO],
  fromTypes: ATTRIBUTED_ENTITY_TYPES,
  toTypes: THREAT_ACTOR_TYPES,
};

// For live
const filterAttributedTo = {
  types: [RELATION_ATTRIBUTED_TO],
  fromTypes: ATTRIBUTED_ENTITY_TYPES,
  toTypes: THREAT_ACTOR_TYPES,
};
const filterLocatedAt = {
  types: [RELATION_LOCATED_AT],
  fromTypes: THREAT_ACTOR_TYPES,
  toTypes: LOCATION_TYPES,
};
const scopes = [
  { filters: filterAttributedTo, attributes: [] },
  { filters: filterLocatedAt, attributes: [] },
];

const definition: RuleDefinition = { id, name, description, scan, scopes, category, display };
export default definition;
