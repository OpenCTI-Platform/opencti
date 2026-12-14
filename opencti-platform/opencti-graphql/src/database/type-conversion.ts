// Rules for changing an entity's type in place and for merging entities of different types (opencti#3571).
// Pure functions over the schema: no database access, no side effects.
// Entry points that use them are gated by CROSS_TYPE_MERGE_FEATURE_FLAG.
import { checkStixCoreRelationshipMapping } from './stix';
import { schemaRelationsRefDefinition } from '../schema/schema-relationsRef';
import type { RefAttribute } from '../schema/attribute-definition';
import {
  ENTITY_TYPE_ATTACK_PATTERN,
  ENTITY_TYPE_CAMPAIGN,
  ENTITY_TYPE_COURSE_OF_ACTION,
  ENTITY_TYPE_INTRUSION_SET,
  ENTITY_TYPE_LOCATION_COUNTRY,
  ENTITY_TYPE_MALWARE,
  ENTITY_TYPE_THREAT_ACTOR_GROUP,
  ENTITY_TYPE_TOOL,
  isStixDomainObjectLocation,
} from '../schema/stixDomainObject';
import { ENTITY_TYPE_THREAT_ACTOR_INDIVIDUAL } from '../modules/threatActorIndividual/threatActorIndividual-types';
import { ENTITY_TYPE_IDENTITY_ORGANIZATION } from '../modules/organization/organization-types';
import { ENTITY_TYPE_VULNERABILITY } from '../modules/vulnerability/vulnerability-types';
import {
  isStixCoreRelationship,
  RELATION_ATTRIBUTED_TO,
  RELATION_CITIZEN_OF,
  RELATION_DELIVERS,
  RELATION_DROPS,
  RELATION_EMPLOYED_BY,
  RELATION_EXPLOITS,
  RELATION_LOCATED_AT,
  RELATION_MITIGATES,
  RELATION_NATIONAL_OF,
  RELATION_ORIGINATES_FROM,
  RELATION_PART_OF,
  RELATION_PARTICIPATES_IN,
  RELATION_RELATED_TO,
  RELATION_REMEDIATES,
  RELATION_RESIDES_IN,
  RELATION_TARGETS,
  RELATION_USES,
} from '../schema/stixCoreRelationship';
import { UnsupportedError } from '../config/errors';

// region groups
// Types can be converted into one another, in any direction, inside a group only.
// MVP 1: Threats and Malware <-> Tool. Network, File and Software come with MVP 2.
export const TYPE_CONVERSION_GROUP_THREATS = 'threats';
export const TYPE_CONVERSION_GROUP_ARSENAL = 'arsenal';

export interface TypeConversionGroup {
  name: string;
  types: string[];
}

export const TYPE_CONVERSION_GROUPS: TypeConversionGroup[] = [
  { name: TYPE_CONVERSION_GROUP_THREATS, types: [ENTITY_TYPE_INTRUSION_SET, ENTITY_TYPE_THREAT_ACTOR_GROUP, ENTITY_TYPE_THREAT_ACTOR_INDIVIDUAL] },
  { name: TYPE_CONVERSION_GROUP_ARSENAL, types: [ENTITY_TYPE_MALWARE, ENTITY_TYPE_TOOL] },
];

export const getTypeConversionGroup = (entityType: string): TypeConversionGroup | undefined => {
  return TYPE_CONVERSION_GROUPS.find((group) => group.types.includes(entityType));
};

// The types an entity of this type can be changed into or merged into. Empty when the type is in no group.
export const getTypeConversionTargets = (entityType: string): string[] => {
  const group = getTypeConversionGroup(entityType);
  return group ? group.types.filter((type) => type !== entityType) : [];
};

export const isTypeConversionAllowed = (sourceType: string, targetType: string): boolean => {
  return getTypeConversionTargets(sourceType).includes(targetType);
};
// endregion

// region relations
export enum RelationConversionAction {
  // The new type allows the relation: nothing changes.
  Kept = 'kept',
  // The new type doesn't allow the relation, but an equivalent relation exists.
  Equivalent = 'equivalent',
  // Neither: the relation becomes "related-to", in the same direction.
  RelatedTo = 'related-to',
}

export interface RelationConversionInput {
  relationshipType: string;
  fromType: string;
  toType: string;
  // Which end of the relation is the entity whose type changes. The other end keeps its type.
  convertedSide: 'from' | 'to';
  // The new type of the converted entity.
  targetType: string;
}

export interface RelationConversion {
  action: RelationConversionAction;
  relationshipType: string;
}

interface EquivalentRelationRule {
  relationshipTypes: string[];
  convertedSide: 'from' | 'to';
  sourceTypes: string[];
  isOtherEndType: (type: string) => boolean;
  // New type of the converted entity -> relationship type to use instead.
  equivalents: Record<string, string>;
}

const isType = (...types: string[]) => (type: string) => types.includes(type);

// Equivalent relations, used only when the new type doesn't allow the original relation.
// A relation with no equivalent here becomes "related-to".
const EQUIVALENT_RELATION_RULES: EquivalentRelationRule[] = [
  // region Threats
  {
    // Intrusion Set originates from a location
    relationshipTypes: [RELATION_ORIGINATES_FROM],
    convertedSide: 'from',
    sourceTypes: [ENTITY_TYPE_INTRUSION_SET],
    isOtherEndType: isStixDomainObjectLocation,
    equivalents: { [ENTITY_TYPE_THREAT_ACTOR_GROUP]: RELATION_LOCATED_AT, [ENTITY_TYPE_THREAT_ACTOR_INDIVIDUAL]: RELATION_LOCATED_AT },
  },
  {
    // Group or Individual located at a location
    relationshipTypes: [RELATION_LOCATED_AT],
    convertedSide: 'from',
    sourceTypes: [ENTITY_TYPE_THREAT_ACTOR_GROUP, ENTITY_TYPE_THREAT_ACTOR_INDIVIDUAL],
    isOtherEndType: isStixDomainObjectLocation,
    equivalents: { [ENTITY_TYPE_INTRUSION_SET]: RELATION_ORIGINATES_FROM },
  },
  {
    // Individual resides in, citizen of or national of a country
    relationshipTypes: [RELATION_RESIDES_IN, RELATION_CITIZEN_OF, RELATION_NATIONAL_OF],
    convertedSide: 'from',
    sourceTypes: [ENTITY_TYPE_THREAT_ACTOR_INDIVIDUAL],
    isOtherEndType: isType(ENTITY_TYPE_LOCATION_COUNTRY),
    equivalents: { [ENTITY_TYPE_INTRUSION_SET]: RELATION_ORIGINATES_FROM, [ENTITY_TYPE_THREAT_ACTOR_GROUP]: RELATION_LOCATED_AT },
  },
  {
    // Intrusion Set attributed to a campaign
    relationshipTypes: [RELATION_ATTRIBUTED_TO],
    convertedSide: 'from',
    sourceTypes: [ENTITY_TYPE_INTRUSION_SET],
    isOtherEndType: isType(ENTITY_TYPE_CAMPAIGN),
    equivalents: { [ENTITY_TYPE_THREAT_ACTOR_GROUP]: RELATION_PARTICIPATES_IN, [ENTITY_TYPE_THREAT_ACTOR_INDIVIDUAL]: RELATION_PARTICIPATES_IN },
  },
  {
    // Group or Individual participates in a campaign
    relationshipTypes: [RELATION_PARTICIPATES_IN],
    convertedSide: 'from',
    sourceTypes: [ENTITY_TYPE_THREAT_ACTOR_GROUP, ENTITY_TYPE_THREAT_ACTOR_INDIVIDUAL],
    isOtherEndType: isType(ENTITY_TYPE_CAMPAIGN),
    equivalents: { [ENTITY_TYPE_INTRUSION_SET]: RELATION_ATTRIBUTED_TO },
  },
  {
    // Group or Individual part of a group
    relationshipTypes: [RELATION_PART_OF],
    convertedSide: 'from',
    sourceTypes: [ENTITY_TYPE_THREAT_ACTOR_GROUP, ENTITY_TYPE_THREAT_ACTOR_INDIVIDUAL],
    isOtherEndType: isType(ENTITY_TYPE_THREAT_ACTOR_GROUP),
    equivalents: { [ENTITY_TYPE_INTRUSION_SET]: RELATION_ATTRIBUTED_TO },
  },
  {
    // Individual employed by a group
    relationshipTypes: [RELATION_EMPLOYED_BY],
    convertedSide: 'from',
    sourceTypes: [ENTITY_TYPE_THREAT_ACTOR_INDIVIDUAL],
    isOtherEndType: isType(ENTITY_TYPE_THREAT_ACTOR_GROUP),
    equivalents: { [ENTITY_TYPE_INTRUSION_SET]: RELATION_ATTRIBUTED_TO, [ENTITY_TYPE_THREAT_ACTOR_GROUP]: RELATION_PART_OF },
  },
  {
    // Individual employed by an organization (becomes "related-to" for an Intrusion Set)
    relationshipTypes: [RELATION_EMPLOYED_BY],
    convertedSide: 'from',
    sourceTypes: [ENTITY_TYPE_THREAT_ACTOR_INDIVIDUAL],
    isOtherEndType: isType(ENTITY_TYPE_IDENTITY_ORGANIZATION),
    equivalents: { [ENTITY_TYPE_THREAT_ACTOR_GROUP]: RELATION_ATTRIBUTED_TO },
  },
  // endregion
  // region Arsenal
  {
    // Attack pattern delivers malware
    relationshipTypes: [RELATION_DELIVERS],
    convertedSide: 'to',
    sourceTypes: [ENTITY_TYPE_MALWARE],
    isOtherEndType: isType(ENTITY_TYPE_ATTACK_PATTERN),
    equivalents: { [ENTITY_TYPE_TOOL]: RELATION_USES },
  },
  {
    // Course of action remediates malware
    relationshipTypes: [RELATION_REMEDIATES],
    convertedSide: 'to',
    sourceTypes: [ENTITY_TYPE_MALWARE],
    isOtherEndType: isType(ENTITY_TYPE_COURSE_OF_ACTION),
    equivalents: { [ENTITY_TYPE_TOOL]: RELATION_MITIGATES },
  },
  {
    // Malware exploits a vulnerability
    relationshipTypes: [RELATION_EXPLOITS],
    convertedSide: 'from',
    sourceTypes: [ENTITY_TYPE_MALWARE],
    isOtherEndType: isType(ENTITY_TYPE_VULNERABILITY),
    equivalents: { [ENTITY_TYPE_TOOL]: RELATION_TARGETS },
  },
  {
    // Tool delivers malware
    relationshipTypes: [RELATION_DELIVERS],
    convertedSide: 'from',
    sourceTypes: [ENTITY_TYPE_TOOL],
    isOtherEndType: isType(ENTITY_TYPE_MALWARE),
    equivalents: { [ENTITY_TYPE_MALWARE]: RELATION_DROPS },
  },
  // endregion
];

const findEquivalentRelation = (input: RelationConversionInput, sourceType: string, otherEndType: string): string | undefined => {
  const rule = EQUIVALENT_RELATION_RULES.find((r) => r.convertedSide === input.convertedSide
    && r.relationshipTypes.includes(input.relationshipType)
    && r.sourceTypes.includes(sourceType)
    && r.isOtherEndType(otherEndType)
    && r.equivalents[input.targetType] !== undefined);
  return rule?.equivalents[input.targetType];
};

// What happens to one relation of an entity whose type changes:
// 1. kept when the new type allows it;
// 2. otherwise the equivalent relation, when there is one;
// 3. otherwise "related-to", in the same direction.
// Core relationships only: sightings and refs (object, objectMarking...) are not converted, they point to the survivor as they are.
export const resolveRelationConversion = (input: RelationConversionInput): RelationConversion => {
  const { relationshipType, fromType, toType, convertedSide, targetType } = input;
  if (!isStixCoreRelationship(relationshipType)) {
    throw UnsupportedError('Only STIX core relationships can be converted', { relationshipType });
  }
  const sourceType = convertedSide === 'from' ? fromType : toType;
  if (!isTypeConversionAllowed(sourceType, targetType)) {
    throw UnsupportedError('Type conversion not allowed', { sourceType, targetType });
  }
  const otherEndType = convertedSide === 'from' ? toType : fromType;
  const newFromType = convertedSide === 'from' ? targetType : fromType;
  const newToType = convertedSide === 'to' ? targetType : toType;
  if (checkStixCoreRelationshipMapping(newFromType, newToType, relationshipType)) {
    return { action: RelationConversionAction.Kept, relationshipType };
  }
  const equivalent = findEquivalentRelation(input, sourceType, otherEndType);
  if (equivalent && checkStixCoreRelationshipMapping(newFromType, newToType, equivalent)) {
    return { action: RelationConversionAction.Equivalent, relationshipType: equivalent };
  }
  return { action: RelationConversionAction.RelatedTo, relationshipType: RELATION_RELATED_TO };
};
// endregion

// region refs
// Refs of the original type that the new type doesn't have (for example samples, operatingSystems, bornIn, ethnicity).
// Their values can't be kept on the entity: they go into the note created by the change of type.
export const getDroppedRefs = (sourceType: string, targetType: string): RefAttribute[] => {
  if (!isTypeConversionAllowed(sourceType, targetType)) {
    throw UnsupportedError('Type conversion not allowed', { sourceType, targetType });
  }
  const targetRefNames = new Set(schemaRelationsRefDefinition.getRelationsRef(targetType).map((ref) => ref.name));
  return schemaRelationsRefDefinition.getRelationsRef(sourceType).filter((ref) => !targetRefNames.has(ref.name));
};
// endregion
