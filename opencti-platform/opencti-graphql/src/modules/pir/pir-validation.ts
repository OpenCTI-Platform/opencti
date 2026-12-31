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
import { type PirCriterionInput, type PirRuleInput, PirType } from '../../generated/graphql';
import { FunctionalError } from '../../config/errors';
import { isStixCoreObject } from '../../schema/stixCoreObject';
import { isStixCyberObservable } from '../../schema/stixCyberObservable';
import { isStixCoreRelationship, RELATION_RELATED_TO, RELATION_REVOKED_BY } from '../../schema/stixCoreRelationship';
import { isStixSightingRelationship } from '../../schema/stixSightingRelationship';
import {
  ABSTRACT_STIX_CORE_OBJECT,
  ABSTRACT_STIX_CORE_RELATIONSHIP,
  ABSTRACT_STIX_CYBER_OBSERVABLE,
  ABSTRACT_STIX_DOMAIN_OBJECT,
  ENTITY_TYPE_CONTAINER,
  ENTITY_TYPE_THREAT_ACTOR,
} from '../../schema/general';
import { ENTITY_TYPE_CAMPAIGN, ENTITY_TYPE_INTRUSION_SET, ENTITY_TYPE_MALWARE, ENTITY_TYPE_THREAT_ACTOR_GROUP } from '../../schema/stixDomainObject';
import { ENTITY_TYPE_THREAT_ACTOR_INDIVIDUAL } from '../threatActorIndividual/threatActorIndividual-types';
import { schemaTypesDefinition } from '../../schema/schema-types';
import { stixCoreRelationshipsMapping } from '../../database/stix';
import { elFindByIds } from '../../database/engine';
import { checkAndConvertFilters, extractFilterKeyValues, type FiltersIdsFinder, isFilterGroupNotEmpty } from '../../utils/filtering/filtering-utils';
import { TYPE_FILTER } from '../../utils/filtering/filtering-constants';
import { extractRestrictingRelationshipTypes } from './pir-relationship-types';
import { findDeeperCondition, hasDynamicRegardingOfWithCondition, hasRegardingOfWithCondition } from './engine/pir-engine-second-step';
import type { ParsedPirRule } from './pir-types';

/**
 * Abstract types of the core object tree, a criterion can flag them as a whole.
 */
const ABSTRACT_ENTITY_TYPES_TO_FLAG = [
  ABSTRACT_STIX_CORE_OBJECT,
  ABSTRACT_STIX_DOMAIN_OBJECT,
  ABSTRACT_STIX_CYBER_OBSERVABLE,
  ENTITY_TYPE_THREAT_ACTOR,
  ENTITY_TYPE_CONTAINER,
];

/**
 * The entity types to flag a criterion of a threat landscape PIR may list: the threats, threat actors as a whole or by
 * concrete kind. The migrated criteria list the abstract kind only (see convertLegacyCriterion).
 */
const THREAT_LANDSCAPE_ALLOWED_ENTITY_TYPES_TO_FLAG = [
  ENTITY_TYPE_CAMPAIGN,
  ENTITY_TYPE_INTRUSION_SET,
  ENTITY_TYPE_THREAT_ACTOR,
  ENTITY_TYPE_THREAT_ACTOR_GROUP,
  ENTITY_TYPE_THREAT_ACTOR_INDIVIDUAL,
  ENTITY_TYPE_MALWARE,
];

/**
 * Tell if a type is an entity type a PIR criterion can flag: a stix core object or an abstract of the core object tree.
 *
 * @param type The type to check.
 * @returns True if the type is an entity type.
 */
const isPirEntityTypeToFlag = (type: string) => isStixCoreObject(type) || ABSTRACT_ENTITY_TYPES_TO_FLAG.includes(type);

/**
 * Tell if a type matches one end of a relationship mapping key, an end can be the abstract observable type.
 *
 * @param mappingEnd The type found in the mapping key.
 * @param type The type to check.
 * @returns True if the type fits this end of the mapping.
 */
const isTypeOnMappingEnd = (mappingEnd: string, type: string) => {
  return mappingEnd === type || (mappingEnd === ABSTRACT_STIX_CYBER_OBSERVABLE && isStixCyberObservable(type));
};

/**
 * List the sub-types of an abstract type, the core object type being the union of the domain and observable trees.
 *
 * @param type The type to expand.
 * @returns The sub-types, empty for a concrete type.
 */
const listSubTypes = (type: string): string[] => {
  if (type === ABSTRACT_STIX_CORE_OBJECT) {
    return [ABSTRACT_STIX_DOMAIN_OBJECT, ABSTRACT_STIX_CYBER_OBSERVABLE]
      .flatMap((abstractType) => [abstractType, ...listSubTypes(abstractType)]);
  }

  return schemaTypesDefinition.hasChildren(type)
    ? schemaTypesDefinition.get(type)
    : [];
};

/**
 * Tell if the schema allows a type on a given side of a relationship type.
 * Sightings have no such mapping and must not be checked with this function.
 *
 * @param relationshipType The (non sighting) relationship type.
 * @param side The side of the relationship where the type sits.
 * @param type The entity type to check.
 * @returns True if the relationship type can have this entity type on this side.
 */
const isTypeAllowedOnRelationshipSide = (relationshipType: string, side: 'from' | 'to', type: string) => {
  // related-to and revoked-by are available for every entity.
  if (relationshipType === RELATION_RELATED_TO || relationshipType === RELATION_REVOKED_BY) {
    return true;
  }
  const sideIndex = side === 'from' ? 0 : 1;

  /**
   * Tell if the schema allows a concrete type on this side of the relationship type.
   *
   * @param exactType The concrete type to check.
   * @returns True if a mapping of the relationship type has this type on this side.
   */
  const isExactTypeAllowed = (exactType: string) => Object.entries(stixCoreRelationshipsMapping).some(([key, definitions]) => {
    const mappingEnd = key.split('_')[sideIndex];

    return definitions.some((definition) => definition.name === relationshipType)
      && isTypeOnMappingEnd(mappingEnd, exactType);
  });
  if (isExactTypeAllowed(type)) {
    return true;
  }

  // An abstract type is allowed when at least one of its sub-types is.
  return listSubTypes(type).some(isExactTypeAllowed);
};

/**
 * Check that the relationship types a relationship rule is restricted to fit its entity types to flag on its
 * relationship side, throws on the first violation. Only the types the rule is restricted to are checked: a negated
 * type or a type in an OR next to an untyped condition does not restrict the relationships the rule matches. Each
 * relationship type must fit at least one entity type to flag, and each entity type to flag at least one relationship
 * type: a pair that does not fit inside such a set is accepted, the rule simply matches nothing for it.
 *
 * @param filters The filters of the rule.
 * @param entityTypesToFlag The entity types to flag of the criterion holding the rule.
 * @param relationshipSide The side of the relationship where the entity to flag sits.
 * @param criterionPosition The 1-based position of the criterion holding the rule.
 */
const validateRelationshipTypesOnSide = (
  filters: PirRuleInput['filters'],
  entityTypesToFlag: string[],
  relationshipSide: 'from' | 'to',
  criterionPosition: number,
) => {
  const relationshipTypes = extractRestrictingRelationshipTypes(filters)
    .filter((type) => type !== ABSTRACT_STIX_CORE_RELATIONSHIP && isStixCoreRelationship(type) && !isStixSightingRelationship(type));
  if (relationshipTypes.length === 0) {
    return;
  }

  const unfitRelationshipType = relationshipTypes.find((relationshipType) => entityTypesToFlag
    .every((entityTypeToFlag) => !isTypeAllowedOnRelationshipSide(relationshipType, relationshipSide, entityTypeToFlag)));
  if (unfitRelationshipType) {
    throw FunctionalError(
      `Criterion ${criterionPosition}: the relationship type ${unfitRelationshipType} is not allowed with ${entityTypesToFlag.join(' or ')} on the ${relationshipSide} side`,
      {
        criterion: criterionPosition,
        relationship_type: unfitRelationshipType,
        entity_types_to_flag: entityTypesToFlag,
        relationship_side: relationshipSide,
      },
    );
  }

  const unfitEntityTypeToFlag = entityTypesToFlag.find((entityTypeToFlag) => relationshipTypes
    .every((relationshipType) => !isTypeAllowedOnRelationshipSide(relationshipType, relationshipSide, entityTypeToFlag)));
  if (unfitEntityTypeToFlag) {
    throw FunctionalError(
      `Criterion ${criterionPosition}: the entity type to flag ${unfitEntityTypeToFlag} is allowed with none of the relationship types ${relationshipTypes.join(', ')} on the ${relationshipSide} side`,
      {
        criterion: criterionPosition,
        relationship_types: relationshipTypes,
        entity_type_to_flag: unfitEntityTypeToFlag,
        relationship_side: relationshipSide,
      },
    );
  }
};

/**
 * Validate the rule of a criterion, throws on the first violation.
 *
 * @param context To call internal stuff.
 * @param user The user creating the PIR.
 * @param rule The rule to validate.
 * @param entityTypesToFlag The entity types to flag of the criterion holding the rule.
 * @param criterionPosition The 1-based position of the criterion holding the rule.
 */
const validatePirRule = async (
  context: AuthContext,
  user: AuthUser,
  rule: PirRuleInput,
  entityTypesToFlag: string[],
  criterionPosition: number,
) => {
  const {
    kind,
    relationship_side: relationshipSide,
    filters,
  } = rule;
  if (kind === 'relationship' && !relationshipSide) {
    throw FunctionalError(`Criterion ${criterionPosition} has a relationship rule without relationship_side`, { criterion: criterionPosition });
  }
  if (kind !== 'relationship' && relationshipSide) {
    throw FunctionalError(`Criterion ${criterionPosition} has a relationship_side on a ${kind} rule`, { criterion: criterionPosition, relationship_side: relationshipSide });
  }
  if (!isFilterGroupNotEmpty(filters)) {
    throw FunctionalError(`Criterion ${criterionPosition} has a rule without conditions`, { criterion: criterionPosition });
  }
  try {
    await checkAndConvertFilters(context, user, filters, user.id, elFindByIds as FiltersIdsFinder, { noFiltersConvert: true });
  } catch (e) {
    throw FunctionalError(`Criterion ${criterionPosition} has invalid filters: ${(e as Error).message}`, { criterion: criterionPosition });
  }
  if (filters.filterGroups.some((group) => group.filterGroups.length > 0)) {
    throw FunctionalError(`Criterion ${criterionPosition} has filter groups nested more than one level deep`, { criterion: criterionPosition });
  }

  if (kind === 'relationship' && relationshipSide) {
    if (extractFilterKeyValues(TYPE_FILTER, filters).length === 0) {
      throw FunctionalError(`Criterion ${criterionPosition} has a relationship rule without a relationship type`, { criterion: criterionPosition });
    }
    validateRelationshipTypesOnSide(filters, entityTypesToFlag, relationshipSide, criterionPosition);
  }
};

/**
 * Refuse, in this order so that a shape gets the most specific message, a rule holding:
 * - a regardingOf with a condition on the related entity (an API-only shape: a relationship rule reading the related
 *   entity with dynamicFrom / dynamicTo is the one to use);
 * - a dynamicRegardingOf with a condition on the related entity (the PIR does not follow it, a relationship rule
 *   reading the related entity with dynamicFrom / dynamicTo says the same and is followed);
 * - a condition more than one step away from the related entity (a dynamicFrom / dynamicTo inside a dynamicFrom /
 *   dynamicTo): the PIR could not keep it up to date.
 *
 * @param rule The rule to check.
 * @param criterionPosition The 1-based position of the criterion holding the rule.
 */
const validatePirRuleDepth = (rule: PirRuleInput, criterionPosition: number) => {
  if (hasRegardingOfWithCondition(rule.filters)) {
    throw FunctionalError(
      `Criterion ${criterionPosition} uses regardingOf with a condition on the related entity: use a relationship rule with dynamicFrom or dynamicTo instead.`,
      {
        criterion: criterionPosition,
        key: 'regardingOf',
      },
    );
  }

  if (hasDynamicRegardingOfWithCondition(rule.filters)) {
    throw FunctionalError(
      `Criterion ${criterionPosition} uses dynamicRegardingOf with a condition on the related entity: use a relationship rule with dynamicFrom or dynamicTo instead.`,
      {
        criterion: criterionPosition,
        key: 'dynamicRegardingOf',
      },
    );
  }

  const deeperCondition = findDeeperCondition(rule as ParsedPirRule);
  if (deeperCondition) {
    const {
      inner,
      outer,
    } = deeperCondition;
    throw FunctionalError(
      `Criterion ${criterionPosition} uses a condition more than one step away from the related entity (${inner} inside ${outer}): the PIR cannot keep it up to date. Use a condition on the related entity or on its own relationships.`,
      {
        criterion: criterionPosition,
        inner,
        outer,
      },
    );
  }
};

/**
 * Validate the criteria of a PIR at creation, throws a FunctionalError on the first violation:
 * - at least one criterion, each with a name, a weight of at least 1, at least one rule and one entity type to flag;
 * - entity types to flag are entity types only, and threats only for a threat landscape PIR;
 * - relationship_side set on every relationship rule and on no other rule;
 * - no rule with an empty filter group, every filter group well formed and nested one level deep at most;
 * - every relationship rule names a relationship type; on the relationship side, each relationship type it is
 *   restricted to fits at least one entity type to flag and each entity type to flag fits at least one of them
 *   (sightings are not restricted);
 * - no regardingOf or dynamicRegardingOf carrying a condition on the related entity, and no condition more than one
 *   step away from the related entity (a dynamicFrom / dynamicTo inside a dynamicFrom / dynamicTo).
 *
 * @param context To call internal stuff.
 * @param user The user creating the PIR.
 * @param pirType The type of the PIR.
 * @param criteria The criteria to validate.
 */
export const validatePirCriteria = async (
  context: AuthContext,
  user: AuthUser,
  pirType: PirType,
  criteria: PirCriterionInput[],
) => {
  if (criteria.length === 0) {
    throw FunctionalError('A PIR must have at least one criterion');
  }

  for (let index = 0; index < criteria.length; index += 1) {
    const criterion = criteria[index];
    const position = index + 1;
    if (criterion.name.trim().length === 0) {
      throw FunctionalError(`Criterion ${position} must have a name`, { criterion: position });
    }
    if (!Number.isInteger(criterion.weight) || criterion.weight < 1) {
      throw FunctionalError(`Criterion ${position} must have a weight of at least 1`, { criterion: position, weight: criterion.weight });
    }
    if (criterion.rules.length === 0) {
      throw FunctionalError(`Criterion ${position} must have at least one rule`, { criterion: position });
    }
    if (criterion.entity_types_to_flag.length === 0) {
      throw FunctionalError(`Criterion ${position} must have at least one entity type to flag`, { criterion: position });
    }
    const invalidTypes = criterion.entity_types_to_flag.filter((type) => !isPirEntityTypeToFlag(type));
    if (invalidTypes.length > 0) {
      throw FunctionalError(
        `Criterion ${position} has entity types to flag that are not entity types: ${invalidTypes.join(', ')}`,
        { criterion: position, entity_types_to_flag: invalidTypes },
      );
    }
    if (pirType === PirType.ThreatLandscape) {
      const nonThreatTypes = criterion.entity_types_to_flag.filter((type) => !THREAT_LANDSCAPE_ALLOWED_ENTITY_TYPES_TO_FLAG.includes(type));
      if (nonThreatTypes.length > 0) {
        throw FunctionalError(
          `Criterion ${position} of a threat landscape PIR can only flag campaigns, intrusion sets, threat actors and malware: ${nonThreatTypes.join(', ')}`,
          { criterion: position, entity_types_to_flag: nonThreatTypes },
        );
      }
    }
    for (let ruleIndex = 0; ruleIndex < criterion.rules.length; ruleIndex += 1) {
      await validatePirRule(context, user, criterion.rules[ruleIndex], criterion.entity_types_to_flag, position);
      validatePirRuleDepth(criterion.rules[ruleIndex], position);
    }
  }
};
