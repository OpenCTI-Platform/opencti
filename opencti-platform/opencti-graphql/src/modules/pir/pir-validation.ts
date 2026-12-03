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
const ABSTRACT_SUBJECT_TYPES = [
  ABSTRACT_STIX_CORE_OBJECT,
  ABSTRACT_STIX_DOMAIN_OBJECT,
  ABSTRACT_STIX_CYBER_OBSERVABLE,
  ENTITY_TYPE_THREAT_ACTOR,
  ENTITY_TYPE_CONTAINER,
];

/**
 * The subject types a criterion of a threat landscape PIR may list: the threats, threat actors as a whole or by
 * concrete kind. The migrated criteria list the abstract kind only (see convertLegacyCriterion).
 */
const THREAT_LANDSCAPE_ALLOWED_SUBJECT_TYPES = [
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
const isPirSubjectType = (type: string) => isStixCoreObject(type) || ABSTRACT_SUBJECT_TYPES.includes(type);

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
 * Check that the relationship types a relationship rule is restricted to fit its subject types on its subject side,
 * throws on the first violation. Only the types the rule is restricted to are checked: a negated type or a type in an
 * OR next to an untyped condition does not restrict the relationships the rule matches. Each relationship type must
 * fit at least one subject type, and each subject type at least one relationship type: a pair that does not fit
 * inside such a set is accepted, the rule simply matches nothing for it.
 *
 * @param filters The filters of the rule.
 * @param subjectTypes The subject types of the criterion holding the rule.
 * @param subjectSide The side of the relationship where the subject sits.
 * @param criterionPosition The 1-based position of the criterion holding the rule.
 */
const validateRelationshipTypesOnSubjectSide = (
  filters: PirRuleInput['filters'],
  subjectTypes: string[],
  subjectSide: 'from' | 'to',
  criterionPosition: number,
) => {
  const relationshipTypes = extractRestrictingRelationshipTypes(filters)
    .filter((type) => type !== ABSTRACT_STIX_CORE_RELATIONSHIP && isStixCoreRelationship(type) && !isStixSightingRelationship(type));
  if (relationshipTypes.length === 0) {
    return;
  }

  const unfitRelationshipType = relationshipTypes.find((relationshipType) => subjectTypes
    .every((subjectType) => !isTypeAllowedOnRelationshipSide(relationshipType, subjectSide, subjectType)));
  if (unfitRelationshipType) {
    throw FunctionalError(
      `Criterion ${criterionPosition}: the relationship type ${unfitRelationshipType} is not allowed with ${subjectTypes.join(' or ')} on the ${subjectSide} side`,
      {
        criterion: criterionPosition,
        relationship_type: unfitRelationshipType,
        subject_types: subjectTypes,
        subject_side: subjectSide,
      },
    );
  }

  const unfitSubjectType = subjectTypes.find((subjectType) => relationshipTypes
    .every((relationshipType) => !isTypeAllowedOnRelationshipSide(relationshipType, subjectSide, subjectType)));
  if (unfitSubjectType) {
    throw FunctionalError(
      `Criterion ${criterionPosition}: the subject type ${unfitSubjectType} is allowed with none of the relationship types ${relationshipTypes.join(', ')} on the ${subjectSide} side`,
      {
        criterion: criterionPosition,
        relationship_types: relationshipTypes,
        subject_type: unfitSubjectType,
        subject_side: subjectSide,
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
 * @param subjectTypes The subject types of the criterion holding the rule.
 * @param criterionPosition The 1-based position of the criterion holding the rule.
 */
const validatePirRule = async (
  context: AuthContext,
  user: AuthUser,
  rule: PirRuleInput,
  subjectTypes: string[],
  criterionPosition: number,
) => {
  const {
    kind,
    subject_side: subjectSide,
    filters,
  } = rule;
  if (kind === 'relationship' && !subjectSide) {
    throw FunctionalError(`Criterion ${criterionPosition} has a relationship rule without subject_side`, { criterion: criterionPosition });
  }
  if (kind !== 'relationship' && subjectSide) {
    throw FunctionalError(`Criterion ${criterionPosition} has a subject_side on a ${kind} rule`, { criterion: criterionPosition, subject_side: subjectSide });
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

  if (kind === 'relationship' && subjectSide) {
    if (extractFilterKeyValues(TYPE_FILTER, filters).length === 0) {
      throw FunctionalError(`Criterion ${criterionPosition} has a relationship rule without a relationship type`, { criterion: criterionPosition });
    }
    validateRelationshipTypesOnSubjectSide(filters, subjectTypes, subjectSide, criterionPosition);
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
 * - at least one criterion, each with a name, a weight of at least 1, at least one rule and one subject type;
 * - subject types are entity types only, and threats only for a threat landscape PIR;
 * - subject_side set on every relationship rule and on no other rule;
 * - no rule with an empty filter group, every filter group well formed and nested one level deep at most;
 * - every relationship rule names a relationship type; on the subject side, each relationship type it is restricted
 *   to fits at least one subject type and each subject type fits at least one of them (sightings are not restricted);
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
    if (criterion.subject_types.length === 0) {
      throw FunctionalError(`Criterion ${position} must have at least one subject type`, { criterion: position });
    }
    const invalidTypes = criterion.subject_types.filter((type) => !isPirSubjectType(type));
    if (invalidTypes.length > 0) {
      throw FunctionalError(
        `Criterion ${position} has subject types that are not entity types: ${invalidTypes.join(', ')}`,
        { criterion: position, subject_types: invalidTypes },
      );
    }
    if (pirType === PirType.ThreatLandscape) {
      const nonThreatTypes = criterion.subject_types.filter((type) => !THREAT_LANDSCAPE_ALLOWED_SUBJECT_TYPES.includes(type));
      if (nonThreatTypes.length > 0) {
        throw FunctionalError(
          `Criterion ${position} of a threat landscape PIR can only flag campaigns, intrusion sets, threat actors and malware: ${nonThreatTypes.join(', ')}`,
          { criterion: position, subject_types: nonThreatTypes },
        );
      }
    }
    for (let ruleIndex = 0; ruleIndex < criterion.rules.length; ruleIndex += 1) {
      await validatePirRule(context, user, criterion.rules[ruleIndex], criterion.subject_types, position);
      validatePirRuleDepth(criterion.rules[ruleIndex], position);
    }
  }
};
