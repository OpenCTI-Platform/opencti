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
import type { PirCriterionInput, PirRuleInput } from '../../generated/graphql';
import { FunctionalError } from '../../config/errors';
import { isStixCoreObject } from '../../schema/stixCoreObject';
import { isStixDomainObjectContainer } from '../../schema/stixDomainObject';
import { isStixCyberObservable } from '../../schema/stixCyberObservable';
import { isStixCoreRelationship, RELATION_RELATED_TO, RELATION_REVOKED_BY } from '../../schema/stixCoreRelationship';
import { isStixSightingRelationship } from '../../schema/stixSightingRelationship';
import { ABSTRACT_STIX_CORE_RELATIONSHIP, ABSTRACT_STIX_CYBER_OBSERVABLE } from '../../schema/general';
import { stixCoreRelationshipsMapping } from '../../database/stix';
import { checkFiltersFormat, extractFilterKeyValues, isFilterGroupNotEmpty } from '../../utils/filtering/filtering-utils';
import { TYPE_FILTER } from '../../utils/filtering/filtering-constants';
import { extractRestrictingRelationshipTypes } from './pir-relationship-types';
import { findDeeperCondition, hasDynamicRegardingOfWithCondition, hasRegardingOfWithCondition } from './engine/pir-engine-second-step';
import type { ParsedPirRule } from './pir-types';

/**
 * Tell if a type is an entity type a PIR criterion can flag: a stix core object or a container.
 *
 * @param type The type to check.
 * @returns True if the type is an entity type.
 */
const isPirSubjectType = (type: string) => isStixCoreObject(type) || isStixDomainObjectContainer(type);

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

  return Object.entries(stixCoreRelationshipsMapping).some(([key, definitions]) => {
    const mappingEnd = key.split('_')[sideIndex];

    return definitions.some((definition) => definition.name === relationshipType)
      && isTypeOnMappingEnd(mappingEnd, type);
  });
};

/**
 * Validate the rule of a criterion, throws on the first violation.
 *
 * @param rule The rule to validate.
 * @param subjectTypes The subject types of the criterion holding the rule.
 */
const validatePirRule = (rule: PirRuleInput, subjectTypes: string[]) => {
  const { kind, subject_side: subjectSide, filters } = rule;
  if (kind === 'relationship' && !subjectSide) {
    throw FunctionalError('A relationship rule must have a subject_side', { kind });
  }
  if (kind !== 'relationship' && subjectSide) {
    throw FunctionalError('Only a relationship rule can have a subject_side', { kind, subject_side: subjectSide });
  }
  if (!isFilterGroupNotEmpty(filters)) {
    throw FunctionalError('A rule must not have an empty filter group', { kind });
  }
  checkFiltersFormat(filters);

  if (kind === 'relationship' && subjectSide) {
    if (extractFilterKeyValues(TYPE_FILTER, filters).length === 0) {
      throw FunctionalError('A relationship rule must name at least one relationship type in an entity_type filter', { kind });
    }
    // Only the types the rule is restricted to must fit the subject side: a negated type or a type in an OR next to
    // an untyped condition does not restrict the relationships the rule matches.
    extractRestrictingRelationshipTypes(filters)
      .filter((type) => type !== ABSTRACT_STIX_CORE_RELATIONSHIP && isStixCoreRelationship(type) && !isStixSightingRelationship(type))
      .forEach((relationshipType) => {
        subjectTypes.forEach((subjectType) => {
          if (!isTypeAllowedOnRelationshipSide(relationshipType, subjectSide, subjectType)) {
            throw FunctionalError(
              `The relationship type ${relationshipType} is not allowed with ${subjectType} on the ${subjectSide} side`,
              {
                relationship_type: relationshipType,
                subject_type: subjectType,
                subject_side: subjectSide,
              },
            );
          }
        });
      });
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
    const { inner, outer } = deeperCondition;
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
 * - at least one criterion, and at least one rule per criterion;
 * - non-empty subject_types holding entity types only;
 * - subject_side set on every relationship rule and on no other rule;
 * - no rule with an empty filter group, and every filter group well formed;
 * - every relationship rule names a relationship type, and the schema allows each
 *   subject type on the subject side of that relationship type (sightings are not restricted);
 * - no regardingOf or dynamicRegardingOf carrying a condition on the related entity, and no condition more than one
 *   step away from the related entity (a dynamicFrom / dynamicTo inside a dynamicFrom / dynamicTo).
 *
 * @param _context To call internal stuff.
 * @param _user The user creating the PIR.
 * @param criteria The criteria to validate.
 */
export const validatePirCriteria = async (_context: AuthContext, _user: AuthUser, criteria: PirCriterionInput[]) => {
  if (criteria.length === 0) {
    throw FunctionalError('A PIR must have at least one criterion');
  }

  criteria.forEach((criterion, index) => {
    if (criterion.rules.length === 0) {
      throw FunctionalError('A criterion must have at least one rule');
    }
    if (criterion.subject_types.length === 0) {
      throw FunctionalError('A criterion must have at least one subject type');
    }
    const invalidTypes = criterion.subject_types.filter((type) => !isPirSubjectType(type));
    if (invalidTypes.length > 0) {
      throw FunctionalError('Criterion subject types must be entity types', { subject_types: invalidTypes });
    }
    criterion.rules.forEach((rule) => validatePirRule(rule, criterion.subject_types));
    criterion.rules.forEach((rule) => validatePirRuleDepth(rule, index + 1));
  });
};
