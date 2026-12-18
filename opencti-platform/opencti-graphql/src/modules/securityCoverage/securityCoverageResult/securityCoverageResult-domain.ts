import { BUS_TOPICS, logApp } from '../../../config/conf';
import { FunctionalError } from '../../../config/errors';
import { deleteElementById } from '../../../database/middleware';
import { pageEntitiesConnection, storeLoadById, type EntityOptions } from '../../../database/middleware-loader';
import { notify } from '../../../database/redis';
import { ACTION_TYPE_ADD_RELATED_COVERED_ENTITIES, createListTask } from '../../../domain/backgroundTask-common';
import { createQueryTask } from '../../../domain/backgroundTask';
import {
  type EditInput,
  type FilterGroup,
  type SecurityCoverageResultAddInput,
  type SecurityCoverageResultEditInput,
  type SecurityCoverageSelectedEntitiesInput,
} from '../../../generated/graphql';
import { ABSTRACT_STIX_DOMAIN_OBJECT } from '../../../schema/general';
import { isNotEmptyField } from '../../../database/utils';
import { checkApiFilterGroup, emptyFilterGroup, isFilterGroupNotEmpty } from '../../../utils/filtering/filtering-utils';
import type { AuthContext, AuthUser } from '../../../types/user';
import { ENTITY_TYPE_SECURITY_COVERAGE, type BasicStoreEntitySecurityCoverage } from '../securityCoverage-types';
import { ENTITY_TYPE_SECURITY_COVERAGE_RESULT, type BasicStoreEntitySecurityCoverageResult } from './securityCoverageResult-types';
import { internalCreateSecurityCoverageResult } from './securityCoverageResult-utils';
import { isFromConnectorWork } from '../../../utils/connector-work';
import { stixDomainObjectEditField } from '../../../domain/stixDomainObject';
import { schemaAttributesDefinition } from '../../../schema/schema-attributes';
import { schemaRelationsRefDefinition } from '../../../schema/schema-relationsRef';

/**
 * Find a security coverage results by its ID.
 *
 * @param context
 * @param user User making the request.
 * @param resultOfId ID of the security coverage result.
 * @returns Security coverage result.
 */
export const findById = async (
  context: AuthContext,
  user: AuthUser,
  securityCoverageId: string,
): Promise<BasicStoreEntitySecurityCoverageResult> => {
  return storeLoadById<BasicStoreEntitySecurityCoverageResult>(
    context,
    user,
    securityCoverageId,
    ENTITY_TYPE_SECURITY_COVERAGE_RESULT,
  );
};

/**
 * Find all security coverage results using pagination.
 *
 * @param context
 * @param user User making the request.
 * @param args Options to customize the query.
 * @returns Security coverage result.
 */
export const findSecurityCoverageResultPaginated = (
  context: AuthContext,
  user: AuthUser,
  args: EntityOptions<BasicStoreEntitySecurityCoverageResult>,
) => {
  return pageEntitiesConnection<BasicStoreEntitySecurityCoverageResult>(
    context,
    user,
    [ENTITY_TYPE_SECURITY_COVERAGE_RESULT],
    args,
  );
};

/**
 * Add a security coverage result.
 *
 * @param context
 * @param user User making the request.
 * @param  securityCoverageResultInput Data of the security coverage result.
 * @returns Created result.
 */
export const addSecurityCoverageResult = async (
  context: AuthContext,
  user: AuthUser,
  securityCoverageResultInput: SecurityCoverageResultAddInput,
): Promise<BasicStoreEntitySecurityCoverageResult> => {
  const securityCoverage = await storeLoadById<BasicStoreEntitySecurityCoverage>(
    context,
    user,
    securityCoverageResultInput.resultOf,
    ENTITY_TYPE_SECURITY_COVERAGE,
  );
  if (!securityCoverage) {
    throw FunctionalError('Security coverage not found', { securityCoverageResultInput });
  }

  const {
    add_related_entities,
    ...input
  } = securityCoverageResultInput;

  if (!securityCoverageResultInput.name) {
    input.name = `Result of ${securityCoverage.name}`;
  }
  const noEnrichOnUpdate = await isFromConnectorWork(context, user);
  const result = await internalCreateSecurityCoverageResult(context, user, input, noEnrichOnUpdate);

  if (add_related_entities) {
    await createHasCoveredRelTask(context, user, result.id, add_related_entities);
  }

  return notify(
    BUS_TOPICS[ENTITY_TYPE_SECURITY_COVERAGE_RESULT].ADDED_TOPIC,
    result,
    user,
  );
};

/**
 * Whether a field of a security coverage result holds a list of values.
 *
 * @param key Name of the field.
 * @returns True for multiple attributes (coverage_information) and multiple refs (labels, markings).
 */
const isMultipleField = (key: string) => {
  return schemaAttributesDefinition.isMultipleAttribute(ENTITY_TYPE_SECURITY_COVERAGE_RESULT, key)
    || (schemaRelationsRefDefinition.getRelationRef(ENTITY_TYPE_SECURITY_COVERAGE_RESULT, key)?.multiple ?? false);
};

/**
 * Update the attributes of a security coverage result, and optionally
 * add new has-covered relationships to it.
 *
 * Existing has-covered relationships are never removed here: the background
 * task only creates relationships for the selected entities.
 *
 * @param context
 * @param user User making the request.
 * @param id ID of the security coverage result.
 * @param securityCoverageResultInput Attributes to update and entities to add.
 * @returns Updated result.
 */
export const editSecurityCoverageResult = async (
  context: AuthContext,
  user: AuthUser,
  id: string,
  securityCoverageResultInput: SecurityCoverageResultEditInput,
): Promise<BasicStoreEntitySecurityCoverageResult> => {
  const securityCoverageResult = await findById(context, user, id);
  if (!securityCoverageResult) {
    throw FunctionalError('Security coverage result not found', { id });
  }

  const {
    add_related_entities,
    ...attributes
  } = securityCoverageResultInput;

  const editInputs: EditInput[] = Object.entries(attributes)
    .filter(([, value]) => value !== undefined)
    .map(([key, value]) => {
      // A null list means an empty list: [null] would be stored as a null element.
      if (value === null && isMultipleField(key)) {
        return { key, value: [] };
      }
      return { key, value: Array.isArray(value) ? value : [value] };
    });

  const result = editInputs.length > 0
    ? await stixDomainObjectEditField(context, user, id, editInputs)
    : securityCoverageResult;

  if (add_related_entities) {
    await createHasCoveredRelTask(context, user, id, add_related_entities);
  }

  return result;
};

/**
 * Delete a security coverage result by id.
 *
 * @param context
 * @param user User making the request.
 * @param id ID of the security coverage result.
 * @returns ID of deleted result.
 */
export const deleteSecurityCoverageResult = async (
  context: AuthContext,
  user: AuthUser,
  id: string,
) => {
  const deleted = await deleteElementById(context, user, id, ENTITY_TYPE_SECURITY_COVERAGE_RESULT);
  await notify(BUS_TOPICS[ABSTRACT_STIX_DOMAIN_OBJECT].DELETE_TOPIC, id, user);
  return deleted.id;
};

/**
 * Create a background task that will create has-covered relationships between
 * a security coverage result and its covered entities.
 *
 * If `selection.selected_ids` is provided and non-empty, a LIST task is created
 * targeting exactly those ids. Otherwise a QUERY task is created using
 * `selection.filters` / `selection.search` / `selection.excluded_ids`, letting the
 * background task itself resolve the matching entities.
 *
 * The selection must target something: either explicit ids, or a non-empty filter
 * group, or a search term. Otherwise the task would apply to every entity of the
 * platform, so an error is raised instead.
 *
 * @param context
 * @param user User making the request.
 * @param securityCoverageResultId ID of the security coverage result to populate.
 * @param selection Entity selection (selected_ids, or filters/search/excluded_ids).
 * @returns The created background task.
 */
export const createHasCoveredRelTask = async (
  context: AuthContext,
  user: AuthUser,
  securityCoverageResultId: string,
  selection: SecurityCoverageSelectedEntitiesInput,
) => {
  const description = `Create has-covered relationships for SCR ${securityCoverageResultId}`;
  const actions = [{
    type: ACTION_TYPE_ADD_RELATED_COVERED_ENTITIES,
    id: securityCoverageResultId,
    relationships_config: selection.relationships_config ?? undefined,
  }];

  const selectedIds = selection.selected_ids ?? [];
  if (selectedIds.length > 0) {
    logApp.info(
      `[SECURITY-COVERAGE] addSecurityCoverage: Manual creation, ${selectedIds.length} explicit entities selected for has-covered relationships`,
      { selectedIds },
    );
    return createListTask(context, user, {
      description,
      scope: 'KNOWLEDGE',
      ids: selectedIds,
      actions,
      orderMode: 'asc',
    });
  }

  const filterGroup: FilterGroup = isNotEmptyField(selection.filters)
    ? JSON.parse(selection.filters as string)
    : emptyFilterGroup;
  checkApiFilterGroup(user, filterGroup);
  const search = isNotEmptyField(selection.search) ? selection.search as string : undefined;
  if (!isFilterGroupNotEmpty(filterGroup)) {
    throw FunctionalError(
      'Cannot create has-covered relationships without any entity selection, please provide ids, filters or a search term.',
      { securityCoverageResultId },
    );
  }

  logApp.info(
    '[SECURITY-COVERAGE] addSecurityCoverage: Manual creation, resolving has-covered relationships targets from filters/search/exclusions',
    { filters: filterGroup, search, excluded_ids: selection.excluded_ids },
  );
  return createQueryTask(context, user, {
    description,
    scope: 'KNOWLEDGE',
    actions,
    filters: JSON.stringify(filterGroup),
    search,
    excluded_ids: selection.excluded_ids ?? [],
  });
};
