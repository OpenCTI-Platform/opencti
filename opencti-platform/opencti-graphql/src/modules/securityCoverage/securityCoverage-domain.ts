import { v4 as uuidv4 } from 'uuid';
import {
  type EntityOptions,
  fullRelationsList,
  internalFindByIds,
  internalFindByIdsMapped,
  loadEntityThroughRelationsPaginated,
  pageEntitiesConnection,
  storeLoadById,
} from '../../database/middleware-loader';
import type { AuthContext, AuthUser } from '../../types/user';
import {
  type BasicStoreEntitySecurityCoverage,
  type CoveredEntity,
  ENTITY_TYPE_SECURITY_COVERAGE,
  INPUT_COVERED,
  RELATION_COVERED,
  type StoreEntitySecurityCoverage,
} from './securityCoverage-types';
import { notify } from '../../database/redis';
import { BUS_TOPICS, logApp } from '../../config/conf';
import { ABSTRACT_STIX_CYBER_OBSERVABLE, ABSTRACT_STIX_DOMAIN_OBJECT } from '../../schema/general';
import { createEntity, deleteElementById, distributionRelations, storeLoadByIdsWithRefs, storeLoadByIdWithRefs } from '../../database/middleware';
import { type SecurityCoverageAddInput } from '../../generated/graphql';
import type { BasicStoreEntity, BasicStoreObject, BasicStoreRelation, StoreCommon, StoreObject, StoreRelation } from '../../types/store';
import type { StixObject } from '../../types/stix-2-1-common';
import { convertStoreToStix_2_1 } from '../../database/stix-2-1-converter';
import { STIX_SPEC_VERSION } from '../../database/stix';
import { RELATION_HAS_COVERED, RELATION_HAS_OBSERVABLE, RELATION_IMPLEMENTS_TECHNIQUE, RELATION_TARGETS, RELATION_USES } from '../../schema/stixCoreRelationship';
import { stixRefsExtractor } from '../../schema/stixEmbeddedRelationship';
import { ENTITY_TYPE_ATTACK_PATTERN, ENTITY_TYPE_CAMPAIGN, ENTITY_TYPE_CONTAINER_REPORT, ENTITY_TYPE_INCIDENT, ENTITY_TYPE_INTRUSION_SET } from '../../schema/stixDomainObject';
import { ENTITY_TYPE_CONTAINER_CASE_INCIDENT } from '../case/case-incident/case-incident-types';
import { ENTITY_TYPE_CONTAINER_GROUPING } from '../grouping/grouping-types';
import { ENTITY_TYPE_VULNERABILITY } from '../vulnerability/vulnerability-types';
import { ENTITY_TYPE_PROCEDURE, INPUT_PROCEDURE_COMMAND, type StoreEntityProcedure } from '../procedure/procedure-types';
import {
  ENTITY_TYPE_SECURITY_COVERAGE_RESULT,
  INPUT_RESULT_OF,
  RELATION_RESULT_OF,
  type BasicStoreEntitySecurityCoverageResult,
  type CoverageInformation,
  type StoreEntitySecurityCoverageResult,
} from './securityCoverageResult/securityCoverageResult-types';
import { loadThroughDenormalized } from '../../resolvers/stix';
import { stixCoreRelationshipsPaginated } from '../../domain/stixCoreObject';
import {
  getAverageCoverageInformation,
  getMostRecentLastCoverageResult,
  HAS_COVERED_TARGETS_TYPE,
  internalCreateSecurityCoverageResult,
} from './securityCoverageResult/securityCoverageResult-utils';
import { splitSecurityCoverageInput } from './securityCoverage-utils';
import { emptyPaginationResult } from '../../database/utils';
import { createHasCoveredRelTask } from './securityCoverageResult/securityCoverageResult-domain';
import { isFromConnectorWork } from '../../utils/connector-work';

export const COVERED_ENTITIES_TYPE = [
  ENTITY_TYPE_INTRUSION_SET,
  ENTITY_TYPE_CAMPAIGN,
  ENTITY_TYPE_INCIDENT,
  ENTITY_TYPE_CONTAINER_REPORT,
  ENTITY_TYPE_CONTAINER_GROUPING,
  ENTITY_TYPE_CONTAINER_CASE_INCIDENT,
];

// Besides the refs of the covered entity, the assessed scope follows these outgoing relationships,
// towards these entity types only. Shared with the has-covered cleanup so both stay aligned.
export const SECURITY_COVERAGE_SCOPE_RELATIONS = [RELATION_TARGETS, RELATION_USES];
export const SECURITY_COVERAGE_SCOPE_RELATION_TARGETS = [ENTITY_TYPE_VULNERABILITY, ENTITY_TYPE_ATTACK_PATTERN, ENTITY_TYPE_PROCEDURE];

// region CRUD
export const findById = async (
  context: AuthContext,
  user: AuthUser,
  SecurityCoverageId: string,
): Promise<BasicStoreEntitySecurityCoverage> => {
  return storeLoadById<BasicStoreEntitySecurityCoverage>(
    context,
    user,
    SecurityCoverageId,
    ENTITY_TYPE_SECURITY_COVERAGE,
  );
};

export const findSecurityCoveragePaginated = (context: AuthContext, user: AuthUser, args: EntityOptions<BasicStoreEntitySecurityCoverage>) => {
  return pageEntitiesConnection<BasicStoreEntitySecurityCoverage>(context, user, [ENTITY_TYPE_SECURITY_COVERAGE], args);
};

export const findSecurityCoverageByCoveredId = async (context: AuthContext, user: AuthUser, coveredId: string) => {
  return loadEntityThroughRelationsPaginated<BasicStoreEntitySecurityCoverage>(context, user, coveredId, RELATION_COVERED, ABSTRACT_STIX_DOMAIN_OBJECT, true);
};

export const addSecurityCoverage = async (
  context: AuthContext,
  user: AuthUser,
  input: SecurityCoverageAddInput,
): Promise<BasicStoreEntitySecurityCoverage> => {
  const {
    securityCoverageInput,
    securityCoverageResultInput,
    add_related_entities,
    shouldCreateResult,
  } = splitSecurityCoverageInput(input);

  const noEnrichOnUpdate = await isFromConnectorWork(context, user);

  // 1. Create the SecurityCoverage entity.
  const createdSecurityCoverage: BasicStoreEntitySecurityCoverage = await createEntity(
    context,
    user,
    securityCoverageInput,
    ENTITY_TYPE_SECURITY_COVERAGE,
    { noEnrichOnUpdate },
  );

  // 2. Create an associated SecurityCoverageResult if we also
  // have data for it (when receiving bundles from OpenAEV) or manual creation.
  let result: BasicStoreEntitySecurityCoverageResult | undefined;
  if (shouldCreateResult) {
    result = await internalCreateSecurityCoverageResult(context, user, {
      ...securityCoverageResultInput,
      // Add extra attributes based on created SecurityCoverage
      [INPUT_RESULT_OF]: createdSecurityCoverage.id,
      name: `${securityCoverageResultInput.name ?? ''} Result of ${createdSecurityCoverage.name}`.trim(),
    }, noEnrichOnUpdate);
    // Manually add the ref here to be able to resolve dynamic attributes in GraphQL response.
    // On upsert, keep the existing results; the Set avoids a duplicate when the same result is upserted.
    createdSecurityCoverage[RELATION_RESULT_OF] = Array.from(new Set([
      ...(createdSecurityCoverage[RELATION_RESULT_OF] ?? []),
      result.id,
    ]));
  }

  // 3. In case of manual creation, need to create associated has-covered relationships.
  if (add_related_entities) {
    if (!result) {
      // We should not arrive here. If asked to add related entities, a SecurityCoverageResult
      // should have been created, otherwise there was an error.
      logApp.error(
        `[SECURITY-COVERAGE] Error while trying to add related entities to the created SecurityCoverage ${createdSecurityCoverage.id}, no SecurityCoverageResult was created.`,
        { securityCoverageResultInput, shouldCreateResult },
      );
    } else {
      await createHasCoveredRelTask(context, user, result.id, add_related_entities);
    }
  }

  return notify(
    BUS_TOPICS[ENTITY_TYPE_SECURITY_COVERAGE].ADDED_TOPIC,
    createdSecurityCoverage,
    user,
  );
};

// Procedures are sent with what OpenAEV needs to test them: their command, plus their implements-technique
// and has-observable relationships with the attack patterns and observables they point to.
const procedureContextIds = (procedure: StoreEntityProcedure) => {
  const command = procedure[INPUT_PROCEDURE_COMMAND];
  return command ? [command.id] : [];
};

export const securityCoverageStixBundle = async (context: AuthContext, user: AuthUser, SecurityCoverageId: string) => {
  // Keyed by STIX id: an object reached through several paths is sent once
  const objects = new Map<string, StixObject>();
  const procedures: StoreEntityProcedure[] = [];
  const addObject = (instance: StoreCommon) => {
    const stixObject = convertStoreToStix_2_1(instance);
    if (!objects.has(stixObject.id)) {
      objects.set(stixObject.id, stixObject);
      if (instance.entity_type === ENTITY_TYPE_PROCEDURE) {
        procedures.push(instance as StoreEntityProcedure);
      }
    }
  };
  const SecurityCoverage = await storeLoadByIdWithRefs(context, user, SecurityCoverageId) as StoreEntitySecurityCoverage;
  addObject(SecurityCoverage);
  const objectCovered = SecurityCoverage[INPUT_COVERED] as BasicStoreEntity;
  const assessment = await storeLoadByIdWithRefs(context, user, objectCovered.id) as StoreObject;
  const stixAssessment = convertStoreToStix_2_1(assessment);
  addObject(assessment);
  const stixAssessmentRefs = stixRefsExtractor(stixAssessment);
  const refElements = await storeLoadByIdsWithRefs(context, user, stixAssessmentRefs, { type: HAS_COVERED_TARGETS_TYPE });
  refElements.forEach((element) => addObject(element));
  const targetIds = new Set<string>();
  const relationsCallback = async (relationships: StoreRelation[]) => {
    const relations = await storeLoadByIdsWithRefs<StoreRelation>(context, user, relationships.map((r: StoreRelation) => r.id));
    for (let index = 0; index < relations.length; index += 1) {
      const relation = relations[index];
      addObject(relation);
      targetIds.add(relation.toId);
    }
  };
  await fullRelationsList(context, user, SECURITY_COVERAGE_SCOPE_RELATIONS, {
    fromId: objectCovered.id,
    toTypes: SECURITY_COVERAGE_SCOPE_RELATION_TARGETS,
    callback: relationsCallback,
  });
  if (targetIds.size > 0) {
    const targets = await storeLoadByIdsWithRefs(context, user, Array.from(targetIds));
    targets.forEach((target) => addObject(target));
  }
  if (procedures.length > 0) {
    const procedureTargetIds = new Set<string>(procedures.flatMap(procedureContextIds));
    await fullRelationsList(context, user, [RELATION_IMPLEMENTS_TECHNIQUE, RELATION_HAS_OBSERVABLE], {
      fromId: procedures.map((procedure) => procedure.id),
      toTypes: [ENTITY_TYPE_ATTACK_PATTERN, ABSTRACT_STIX_CYBER_OBSERVABLE],
      callback: async (relationships: StoreRelation[]) => {
        const relations = await storeLoadByIdsWithRefs<StoreRelation>(context, user, relationships.map((r: StoreRelation) => r.id));
        relations.forEach((relation) => {
          addObject(relation);
          procedureTargetIds.add(relation.toId);
        });
      },
    });
    if (procedureTargetIds.size > 0) {
      const procedureTargets = await storeLoadByIdsWithRefs(context, user, Array.from(procedureTargetIds));
      procedureTargets.forEach((target) => addObject(target));
    }
  }
  const StixBundle = { id: uuidv4(), spec_version: STIX_SPEC_VERSION, type: 'bundle', objects: Array.from(objects.values()) };
  return JSON.stringify(StixBundle);
};

export const objectCovered = async <T extends BasicStoreEntity>(context: AuthContext, user: AuthUser, SecurityCoverageId: string) => {
  return loadEntityThroughRelationsPaginated<T>(context, user, SecurityCoverageId, RELATION_COVERED, COVERED_ENTITIES_TYPE, false);
};

export const securityCoverageDelete = async (context: AuthContext, user: AuthUser, securityCoverageId: string) => {
  const securityCoverage = await findById(context, user, securityCoverageId);
  const deletedResults = await deleteSecurityCoverageResultsByResultOf(context, user, securityCoverage);
  logApp.info(`[SECURITY-COVERAGE-RESULT][${securityCoverageId}] SCR deleted: ${deletedResults}`);
  await deleteElementById(context, user, securityCoverageId, ENTITY_TYPE_SECURITY_COVERAGE);
  await notify(BUS_TOPICS[ABSTRACT_STIX_DOMAIN_OBJECT].DELETE_TOPIC, securityCoverageId, user);
  return securityCoverageId;
};
// endregion

/**
 * Delete all security coverage results for a security coverage.
 *
 * @param context
 * @param user User making the request.
 * @param resultOfId ID of the security coverage.
 * @returns List of IDs deleted results.
 */
export const deleteSecurityCoverageResultsByResultOf = async (
  context: AuthContext,
  user: AuthUser,
  securityCoverage: BasicStoreEntitySecurityCoverage,
) => {
  const deletedIds: string[] = [];
  const results = await listSecurityCoverageResults(context, user, securityCoverage);
  for (const result of results) {
    const deleted = await deleteElementById<StoreEntitySecurityCoverageResult>(
      context,
      user,
      result.id,
      ENTITY_TYPE_SECURITY_COVERAGE_RESULT,
    );
    deletedIds.push(deleted.standard_id);
  }
  return deletedIds;
};

export const getSecurityCoverageResultIds = (securityCoverage: BasicStoreEntitySecurityCoverage): string[] => {
  return securityCoverage[RELATION_RESULT_OF] ?? [];
};

export const findCoveredEntitiesDistribution = async (
  context: AuthContext,
  user: AuthUser,
  securityCoverage: BasicStoreEntitySecurityCoverage,
  args: Record<string, unknown>,
) => {
  const resultIds = getSecurityCoverageResultIds(securityCoverage);
  if (resultIds.length === 0) {
    return [];
  }
  return distributionRelations(context, user, { ...args, fromOrToId: resultIds } as never);
};

export const findResultsRelationshipsPaginated = (
  context: AuthContext,
  user: AuthUser,
  securityCoverage: BasicStoreEntitySecurityCoverage,
  args: EntityOptions<BasicStoreRelation>,
): ReturnType<typeof stixCoreRelationshipsPaginated> => {
  const resultIds = getSecurityCoverageResultIds(securityCoverage);
  if (resultIds.length === 0) {
    return Promise.resolve(emptyPaginationResult<BasicStoreRelation>());
  }
  return stixCoreRelationshipsPaginated(context, user, resultIds, args);
};

export const listSecurityCoverageResults = (
  context: AuthContext,
  user: AuthUser,
  securityCoverage: BasicStoreEntitySecurityCoverage,
): Promise<BasicStoreEntitySecurityCoverageResult[]> => {
  return internalFindByIds(context, user, getSecurityCoverageResultIds(securityCoverage)) as Promise<BasicStoreEntitySecurityCoverageResult[]>;
};

// Only the results the user can access: loadThroughDenormalized would also return a "Restricted" placeholder
// (with the real id) for each result the user cannot see, which must not be listed nor selectable.
export const loadSecurityCoverageResults = async (
  context: AuthContext,
  user: AuthUser,
  securityCoverage: BasicStoreEntitySecurityCoverage,
): Promise<BasicStoreEntitySecurityCoverageResult[]> => {
  const resultIds = getSecurityCoverageResultIds(securityCoverage);
  const results = await listSecurityCoverageResults(context, user, securityCoverage);
  // The search does not keep the order of the ids: restore the order of the denormalized result ids
  const resultsById = new Map(results.map((result) => [result.id, result]));
  return resultIds.flatMap((id) => resultsById.get(id) ?? []);
};

type CoveredRelation = BasicStoreRelation & { coverage_information?: CoverageInformation[] };
export const findCoveredEntities = async (
  context: AuthContext,
  user: AuthUser,
  securityCoverage: BasicStoreEntitySecurityCoverage,
  toType: string,
  args: EntityOptions<BasicStoreEntity>,
): Promise<{ count: number; entities: CoveredEntity[] }> => {
  const resultIds = getSecurityCoverageResultIds(securityCoverage);
  if (resultIds.length === 0) {
    return { count: 0, entities: [] };
  }
  const relationships = await stixCoreRelationshipsPaginated(context, user, resultIds, {
    ...args,
    relationship_type: RELATION_HAS_COVERED,
    toTypes: [toType],
  });
  const nodes: CoveredRelation[] = (relationships.edges ?? []).map((edge: { node: CoveredRelation }) => edge.node);
  const toIds = nodes.map((node) => node.toId);
  const targetsById = await internalFindByIdsMapped<BasicStoreObject>(context, user, toIds, { type: toType });
  const entities: CoveredEntity[] = nodes.map((node) => ({
    relationship_id: node.id,
    coverage_information: node.coverage_information,
    to: targetsById[node.toId] ?? null,
  }));
  return { count: relationships.pageInfo?.globalCount ?? entities.length, entities };
};

export const loadSecurityCoverageResultProperty = async (
  context: AuthContext,
  user: AuthUser,
  securityCoverage: BasicStoreEntitySecurityCoverage,
  property: keyof BasicStoreEntitySecurityCoverageResult,
) => {
  const results = await loadThroughDenormalized(context, user, securityCoverage, INPUT_RESULT_OF);
  if (results.length !== 1) return undefined;
  return results[0][property];
};

export const loadMostRecentLastCoverageResult = async (
  context: AuthContext,
  user: AuthUser,
  securityCoverage: BasicStoreEntitySecurityCoverage,
) => {
  const results: StoreEntitySecurityCoverageResult[] = await loadThroughDenormalized(
    context,
    user,
    securityCoverage,
    INPUT_RESULT_OF,
  );
  return getMostRecentLastCoverageResult(results);
};

export const loadAverageCoverageInformation = async (
  context: AuthContext,
  user: AuthUser,
  securityCoverage: BasicStoreEntitySecurityCoverage,
) => {
  const results = await loadThroughDenormalized(
    context,
    user,
    securityCoverage,
    INPUT_RESULT_OF,
  );
  return getAverageCoverageInformation(results);
};
