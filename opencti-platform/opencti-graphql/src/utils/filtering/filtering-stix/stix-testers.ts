import * as R from 'ramda';
import { STIX_EXT_OCTI, STIX_EXT_OCTI_SCO } from '../../../types/stix-2-1-extensions';
import { generateInternalType, getParentTypes } from '../../../schema/schemaUtils';
import { ABSTRACT_INTERNAL_RELATIONSHIP, STIX_TYPE_RELATION, STIX_TYPE_SIGHTING } from '../../../schema/general';
import { stixRefsExtractor } from '../../../schema/stixEmbeddedRelationship';
import type { TesterFunction, FilterEventContext } from '../boolean-logic-engine';
import { testBooleanFilter, testDateFilter, testNumericFilter, testStringFilter, toValidArray } from '../boolean-logic-engine';
import {
  ASSIGNEE_FILTER,
  AUTHORIZED_FILTER,
  CISA_KEV_FILTER,
  CONFIDENCE_FILTER,
  CONNECTED_TO_INSTANCE_FILTER,
  CONNECTED_TO_INSTANCE_SIDE_EVENTS_FILTER,
  CREATED_BY_FILTER,
  CREATOR_FILTER,
  CVSS_BASE_SCORE_FILTER,
  CVSS_BASE_SEVERITY_FILTER,
  DETECTION_FILTER,
  EPSS_PERCENTILE_FILTER,
  EPSS_SCORE_FILTER,
  INCIDENT_RESPONSE_TYPES_FILTER,
  INCIDENT_TYPE_FILTER,
  IDS_FILTER,
  INDICATOR_FILTER,
  LABEL_FILTER,
  MAIN_OBSERVABLE_TYPE_FILTER,
  MARKING_FILTER,
  NOTE_TYPES_FILTER,
  OBJECT_CONTAINS_FILTER,
  PARTICIPANT_FILTER,
  PATTERN_FILTER,
  PRIORITY_FILTER,
  RELATION_FROM_FILTER,
  RELATION_FROM_TYPES_FILTER,
  RELATION_TO_FILTER,
  RELATION_TO_TYPES_FILTER,
  REPORT_TYPES_FILTER,
  REPRESENTATIVE_FILTER,
  REQUEST_FOR_INFORMATION_TYPES_FILTER,
  REQUEST_FOR_TAKEDOWN_TYPES_FILTER,
  REVOKED_FILTER,
  SCORE_FILTER,
  SEVERITY_FILTER,
  TYPE_FILTER,
  WORKFLOW_FILTER,
  PATTERN_TYPE_FILTER,
  PIR_SCORE_FILTER,
  PIR_SCORE_SUBFILTER,
  PIR_IDS_SUBFILTER,
  DESCRIPTION_FILTER,
  X_OPENCTI_WORKFLOW_ID,
  SSVC_EXPLOITATION_FILTER,
  SSVC_AUTOMATABLE_FILTER,
  CLOSING_REASON_FILTER,
  SSVC_TECHNICAL_IMPACT_FILTER,
  COVERAGE_INFORMATION_FILTER,
  COVERAGE_NAME_SUBFILTER,
  COVERAGE_SCORE_SUBFILTER,
  COVERAGE_LAST_RESULT_FILTER,
  COVERAGE_VALID_FROM_FILTER,
  COVERAGE_VALID_TO_FILTER,
} from '../filtering-constants';
import { type Filter, FilterOperator } from '../../../generated/graphql';
import type { ReadonlyStix } from '../boolean-logic-engine';
import type { StixCoverage, StixObject } from '../../../types/stix-2-1-common';
import { STIX_RESOLUTION_MAP_PATHS } from '../filtering-resolution';
import { extractStixRepresentative } from '../../../database/stix-representative';
import { type AuthorizedMember, isUserInAuthorizedMember } from '../../access';
import type { AuthContext, AuthUser } from '../../../types/user';
import { UnsupportedError } from '../../../config/errors';
import type { PirInformation } from '../../../modules/pir/pir-types';
import { pushAll } from '../../arrayUtil';
import { getCustomFieldsStixFilterTesters } from '../../../modules/customField/custom-field-stix-utils';

// -----------------------------------------------------------------------------------
// Testers for each possible filter.
// The stix object format is sometimes very different from what we store internally
// and in our filters, so we need extra, specific steps.
// TODO: we use the type any for the stix object; we lack proper types to address this very complex model

/**
 * MARKINGS
 * - objectMarking is object_marking_refs in stix
 */
export const testMarkingFilter = (stix: ReadonlyStix, filter: Filter, changeContext?: { filterKey: string; eventContext: FilterEventContext }) => {
  const stixValues: string[] = stix.object_marking_refs ?? [];
  return testStringFilter(filter, stixValues, changeContext);
};

/**
 * ENTITY IDS
 * - ids is type in stix (in extension or generated from stix data)
 * - we must also search in other ids
 */
export const testIds = (stix: ReadonlyStix, filter: Filter, changeContext?: { filterKey: string; eventContext: FilterEventContext }) => {
  const stixValues: string[] = [stix.extensions?.[STIX_EXT_OCTI]?.id, stix.id, ...(stix.extensions?.[STIX_EXT_OCTI]?.stix_ids ?? [])];
  return testStringFilter(filter, stixValues, changeContext);
};

/**
 * ENTITY TYPES
 * - entity_type is type in stix (in extension or generated from stix data)
 * - we must also search in parent types
 */
export const testEntityType = (stix: ReadonlyStix, filter: Filter, changeContext?: { filterKey: string; eventContext: FilterEventContext }) => {
  const stixValue: string = stix.extensions?.[STIX_EXT_OCTI]?.type ?? generateInternalType(stix);
  const extendedStixValues = [stixValue, ...getParentTypes(stixValue)];
  return testStringFilter(filter, extendedStixValues, changeContext);
};

/**
 * INDICATORS
 * - search must be insensitive to case due to constraint in frontend keywords (using "runtimeAttribute" based on keyword which is always lowercase)
 */
export const testIndicatorTypes = (stix: ReadonlyStix, filter: Filter, changeContext?: { filterKey: string; eventContext: FilterEventContext }) => {
  const stixValues: string[] = stix.indicator_types ?? [];
  return testStringFilter(filter, stixValues, changeContext);
};

/**
 * REPORTS
 * - report types is report_types in stix
 */
export const testReportTypes = (stix: ReadonlyStix, filter: Filter, changeContext?: { filterKey: string; eventContext: FilterEventContext }) => {
  const stixValue: string[] = stix.report_types ?? [];
  return testStringFilter(filter, stixValue, changeContext);
};

/**
 * IR
 * - incident response types is response_types in stix
 */
export const testResponseTypes = (stix: ReadonlyStix, filter: Filter, changeContext?: { filterKey: string; eventContext: FilterEventContext }) => {
  const stixValue: string[] = stix.response_types ?? [];
  return testStringFilter(filter, stixValue, changeContext);
};

/**
 * RFI
 * - RFI types is information_types in stix
 */
export const testRFITypes = (stix: ReadonlyStix, filter: Filter, changeContext?: { filterKey: string; eventContext: FilterEventContext }) => {
  const stixValue: string[] = stix.information_types ?? [];
  return testStringFilter(filter, stixValue, changeContext);
};

/**
 * RFT
 * - RFT types is takedown_types in stix
 */
export const testRFTTypes = (stix: ReadonlyStix, filter: Filter, changeContext?: { filterKey: string; eventContext: FilterEventContext }) => {
  const stixValue: string[] = stix.takedown_types ?? [];
  return testStringFilter(filter, stixValue, changeContext);
};

/**
 * NOTE
 * - note types is note_types in stix
 */
export const testNoteTypes = (stix: ReadonlyStix, filter: Filter, changeContext?: { filterKey: string; eventContext: FilterEventContext }) => {
  const stixValue: string[] = stix.note_types ?? [];
  return testStringFilter(filter, stixValue, changeContext);
};

/**
 * INCIDENT
 * - incident type is incident_type in stix
 */
export const testIncidentType = (stix: ReadonlyStix, filter: Filter, changeContext?: { filterKey: string; eventContext: FilterEventContext }) => {
  const stixValue: string | null = stix.incident_type;
  return testStringFilter(filter, toValidArray(stixValue), changeContext);
};

/**
 * WORKFLOWS
 * - x_opencti_workflow_id is workflow_id in stix (in extension)
 * - the internal attribute name is x_opencti_workflow_id, so we rewrite the changeContext filterKey
 */
export const testWorkflow = (stix: ReadonlyStix, filter: Filter, changeContext?: { filterKey: string; eventContext: FilterEventContext }) => {
  const stixValue: string | null = stix.extensions?.[STIX_EXT_OCTI].workflow_id;
  // Rewrite filterKey to match the internal attribute name used in event changes
  const adjustedContext = changeContext ? { ...changeContext, filterKey: X_OPENCTI_WORKFLOW_ID } : undefined;
  return testStringFilter(filter, toValidArray(stixValue), adjustedContext);
};

/**
 * CLOSING REASON
 * - x_opencti_closing_reason is closing_reason in stix (in extension)
 */
export const testClosingReason = (stix: ReadonlyStix, filter: Filter, changeContext?: { filterKey: string; eventContext: FilterEventContext }) => {
  const stixValue: string | undefined = stix.extensions?.[STIX_EXT_OCTI]?.closing_reason;
  return testStringFilter(filter, toValidArray(stixValue), changeContext);
};

/**
 * CREATED BY
 * - createdBy is created_by_ref in stix (in first level or in extension)
 */
export const testCreatedBy = (stix: ReadonlyStix, filter: Filter, changeContext?: { filterKey: string; eventContext: FilterEventContext }) => {
  const stixValues: string[] = [...toValidArray(stix.created_by_ref), ...toValidArray(stix.extensions?.[STIX_EXT_OCTI_SCO]?.created_by_ref)];
  return testStringFilter(filter, stixValues, changeContext);
};

/**
 * TECHNICAL CREATORS
 * - creator is creator_ids in stix (in extension)
 */
export const testCreator = (stix: ReadonlyStix, filter: Filter, changeContext?: { filterKey: string; eventContext: FilterEventContext }) => {
  const stixValues: string[] = stix.extensions?.[STIX_EXT_OCTI]?.creator_ids ?? [];
  return testStringFilter(filter, stixValues, changeContext);
};

/**
 * ASSIGNEES
 * - assigneeTo is assignee_ids in stix (in extension)
 */
export const testAssignee = (stix: ReadonlyStix, filter: Filter, changeContext?: { filterKey: string; eventContext: FilterEventContext }) => {
  const stixValues: string[] = stix.extensions?.[STIX_EXT_OCTI]?.assignee_ids ?? [];
  return testStringFilter(filter, stixValues, changeContext);
};

/**
 * ASSIGNEES
 * - participantTo is participant_ids in stix (in extension)
 */
export const testParticipant = (stix: ReadonlyStix, filter: Filter, changeContext?: { filterKey: string; eventContext: FilterEventContext }) => {
  const stixValues: string[] = stix.extensions?.[STIX_EXT_OCTI]?.participant_ids ?? [];
  return testStringFilter(filter, stixValues, changeContext);
};

/**
 * RESTRICTED_MEMBERS
 * - user is declared in authorized_members in stix (in extension)
 */
export const testAuthorize = (stix: ReadonlyStix, filter: Filter, _changeContext?: { filterKey: string; eventContext: FilterEventContext }) => {
  const restricted_members: AuthorizedMember[] = stix.extensions?.[STIX_EXT_OCTI]?.authorized_members ?? [];
  if (filter.values.length !== 1) {
    throw UnsupportedError('Filter only support one user in parameter', { filter });
  }
  const user = filter.values[0] as AuthUser;
  // TODO Need refactor to really get the right result as BYPASS for now will be always notify
  return isUserInAuthorizedMember(user, { restricted_members, authorized_authorities: [] });
};

/**
 * LABELS
 * - "no-label" is defined by using the operator nil (no longer a "fake" value with id=null)
 * - labelledBy is labels in stix (in first level or in extension)
 */
export const testLabel = (stix: ReadonlyStix, filter: Filter, changeContext?: { filterKey: string; eventContext: FilterEventContext }) => {
  const stixValues: string[] = [...(stix.labels ?? []), ...(stix.extensions?.[STIX_EXT_OCTI_SCO]?.labels ?? [])];
  return testStringFilter(filter, stixValues, changeContext);
};

/**
 * REVOKED
 * - boolean stored in id that must be parsed from string "true" or "false"
 */
export const testRevoked = (stix: ReadonlyStix, filter: Filter, changeContext?: { filterKey: string; eventContext: FilterEventContext }) => {
  const stixValue: boolean | undefined = stix.revoked;
  return testBooleanFilter(filter, stixValue, changeContext);
};

/**
 * DETECTION
 * - x_opencti_detection is detection in stix extension
 * - boolean stored in id that must be parsed from string "true" or "false"
 */
export const testDetection = (stix: ReadonlyStix, filter: Filter, changeContext?: { filterKey: string; eventContext: FilterEventContext }) => {
  const stixValue: boolean | undefined = stix.extensions?.[STIX_EXT_OCTI]?.detection;
  return testBooleanFilter(filter, stixValue, changeContext);
};

/**
 * SCORE
 * - x_opencti_score is x_opencti_score or score in stix (first level or extensions)
 * - numerical value stored in id that must be parsed from string
 */
export const testScore = (stix: ReadonlyStix, filter: Filter, changeContext?: { filterKey: string; eventContext: FilterEventContext }) => {
  // path depends on entity type
  // do not take all possible scores in stix, we implement a priority order
  const stixValue: number | null = stix.x_opencti_score ?? stix.extensions?.[STIX_EXT_OCTI]?.score ?? stix.extensions?.[STIX_EXT_OCTI_SCO]?.score ?? null;
  return testNumericFilter(filter, stixValue, changeContext);
};

/**
 * CONFIDENCE
 * - numerical value stored in id that must be parsed from string
 */
export const testConfidence = (stix: ReadonlyStix, filter: Filter, changeContext?: { filterKey: string; eventContext: FilterEventContext }) => {
  const stixValue: number | null = stix.confidence ?? null;
  return testNumericFilter(filter, stixValue, changeContext);
};

/**
 * PATTERN TYPE
 */
export const testPatternType = (stix: ReadonlyStix, filter: Filter, changeContext?: { filterKey: string; eventContext: FilterEventContext }) => {
  const stixValues: string[] = toValidArray(stix.pattern_type);
  return testStringFilter(filter, stixValues, changeContext);
};

/**
 * PATTERN
 */
export const testPattern = (stix: ReadonlyStix, filter: Filter, changeContext?: { filterKey: string; eventContext: FilterEventContext }) => {
  const stixValues: string[] = toValidArray(stix.pattern);
  return testStringFilter(filter, stixValues, changeContext);
};

/**
 * MAIN OBSERVABLE TYPES
 * - x_opencti_main_observable_type is main_observable_type in stix extension
 */
export const testMainObservableType = (stix: ReadonlyStix, filter: Filter, changeContext?: { filterKey: string; eventContext: FilterEventContext }) => {
  const stixValues: string[] = toValidArray(stix.extensions?.[STIX_EXT_OCTI]?.main_observable_type);
  return testStringFilter(filter, stixValues, changeContext);
};

/**
 * OBJECT CONTAINS
 * - objectContains is object_refs+object_refs_inferred in stix (first level and extension)
 */
export const testObjectContains = (stix: ReadonlyStix, filter: Filter, changeContext?: { filterKey: string; eventContext: FilterEventContext }) => {
  const stixValues: string[] = [...(stix.object_refs ?? []), ...(stix.extensions?.[STIX_EXT_OCTI]?.object_refs_inferred ?? [])];
  return testStringFilter(filter, stixValues, changeContext);
};

/**
 * SEVERITY
 */
export const testSeverity = (stix: ReadonlyStix, filter: Filter, changeContext?: { filterKey: string; eventContext: FilterEventContext }) => {
  const stixValues: string[] = toValidArray(stix.severity);
  return testStringFilter(filter, stixValues, changeContext);
};

/**
 * PRIORITY
 */
export const testPriority = (stix: ReadonlyStix, filter: Filter, changeContext?: { filterKey: string; eventContext: FilterEventContext }) => {
  const stixValues: string[] = toValidArray(stix.priority);
  return testStringFilter(filter, stixValues, changeContext);
};

/**
 * RELATION FROM
 * - depending on stix type (relation or sighting), we might search in source_ref or sighting_of_ref
 */
export const testRelationFrom = (stix: ReadonlyStix, filter: Filter, changeContext?: { filterKey: string; eventContext: FilterEventContext }) => {
  if (stix.type === STIX_TYPE_RELATION) {
    const stixValues: string[] = toValidArray(stix.source_ref);
    return testStringFilter(filter, stixValues, changeContext);
  }
  if (stix.type === STIX_TYPE_SIGHTING) {
    const stixValues: string[] = toValidArray(stix.sighting_of_ref);
    return testStringFilter(filter, stixValues, changeContext);
  }
  return false;
};

/**
 * RELATION FROM
 * - depending on stix type (relation or sighting), we might search in target_ref or where_sighted_refs (plurals!)
 */
export const testRelationTo = (stix: ReadonlyStix, filter: Filter, changeContext?: { filterKey: string; eventContext: FilterEventContext }) => {
  if (stix.type === STIX_TYPE_RELATION || stix.type === ABSTRACT_INTERNAL_RELATIONSHIP) {
    const stixValues: string[] = toValidArray(stix.target_ref);
    return testStringFilter(filter, stixValues, changeContext);
  }
  if (stix.type === STIX_TYPE_SIGHTING) {
    const stixValues: string[] = stix.where_sighted_refs ?? [];
    return testStringFilter(filter, stixValues, changeContext);
  }
  return false;
};

/**
 * RELATION FROM TYPES
 * - depending on stix type (relation or sighting), we might search in source_type or sighting_of_type (in extension)
 * - we must also search in parent types
 */
export const testRelationFromTypes = (stix: ReadonlyStix, filter: Filter, changeContext?: { filterKey: string; eventContext: FilterEventContext }) => {
  if (stix.type === STIX_TYPE_RELATION) {
    const stixValue = stix.extensions?.[STIX_EXT_OCTI].source_type ?? [];
    const extendedStixValues: string[] = [...toValidArray(stixValue), ...getParentTypes(stixValue)];
    return testStringFilter(filter, extendedStixValues, changeContext);
  }
  if (stix.type === STIX_TYPE_SIGHTING) {
    const stixValue = stix.extensions?.[STIX_EXT_OCTI].sighting_of_type ?? [];
    const extendedStixValues: string[] = [...toValidArray(stixValue), ...getParentTypes(stixValue)];
    return testStringFilter(filter, extendedStixValues, changeContext);
  }
  return false;
};

/**
 * RELATION TO TYPES
 * - depending on stix type (relation or sighting), we might search in target_type or where_sighted_types (in extension)
 * - we must also search in parent types
 */
export const testRelationToTypes = (stix: ReadonlyStix, filter: Filter, changeContext?: { filterKey: string; eventContext: FilterEventContext }) => {
  if (stix.type === STIX_TYPE_RELATION) {
    const stixValue: string = stix.extensions?.[STIX_EXT_OCTI].target_type ?? [];
    const extendedStixValues: string[] = [...toValidArray(stixValue), ...getParentTypes(stixValue)];
    return testStringFilter(filter, extendedStixValues, changeContext);
  }
  if (stix.type === STIX_TYPE_SIGHTING) {
    const stixValues: string[] = stix.extensions?.[STIX_EXT_OCTI].where_sighted_types ?? [];
    const extendedStixValues = [...stixValues, ...stixValues.map((t) => getParentTypes(t)).flat()];
    return testStringFilter(filter, extendedStixValues, changeContext);
  }
  return false;
};

/**
 * REPRESENTATIVE
 */
export const testRepresentative = (stix: ReadonlyStix, filter: Filter, changeContext?: { filterKey: string; eventContext: FilterEventContext }) => {
  const representative: string = extractStixRepresentative(stix as StixObject);
  return testStringFilter(filter, [representative], changeContext);
};

/**
 * CONNECTED TO for DIRECT EVENTS ONLY
 * test if the stix is directly related to the instance id
 */
export const testConnectedTo = (stix: ReadonlyStix, filter: Filter, changeContext?: { filterKey: string; eventContext: FilterEventContext }) => {
  // only applies with "eq" operator
  if (filter.operator && filter.operator !== 'eq') {
    return false;
  }
  const value = R.path(STIX_RESOLUTION_MAP_PATHS[CONNECTED_TO_INSTANCE_FILTER] as string[], stix) as string;
  return testStringFilter(filter, [value], changeContext);
};

/**
 * CONNECTED TO for SIDE EVENTS ONLY
 * test if the stix is indirectly related to the instance id (= relationship, refs)
 - depending on stix type (relation or sighting), we might search in different paths, aggregated
 */
export const testConnectedToSideEvents = (stix: ReadonlyStix, filter: Filter, changeContext?: { filterKey: string; eventContext: FilterEventContext }) => {
  // only applies with "eq" operator
  if (filter.operator && filter.operator !== 'eq') {
    return false;
  }

  // advanced test between filter ids and the entity relations and refs
  // we shall aggregate all candidate fields and match the filter
  const aggregatedStixValues: string[] = [];
  if (stix.type === STIX_TYPE_RELATION) {
    pushAll(aggregatedStixValues, toValidArray(stix.target_ref)); // to
    pushAll(aggregatedStixValues, toValidArray(stix.source_ref)); // from
  }
  if (stix.type === STIX_TYPE_SIGHTING) {
    pushAll(aggregatedStixValues, (stix.where_sighted_refs ?? [])); // to
    pushAll(aggregatedStixValues, toValidArray(stix.sighting_of_ref)); // from
  }
  // refs
  pushAll(aggregatedStixValues, stixRefsExtractor(stix));

  return testStringFilter(filter, aggregatedStixValues, changeContext);
};

export const testCisaKev = (stix: ReadonlyStix, filter: Filter, changeContext?: { filterKey: string; eventContext: FilterEventContext }) => {
  const stixValue: boolean | null = stix.x_opencti_cisa_kev ?? stix.extensions?.[STIX_EXT_OCTI].cisa_kev ?? null;
  return testBooleanFilter(filter, stixValue, changeContext);
};

export const testEpssPercentile = (stix: ReadonlyStix, filter: Filter, changeContext?: { filterKey: string; eventContext: FilterEventContext }) => {
  const stixValue: number | null = stix.x_opencti_epss_percentile ?? stix.extensions?.[STIX_EXT_OCTI].epss_percentile ?? null;
  return testNumericFilter(filter, stixValue, changeContext);
};

export const testEpssScore = (stix: ReadonlyStix, filter: Filter, changeContext?: { filterKey: string; eventContext: FilterEventContext }) => {
  const stixValue: number | null = stix.x_opencti_epss_score ?? stix.extensions?.[STIX_EXT_OCTI].epss_score ?? null;
  return testNumericFilter(filter, stixValue, changeContext);
};

export const testCvssScore = (stix: ReadonlyStix, filter: Filter, changeContext?: { filterKey: string; eventContext: FilterEventContext }) => {
  const stixValue: number | null = stix.x_opencti_cvss_base_score ?? stix.extensions?.[STIX_EXT_OCTI].cvss_base_score ?? null;
  return testNumericFilter(filter, stixValue, changeContext);
};

export const testCvssSeverity = (stix: ReadonlyStix, filter: Filter, changeContext?: { filterKey: string; eventContext: FilterEventContext }) => {
  const stixValue: string | null = stix.x_opencti_cvss_base_severity ?? stix.extensions?.[STIX_EXT_OCTI]?.cvss_base_severity ?? null;
  const value = stixValue ? [stixValue] : [];
  return testStringFilter(filter, value, changeContext);
};

export const testSsvcExploitation = (stix: ReadonlyStix, filter: Filter, changeContext?: { filterKey: string; eventContext: FilterEventContext }) => {
  const stixValue: string | null = stix.x_opencti_ssvc_exploitation ?? stix.extensions?.[STIX_EXT_OCTI]?.ssvc_exploitation ?? null;
  const value = stixValue ? [stixValue] : [];
  return testStringFilter(filter, value, changeContext);
};

export const testSsvcAutomatable = (stix: ReadonlyStix, filter: Filter, changeContext?: { filterKey: string; eventContext: FilterEventContext }) => {
  const stixValue: string | null = stix.x_opencti_ssvc_automatable ?? stix.extensions?.[STIX_EXT_OCTI]?.ssvc_automatable ?? null;
  const value = stixValue ? [stixValue] : [];
  return testStringFilter(filter, value, changeContext);
};

export const testSsvcTechnicalImpact = (stix: ReadonlyStix, filter: Filter, changeContext?: { filterKey: string; eventContext: FilterEventContext }) => {
  const stixValue: string | null = stix.x_opencti_ssvc_technical_impact ?? stix.extensions?.[STIX_EXT_OCTI]?.ssvc_technical_impact ?? null;
  const value = stixValue ? [stixValue] : [];
  return testStringFilter(filter, value, changeContext);
};

export const testPirScore = (stix: ReadonlyStix, filter: Filter, _changeContext?: { filterKey: string; eventContext: FilterEventContext }) => {
  // Retrieve data from the filter.
  const pirIds = filter.values.find((v) => v.key === PIR_IDS_SUBFILTER)?.values ?? [];
  const pirScoreFilter = filter.values.find((v) => v.key === PIR_SCORE_SUBFILTER);
  // Determine which PIR of the stix entity is of interest.
  // If no PIR IDs set in the filter, then we want to check on all PIR of the stix entity.
  const pirInformation: PirInformation[] | undefined = pirIds.length === 0
    ? stix.extensions[STIX_EXT_OCTI].pir_information
    : stix.extensions[STIX_EXT_OCTI].pir_information?.filter((pir: PirInformation) => pirIds.includes(pir.pir_id));

  // If at least one of the PIR matches the score filter then it's True.
  const stixValues: number[] = pirInformation?.map((pir: PirInformation) => pir.pir_score) ?? [];
  return stixValues.some((stixValue) => testNumericFilter(pirScoreFilter, stixValue));
};

type CoverageSubFilter = { key: string; values?: string[]; operator?: FilterOperator };

// Operators applied to the whole coverage list, without sub-filter
const COVERAGE_LIST_OPERATORS: string[] = [
  FilterOperator.Nil,
  FilterOperator.NotNil,
  FilterOperator.HasChanged,
  FilterOperator.NotHasChanged,
];

const testCoverageSubFilter = (coverage: StixCoverage, subFilter: CoverageSubFilter) => {
  const subFilterLogic = { operator: subFilter.operator, values: subFilter.values ?? [] };
  if (subFilter.key === COVERAGE_NAME_SUBFILTER) {
    return testStringFilter(subFilterLogic, [coverage.name]);
  }
  if (subFilter.key === COVERAGE_SCORE_SUBFILTER) {
    return testNumericFilter(subFilterLogic, coverage.score);
  }
  return false; // unknown sub-filter: never matches (the elastic filter rejects it)
};

/**
 * COVERAGE INFORMATION (has-covered relationships, security coverage results)
 * - stored as coverage_information, exported in stix as x_opencti_coverage (has-covered) or coverage (security coverage result)
 * - generic nested filter: filter.values are sub-filters on coverage_name and coverage_score,
 *   which must all match on the same coverage element, like the nested query of the elastic filter
 */
export const testCoverageInformation = (stix: ReadonlyStix, filter: Filter, changeContext?: { filterKey: string; eventContext: FilterEventContext }) => {
  const coverages: StixCoverage[] = stix.x_opencti_coverage ?? stix.coverage ?? [];
  const operator = filter.operator ?? FilterOperator.Eq;
  if (COVERAGE_LIST_OPERATORS.includes(operator)) {
    return testStringFilter({ operator, values: [] }, coverages.map((coverage) => coverage.name), changeContext);
  }
  if (operator !== FilterOperator.Eq) {
    return false; // like the elastic filter, only eq and the list operators are supported
  }
  const subFilters = (filter.values as CoverageSubFilter[]).filter((subFilter) => (subFilter.values ?? []).length > 0);
  if (subFilters.length === 0) {
    return true; // like the elastic filter, an eq filter without any sub-filter value does not filter
  }
  return coverages.some((coverage) => subFilters.every((subFilter) => testCoverageSubFilter(coverage, subFilter)));
};

export const testDescription = (stix: ReadonlyStix, filter: Filter, changeContext?: { filterKey: string; eventContext: FilterEventContext }) => {
  const stixValue: string | null = stix.description ?? stix.extensions?.[STIX_EXT_OCTI_SCO]?.description ?? null;
  const value = stixValue ? [stixValue] : [];
  return testStringFilter(filter, value, changeContext);
};

// Dates of a Security Coverage Result, exported at the top level of its stix.
// A has-covered relationship exports its last result date as x_opencti_coverage_last_result (#20949).
export const testCoverageLastResult = (stix: ReadonlyStix, filter: Filter, changeContext?: { filterKey: string; eventContext: FilterEventContext }) => {
  return testDateFilter(filter, stix.coverage_last_result ?? stix.x_opencti_coverage_last_result, changeContext);
};

export const testCoverageValidFrom = (stix: ReadonlyStix, filter: Filter, changeContext?: { filterKey: string; eventContext: FilterEventContext }) => {
  return testDateFilter(filter, stix.coverage_valid_from, changeContext);
};

export const testCoverageValidTo = (stix: ReadonlyStix, filter: Filter, changeContext?: { filterKey: string; eventContext: FilterEventContext }) => {
  return testDateFilter(filter, stix.coverage_valid_to, changeContext);
};

/**
 * TODO: This mapping could be given by the schema, like we do with stix converters
 */
const FILTER_KEY_TESTERS_MAP: Record<string, TesterFunction> = {
  // basic keys
  [IDS_FILTER]: testIds,
  [ASSIGNEE_FILTER]: testAssignee,
  [PARTICIPANT_FILTER]: testParticipant,
  [AUTHORIZED_FILTER]: testAuthorize,
  [CONFIDENCE_FILTER]: testConfidence,
  [CREATED_BY_FILTER]: testCreatedBy,
  [CREATOR_FILTER]: testCreator,
  [DETECTION_FILTER]: testDetection,
  [INDICATOR_FILTER]: testIndicatorTypes,
  [REPORT_TYPES_FILTER]: testReportTypes,
  [INCIDENT_RESPONSE_TYPES_FILTER]: testResponseTypes,
  [REQUEST_FOR_INFORMATION_TYPES_FILTER]: testRFITypes,
  [REQUEST_FOR_TAKEDOWN_TYPES_FILTER]: testRFTTypes,
  [NOTE_TYPES_FILTER]: testNoteTypes,
  [INCIDENT_TYPE_FILTER]: testIncidentType,
  [LABEL_FILTER]: testLabel,
  [MAIN_OBSERVABLE_TYPE_FILTER]: testMainObservableType,
  [MARKING_FILTER]: testMarkingFilter,
  [OBJECT_CONTAINS_FILTER]: testObjectContains,
  [PATTERN_TYPE_FILTER]: testPatternType,
  [PATTERN_FILTER]: testPattern,
  [PRIORITY_FILTER]: testPriority,
  [REVOKED_FILTER]: testRevoked,
  [SEVERITY_FILTER]: testSeverity,
  [SCORE_FILTER]: testScore,
  [TYPE_FILTER]: testEntityType,
  [WORKFLOW_FILTER]: testWorkflow,
  [CLOSING_REASON_FILTER]: testClosingReason,
  [CISA_KEV_FILTER]: testCisaKev,
  [EPSS_PERCENTILE_FILTER]: testEpssPercentile,
  [EPSS_SCORE_FILTER]: testEpssScore,
  [CVSS_BASE_SCORE_FILTER]: testCvssScore,
  [CVSS_BASE_SEVERITY_FILTER]: testCvssSeverity,
  [PIR_SCORE_FILTER]: testPirScore,
  [COVERAGE_INFORMATION_FILTER]: testCoverageInformation,
  [DESCRIPTION_FILTER]: testDescription,
  [SSVC_EXPLOITATION_FILTER]: testSsvcExploitation,
  [SSVC_AUTOMATABLE_FILTER]: testSsvcAutomatable,
  [SSVC_TECHNICAL_IMPACT_FILTER]: testSsvcTechnicalImpact,
  [COVERAGE_LAST_RESULT_FILTER]: testCoverageLastResult,
  [COVERAGE_VALID_FROM_FILTER]: testCoverageValidFrom,
  [COVERAGE_VALID_TO_FILTER]: testCoverageValidTo,

  // special keys (more complex behavior)
  [CONNECTED_TO_INSTANCE_FILTER]: testConnectedTo, // instance trigger, direct events
  [CONNECTED_TO_INSTANCE_SIDE_EVENTS_FILTER]: testConnectedToSideEvents, // instance trigger, side events
  [RELATION_FROM_FILTER]: testRelationFrom,
  [RELATION_FROM_TYPES_FILTER]: testRelationFromTypes,
  [RELATION_TO_FILTER]: testRelationTo,
  [RELATION_TO_TYPES_FILTER]: testRelationToTypes,
  [REPRESENTATIVE_FILTER]: testRepresentative,
};

export const getFullFilterKeyTestersMap = async (context: AuthContext, user: AuthUser): Promise<Record<string, TesterFunction>> => {
  const customFieldTestersMap = await getCustomFieldsStixFilterTesters(context, user);
  return { ...customFieldTestersMap, ...FILTER_KEY_TESTERS_MAP };
};
