import moment from 'moment';
import { uniq } from 'ramda';
import { buildRefRelationKey, REF_RELATION_ID_FIELDS, REL_INDEX_PREFIX, RULE_PREFIX } from '../../schema/general';
import type { AttributeDefinition, MappingDefinition } from '../../schema/attribute-definition';
import { schemaAttributesDefinition } from '../../schema/schema-attributes';
import { schemaRelationsRefDefinition } from '../../schema/schema-relationsRef';
import { type Filter, type FilterGroup, FilterMode, FilterOperator } from '../../generated/graphql';
import {
  CONTEXT_CREATED_BY_FILTER,
  CONTEXT_CREATOR_FILTER,
  CONTEXT_ENTITY_ID_FILTER,
  CONTEXT_ENTITY_TYPE_FILTER,
  CONTEXT_OBJECT_LABEL_FILTER,
  CONTEXT_OBJECT_MARKING_FILTER,
  FILTER_KEYS_WITH_ME_VALUE,
  INSTANCE_DYNAMIC_REGARDING_OF,
  INSTANCE_REGARDING_OF,
  isCustomFieldFilterKey,
  LABEL_FILTER,
  ME_FILTER_VALUE,
  MEMBERS_GROUP_FILTER,
  MEMBERS_ORGANIZATION_FILTER,
  MEMBERS_USER_FILTER,
  OPINIONS_METRICS_MAX_FILTER,
  OPINIONS_METRICS_MEAN_FILTER,
  OPINIONS_METRICS_MIN_FILTER,
  OPINIONS_METRICS_TOTAL_FILTER,
  RELATION_DYNAMIC_FROM_FILTER,
  RELATION_DYNAMIC_TO_FILTER,
  SIGHTED_BY_FILTER,
  SPECIAL_FILTER_KEYS,
  WORKFLOW_USER_FILTER,
  WORKFLOW_ORGANIZATION_FILTER,
  WORKFLOW_GROUP_FILTER,
} from './filtering-constants';
import { STIX_SIGHTING_RELATIONSHIP } from '../../schema/stixSightingRelationship';
import { STIX_CORE_RELATIONSHIPS } from '../../schema/stixCoreRelationship';
import { BadUserInputError, UnsupportedError } from '../../config/errors';
import { isNotEmptyField } from '../../database/utils';
import { isInternalId, isValidDate } from '../../schema/schemaUtils';
import { utcDate } from '../format';
import type { AuthContext, AuthUser } from '../../types/user';
import type { BasicStoreObject } from '../../types/store';
import { idLabel } from '../../schema/schema-labels';
import { INTERNAL_RELATIONSHIPS } from '../../schema/internalRelationship';
import { getMetricsAttributesNames } from '../../modules/metrics/metrics-utils';
import { isUserHasCapability, SETTINGS_SET_ACCESSES, VIRTUAL_ORGANIZATION_ADMIN } from '../access';
import { pushAll } from '../arrayUtil';

export const emptyFilterGroup: FilterGroup = {
  mode: FilterMode.And,
  filters: [],
  filterGroups: [],
};

// Filter matching entities whose boolean attribute is true
export const booleanTrueFilter = (key: string): FilterGroup => ({
  mode: FilterMode.And,
  filters: [{ key: [key], values: ['true'] }],
  filterGroups: [],
});

// ----------------------------------------------------------------------------------------------------------------------
// Basic utility functions

export const isFilterFormatCorrect = (filter: Filter) => {
  // TODO complete (regardingOf checks, nested filters checks, within/nil operators checks, etc)
  return (
    filter.key && isNotEmptyField(filter.key)
  );
};

/**
 * Tells if a filter group is in the correct format
 * (Enables to check filters are not in the old format)
 * Note that it's a shallow check; it does not recurse into the nested groups.
 * @param filterGroup
 */
const isFilterGroupFormatCorrect = (filterGroup: FilterGroup): boolean => {
  return (filterGroup.mode
    && ['and', 'or'].includes(filterGroup.mode)
    && filterGroup.filters && Array.isArray(filterGroup.filters)
    && filterGroup.filters.every((f) => isFilterFormatCorrect(f))
    && filterGroup.filterGroups && Array.isArray(filterGroup.filterGroups)
    && filterGroup.filterGroups.every((fg) => isFilterGroupFormatCorrect(fg))
  );
};

/**
 * A relative date (Elasticsearch date math) accepted in filter values: now, optionally shifted
 * by a number of units, then optionally rounded to a unit (e.g. now, now-7d, now+1M, now-1d/d).
 */
const RELATIVE_DATE_REGEX = /^now(?:(?<sign>[-+])(?<amount>\d+)(?<unit>[smhHdwMy])(?:\/(?<rounding>[smhHdwMy]))?)?$/;

// The units of a relative date, as Elasticsearch date math defines them (h and H are both hours)
const RELATIVE_DATE_UNITS: Record<string, moment.unitOfTime.DurationConstructor> = {
  s: 'second',
  m: 'minute',
  h: 'hour',
  H: 'hour',
  d: 'day',
  w: 'week',
  M: 'month',
  y: 'year',
};

/**
 * Parse a filter value as a date: an absolute date, or a relative date (see RELATIVE_DATE_REGEX).
 * A relative date is computed in UTC and rounded like Elasticsearch does, a week starting on Monday:
 * up to the end of the unit if roundUp, down to its start otherwise.
 * The returned date is invalid if the value is neither (check it with isValid()).
 */
export const parseFilterDate = (value: string, roundUp = false) => {
  const relativeDate = RELATIVE_DATE_REGEX.exec(value);
  if (!relativeDate) {
    return moment(new Date(value));
  }
  const { sign, amount, unit, rounding } = relativeDate.groups ?? {};
  const date = utcDate();
  if (sign) {
    date.add((sign === '-' ? -1 : 1) * Number(amount), RELATIVE_DATE_UNITS[unit]);
  }
  if (rounding) {
    const roundingUnit = rounding === 'w' ? 'isoWeek' : RELATIVE_DATE_UNITS[rounding];
    if (roundUp) {
      date.endOf(roundingUnit);
    } else {
      date.startOf(roundingUnit);
    }
  }
  return date;
};

/**
 * Tells if a filter group values are valid
 * (Enables to check filters won't raise an error at the query resolution)
 * Only implemented for the 'within' operator for the moment
 * @param filterGroup
 */
export const checkFilterGroupValuesSyntax = (filterGroup: FilterGroup) => {
  // 'within' operator
  const withinFilters = filterGroup.filters.filter((f) => f.operator === FilterOperator.Within);
  withinFilters.forEach((f) => {
    const { values } = f;
    if (values.length !== 2) {
      throw UnsupportedError('A filter with "within" operator must have 2 values', { filter: f });
    }
    if (values.some((v) => v === null || v === '')) {
      throw UnsupportedError('A filter with "within" operator must have 2 values', { filter: f });
    }
    if (values.some((v) => !RELATIVE_DATE_REGEX.test(v) && !isValidDate(v))) {
      throw UnsupportedError('The values for filter with "within" operator are not valid: you should provide a datetime or a valid relative date.', { filter: f });
    }
  });
  // recursively check the syntax of sub filter groups
  filterGroup.filterGroups.forEach((fg) => checkFilterGroupValuesSyntax(fg));
};

// The operators whose values are parsed by the engine with the type of the attribute (eq if there is no operator)
const TYPED_VALUE_OPERATORS = [
  FilterOperator.Eq,
  FilterOperator.NotEq,
  FilterOperator.Match,
  FilterOperator.Gt,
  FilterOperator.Gte,
  FilterOperator.Lt,
  FilterOperator.Lte,
  FilterOperator.Within,
];

// The date formats of the engine: epoch_millis (int64), strict_date_optional_time (only the year is mandatory,
// the zone is an offset within ±18:00 or a name) and the operations of date math, after now or an absolute date followed by ||
const EPOCH_MILLIS_REGEX = /^-?\d+(?:\.\d*)?$/;
const MIN_INT64 = BigInt('-9223372036854775808');
const MAX_INT64 = BigInt('9223372036854775807');
const DATE_OPTIONAL_TIME_REGEX = /^-?(\d{4}(?:-\d{2}){0,2})(?:T(?:(?:[01]\d|2[0-3])(?::[0-5]\d){0,2}(?:[.,]\d{1,9})?(?:[-+](?:(?:0\d|1[0-7])(?::?[0-5]\d){0,2}|18(?::?00){0,2})|[A-Z][\w/+:-]*)?)?)?$/;
const DATE_MATH_OPERATIONS_REGEX = /^(?:[-+]\d*[yMwdhHms]|\/1?[yMwdhHms])*$/;

const isEpochMillis = (value: string) => {
  if (!EPOCH_MILLIS_REGEX.test(value)) {
    return false;
  }
  const intPart = BigInt(value.split('.')[0]);
  return intPart >= MIN_INT64 && intPart <= MAX_INT64;
};

const isAbsoluteDate = (value: string) => {
  const day = DATE_OPTIONAL_TIME_REGEX.exec(value)?.[1];
  return isEpochMillis(value) || moment.utc(day ?? '', ['YYYY', 'YYYY-MM', 'YYYY-MM-DD'], true).isValid();
};

/**
 * Tells if the engine can parse a filter value as a date (the name of the zone is not checked).
 * API clients can use any format of the engine, so this accepts more than isValidDate and RELATIVE_DATE_REGEX.
 */
const isEngineDate = (value: string) => {
  if (value.startsWith('now')) {
    return DATE_MATH_OPERATIONS_REGEX.test(value.slice('now'.length));
  }
  const parts = value.split('||');
  if (parts.length > 2) {
    return false;
  }
  const [date, operations = ''] = parts;
  return isAbsoluteDate(date) && DATE_MATH_OPERATIONS_REGEX.test(operations);
};

/**
 * Check the values of a filter on a date attribute: the engine fails on a value that it cannot parse.
 * Only the strings are checked: internal filters can have numbers, and null is an open bound.
 */
export const checkDateFilterValues = (filter: Filter) => {
  if (!TYPED_VALUE_OPERATORS.includes(filter.operator ?? FilterOperator.Eq)) {
    return;
  }
  if (filter.values.some((v) => typeof v === 'string' && v !== 'EXISTS' && !isEngineDate(v))) {
    throw BadUserInputError(`Incorrect filter values: ${filter.key} expects a date`, { filter });
  }
};

const isDateFilterKey = (key: string): boolean => {
  const [root, ...segments] = key.split('.');
  let current: AttributeDefinition | MappingDefinition | undefined = schemaAttributesDefinition.getAttributeByName(root);
  for (const segment of segments) {
    if (!current || current.type !== 'object' || (current.format !== 'standard' && current.format !== 'nested')) {
      return false;
    }
    current = current.mappings.find((m) => m.name === segment);
  }
  return current?.type === 'date';
};

/**
 * Check the values of the filters on the date attributes of the schema (the custom fields are checked when they are resolved)
 */
const checkFilterGroupDateValues = (filterGroup: FilterGroup) => {
  filterGroup.filters
    .filter((f) => [f.key].flat().some((k) => isDateFilterKey(k)))
    .forEach((f) => checkDateFilterValues(f));
  filterGroup.filterGroups.forEach((fg) => checkFilterGroupDateValues(fg));
};

/**
 * Tells if a filter group contains at least 1 filter or nested filter group
 * Note that it's a shallow check; it does not recurse into the nested groups.
 * @param filterGroup
 */
export const isFilterGroupNotEmpty = (filterGroup?: FilterGroup) => {
  return filterGroup
    && (
      (filterGroup.filters && filterGroup.filters.length > 0)
      || (filterGroup.filterGroups && filterGroup.filterGroups.length > 0)
    );
};

/**
 * return the filter corresponding to the specified key (and operator if it is specified)
 * among a list of filters
 */
export const findFiltersFromKey = (filtersList: Filter[], key: string, operator: FilterOperator | null = null) => {
  const foundFilters = [];
  for (let index = 0; index < filtersList.length; index += 1) {
    const filter = filtersList[index];
    if (filter.key.includes(key)) {
      if (operator && filter.operator === operator) {
        foundFilters.push(filter);
      }
      if (!operator) {
        foundFilters.push(filter);
      }
    }
  }
  return foundFilters;
};

/**
 * Recursively build an array containing all the keys inside a FilterGroup and its nested groups, and returns it.
 * @param filterGroup
 */
export const extractFilterKeys = (filterGroup: FilterGroup): string[] => {
  let keys = filterGroup.filters.map((f) => f.key).flat() ?? [];
  if (filterGroup.filterGroups && filterGroup.filterGroups.length > 0) {
    keys = keys.concat(filterGroup.filterGroups.map((group) => extractFilterKeys(group)).flat());
  }
  return keys;
};

/**
 * extract all the filters from a filter group for specified keys
 */
export const extractFiltersFromGroup = (inputFilters: FilterGroup, keysToKeep: string[]): Filter[] => {
  const { filters = [], filterGroups = [] } = inputFilters;
  const filteredFilters = filters.filter((f) => (Array.isArray(f.key) ? f.key.some((k) => keysToKeep.includes(k)) : keysToKeep.includes(f.key)));
  pushAll(filteredFilters, filterGroups.map((group) => extractFiltersFromGroup(group, keysToKeep)).flat());
  return filteredFilters;
};

/**
 * extract all the values (ids) from a filter group
 * if key is specified: extract all the values corresponding to the specified keys
 * if key is specified and reverse=true: extract all the ids NOT corresponding to any key
 * if lookInDynamicFilters = true: also extract values corresponding to the key in dynamic filters
 */
export const extractFilterGroupValues = (
  inputFilters: FilterGroup,
  key: string | string[] | null = null,
  reverse = false,
  lookInDynamicFilters = false,
): string[] => {
  const keysToKeep = Array.isArray(key) ? key : [key];
  if (lookInDynamicFilters) {
    pushAll(keysToKeep, [INSTANCE_DYNAMIC_REGARDING_OF, RELATION_DYNAMIC_TO_FILTER, RELATION_DYNAMIC_FROM_FILTER]);
  }
  const { filters = [], filterGroups = [] } = inputFilters;
  let filteredFilters: Filter[];
  if (key) {
    filteredFilters = reverse
      // we prefer to handle single key and multi keys here, but theoretically it should be arrays every time
      ? filters.filter((f) => (Array.isArray(f.key) ? f.key.every((k) => !keysToKeep.includes(k)) : !keysToKeep.includes(f.key)))
      : filters.filter((f) => (Array.isArray(f.key) ? f.key.some((k) => keysToKeep.includes(k)) : keysToKeep.includes(f.key)));
  } else {
    filteredFilters = filters;
  }

  const ids: string[] = [];
  // we need to extract the ids that need representatives resolution
  filteredFilters.forEach((f) => {
    // regardingOf key is a composite filter id+type, values are [{ key: 'id', ...}, { key: 'relationship_type', ... }]
    if (f.key.includes(INSTANCE_REGARDING_OF)) {
      const regardingIds = f.values.find((v) => v.key === 'id')?.values ?? [];
      pushAll(ids, regardingIds);
    } else if (f.key.includes(INSTANCE_DYNAMIC_REGARDING_OF)) {
      // values of 'dynamic' subfilter are filters we should look for
      const dynamicValues = f.values.find((v) => v.key === 'dynamic')?.values ?? [];
      const dynamicIds = dynamicValues.map((v: FilterGroup) => extractFilterGroupValues(v, key, reverse)).flat();
      pushAll(ids, dynamicIds);
      ids.push('dynamic');
    } else if (f.key.includes(RELATION_DYNAMIC_FROM_FILTER) || f.key.includes(RELATION_DYNAMIC_TO_FILTER)) {
      // values are filters we should look for
      const dynamicIds = f.values.map((v) => extractFilterGroupValues(v, key, reverse)).flat();
      pushAll(ids, dynamicIds);
      ids.push('dynamic');
    } else {
      // Only push actual string values; skip complex sub-filter objects
      // (e.g. coverage_information, pir_score filters have object values)
      pushAll(ids, f.values.filter((v: unknown) => typeof v === 'string'));
    }
  });
  // recurse on filter groups
  if (filterGroups.length > 0) {
    pushAll(ids, filterGroups.map((group) => extractFilterGroupValues(group, key, reverse)).flat());
  }
  return uniq(ids);
};

/**
 * extract all the values (dynamic filters) from a filter group
 * if key is specified: extract all the values corresponding to the specified keys
 * if key is specified and reverse=true: extract all the ids NOT corresponding to any key
 */
export const extractDynamicFilterGroupValues = (inputFilters: FilterGroup, key: string | string[] | null = null, reverse = false): FilterGroup[] => {
  const keysToKeep = Array.isArray(key) ? key : [key];
  const { filters = [], filterGroups = [] } = inputFilters;
  let filteredFilters: Filter[];
  if (key) {
    filteredFilters = reverse
    // we prefer to handle single key and multi keys here, but theoretically it should be arrays every time
      ? filters.filter((f) => (Array.isArray(f.key) ? f.key.every((k) => !keysToKeep.includes(k)) : !keysToKeep.includes(f.key)))
      : filters.filter((f) => (Array.isArray(f.key) ? f.key.some((k) => keysToKeep.includes(k)) : keysToKeep.includes(f.key)));
  } else {
    filteredFilters = filters;
  }
  const ids: FilterGroup[] = [];
  // we need to extract the ids that need representatives resolution
  filteredFilters.forEach((f) => {
    if (f.key.includes(INSTANCE_DYNAMIC_REGARDING_OF) || f.key.includes(RELATION_DYNAMIC_FROM_FILTER) || f.key.includes(RELATION_DYNAMIC_TO_FILTER)) {
      pushAll(ids, f.values);
    }
  });
  // recurse on filter groups
  if (filterGroups.length > 0) {
    pushAll(ids, filterGroups.map((group) => extractDynamicFilterGroupValues(group, key, reverse)).flat());
  }
  return ids;
};

/**
 * clear selected key(s) from filters
 */
export const clearKeyFromFilterGroup = (inputFilters: FilterGroup, key: string | string[]): FilterGroup => {
  const keysToRemove = Array.isArray(key) ? key : [key];
  const { filters = [], filterGroups = [] } = inputFilters;
  const filteredFilters = filters.filter((f) => (Array.isArray(f.key) ? f.key.every((k) => !keysToRemove.includes(k)) : !keysToRemove.includes(f.key)));
  let filteredFilterGroups: FilterGroup[] = [];
  if (filterGroups.length > 0) {
    filteredFilterGroups = filterGroups.map((group) => clearKeyFromFilterGroup(group, key));
  }
  return { filters: filteredFilters, filterGroups: filteredFilterGroups, mode: inputFilters.mode };
};

/**
 * Construct a filter: filterGroup AND (new filter constructed from key, values, operator and mode)
 * If the input filterGroup is not defined, it will return a new filterGroup with only the added filter (and / or).
 * Note that this function does input coercion, accepting string[] and string alike
 */
export const addFilter = (filterGroup: FilterGroup | undefined | null, newKey: string | string[], newValues: string | string[] | undefined | null, operator = 'eq', localMode = 'or'): FilterGroup => {
  const keyArray = Array.isArray(newKey) ? newKey : [newKey];
  let valuesArray: string[] = [];
  if (newValues) {
    valuesArray = Array.isArray(newValues) ? newValues : [newValues];
  }
  return {
    mode: FilterMode.And,
    filters: [
      {
        key: keyArray,
        values: valuesArray,
        operator,
        mode: localMode,
      },
    ],
    filterGroups: filterGroup && isFilterGroupNotEmpty(filterGroup) ? [filterGroup] : [],
  } as FilterGroup;
};

const replaceFilterKeyInFilter = (filter: Filter, oldKey: string, newKey: string): Filter => {
  return {
    ...filter,
    key: filter.key.map((k) => (k === oldKey ? newKey : k)),
  };
};

/**
 * Parse recursively a filterg group and replace all occurrences of a filter key with a new key
 * @param filterGroup
 * @param oldKey
 * @param newKey
 */
export const replaceFilterKey = (filterGroup: FilterGroup, oldKey: string, newKey: string): FilterGroup => {
  return {
    ...filterGroup,
    filters: filterGroup.filters.map((f) => replaceFilterKeyInFilter(f, oldKey, newKey)),
    filterGroups: filterGroup.filterGroups.map((fg) => replaceFilterKey(fg, oldKey, newKey)),
  };
};

// ----------------------------------------------------------------------------------------------------------------------
// Filter adaptation

// map of the special filtering keys that should be converted
// the first element of the map is the frontend key
// the second element is the converted key used in backend
const specialFilterKeysConvertor = new Map([
  [SIGHTED_BY_FILTER, buildRefRelationKey(STIX_SIGHTING_RELATIONSHIP)],
  [OPINIONS_METRICS_MEAN_FILTER, 'opinions_metrics.mean'],
  [OPINIONS_METRICS_MAX_FILTER, 'opinions_metrics.max'],
  [OPINIONS_METRICS_MIN_FILTER, 'opinions_metrics.min'],
  [OPINIONS_METRICS_TOTAL_FILTER, 'opinions_metrics.total'],
  [CONTEXT_ENTITY_ID_FILTER, 'context_data.id'],
  [CONTEXT_ENTITY_TYPE_FILTER, 'context_data.entity_type'],
  [CONTEXT_CREATOR_FILTER, 'context_data.creator_ids'],
  [CONTEXT_CREATED_BY_FILTER, 'context_data.created_by_ref_id'],
  [CONTEXT_OBJECT_MARKING_FILTER, 'rel_object-marking.internal_id'],
  [CONTEXT_OBJECT_LABEL_FILTER, 'context_data.labels_ids'],
  [MEMBERS_USER_FILTER, 'user_id'],
  [MEMBERS_GROUP_FILTER, 'group_ids'],
  [MEMBERS_ORGANIZATION_FILTER, 'organization_ids'],
  [WORKFLOW_USER_FILTER, 'user_id'],
  [WORKFLOW_GROUP_FILTER, 'group_ids'],
  [WORKFLOW_ORGANIZATION_FILTER, 'organization_ids'],
]);

/**
 * Return a filterGroup where all special keys (rel refs) have been converted from frontend format to backend format
 * @param filterGroup
 */
export const convertRelationRefsFilterKeys = (filterGroup: FilterGroup): FilterGroup => {
  if (isFilterGroupNotEmpty(filterGroup)) {
    const { filters = [], filterGroups = [] } = filterGroup;
    const newFiltersContent: Filter[] = [];
    const newFilterGroups: FilterGroup[] = [];
    if (filterGroups.length > 0) {
      for (let i = 0; i < filterGroups.length; i += 1) {
        const group = filterGroups[i];
        const convertedGroup = convertRelationRefsFilterKeys(group);
        newFilterGroups.push(convertedGroup);
      }
    }
    filters.forEach((f) => {
      const filterKeys = Array.isArray(f.key) ? f.key : [f.key];
      const convertedFilterKeys = filterKeys
        .map((key) => specialFilterKeysConvertor.get(key) ?? key) //  convert special keys
        .map((key) => (STIX_CORE_RELATIONSHIPS.includes(key) ? buildRefRelationKey(key, '*') : key)) // convert relation keys -> rel_X or keep key
        .map((key) => (INTERNAL_RELATIONSHIPS.includes(key) ? buildRefRelationKey(key, '*') : key)) // convert internal relation keys -> rel_X or keep key
        .map((key) => [key, schemaRelationsRefDefinition.getDatabaseName(key) ?? '']) // fetch eventual ref database names
        .map(([key, name]) => (name ? buildRefRelationKey(name, '*') : key)); // convert databaseName if exists or keep initial key if not
      newFiltersContent.push({ ...f, key: convertedFilterKeys });
    });
    return {
      mode: filterGroup.mode,
      filters: newFiltersContent,
      filterGroups: newFilterGroups,
    };
  }
  // empty -> untouched
  return filterGroup;
};

// input: an array of relations names
// return an array of the converted names in the rel_'database_name' format
const getConvertedRelationsNames = (relationNames: string[]) => {
  const convertedRelationsNames = relationNames.map((relationName) => `${REL_INDEX_PREFIX}${relationName}`);
  convertedRelationsNames.push(`${REL_INDEX_PREFIX}*`); // means 'all the relations'
  return convertedRelationsNames;
};

/**
 * Extract the filter keys values of a FilterGroup
 */
export const extractFilterKeyValues = (filterKey: string, filterGroup: FilterGroup) => {
  const values: string[] = [];
  const filtersResult = { ...filterGroup };
  filtersResult.filters.forEach((filter) => {
    const { key } = filter;
    const arrayKeys = Array.isArray(key) ? key : [key];
    if (arrayKeys.includes(filterKey)) {
      pushAll(values, filter.values);
    }
  });
  filtersResult.filterGroups.forEach((fg) => {
    const vals = extractFilterKeyValues(filterKey, fg);
    pushAll(values, vals);
  });
  return values;
};

/**
 * Replace @me by the user id in filter whose values can contain user ids, and replace eventual label values with label ids
 */
export const replaceEnrichValuesInFilters = (filterGroup: FilterGroup, userId: string, resolvedLabels: Record<string, string>): FilterGroup => {
  const newFilters = filterGroup.filters.map((filter) => {
    const { key } = filter;
    const arrayKeys = Array.isArray(key) ? key : [key];
    let newFilterValues = filter.values;
    if (arrayKeys.some((filterKey) => FILTER_KEYS_WITH_ME_VALUE.includes(filterKey))) {
      // replace @me value with the id of the user
      if (filter.values.includes(ME_FILTER_VALUE)) {
        newFilterValues = filter.values.map((v) => (v === ME_FILTER_VALUE ? userId : v));
      }
    }
    if (arrayKeys.includes(LABEL_FILTER)) {
      // replace labels values by the associated label id
      const labelValues = [];
      for (let i = 0; i < filter.values.length; i += 1) {
        const labelValue = filter.values[i];
        if (resolvedLabels[labelValue]) {
          labelValues.push(resolvedLabels[labelValue]);
        } else {
          labelValues.push(labelValue);
        }
      }
      newFilterValues = labelValues;
    }
    return {
      ...filter,
      values: newFilterValues,
    };
  });
  // recursivity on the filter groups
  let newFilterGroups: FilterGroup[] = [];
  if (filterGroup.filterGroups.length > 0) {
    newFilterGroups = filterGroup.filterGroups.map((fg) => replaceEnrichValuesInFilters(fg, userId, resolvedLabels));
  }
  return {
    ...filterGroup,
    filters: newFilters,
    filterGroups: newFilterGroups,
  };
};

let availableKeysCache: Set<string>;
const getAvailableKeys = () => {
  if (!availableKeysCache) {
    const availableAttributes = schemaAttributesDefinition.getAllAttributesNames();
    const availableRefRelations = schemaRelationsRefDefinition.getAllInputNames();
    const availableConvertedRefRelations = getConvertedRelationsNames(schemaRelationsRefDefinition.getAllDatabaseName());
    const availableConvertedStixCoreRelationships = getConvertedRelationsNames(STIX_CORE_RELATIONSHIPS);
    const availableConvertedInternalRelations = getConvertedRelationsNames(INTERNAL_RELATIONSHIPS);
    const availableConvertedMetrics = getMetricsAttributesNames();
    const availableKeys = availableAttributes
      .concat(availableRefRelations)
      .concat(availableConvertedRefRelations)
      .concat(STIX_CORE_RELATIONSHIPS)
      .concat(availableConvertedStixCoreRelationships)
      .concat(INTERNAL_RELATIONSHIPS)
      .concat(availableConvertedInternalRelations)
      .concat(SPECIAL_FILTER_KEYS)
      .concat(availableConvertedMetrics);
    availableKeysCache = new Set(availableKeys);
  }
  return availableKeysCache;
};

// A filter key segment (once split on '.') must only contain characters that are legit in a
// schema attribute / relation / sub-field name.
const FILTER_KEY_SEGMENT_ALLOWED_CHARS_REGEX = /^[A-Za-z0-9_*-]+$/;

/**
 * Check the filter keys exist in the schema
 */
const checkFilterKeys = (filterGroup: FilterGroup) => {
  // TODO improvement: check filters keys correspond to the entity types if types is given
  const allKeys = extractFilterKeys(filterGroup);
  const malformedKeys = allKeys.filter((k) => k.split('.').some((segment) => !FILTER_KEY_SEGMENT_ALLOWED_CHARS_REGEX.test(segment)));
  if (malformedKeys.length > 0) {
    throw BadUserInputError('Incorrect filter keys containing invalid characters', { keys: malformedKeys });
  }
  const incorrectKeys = allKeys
    .map((k) => k.split('.')[0])
    .filter((k) => !(getAvailableKeys().has(k)
      || k.startsWith(RULE_PREFIX)
      || getMetricsAttributesNames().includes(k)
      || isCustomFieldFilterKey(k)
    ));

  if (incorrectKeys.length > 0) {
    throw BadUserInputError('Incorrect filter keys not existing in any schema definition', { keys: incorrectKeys });
  }
};

const CONTEXT_DATA_KEY = 'context_data';
const ALL_RELATIONS_KEY = `${REL_INDEX_PREFIX}*`;
const RELATION_KEY_SUB_FIELDS = ['*', ...REF_RELATION_ID_FIELDS];

// Attribute names declared non filterable, for every definition carrying the name (relation refs and special keys excluded)
let nonFilterableNamesCache: Set<string>;
let attributesByNameCache: Map<string, AttributeDefinition[]>;
const getAttributesByName = (): Map<string, AttributeDefinition[]> => {
  if (!attributesByNameCache) {
    const byName = new Map<string, AttributeDefinition[]>();
    Object.values(schemaAttributesDefinition.attributes).forEach((typeAttributes) => {
      typeAttributes.forEach((attribute, name) => {
        byName.set(name, [...(byName.get(name) ?? []), attribute]);
      });
    });
    attributesByNameCache = byName;
  }
  return attributesByNameCache;
};
export const getNonFilterableAttributeNames = (): Set<string> => {
  if (!nonFilterableNamesCache) {
    const keepFilterable = new Set<string>([
      // identifier keys are always usable to look elements up
      'id',
      'internal_id',
      'standard_id',
      'external_id',
      'main_entity_id',
      // the workbench resolves entities by their aliases
      'aliases',
      'x_opencti_aliases',
      // plain values used by the API clients to look elements up
      'lang',
      'result_name',
      // instance triggers are looked up by the ids of their filters
      'filters',
      // draft lists are filtered on the drafts containing the elements
      'draft_ids',
      // history and activity are filtered on the data of the event (context_data.id, context_data.entity_type...)
      CONTEXT_DATA_KEY,
      ...SPECIAL_FILTER_KEYS,
      ...schemaRelationsRefDefinition.getAllInputNames(),
      ...getConvertedRelationsNames(schemaRelationsRefDefinition.getAllDatabaseName()),
    ]);
    const names = new Set<string>();
    getAttributesByName().forEach((attributes, name) => {
      if (!attributes.some((attribute) => attribute.isFilterable) && !keepFilterable.has(name)) {
        names.add(name);
      }
    });
    nonFilterableNamesCache = names;
  }
  return nonFilterableNamesCache;
};

// Filter keys only usable by users managing accesses or organizations
export const RESTRICTED_FILTER_KEYS = ['user_email'];

export const isHistoryRawInputKey = (key: string) => key === 'context_data.input' || key.startsWith('context_data.input.');

// rel_<relation>[.internal_id|.inferred_id|.*], or rel_* for all the relations: the only keys where a wildcard is expected
const isRelationKeyPathFilterable = (rootKey: string, subPath: string[]) => {
  const isKnownRoot = rootKey === ALL_RELATIONS_KEY || (!rootKey.includes('*') && getAvailableKeys().has(rootKey));
  if (!isKnownRoot) {
    return false;
  }
  return subPath.length === 0 || (subPath.length === 1 && RELATION_KEY_SUB_FIELDS.includes(subPath[0]));
};

// Walk the sub-fields of the object attributes: every segment must resolve to a filterable mapping
const isSubPathFilterable = (rootKey: string, subPath: string[]) => {
  let candidates: (AttributeDefinition | MappingDefinition)[] = getAttributesByName().get(rootKey) ?? [];
  for (let index = 0; index < subPath.length; index += 1) {
    const parents = candidates.filter((candidate) => candidate.type === 'object' && 'mappings' in candidate && candidate.mappings.length > 0);
    if (parents.length === 0) {
      // not an object with declared sub-fields (unknown keys are checked with the schema later)
      return true;
    }
    const segment = subPath[index];
    const children = parents.flatMap((parent) => ('mappings' in parent ? parent.mappings.filter((mapping) => mapping.name === segment) : []));
    if (!children.some((child) => child.isFilterable)) {
      return false;
    }
    candidates = children;
  }
  return true;
};

const isApiFilterKeyPathFilterable = (key: string) => {
  // special keys can carry a path (authorized_members.id...)
  if (SPECIAL_FILTER_KEYS.includes(key)) {
    return true;
  }
  const [rootKey, ...subPath] = key.split('.');
  if (rootKey.startsWith(REL_INDEX_PREFIX)) {
    return isRelationKeyPathFilterable(rootKey, subPath);
  }
  // a wildcard could select sub-fields that are not filterable
  if (key.includes('*')) {
    return false;
  }
  // the data of the history events is filterable, except their raw inputs
  if (rootKey === CONTEXT_DATA_KEY) {
    return subPath.length > 0 && !isHistoryRawInputKey(key);
  }
  if (getNonFilterableAttributeNames().has(rootKey)) {
    return false;
  }
  return isSubPathFilterable(rootKey, subPath);
};

/**
 * Check a filter key coming from the API: the attribute (and every sub-field of its path) must be filterable
 * and the key not restricted for the user.
 * Internal code filters are not concerned (see checkFilterKeys).
 */
// The public API fields can be called without any user: such a caller has no capability
type ApiFilterUser = AuthUser | null | undefined;

const checkRestrictedKey = (user: ApiFilterUser, key: string) => {
  const rootKey = key.split('.')[0];
  if (RESTRICTED_FILTER_KEYS.includes(rootKey)
    && (!user || (!isUserHasCapability(user, SETTINGS_SET_ACCESSES) && !isUserHasCapability(user, VIRTUAL_ORGANIZATION_ADMIN)))) {
    throw BadUserInputError('Restricted filter keys', { keys: [key] });
  }
};

export const checkApiFilterKey = (user: ApiFilterUser, key: string) => {
  if (typeof key !== 'string' || key.length === 0) {
    throw BadUserInputError('Invalid filter key format', { keys: [key] });
  }
  if (!isApiFilterKeyPathFilterable(key)) {
    throw BadUserInputError('Incorrect filter keys not filterable', { keys: [key] });
  }
  checkRestrictedKey(user, key);
};

/**
 * Check the field of a distribution. The dashboards let users pick any attribute of the schema,
 * so the field is not required to be filterable: only the keys restricted for the user are refused.
 */
export const checkApiDistributionField = (user: ApiFilterUser, field: string) => {
  if (typeof field !== 'string' || field.length === 0) {
    throw BadUserInputError('Invalid distribution field', { keys: [field] });
  }
  checkRestrictedKey(user, field);
};

// Filter values can embed filter groups (dynamic filters) or sub-filters ({ key, values }, for instance regardingOf)
const checkApiFilterValues = (user: ApiFilterUser, values: unknown[]) => {
  values.forEach((value) => {
    if (value && typeof value === 'object') {
      const nested = value as { filters?: unknown; key?: unknown; values?: unknown };
      if (Array.isArray(nested.filters)) {
        checkApiFilterGroup(user, value as FilterGroup);
      } else if (Array.isArray(nested.values)) {
        checkApiFilterValues(user, nested.values);
      }
    }
  });
};

/**
 * Check every key of an API filter group, including the groups nested in filter values.
 */
export const checkApiFilterGroup = (user: ApiFilterUser, filterGroup: FilterGroup | null | undefined) => {
  if (!filterGroup) return;
  // Stored values are free JSON: a malformed group is a bad input, not an internal error
  const filters = filterGroup.filters ?? [];
  const filterGroups = filterGroup.filterGroups ?? [];
  if (!Array.isArray(filters) || !Array.isArray(filterGroups)) {
    throw BadUserInputError('Invalid filter group format');
  }
  filters.forEach((filter) => {
    if (!filter || typeof filter !== 'object') {
      throw BadUserInputError('Invalid filter group format');
    }
    const keys: unknown[] = Array.isArray(filter.key) ? filter.key : [filter.key];
    if (keys.some((key) => typeof key !== 'string' || key.length === 0)) {
      throw BadUserInputError('Invalid filter key format');
    }
    (keys as string[]).forEach((key) => checkApiFilterKey(user, key));
    const values = filter.values ?? [];
    if (!Array.isArray(values)) {
      throw BadUserInputError('Invalid filter group format');
    }
    checkApiFilterValues(user, values);
  });
  filterGroups.forEach((group) => checkApiFilterGroup(user, group));
};

/**
 * Check the filters stored as a JSON string (retention rules, feeds, collections, background tasks...)
 * with the user who writes them, because the server executes them later.
 * Empty and unparsable values are ignored: they cannot be executed.
 */
export const checkApiFilterGroupString = (user: ApiFilterUser, filters: string | null | undefined) => {
  if (!filters) return;
  let parsedFilters: FilterGroup;
  try {
    parsedFilters = JSON.parse(filters);
  } catch {
    return;
  }
  checkApiFilterGroup(user, parsedFilters);
};

export const checkFiltersFormat = (filterGroup: FilterGroup) => {
  // detect filters in the old format or in a bad format
  if (!isFilterGroupFormatCorrect(filterGroup)) {
    throw UnsupportedError('Incorrect filters format', { filter: JSON.stringify(filterGroup) });
  }
  // check values are in a correct syntax
  checkFilterGroupValuesSyntax(filterGroup);
};

export const checkFiltersValidity = (filterGroup: FilterGroup, noFiltersChecking = false) => {
  // check filters syntax
  checkFiltersFormat(filterGroup);
  // check filters keys exist in schema
  if (!noFiltersChecking && isFilterGroupNotEmpty(filterGroup)) {
    checkFilterKeys(filterGroup);
  }
  // check the engine can parse the values of date filters
  if (isFilterGroupNotEmpty(filterGroup)) {
    checkFilterGroupDateValues(filterGroup);
  }
};

const BASE_FORCE_LABEL = '{{byName}}=';
const computeFilterLabelMap = async (
  context: AuthContext,
  user: AuthUser,
  inputFilterGroup: FilterGroup,
  idsFinder: (context: AuthContext, user: AuthUser, ids: string[], opts: any) => Promise<Record<string, BasicStoreObject>>,
) => {
  const resolvedLabels: Record<string, string> = {};
  const labelFilterValues = extractFilterKeyValues(LABEL_FILTER, inputFilterGroup);
  const isLabelsByText = labelFilterValues.filter((val) => !isInternalId(val)).length > 0;
  const isForceLabel = (label: string) => label.startsWith(BASE_FORCE_LABEL);
  const prepareLabel = (label: string) => {
    return label.startsWith(BASE_FORCE_LABEL) ? label.substring(BASE_FORCE_LABEL.length) : label;
  };
  const generateId = (val: string) => idLabel(prepareLabel(val), isForceLabel(val));
  if (isLabelsByText) {
    const labelByIds = labelFilterValues.map((val) => generateId(val));
    const mapLabels = await idsFinder(context, user, labelByIds, { toMap: true, mapWithAllIds: true });
    for (let index = 0; index < labelFilterValues.length; index += 1) {
      const labelFilterValue = labelFilterValues[index];
      resolvedLabels[labelFilterValue] = mapLabels[generateId(labelFilterValue)]?.internal_id;
    }
  }
  return resolvedLabels;
};

export type FiltersIdsFinder = (context: AuthContext, user: AuthUser, ids: string[], opts: any) => Promise<Record<string, BasicStoreObject>>;
/**
 * Go through all keys in a filter group to:
 * - check that the key is available with respect to the schema, throws an Error if not
 * - convert relation refs key if any
 */
export const checkAndConvertFilters = async (
  context: AuthContext,
  user: AuthUser,
  inputFilterGroup: FilterGroup | null | undefined,
  userId: string,
  idsFinder: FiltersIdsFinder,
  opts: { noFiltersChecking?: boolean; noFiltersConvert?: boolean } = {},
) => {
  if (!inputFilterGroup) {
    return undefined;
  }
  // 01. check filters validity
  const { noFiltersChecking = false, noFiltersConvert = false } = opts;
  checkFiltersValidity(inputFilterGroup, noFiltersChecking);
  // 02. If label filtered by name, try to resolve it.
  const resolvedLabels: Record<string, string> = await computeFilterLabelMap(context, user, inputFilterGroup, idsFinder);
  // 03. replace dynamic @me value and label values
  const filterGroup = replaceEnrichValuesInFilters(inputFilterGroup, userId, resolvedLabels);
  // 04. convert relation refs
  if (!noFiltersChecking && !noFiltersConvert && isFilterGroupNotEmpty(inputFilterGroup)) {
    return convertRelationRefsFilterKeys(filterGroup);
  }
  // nothing to convert
  return filterGroup;
};

/**
 * Go through all keys in a filter group and foreach keys is in keysToReplace:
 * - replace the values of the filter by the associated id in the map
 * - if no id has been found in the map for the filter values, remove the filter
 */
export const filtersEntityIdsMappingResult = (inputFilters: FilterGroup, keysToReplace: string[], valuesIdsMap: Map<string, string | null>) => {
  let newFilters = inputFilters.filters;
  let newFilterGroups = inputFilters.filterGroups;
  if (isFilterGroupNotEmpty(inputFilters)) {
    // replace the values by their ids
    newFilters = inputFilters.filters.map((f) => {
      const key = Array.isArray(f.key) ? f.key[0] : f.key;
      if (keysToReplace.includes(key)) {
        if (key === INSTANCE_REGARDING_OF) {
          const valuesIds = f.values.filter((v) => v.key === 'id').map((v) => v.values).flat();
          const resolvedValuesIds = valuesIds.map((v) => valuesIdsMap.get(v)).filter((v) => !!v);
          if (resolvedValuesIds.length > 0) {
            f.values = [
              ...f.values.filter((v) => v.key !== 'id'),
              { key: 'id', values: resolvedValuesIds },
            ];
          } else {
            f.values = [
              ...f.values.filter((v) => v.key !== 'id'),
            ];
          }
        } else {
          f.values = f.values
            .map((v) => valuesIdsMap.get(v))
            .filter((v) => !!v);
        }
      }
      const shouldRemoveFilter = f.values.length === 0 && f.operator && !['nil', 'not_nil'].includes(f.operator);
      if (shouldRemoveFilter) { // remove filters of keysToReplace with values not resolved
        return null;
      }
      return f;
    }).filter((f) => !!f);
    newFilterGroups = inputFilters.filterGroups.map((fg) => filtersEntityIdsMappingResult(fg, keysToReplace, valuesIdsMap));
  }
  return {
    ...inputFilters,
    filters: newFilters,
    filterGroups: newFilterGroups,
  };
};

// TODO: remove when dynamicFrom & dynamicTo are removed from widgets and only handled in filters
export const addDynamicFromAndToToFilters = (args: any): FilterGroup | undefined | null => {
  const { filters, dynamicFrom, dynamicTo } = args;
  let finalFilters = filters;
  if (dynamicFrom && isFilterGroupNotEmpty(dynamicFrom)) {
    finalFilters = addFilter(finalFilters, RELATION_DYNAMIC_FROM_FILTER, dynamicFrom);
  }
  if (dynamicTo && isFilterGroupNotEmpty(dynamicTo)) {
    finalFilters = addFilter(finalFilters, RELATION_DYNAMIC_TO_FILTER, dynamicTo);
  }
  return finalFilters;
};
