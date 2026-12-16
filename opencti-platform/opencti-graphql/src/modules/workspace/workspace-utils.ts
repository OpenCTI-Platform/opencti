import * as R from 'ramda';
import type { AuthContext, AuthUser } from '../../types/user';
import type { Filter, FilterGroup } from '../../generated/graphql';
import type { BasicStoreObject } from '../../types/store';
import { internalFindByIds } from '../../database/middleware-loader';
import { INSTANCE_DYNAMIC_REGARDING_OF, INSTANCE_REGARDING_OF } from '../../utils/filtering/filtering-constants';
import { isInternalId, isStixId } from '../../schema/schemaUtils';
import { idsValuesRemap } from '../../database/stix-2-1-converter';
import { isFilterGroupNotEmpty } from '../../utils/filtering/filtering-utils';
import { pushAll } from '../../utils/arrayUtil';
import { FunctionalError } from '../../config/errors';
import { DASHBOARD_VARIABLE_ID_TYPES, type StoreDashboardPreset, type StoreDashboardVariable } from './workspace-variables-types';

// workspace ids converter_2_1
// Export => Dashboard filter ids must be converted to standard id
// Import => Dashboards filter ids must be converted back to internal id

const toKeys = (k: string | string[]) => (Array.isArray(k) ? k : [k]);

const isRegardingOfKey = (key: string | string[]) => {
  const keys = toKeys(key);
  return keys.includes(INSTANCE_REGARDING_OF) || keys.includes(INSTANCE_DYNAMIC_REGARDING_OF);
};

const filterValuesRemap = (filter: Filter, resolvedMap: { [k: string]: BasicStoreObject }, from: 'internal' | 'stix') => {
  return idsValuesRemap(filter.values, resolvedMap, from);
};

// A filter read from a file may have no values: refused on this first pass, before any lookup or write
const filterValuesOf = (filter: Filter) => {
  if (!Array.isArray(filter.values)) {
    throw FunctionalError('Invalid filter, its values must be a list', { key: filter.key });
  }
  return filter.values;
};

const extractFiltersIds = (filter: FilterGroup, from: 'internal' | 'stix') => {
  const internalIds: string[] = [];
  filter.filters.forEach((f) => {
    let innerValues = filterValuesOf(f);
    if (isRegardingOfKey(f.key)) {
      innerValues.forEach(filterValuesOf);
      const idInnerFilter = innerValues.find((v) => toKeys(v.key).includes('id'));
      innerValues = idInnerFilter ? filterValuesOf(idInnerFilter) : [];
      // dynamicRegardingOf may contain a 'dynamic' subfilter with nested FilterGroups holding IDs
      const dynamicSubfilter = f.values.find((v) => toKeys(v.key).includes('dynamic'));
      if (dynamicSubfilter) {
        filterValuesOf(dynamicSubfilter).forEach((dynamicFilterGroup: any) => {
          if (isFilterGroupNotEmpty(dynamicFilterGroup)) {
            const nestedIds = extractFiltersIds(dynamicFilterGroup as FilterGroup, from);
            pushAll(internalIds, nestedIds);
          }
        });
      }
    }
    // A value that is not a string (a nested group, a composite value) holds no id at this level
    const ids = innerValues.filter((value) => {
      if (typeof value !== 'string') return false;
      if (from === 'internal') return isInternalId(value);
      return isStixId(value);
    });
    pushAll(internalIds, ids);
  });
  filter.filterGroups.forEach((group) => {
    const groupIds = extractFiltersIds(group, from);
    pushAll(internalIds, groupIds);
  });
  return R.uniq(internalIds);
};

const replaceFiltersIds = (filter: FilterGroup, resolvedMap: { [k: string]: BasicStoreObject }, from: 'internal' | 'stix') => {
  filter.filters.forEach((f) => {
    // Explicit reassign working by references
    if (isRegardingOfKey(f.key)) {
      // Only the ids are replaced: every subfilter (relationship_type, direction_forced, is_inferred...) is kept as it is
      const idInnerFilter = f.values.find((v) => toKeys(v.key).includes('id'));
      if (idInnerFilter) { // Id is not mandatory
        idInnerFilter.values = filterValuesRemap(idInnerFilter, resolvedMap, from);
      }
      // dynamicRegardingOf may contain a 'dynamic' subfilter with nested FilterGroups holding IDs
      const dynamicSubfilter = f.values.find((v) => toKeys(v.key).includes('dynamic'));
      if (dynamicSubfilter) {
        dynamicSubfilter.values.forEach((dynamicFilterGroup: any) => {
          if (isFilterGroupNotEmpty(dynamicFilterGroup)) {
            replaceFiltersIds(dynamicFilterGroup as FilterGroup, resolvedMap, from);
          }
        });
      }
    } else {
      f.values = filterValuesRemap(f, resolvedMap, from);
    }
  });
  filter.filterGroups.forEach((group) => {
    replaceFiltersIds(group, resolvedMap, from);
  });
};

type IdsMap = { [k: string]: BasicStoreObject };

const SELECTION_FILTER_KEYS = ['filters', 'dynamicFrom', 'dynamicTo'] as const;

const resolveIdsMap = async (context: AuthContext, user: AuthUser, ids: string[]): Promise<IdsMap> => {
  if (ids.length === 0) return {};
  const resolveOpts = { baseData: true, toMap: true, mapWithAllIds: true };
  const resolvedMap = await internalFindByIds(context, user, R.uniq(ids), resolveOpts);
  return resolvedMap as unknown as IdsMap;
};

const extractWidgetsIds = (widgetDefinitions: any[], from: 'internal' | 'stix') => {
  const resolvingIds: string[] = [];
  widgetDefinitions.forEach((widgetDefinition: any) => {
    widgetDefinition.dataSelection.forEach((selection: any) => {
      SELECTION_FILTER_KEYS.forEach((key) => {
        if (isFilterGroupNotEmpty(selection[key])) {
          pushAll(resolvingIds, extractFiltersIds(selection[key] as FilterGroup, from));
        }
      });
    });
  });
  return resolvingIds;
};

const replaceWidgetsIds = (widgetDefinitions: any[], idsMap: IdsMap, from: 'internal' | 'stix') => {
  widgetDefinitions.forEach((widgetDefinition: any) => {
    widgetDefinition.dataSelection.forEach((selection: any) => {
      SELECTION_FILTER_KEYS.forEach((key) => {
        if (isFilterGroupNotEmpty(selection[key])) {
          replaceFiltersIds(selection[key] as FilterGroup, idsMap, from);
        }
      });
    });
  });
};

// Only the variables whose type references entities hold ids: a text value shaped like an id stays as is.
// The stored manifest is read as it is (a custom view export does not sanitize it): a malformed variable holds no id.
// Filtered, never copied: the ids are replaced in place.
const idVariablesOf = (variables: StoreDashboardVariable[]) => (Array.isArray(variables) ? variables : [])
  .filter((variable) => typeof variable === 'object' && variable !== null && DASHBOARD_VARIABLE_ID_TYPES.has(variable.type));
const selectionValuesOf = (variable: StoreDashboardVariable) => {
  const { restriction } = variable;
  return restriction?.mode === 'selection' && Array.isArray(restriction.values) ? restriction : null;
};
const restrictionFiltersOf = (variable: StoreDashboardVariable) => {
  const { restriction } = variable;
  return restriction?.mode === 'filters' && isFilterGroupNotEmpty(restriction.filters) ? restriction : null;
};

const extractDashboardVariablesIds = (variables: StoreDashboardVariable[], from: 'internal' | 'stix') => {
  const resolvingIds: string[] = [];
  const isConvertible = (value: string) => (from === 'internal' ? isInternalId(value) : isStixId(value));
  idVariablesOf(variables).forEach((variable) => {
    const { defaultValue } = variable;
    if (typeof defaultValue === 'string' && defaultValue && isConvertible(defaultValue)) resolvingIds.push(defaultValue);
    const selection = selectionValuesOf(variable);
    if (selection) pushAll(resolvingIds, selection.values.filter((value) => typeof value === 'string' && isConvertible(value)));
    const filters = restrictionFiltersOf(variable);
    if (filters) pushAll(resolvingIds, extractFiltersIds(filters.filters, from));
  });
  return resolvingIds;
};

const replaceDashboardVariablesIds = (variables: StoreDashboardVariable[], idsMap: IdsMap, from: 'internal' | 'stix') => {
  idVariablesOf(variables).forEach((variable) => {
    if (typeof variable.defaultValue === 'string' && variable.defaultValue) {
      [variable.defaultValue] = idsValuesRemap([variable.defaultValue], idsMap, from);
    }
    const selection = selectionValuesOf(variable);
    if (selection) {
      // Two ids may resolve to one entity (merged entity, STIX id alias): a selection never holds a value twice.
      // A value that is not a string (malformed manifest) is kept as it is.
      selection.values = R.uniq(selection.values.map((value) => (typeof value === 'string' ? idsValuesRemap([value], idsMap, from)[0] : value)));
    }
    const filters = restrictionFiltersOf(variable);
    if (filters) replaceFiltersIds(filters.filters, idsMap, from);
  });
};

// The preset values of the same variables follow: a value of a text variable shaped like an id is never touched.
const extractDashboardPresetsIds = (variables: StoreDashboardVariable[], presets: StoreDashboardPreset[], from: 'internal' | 'stix') => {
  const idVariableIds = new Set(idVariablesOf(variables).map((variable) => variable.id));
  const isConvertible = (value: string) => (from === 'internal' ? isInternalId(value) : isStixId(value));
  const resolvingIds: string[] = [];
  presets.forEach((preset) => {
    Object.entries(preset.values ?? {}).forEach(([variableId, value]) => {
      if (idVariableIds.has(variableId) && isConvertible(value)) resolvingIds.push(value);
    });
  });
  return resolvingIds;
};

const replaceDashboardPresetsIds = (variables: StoreDashboardVariable[], presets: StoreDashboardPreset[], idsMap: IdsMap, from: 'internal' | 'stix') => {
  const idVariableIds = new Set(idVariablesOf(variables).map((variable) => variable.id));
  presets.forEach((preset) => {
    Object.entries(preset.values ?? {}).forEach(([variableId, value]) => {
      if (idVariableIds.has(variableId)) {
        [preset.values[variableId]] = idsValuesRemap([value], idsMap, from);
      }
    });
  });
};

// Converts the entity ids of one filter group in place, as the widgets do. An id that the platform does not have stays as it is:
// it is returned so that the caller can report it
export const convertFilterGroupIds = async (
  context: AuthContext,
  user: AuthUser,
  filterGroup: FilterGroup,
  from: 'internal' | 'stix',
) => {
  const ids = extractFiltersIds(filterGroup, from);
  const idsMap = await resolveIdsMap(context, user, ids);
  replaceFiltersIds(filterGroup, idsMap, from);
  return { unresolvedIds: ids.filter((id) => !idsMap[id]) };
};

/**
 * Converts entity IDs within widget filter definitions between internal and STIX formats.
 * On export (from='internal'): internal IDs are replaced with standard STIX IDs.
 * On import (from='stix'): STIX IDs are replaced back with internal IDs.
 */
export const convertWidgetsIds = async (
  context: AuthContext,
  user: AuthUser,
  widgetDefinitions: any[],
  from: 'internal' | 'stix',
) => {
  // First iteration: resolve all the ids to translate
  const idsMap = await resolveIdsMap(context, user, extractWidgetsIds(widgetDefinitions, from));
  // Second iteration: replace the ids
  replaceWidgetsIds(widgetDefinitions, idsMap, from);
};

/**
 * Converts the entity ids of the widgets and of the dashboard variables of a dashboard between internal and STIX
 * formats, like convertWidgetsIds, with a single lookup for both: a variable default is usually one of the widget
 * filter values. The default and the selection of a variable go through the same map, so a default still belongs to
 * its selection afterwards.
 */
export const convertDashboardIds = async (
  context: AuthContext,
  user: AuthUser,
  widgetDefinitions: any[],
  variables: StoreDashboardVariable[],
  from: 'internal' | 'stix',
  presets: StoreDashboardPreset[] = [],
) => {
  const resolvingIds = [
    ...extractWidgetsIds(widgetDefinitions, from),
    ...extractDashboardVariablesIds(variables, from),
    ...extractDashboardPresetsIds(variables, presets, from),
  ];
  const idsMap = await resolveIdsMap(context, user, resolvingIds);
  replaceWidgetsIds(widgetDefinitions, idsMap, from);
  replaceDashboardVariablesIds(variables, idsMap, from);
  replaceDashboardPresetsIds(variables, presets, idsMap, from);
};

/**
 * Converts the entity ids of a filter group between internal and STIX formats, as the filters of a widget: on export (from='internal')
 * the internal ids become standard ids, on import (from='stix') the standard ids become the internal ids of this platform.
 * An id the platform does not have is kept as it is. The group is changed in place and returned.
 */
export const convertFilterGroupIds = async (context: AuthContext, user: AuthUser, filterGroup: FilterGroup, from: 'internal' | 'stix') => {
  const idsMap = await resolveIdsMap(context, user, extractFiltersIds(filterGroup, from));
  replaceFiltersIds(filterGroup, idsMap, from);
  return filterGroup;
};
