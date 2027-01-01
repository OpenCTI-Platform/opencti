import { DATATABLE_COLUMNS_FEATURE_FLAG } from '../../config/conf';
import { FunctionalError, ValidationError } from '../../config/errors';
import { internalFindByIdsMapped } from '../../database/middleware-loader';
import { isRuntimeSortEnable } from '../../database/engine';
import { REL_DEFAULT_FETCH, RUNTIME_ATTRIBUTES } from '../../database/engine-query-builder';
import type { AttributeDefinition } from '../../schema/attribute-definition';
import { ENTITY_TYPE_MALWARE } from '../../schema/stixDomainObject';
import { ENTITY_TYPE_KILL_CHAIN_PHASE } from '../../schema/stixMetaObject';
import { ENTITY_TYPE_VULNERABILITY } from '../vulnerability/vulnerability-types';
import { schemaAttributesDefinition } from '../../schema/schema-attributes';
import { schemaRelationsRefDefinition } from '../../schema/schema-relationsRef';
import { ABSTRACT_STIX_CORE_OBJECT, buildRefRelationSearchKey, INPUT_ASSIGNEE, INPUT_GRANTED_REFS, INPUT_PARTICIPANT, REF_RELATION_ID_FIELDS } from '../../schema/general';
import type { AuthContext, AuthUser } from '../../types/user';
import type { BasicStoreBase, BasicStoreEntity, BasicStoreObject } from '../../types/store';
import { enforceEnableFeatureFlag } from '../../utils/access';
import { loadAssignees, loadCreators, loadParticipants } from '../../database/members';
import { loadThroughDenormalized } from '../../resolvers/stix';
import { extractEntityRepresentativeName } from '../../database/entity-representative';
import { getCustomFieldDefinitionsForEntityType } from '../customField/custom-field-cache';
import { CUSTOM_FIELD_PREFIX } from '../customField/custom-field-types';
import type { DataTableAttribute, DataTableAttributeValueSource } from './dataTableView-types';

// A request loads the attributes of the rows displayed: a page of a list, never more.
export const MAX_ROWS = 500;
export const MAX_ATTRIBUTES = 100;

// The objects linked to an entity (its external references, notes, containers, relationships) are lists of objects of their own,
// with their own tabs and pages: a cell does not show them (many items, loaded apart from the row, they would not follow its changes).
export const LINKED_OBJECTS_NAMES = ['externalReferences', 'objectContains', 'notes', 'containers', 'reports', 'opinions', 'relationships', 'stixCoreRelationships'];
// The attributes and references a list never offers as columns, for every type ('*') or for one entity type. A column shows what the
// overview, the creation and the edition of its type show: not a whole document, a technical date, access control, or a reference too
// numerous for a cell (the content of a container, the organizations an object is shared with).
const ALL_TYPES = '*';
const HIDDEN_COLUMNS: Record<string, string[]> = {
  [ALL_TYPES]: ['content', 'refreshed_at', 'x_opencti_closing_reason', 'objects', INPUT_GRANTED_REFS, 'authorized_authorities', ...LINKED_OBJECTS_NAMES],
  [ENTITY_TYPE_VULNERABILITY]: ['x_opencti_aliases'],
  [ENTITY_TYPE_MALWARE]: ['samples'],
};
const isHiddenColumn = (entityType: string, name: string) => HIDDEN_COLUMNS[ALL_TYPES].includes(name) || !!HIDDEN_COLUMNS[entityType]?.includes(name);
// The history of measures of an individual (nested objects): a cell shows the latest one. The other nested attributes are technical.
const MEASURE_ATTRIBUTES = ['height', 'weight'];
// Attributes users see that are filtered with a key of their own (the aliases filter), so not marked as filterable.
const DISPLAYABLE_NOT_FILTERABLE_ATTRIBUTES = ['aliases', 'x_opencti_aliases'];
// Users referenced by an object: the API filters them by organization, so they are loaded as the API does.
const MEMBERS_REFS: Record<string, DataTableAttribute['members']> = { [INPUT_ASSIGNEE]: 'assignees', [INPUT_PARTICIPANT]: 'participants' };
const CREATOR_ATTRIBUTE = 'creator_id';
// The creators are sorted by their names, under the id of their column.
const CREATOR_SORT = 'creator';

// The attributes users can filter on are the ones they can see: the others are internal (ids, JSON, technical data).
// A column shows a value, so a value of its own (text, number, date, boolean, a list of them) or references.
const isDisplayableAttribute = (attribute: AttributeDefinition) => {
  if (!attribute.isFilterable && !DISPLAYABLE_NOT_FILTERABLE_ATTRIBUTES.includes(attribute.name)) return false;
  switch (attribute.type) {
    case 'numeric':
    case 'boolean':
    case 'date':
      return true;
    case 'string':
      return attribute.format !== 'id' && attribute.format !== 'json';
    default:
      return false;
  }
};

// A value of its own is sorted by the search engine, except a long text: it is not indexed as a keyword.
const isSortableValue = (attribute: AttributeDefinition) => attribute.type !== 'string' || attribute.format !== 'text';

// References are sorted by the names of the objects referenced, computed by a script of the search engine
// (runtime mappings): only the references that have one, and only on Elasticsearch (not OpenSearch).
// The scripts of the places of birth and ethnicities are broken (engine-query-builder), they are not offered.
const NOT_SORTABLE_REFS = ['bornIn', 'ethnicity'];
const runtimeSort = (name: string): DataTableAttribute['sortBy'] => (RUNTIME_ATTRIBUTES[name] && !NOT_SORTABLE_REFS.includes(name) ? { value: name, runtime: true } : undefined);

// Rows are loaded without their relations, except the ones of REL_DEFAULT_FETCH: any other reference would come back empty.
const isRefFetched = (databaseName: string) => REL_DEFAULT_FETCH.includes(buildRefRelationSearchKey(databaseName, REF_RELATION_ID_FIELDS[0]));

const attributesByType = new Map<string, Map<string, DataTableAttribute>>();

/**
 * The attributes of the data model of an entity type that a list can display in its columns, by name.
 * The schema is static: computed once by type. The custom fields are added by getDataTableAttributesWithCustomFields.
 */
export const getDataTableAttributes = (entityType: string): Map<string, DataTableAttribute> => {
  const known = attributesByType.get(entityType);
  if (known) return known;
  const attributes = new Map<string, DataTableAttribute>();
  schemaAttributesDefinition.getAttributes(entityType).forEach((attribute) => {
    if (isHiddenColumn(entityType, attribute.name)) return;
    if (attribute.name === CREATOR_ATTRIBUTE) {
      attributes.set(attribute.name, { name: attribute.name, label: attribute.label, members: 'creators', sortBy: runtimeSort(CREATOR_SORT) });
    } else if (attribute.type === 'object' && attribute.format === 'nested' && MEASURE_ATTRIBUTES.includes(attribute.name)) {
      attributes.set(attribute.name, { name: attribute.name, label: attribute.label, measure: true });
    } else if (isDisplayableAttribute(attribute)) {
      const sortBy = isSortableValue(attribute) ? { value: attribute.name, runtime: false } : undefined;
      attributes.set(attribute.name, { name: attribute.name, label: attribute.label, sortBy });
    }
  });
  schemaRelationsRefDefinition.getRelationsRef(entityType).forEach((ref) => {
    if (ref.isFilterable && !isHiddenColumn(entityType, ref.name) && isRefFetched(ref.databaseName)) {
      attributes.set(ref.name, { name: ref.name, label: ref.label, ref, members: MEMBERS_REFS[ref.name], sortBy: runtimeSort(ref.name) });
    }
  });
  attributesByType.set(entityType, attributes);
  return attributes;
};

/** The attributes of an entity type a list can display, its custom fields included. */
const getDataTableAttributesWithCustomFields = async (context: AuthContext, user: AuthUser, entityType: string) => {
  const attributes = new Map(getDataTableAttributes(entityType));
  const customFields = await getCustomFieldDefinitionsForEntityType(context, user, entityType);
  customFields.forEach(({ name, label }) => attributes.set(name, { name, label, customField: true }));
  return attributes;
};

/** The values the lists of an entity type can be sorted by (orderBy), whatever the search engine. */
export const getDataTableSortValues = (entityType: string): string[] => {
  const values: string[] = [];
  getDataTableAttributes(entityType).forEach(({ sortBy }) => {
    if (sortBy) values.push(sortBy.value);
  });
  return values;
};

/** Whether a list can be sorted by this attribute on this platform. */
export const isDataTableAttributeSortable = (attribute: DataTableAttribute) => (
  !!attribute.sortBy && (!attribute.sortBy.runtime || isRuntimeSortEnable())
);

export const findDataTableAttributes = async (context: AuthContext, user: AuthUser, entityType: string) => {
  enforceEnableFeatureFlag(DATATABLE_COLUMNS_FEATURE_FLAG);
  if (!schemaAttributesDefinition.getRegisteredTypes().includes(entityType)) {
    throw FunctionalError('Unknown entity type', { entityType });
  }
  const attributes = await getDataTableAttributesWithCustomFields(context, user, entityType);
  return Array.from(attributes.values()).map((attribute) => ({ name: attribute.name, label: attribute.label, sortable: isDataTableAttributeSortable(attribute) }));
};

type StoredCustomFieldValue = {
  field_name: string;
  int_value?: number | null;
  float_value?: number | null;
  string_value?: string | null;
  boolean_value?: boolean | null;
  date_value?: string | null;
  select_value?: string | null;
  select_values?: string[] | null;
};

/** The value of a custom field of an object, whatever its type. */
export const getCustomFieldValue = (element: BasicStoreObject, name: string) => {
  const values = (element as { custom_field_values?: StoredCustomFieldValue[] }).custom_field_values ?? [];
  const stored = values.find((value) => value.field_name === name);
  if (!stored) return null;
  if (stored.select_values && stored.select_values.length > 0) return stored.select_values;
  return stored.int_value ?? stored.float_value ?? stored.boolean_value ?? stored.date_value ?? stored.select_value ?? stored.string_value ?? null;
};

/**
 * The values of the given attributes for the given rows. The rows are loaded with the rights of the user
 * (a row the user cannot see is not returned), and an attribute the type of a row cannot display is ignored.
 * References are resolved by the GraphQL resolvers, as the fields of the API do.
 */
export const findDataTableAttributeValues = async (context: AuthContext, user: AuthUser, requestedIds: string[], requestedNames: string[]) => {
  enforceEnableFeatureFlag(DATATABLE_COLUMNS_FEATURE_FLAG);
  // The same row or attribute asked twice is answered once: the limits are on what is loaded, not on what is repeated.
  const ids = [...new Set(requestedIds)];
  const names = [...new Set(requestedNames)];
  if (ids.length > MAX_ROWS) {
    throw ValidationError('Too many rows', 'ids', { max: MAX_ROWS });
  }
  if (names.length > MAX_ATTRIBUTES) {
    throw ValidationError('Too many attributes', 'attributes', { max: MAX_ATTRIBUTES });
  }
  if (ids.length === 0 || names.length === 0) return [];
  const elements = await internalFindByIdsMapped<BasicStoreObject>(context, user, ids, { type: ABSTRACT_STIX_CORE_OBJECT });
  const hasCustomFields = names.some((name) => name.startsWith(CUSTOM_FIELD_PREFIX));
  const attributesOfType = new Map<string, Map<string, DataTableAttribute>>();
  const rows = [];
  for (let index = 0; index < ids.length; index += 1) {
    const id = ids[index];
    const element = elements[id];
    if (element) {
      let attributes = attributesOfType.get(element.entity_type);
      if (!attributes) {
        attributes = hasCustomFields
          ? await getDataTableAttributesWithCustomFields(context, user, element.entity_type)
          : getDataTableAttributes(element.entity_type);
        attributesOfType.set(element.entity_type, attributes);
      }
      const values: DataTableAttributeValueSource[] = [];
      names.forEach((name) => {
        const attribute = attributes.get(name);
        if (attribute) values.push({ name, element, attribute });
      });
      rows.push({ entity_id: id, values });
    }
  }
  return rows;
};

/** The latest measure (by date) of the history of an attribute, as the biography of the individual shows it. */
export const getLatestMeasure = (element: BasicStoreObject, name: string) => {
  const measures = ((element as unknown as Record<string, { measure: number; date_seen?: string }[] | undefined>)[name] ?? []);
  return measures.reduce<{ measure: number; date_seen?: string } | null>(
    (latest, current) => (!latest || (current.date_seen ?? '') > (latest.date_seen ?? '') ? current : latest),
    null,
  ) ?? null;
};

/** The value of a cell for an attribute that holds a value of its own (references have none). */
export const getDataTableAttributeValue = ({ element, attribute }: DataTableAttributeValueSource) => {
  if (attribute.ref || attribute.members) return null;
  if (attribute.customField) return getCustomFieldValue(element, attribute.name);
  if (attribute.measure) return getLatestMeasure(element, attribute.name);
  return (element as unknown as Record<string, unknown>)[attribute.name] ?? null;
};

/**
 * What a cell shows of the objects an attribute references. They are loaded as the fields of the API do: batched, restricted
 * when the user cannot see the object, hidden when the user cannot see the field, users filtered by organization.
 */
export const loadDataTableAttributeRefs = async (context: AuthContext, user: AuthUser, { element, attribute }: DataTableAttributeValueSource) => {
  if (!attribute.ref && !attribute.members) return null;
  const entity = element as BasicStoreEntity;
  let loaded: unknown;
  if (attribute.members === 'creators') loaded = await loadCreators(context, user, entity);
  else if (attribute.members === 'assignees') loaded = await loadAssignees(context, user, entity);
  else if (attribute.members === 'participants') loaded = await loadParticipants(context, user, entity);
  else loaded = await loadThroughDenormalized(context, user, element, attribute.name);
  const refs = ((Array.isArray(loaded) ? loaded : [loaded]) as (BasicStoreBase | undefined)[]).filter((ref) => !!ref) as BasicStoreBase[];
  return refs.map((ref) => {
    const { color, x_opencti_color } = ref as unknown as { color?: string; x_opencti_color?: string };
    // A kill chain phase is named with its chain, as the edition shows it: [kill chain] phase
    const { kill_chain_name: chain } = ref as unknown as { kill_chain_name?: string };
    const name = ref.entity_type === ENTITY_TYPE_KILL_CHAIN_PHASE && chain ? `[${chain}] ${extractEntityRepresentativeName(ref)}` : extractEntityRepresentativeName(ref);
    return { ref_id: ref.id, entity_type: ref.entity_type, name, color: color ?? x_opencti_color ?? null };
  });
};
