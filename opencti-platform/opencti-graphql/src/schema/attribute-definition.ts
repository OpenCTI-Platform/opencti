import { ENTITY_TYPE_GROUP, ENTITY_TYPE_USER } from './internalObject';
import { ABSTRACT_BASIC_OBJECT, ABSTRACT_BASIC_RELATIONSHIP } from './general';
import { getDraftOperations } from '../modules/draftWorkspace/draftOperations';
import { ENTITY_TYPE_DRAFT_WORKSPACE } from '../modules/draftWorkspace/draftWorkspace-types';
import type { BasicStoreIdentifier } from '../types/store';
import type { AuthorizedMembers } from '../utils/authorizedMembers';
import { DefaultFormating, type Formating, humanizeDate } from '../utils/humanize';
import type { StixId, StixObject } from '../types/stix-2-1-common';
import { TEST_MODE } from '../config/conf';
import type { OpenCTIFile } from '../modules/internal/document/document-types';

export const shortMapping = {
  type: 'text',
  fields: {
    keyword: {
      type: 'keyword',
      ignore_above: 512,
      normalizer: 'string_normalizer',
    },
  },
};
export const textMapping = { type: 'text' };
export const dateMapping = { type: 'date' };
export const booleanMapping = { type: 'boolean' };
export const numericMapping = (precision: string) => ({ type: precision, coerce: false });

export type Checker = (fromType: string, toType: string) => boolean;

export type AttrType = 'string' | 'date' | 'numeric' | 'boolean' | 'object' | 'ref';

export type MandatoryType = 'internal' | 'external' | 'customizable' | 'no';

export type BasicStoreAttribute = object | string;

type BasicDefinition = {
  /** name in the database */
  name: string;
  /** label for front display */
  label: string;
  description?: string; // Description of the attribute
  multiple: boolean; // If attribute can have multiple values
  mandatoryType: MandatoryType; // If attribute is mandatory
  /** If attribute can be upsert by the integration */
  upsert: boolean;
  /** For multiple, if upsert will for a replacement instead of cumulate information */
  upsert_force_replace?: boolean;
  /** If attribute can be used as a filter key in the UI */
  isFilterable: boolean;
  editDefault: boolean; // TO CHECK ?????
  /** Default value to apply if there is no user defined value (for example for the main observable type of indicators) */
  defaultValue?: any;
  /** If attribute can be updated (null = true) */
  update?: boolean;
  featureFlag?: string; // if attribute is on feature flag, null by default
  requiredCapabilities?: string[];
};

type GetRawIdsFn<T extends BasicStoreAttribute> = (item: T, getEntitiesMapFromCache:
  <Z extends BasicStoreIdentifier | StixObject>(type: string) => Promise<ReadonlyMap<string | StixId, Z>>) => Promise<{ id: string; source?: string }[]>;

type RepresentativeFn<T extends BasicStoreAttribute> = (item: T, dict: Record<string, string>, opts: Formating) => string;

export type MappingDefinition<T extends BasicStoreAttribute = BasicStoreAttribute> = AttributeDefinition<T> & {
  associatedFilterKeys?: { key: string; label: string }[]; // filter key and their label, to add if key is different from: 'parentAttributeName.nestedAttributeName'
};

export type BasicObjectDefinition<T extends BasicStoreAttribute = BasicStoreAttribute> = ObjectDefinition<T> & {
  mappings: MappingDefinition<T>[];
  // if the object attribute can be used for sorting, we need to know how
  sortBy?: {
    path: string; // path leading to the value that serves for sorting
    type: string; // type of this value, copied for convenience from corresponding mapping (checked at registration)
  };
};
export type DateAttribute = { type: 'date' } & BasicDefinition;
export type BooleanAttribute = { type: 'boolean' } & BasicDefinition;
export type NumericAttribute = { type: 'numeric'; precision: 'integer' | 'long' | 'float' | 'double'; scalable?: boolean } & BasicDefinition;
export type IdAttribute = { type: 'string'; format: 'id'; entityTypes: string[]; attrRawIds?: GetRawIdsFn<string>; representative?: RepresentativeFn<string> } & BasicDefinition;
export type TextAttribute = { type: 'string'; format: 'short' | 'text' } & BasicDefinition;
export type EnumAttribute = { type: 'string'; format: 'enum'; values: string[] } & BasicDefinition;
export type VocabAttribute = { type: 'string'; format: 'vocabulary'; vocabularyCategory: string } & BasicDefinition;
export type JsonAttribute = { type: 'string'; format: 'json'; attrRawIds?: GetRawIdsFn<string>; representative?: RepresentativeFn<string>; multiple: false; schemaDef?: Record<string, any> } & BasicDefinition;
export type ObjectDefinition<T extends BasicStoreAttribute = BasicStoreAttribute> = { type: 'object'; attrRawIds?: GetRawIdsFn<T>; representative?: RepresentativeFn<T> } & BasicDefinition;
export type FlatObjectAttribute<T extends BasicStoreAttribute> = { type: 'object'; format: 'flat' } & ObjectDefinition<T>;
export type RawObjectAttribute<T extends BasicStoreAttribute> = { type: 'object'; format: 'raw' } & ObjectDefinition<T>;
export type ObjectAttribute<T extends BasicStoreAttribute = BasicStoreAttribute> = { type: 'object'; format: 'standard' } & BasicObjectDefinition<T>;
export type NestedObjectAttribute<T extends BasicStoreAttribute = BasicStoreAttribute> = { type: 'object'; format: 'nested' } & BasicObjectDefinition<T>;
export type RefAttribute = { type: 'ref'; attrRawIds?: GetRawIdsFn<string>; databaseName: string; stixName: string; isRefExistingForTypes: Checker; datable?: boolean; toTypes: string[] } & BasicDefinition;
export type StringAttribute = IdAttribute | TextAttribute | EnumAttribute | VocabAttribute | JsonAttribute;
export type ComplexAttribute<T extends BasicStoreAttribute = BasicStoreAttribute> = FlatObjectAttribute<T> | ObjectAttribute<T> | NestedObjectAttribute<T> | RawObjectAttribute<T>;
export type ComplexAttributeWithMappings<T extends BasicStoreAttribute = BasicStoreAttribute> = ObjectAttribute<T> | NestedObjectAttribute<T>;

export type AttributeDefinition<T extends BasicStoreAttribute = BasicStoreAttribute> = NumericAttribute | DateAttribute | BooleanAttribute
  | StringAttribute | ComplexAttribute<T> | RefAttribute;

export const shortStringFormats = ['id', 'short', 'enum', 'vocabulary'];
export const longStringFormats = ['text', 'json'];

// -- GLOBAL --
export const id: IdAttribute = {
  name: 'id',
  label: 'Id',
  type: 'string',
  format: 'id',
  update: false,
  mandatoryType: 'no',
  multiple: false,
  editDefault: false,
  upsert: false,
  isFilterable: false,
  entityTypes: [ABSTRACT_BASIC_OBJECT, ABSTRACT_BASIC_RELATIONSHIP],
};

export const draftIds: IdAttribute = {
  name: 'draft_ids',
  label: 'Draft ids',
  type: 'string',
  format: 'id',
  update: false,
  mandatoryType: 'no',
  multiple: true,
  editDefault: false,
  upsert: false,
  isFilterable: false,
  entityTypes: [ENTITY_TYPE_DRAFT_WORKSPACE],
};

export const draftContext: TextAttribute = {
  name: 'draft_context',
  label: 'Current draft context',
  type: 'string',
  format: 'short',
  mandatoryType: 'no',
  multiple: false,
  editDefault: false,
  upsert: false,
  isFilterable: true,
};

export const draftChange: ObjectAttribute = {
  name: 'draft_change',
  label: 'Draft change',
  type: 'object',
  format: 'standard',
  update: false,
  mandatoryType: 'no',
  editDefault: false,
  multiple: false,
  upsert: false,
  isFilterable: true,
  mappings: [
    { name: 'draft_operation', label: 'Draft operation', type: 'string', format: 'enum', values: getDraftOperations(), mandatoryType: 'external', editDefault: false, multiple: false, upsert: true, isFilterable: true },
    { name: 'draft_updates_patch', label: 'Draft update patch', type: 'string', format: 'json', mandatoryType: 'no', editDefault: false, multiple: false, upsert: true, isFilterable: false },
  ],
};

export const iAttributes: ObjectAttribute = {
  name: 'i_attributes',
  label: 'Attributes',
  type: 'object',
  format: 'standard',
  update: false,
  mandatoryType: 'no',
  editDefault: false,
  multiple: true,
  upsert: false,
  isFilterable: false,
  mappings: [
    { name: 'name', label: 'Attribute name', type: 'string', format: 'short', mandatoryType: 'external', editDefault: true, multiple: false, upsert: true, isFilterable: true },
    { name: 'updated_at', label: 'Updated at', type: 'date', editDefault: false, mandatoryType: 'no', multiple: false, upsert: false, isFilterable: true },
    { name: 'confidence', label: 'Confidence', type: 'numeric', precision: 'integer', mandatoryType: 'no', editDefault: false, multiple: false, upsert: false, isFilterable: true },
    { name: 'user_id', label: 'Last modifier', type: 'string', format: 'id', entityTypes: [ENTITY_TYPE_USER], editDefault: false, mandatoryType: 'no', multiple: false, upsert: false, isFilterable: false },
  ],
};

export const internalId: IdAttribute = {
  name: 'internal_id',
  label: 'Internal id',
  type: 'string',
  format: 'id',
  update: false,
  mandatoryType: 'no',
  editDefault: false,
  multiple: false,
  upsert: false,
  isFilterable: false,
  entityTypes: [ABSTRACT_BASIC_OBJECT, ABSTRACT_BASIC_RELATIONSHIP],
};

export const creators: IdAttribute = {
  name: 'creator_id',
  label: 'Creators',
  type: 'string',
  format: 'id',
  update: true,
  entityTypes: [ENTITY_TYPE_USER],
  mandatoryType: 'no',
  editDefault: false,
  multiple: true,
  upsert: true,
  isFilterable: true,
  representative: (raw_creator_id: string, userIdToUserNameMap: Record<string, string>, _): string => {
    return userIdToUserNameMap[raw_creator_id] ?? 'Restricted';
  },
};

export const standardId: TextAttribute = {
  name: 'standard_id',
  label: 'Standard id',
  type: 'string',
  format: 'short',
  update: false,
  mandatoryType: 'internal',
  editDefault: false,
  multiple: false,
  upsert: false,
  isFilterable: false,
};

export const iAliasedIds: TextAttribute = {
  name: 'i_aliases_ids',
  label: 'Internal aliases',
  type: 'string',
  format: 'short', // Not ID as alias is not really an entity
  update: false,
  mandatoryType: 'no',
  editDefault: false,
  multiple: true,
  upsert: false,
  isFilterable: false,
};

// Alias ids of the entities absorbed by this one (opencti#3571): i_aliases_ids is computed with the type, so those of another
// type would be lost by a change of type or a merge. Read by the lookups by id, with or without CROSS_TYPE_MERGE: the
// redirects already written must keep working when the flag is turned off, and an attribute under a disabled flag is not registered.
export const iRedirectIds: TextAttribute = {
  name: 'i_redirect_ids',
  label: 'Redirected ids',
  type: 'string',
  format: 'short', // Not ID as alias is not really an entity
  update: false,
  mandatoryType: 'no',
  editDefault: false,
  multiple: true,
  upsert: false,
  isFilterable: false,
};

// The entities of another type absorbed by this one, keyed by their former standard id, which is the same on every
// synchronized platform (opencti#3571). Not under CROSS_TYPE_MERGE either, for the same reason.
export const absorbedEntities: NestedObjectAttribute = {
  name: 'absorbed_entities',
  label: 'Absorbed entities',
  type: 'object',
  format: 'nested',
  update: false,
  mandatoryType: 'no',
  editDefault: false,
  multiple: true,
  upsert: false,
  isFilterable: false,
  mappings: [
    { name: 'id', label: 'Former standard id', type: 'string', format: 'short', mandatoryType: 'no', editDefault: false, multiple: false, upsert: false, isFilterable: false },
    { name: 'entity_type', label: 'Former type', type: 'string', format: 'short', mandatoryType: 'no', editDefault: false, multiple: false, upsert: false, isFilterable: false },
    { name: 'name', label: 'Former name', type: 'string', format: 'short', mandatoryType: 'no', editDefault: false, multiple: false, upsert: false, isFilterable: false },
    { name: 'stix_ids', label: 'Former STIX ids', type: 'string', format: 'short', mandatoryType: 'no', editDefault: false, multiple: true, upsert: false, isFilterable: false },
    { name: 'alias_ids', label: 'Former alias ids', type: 'string', format: 'short', mandatoryType: 'no', editDefault: false, multiple: true, upsert: false, isFilterable: false },
    { name: 'user_id', label: 'Absorbed by', type: 'string', format: 'id', entityTypes: [ENTITY_TYPE_USER], mandatoryType: 'no', editDefault: false, multiple: false, upsert: false, isFilterable: false },
    { name: 'date', label: 'Absorbed on', type: 'date', mandatoryType: 'no', editDefault: false, multiple: false, upsert: false, isFilterable: false },
  ],
};

export const lastEventId: TextAttribute = {
  name: 'lastEventId',
  label: 'Last event id',
  type: 'string',
  format: 'short',
  mandatoryType: 'no',
  editDefault: false,
  multiple: false,
  upsert: false,
  isFilterable: false,
};

export const files: ObjectAttribute<OpenCTIFile> = {
  name: 'x_opencti_files',
  label: 'Files',
  type: 'object',
  format: 'standard',
  mandatoryType: 'no',
  editDefault: false,
  multiple: true,
  upsert: false,
  update: false,
  isFilterable: false,
  mappings: [
    id,
    { name: 'name', label: 'Name', type: 'string', format: 'short', editDefault: false, mandatoryType: 'no', multiple: true, upsert: true, isFilterable: true },
    { name: 'description', label: 'Description', type: 'string', format: 'text', editDefault: false, mandatoryType: 'no', multiple: true, upsert: true, isFilterable: true },
    { name: 'version', label: 'Version', type: 'date', editDefault: false, mandatoryType: 'no', multiple: true, upsert: true, isFilterable: true },
    { name: 'mime_type', label: 'Mime type', type: 'string', format: 'short', editDefault: false, mandatoryType: 'no', multiple: true, upsert: true, isFilterable: true },
    { name: 'inCarousel', label: 'Include in carousel', type: 'boolean', mandatoryType: 'no', editDefault: false, multiple: false, upsert: true, isFilterable: true },
    { name: 'order', label: 'Order in carousel', type: 'numeric', precision: 'integer', mandatoryType: 'no', editDefault: false, multiple: false, upsert: true, isFilterable: true },
    { name: 'file_markings', label: 'Markings', type: 'string', format: 'short', mandatoryType: 'no', editDefault: false, multiple: true, upsert: true, isFilterable: true },
  ],
  attrRawIds: async (item, _) => {
    const { file_markings = [] } = item;
    return file_markings.map((id) => ({ id }));
  },
  representative: (item, translate, _ = DefaultFormating): string => {
    const fileMarkingsIds = item.file_markings ?? [];
    const markings = fileMarkingsIds.map((id) => translate[id]).join(', ');
    return item.name + (markings.length > 0 ? ' (' + markings + ')' : '');
  },
};

export const history_changes: NestedObjectAttribute = {
  name: 'history_changes',
  label: 'Detail changes',
  type: 'object',
  format: 'nested',
  mandatoryType: 'no',
  editDefault: false,
  multiple: true,
  upsert: false,
  isFilterable: false,
  mappings: [
    { name: 'field', label: 'Field', type: 'string', format: 'short', editDefault: false, mandatoryType: 'external', multiple: true, upsert: true, isFilterable: false },
    {
      name: 'changes_added',
      label: 'Added value',
      type: 'object',
      format: 'standard',
      editDefault: false,
      mandatoryType: 'no',
      multiple: true,
      upsert: true,
      isFilterable: false,
      mappings: [
        { name: 'raw', label: 'Raw', type: 'string', format: 'text', editDefault: false, mandatoryType: 'external', multiple: false, upsert: false, isFilterable: false },
        { name: 'translated', label: 'Translated', type: 'string', format: 'text', editDefault: false, mandatoryType: 'external', multiple: false, upsert: false, isFilterable: false },
      ],
    },
    {
      name: 'changes_removed',
      label: 'Removed value',
      type: 'object',
      format: 'standard',
      editDefault: false,
      mandatoryType: 'no',
      multiple: true,
      upsert: true,
      isFilterable: false,
      mappings: [
        { name: 'raw', label: 'Raw', type: 'string', format: 'text', editDefault: false, mandatoryType: 'external', multiple: false, upsert: false, isFilterable: false },
        { name: 'translated', label: 'Translated', type: 'string', format: 'text', editDefault: false, mandatoryType: 'external', multiple: false, upsert: false, isFilterable: false },
      ],
    },
  ],
};

// Context of an ingestion health event: the messages of the failing checks, the status reported by the previous event (absent for the first one),
// and since when the current status lasts. Not in context_data.message: the history replaces it with the whole activity message
export const ingestion_health_changes: NestedObjectAttribute = {
  name: 'ingestion_health_changes',
  label: 'Ingestion health changes',
  type: 'object',
  format: 'nested',
  mandatoryType: 'no',
  editDefault: false,
  multiple: false,
  upsert: false,
  isFilterable: false,
  mappings: [
    { name: 'message', label: 'Check messages', type: 'string', format: 'text', editDefault: false, mandatoryType: 'no', multiple: false, upsert: true, isFilterable: false },
    { name: 'critical_messages', label: 'Critical check messages', type: 'string', format: 'text', editDefault: false, mandatoryType: 'no', multiple: true, upsert: true, isFilterable: false },
    { name: 'advisory_messages', label: 'Advisory check messages', type: 'string', format: 'text', editDefault: false, mandatoryType: 'no', multiple: true, upsert: true, isFilterable: false },
    { name: 'previous_status', label: 'Previous status', type: 'string', format: 'short', editDefault: false, mandatoryType: 'no', multiple: false, upsert: true, isFilterable: false },
    { name: 'status_since', label: 'Status since', type: 'date', editDefault: false, mandatoryType: 'no', multiple: false, upsert: true, isFilterable: false },
  ],
};

export const authorizedMembers: NestedObjectAttribute<AuthorizedMembers> = {
  name: 'restricted_members',
  label: 'Authorized members',
  type: 'object',
  format: 'nested',
  mandatoryType: 'no',
  editDefault: false,
  multiple: true,
  upsert: false,
  isFilterable: false,
  requiredCapabilities: ['KNOWLEDGE_KNUPDATE_KNMANAGEAUTHMEMBERS'],
  attrRawIds: async (item, _) => {
    const { groups_restriction_ids = [], id } = item;
    const groups = groups_restriction_ids ?? [];
    const ids = [id, ...groups];
    return ids.map((id) => ({ id }));
  },
  representative: (item, translate, _ = DefaultFormating): string => {
    const groupIds = item.groups_restriction_ids ?? [];
    const organizationGroups = groupIds.map((id) => translate[id]).join(', ');
    return translate[item.id] + (groupIds.length > 0 ? ' x [' + organizationGroups + ']' : '') + ' (' + item.access_right + ')';
  },
  mappings: [
    id,
    { name: 'access_right', label: 'Access right', type: 'string', format: 'short', editDefault: false, mandatoryType: 'no', multiple: true, upsert: true, isFilterable: false },
    { name: 'groups_restriction_ids', label: 'Groups restriction IDs', type: 'string', format: 'id', entityTypes: [ENTITY_TYPE_GROUP], editDefault: false, mandatoryType: 'no', multiple: true, upsert: true, isFilterable: false },
  ],
};

export const authorizedMembersActivationDate: DateAttribute = {
  name: 'authorized_members_activation_date',
  label: 'Authorized members activation date',
  type: 'date',
  mandatoryType: 'no',
  editDefault: false,
  multiple: false,
  upsert: false,
  isFilterable: false,
  requiredCapabilities: TEST_MODE ? [] : ['KNOWLEDGE_KNUPDATE_KNMANAGEAUTHMEMBERS'],
};

export const authorizedAuthorities: TextAttribute = {
  name: 'authorized_authorities',
  label: 'Authorized authorities',
  type: 'string',
  format: 'short', // Not ID as could be anything
  mandatoryType: 'no',
  editDefault: false,
  multiple: true,
  upsert: false,
  isFilterable: false,
};

export const metrics: NestedObjectAttribute = {
  name: 'metrics',
  label: 'Entity metrics',
  type: 'object',
  format: 'nested',
  mandatoryType: 'no',
  editDefault: false,
  multiple: true,
  upsert: true,
  isFilterable: false,
  mappings: [
    { name: 'name', label: 'Metric name', type: 'string', format: 'short', editDefault: false, mandatoryType: 'no', multiple: false, upsert: true, isFilterable: false },
    { name: 'value', label: 'Metric value', type: 'numeric', precision: 'float', editDefault: false, mandatoryType: 'no', multiple: false, upsert: true, isFilterable: false },
  ],
};

// -- ENTITY TYPE --

export const parentTypes: TextAttribute = {
  name: 'parent_types',
  label: 'Parent types',
  type: 'string',
  format: 'short',
  mandatoryType: 'internal',
  update: false,
  editDefault: false,
  multiple: true,
  upsert: false,
  isFilterable: false,
};

export const baseType: TextAttribute = {
  name: 'base_type',
  label: 'Base type',
  type: 'string',
  format: 'short',
  mandatoryType: 'internal',
  update: false,
  editDefault: false,
  multiple: false,
  upsert: false,
  isFilterable: false,
};

export const entityType: TextAttribute = {
  name: 'entity_type',
  label: 'Entity type',
  type: 'string',
  format: 'short',
  mandatoryType: 'internal',
  update: false,
  editDefault: false,
  multiple: false,
  upsert: false,
  isFilterable: true, // filterable only for abstract types in filterKeysSchema
};

export const entityLocationType: TextAttribute = {
  name: 'x_opencti_location_type',
  label: 'Location type',
  type: 'string',
  format: 'short',
  mandatoryType: 'internal',
  update: false,
  editDefault: false,
  multiple: false,
  upsert: false,
  isFilterable: false,
};

export const relationshipType: TextAttribute = {
  name: 'relationship_type',
  label: 'Relationship type',
  type: 'string',
  format: 'short',
  mandatoryType: 'internal',
  update: false,
  editDefault: false,
  multiple: false,
  upsert: false,
  isFilterable: true,
};

export const xOpenctiType: TextAttribute = {
  name: 'x_opencti_type',
  label: 'Type',
  type: 'string',
  format: 'short',
  mandatoryType: 'no',
  update: false,
  editDefault: false,
  multiple: false,
  upsert: false,
  isFilterable: true,
};

export const errors: ObjectAttribute = {
  name: 'errors',
  label: 'Errors',
  type: 'object',
  format: 'standard',
  mandatoryType: 'no',
  editDefault: false,
  multiple: true,
  upsert: false,
  isFilterable: true,
  mappings: [
    id,
    { name: 'message', label: 'Message', type: 'string', format: 'text', editDefault: false, mandatoryType: 'no', multiple: true, upsert: true, isFilterable: true },
    { name: 'error', label: 'Error', type: 'string', format: 'text', editDefault: false, mandatoryType: 'no', multiple: true, upsert: true, isFilterable: true },
    { name: 'source', label: 'Source', type: 'string', format: 'text', editDefault: false, mandatoryType: 'no', multiple: true, upsert: true, isFilterable: true },
    { name: 'timestamp', label: 'Timestamp', type: 'date', editDefault: false, mandatoryType: 'no', multiple: true, upsert: true, isFilterable: true },
  ],
};

export const coverageInformation: NestedObjectAttribute = {
  name: 'coverage_information',
  label: 'Coverage',
  type: 'object',
  format: 'nested',
  mandatoryType: 'no',
  editDefault: false,
  multiple: true,
  upsert: true,
  upsert_force_replace: true,
  isFilterable: true,
  mappings: [
    { name: 'coverage_name', label: 'Coverage name', type: 'string', format: 'vocabulary', vocabularyCategory: 'coverage_ov', mandatoryType: 'no', editDefault: false, multiple: false, upsert: false, isFilterable: true },
    { name: 'coverage_score', label: 'Coverage score', type: 'numeric', mandatoryType: 'external', precision: 'float', upsert: true, editDefault: false, multiple: false, isFilterable: true },
  ],
  representative: (item: any): string => {
    const name = item.coverage_name ?? '-';
    const score = item.coverage_score === null || item.coverage_score === undefined ? '-' : `${item.coverage_score}%`;
    return `${name}: ${score}`;
  },
};

export const opinionsMetrics: ObjectAttribute = {
  name: 'opinions_metrics',
  label: 'Opinion metrics',
  type: 'object',
  format: 'standard',
  mandatoryType: 'no',
  editDefault: false,
  multiple: false,
  upsert: true,
  isFilterable: true,
  mappings: [
    { name: 'mean', label: 'Opinions mean', type: 'numeric', precision: 'float', editDefault: false, mandatoryType: 'no', multiple: false, upsert: true, isFilterable: true },
    { name: 'max', label: 'Opinions max', type: 'numeric', precision: 'integer', editDefault: false, mandatoryType: 'no', multiple: false, upsert: true, isFilterable: true },
    { name: 'min', label: 'Opinions min', type: 'numeric', precision: 'integer', editDefault: false, mandatoryType: 'no', multiple: false, upsert: true, isFilterable: true },
    { name: 'total', label: 'Opinions total number', type: 'numeric', precision: 'integer', editDefault: false, mandatoryType: 'no', multiple: false, upsert: true, isFilterable: true },
  ],
};

// -- STIX DOMAIN OBJECT --

// IDS

export const xOpenctiStixIds: TextAttribute = {
  name: 'x_opencti_stix_ids',
  label: 'STIX IDs',
  type: 'string',
  format: 'short', // No ID as self contains internal id of the elements
  mandatoryType: 'no',
  editDefault: false,
  multiple: true,
  upsert: true,
  isFilterable: false,
};

// ALIASES

export const xOpenctiAliases: TextAttribute = {
  name: 'x_opencti_aliases',
  label: 'X_Aliases',
  type: 'string',
  format: 'short',
  mandatoryType: 'no',
  editDefault: false,
  multiple: true,
  upsert: true,
  isFilterable: false, // special filter key 'alias' (to filer on both 'aliases' and 'x_opencti_aliases') is added in filterKeysSchema
};

export const aliases: TextAttribute = {
  name: 'aliases',
  label: 'Aliases',
  type: 'string',
  format: 'short',
  mandatoryType: 'no',
  editDefault: false,
  multiple: true,
  upsert: true,
  isFilterable: false, // special filter key 'alias' (to filer on both 'aliases' and 'x_opencti_aliases') is added in filterKeysSchema
};

// OTHERS

export const created: DateAttribute = {
  name: 'created',
  label: 'Original creation date',
  type: 'date',
  mandatoryType: 'no',
  editDefault: false,
  multiple: false,
  upsert: true,
  isFilterable: true,
};
export const modified: DateAttribute = {
  name: 'modified',
  label: 'Modified',
  type: 'date',
  mandatoryType: 'no',
  editDefault: false,
  multiple: false,
  upsert: false,
  isFilterable: false, // use updated_at filter
};
export const xOpenctiModifiedAt: DateAttribute = {
  name: 'x_opencti_modified_at',
  label: 'Last update',
  type: 'date',
  mandatoryType: 'no',
  editDefault: false,
  multiple: false,
  upsert: true,
  isFilterable: false,
};

export const createdAt: DateAttribute = {
  name: 'created_at',
  label: 'Platform creation date',
  type: 'date',
  mandatoryType: 'internal',
  update: false,
  editDefault: false,
  multiple: false,
  upsert: false,
  isFilterable: true,
};
export const updatedAt: DateAttribute = {
  name: 'updated_at',
  label: 'Modification date',
  type: 'date',
  mandatoryType: 'internal',
  update: false,
  editDefault: false,
  multiple: false,
  upsert: false,
  isFilterable: true,
};
export const refreshedAt: DateAttribute = {
  name: 'refreshed_at',
  label: 'Freshness date',
  type: 'date',
  mandatoryType: 'internal',
  update: false,
  editDefault: false,
  multiple: false,
  upsert: false,
  isFilterable: true,
};

export const revoked: BooleanAttribute = {
  name: 'revoked',
  label: 'Revoked',
  type: 'boolean',
  mandatoryType: 'no',
  editDefault: false,
  multiple: false,
  upsert: true,
  isFilterable: false,
};

export const confidence: NumericAttribute = {
  name: 'confidence',
  label: 'Confidence',
  type: 'numeric',
  precision: 'integer',
  mandatoryType: 'no',
  editDefault: true,
  multiple: false,
  scalable: true,
  upsert: true,
  isFilterable: true,
};

export const xOpenctiReliability: VocabAttribute = {
  name: 'x_opencti_reliability',
  label: 'Reliability',
  type: 'string',
  format: 'vocabulary',
  vocabularyCategory: 'reliability_ov',
  mandatoryType: 'no',
  editDefault: false,
  multiple: false,
  upsert: false,
  isFilterable: false, // use special filter key 'computed_reliability'
};

export const lang: TextAttribute = {
  name: 'lang',
  label: 'Lang',
  type: 'string',
  format: 'short',
  mandatoryType: 'no',
  editDefault: false,
  multiple: false,
  upsert: false,
  isFilterable: false,
};

export const identityClass: TextAttribute = {
  name: 'identity_class',
  label: 'Identity class',
  type: 'string',
  format: 'short',
  mandatoryType: 'no',
  update: false,
  editDefault: false,
  multiple: false,
  upsert: false,
  isFilterable: false,
};

// Value of a custom field entry, dates formatted as standard date attributes
export const humanizeCustomFieldValue = (item: any, format: Formating = DefaultFormating): string => {
  if (item.date_value) {
    return humanizeDate(item.date_value, format);
  }
  const value = item.select_values ?? item.int_value ?? item.float_value ?? item.string_value ?? item.boolean_value ?? item.select_value;
  return Array.isArray(value) ? value.join(', ') : `${value}`;
};

export const customFieldValues: NestedObjectAttribute = {
  name: 'custom_field_values',
  label: 'Custom field values',
  type: 'object',
  format: 'nested',
  mandatoryType: 'no',
  editDefault: false,
  multiple: true,
  upsert: true,
  isFilterable: false,
  mappings: [
    { name: 'field_id', label: 'Field ID', type: 'string', format: 'short', mandatoryType: 'internal', upsert: false, editDefault: false, multiple: false, isFilterable: false },
    { name: 'field_name', label: 'Field name', type: 'string', format: 'short', mandatoryType: 'internal', upsert: false, editDefault: false, multiple: false, isFilterable: false },
    { name: 'int_value', label: 'Integer value', type: 'numeric', precision: 'integer', mandatoryType: 'no', upsert: false, editDefault: false, multiple: false, isFilterable: false },
    { name: 'float_value', label: 'Decimal value', type: 'numeric', precision: 'double', mandatoryType: 'no', upsert: false, editDefault: false, multiple: false, isFilterable: false },
    { name: 'string_value', label: 'String value', type: 'string', format: 'short', mandatoryType: 'no', upsert: false, editDefault: false, multiple: false, isFilterable: false },
    { name: 'boolean_value', label: 'Boolean value', type: 'boolean', mandatoryType: 'no', upsert: false, editDefault: false, multiple: false, isFilterable: false },
    { name: 'date_value', label: 'Date value', type: 'date', mandatoryType: 'no', upsert: false, editDefault: false, multiple: false, isFilterable: false },
    { name: 'select_value', label: 'Select value', type: 'string', format: 'short', mandatoryType: 'no', upsert: false, editDefault: false, multiple: false, isFilterable: false },
    { name: 'select_values', label: 'Select values', type: 'string', format: 'short', mandatoryType: 'no', upsert: false, editDefault: false, multiple: true, isFilterable: false },
  ],
  // The definition is resolved to display its label, the technical name is kept if it cannot be resolved (e.g. deleted)
  attrRawIds: async (item: any, _) => (item.field_id ? [{ id: item.field_id }] : []),
  representative: (item: any, translate, format = DefaultFormating): string => {
    const fieldLabel = translate[item.field_id] ?? item.field_name;
    return fieldLabel + ': ' + humanizeCustomFieldValue(item, format);
  },
};
