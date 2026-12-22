// Change of an entity's type in place (opencti#3571), run by the CHANGE_TYPE background task.
// The entity keeps its internal_id, so its relations, refs, files and history stay attached. Its relations are converted
// in place and in bulk. Every write is silent except one update event, which gives one history entry.
// Entry points are gated by CROSS_TYPE_MERGE_FEATURE_FLAG.
import type { AuthContext, AuthUser } from '../types/user';
import type { BasicStoreBase, BasicStoreEntity, BasicStoreObject, BasicStoreRelation, BasicWorkflowStatus, StoreEntity } from '../types/store';
import { isOrganizationUnrestrictedForEntityType, isUserHasCapability, KNOWLEDGE_KNUPDATE_KNMERGE, RULE_MANAGER_USER, SYSTEM_USER } from '../utils/access';
import { controlUserConfidenceAgainstElement } from '../utils/confidence-level';
import { getDraftContext } from '../utils/draftContext';
import { CROSS_TYPE_MERGE_FEATURE_FLAG, isFeatureEnabled, logApp } from '../config/conf';
import { ALREADY_DELETED_ERROR, ForbiddenAccess, FunctionalError, LOCK_ERROR, LockTimeoutError, TYPE_LOCK_ERROR } from '../config/errors';
import { lockResources } from '../lock/master-lock';
import { createEntity, mergeEntities, mergeRelationsRaw, storeLoadByIdsWithRefs, storeLoadByIdWithRefs, throwRestrictedEntityExists } from './middleware';
import { fullEntitiesList, fullRelationsList, internalFindByIds, topRelationsList } from './middleware-loader';
import { deleteElementById } from './middleware';
import { elBulk, elRawSearch, elRawUpdateByQuery, elRefreshIndices, elReplace, isImpactedTypeAndSide } from './engine';
import { isInferredIndex, READ_DATA_INDICES, READ_INDEX_INFERRED_RELATIONSHIPS, READ_INDEX_STIX_CORE_RELATIONSHIPS, READ_RELATIONSHIPS_INDICES } from './utils';
import { checkStixCoreRelationshipMapping } from './stix';
import { getDroppedRefs, getTypeConversionTargets, isTypeConversionAllowed, RelationConversionAction, resolveRelationConversion } from './type-conversion';
import { buildMergeEvent } from './stream/stream-utils';
import { publishMergeEventToStream } from './stream/stream-handler';
import {
  redisDeleteChangeTypePendingEvent,
  redisDeleteChangeTypePendingMerge,
  redisGetChangeTypePendingMerge,
  redisSetChangeTypePendingMerge,
  redisGetChangeTypePendingEvent,
  redisPeekChangeTypePendingRules,
  redisPushChangeTypePendingRules,
  redisSetChangeTypePendingEvent,
  redisShiftChangeTypePendingRules,
} from './redis';
import type { MergeEvent } from '../types/event';
import { getEntitiesListFromCache } from './cache';
import { moveAllFilesFromEntityToAnother } from './file-storage';
import { extractEntityRepresentativeName } from './entity-representative';
import { ABSTRACT_STIX_CORE_RELATIONSHIP, buildRefRelationKey, INPUT_CREATED_BY, INPUT_GRANTED_REFS, INPUT_MARKINGS, isAbstract } from '../schema/general';
import { getParentTypes } from '../schema/schemaUtils';
import { schemaAttributesDefinition } from '../schema/schema-attributes';
import { generateAliasesIdsForInstance, generateStandardId } from '../schema/identifier';
import { isStixCoreRelationship, RELATION_RELATED_TO } from '../schema/stixCoreRelationship';
import { RELATION_GRANTED_TO } from '../schema/stixRefRelationship';
import { ENTITY_TYPE_STATUS } from '../schema/internalObject';
import { getCustomFieldDefinitions, isCustomFieldDefinitionOfEntityType } from '../modules/customField/custom-field-cache';
import type { BasicStoreEntityCustomFieldDefinition, CustomFieldValue } from '../modules/customField/custom-field-types';
import { cleanupEntityWorkflow, hasPendingWorkflowTransition } from '../modules/workflow/domain/workflow-domain';
import { FilterMode, StatusScope } from '../generated/graphql';
import { FROM_START_STR, now, UNTIL_END_STR } from '../utils/format';
import { dateForEndAttributes, dateForStartAttributes } from '../schema/fieldDataAdapter';
import { ENTITY_TYPE_CONTAINER_NOTE } from '../schema/stixDomainObject';
import { getActivatedRules } from '../domain/rules';
import { isModuleActivated } from './cluster-module';
import { applyRulesOnRelations, cleanupInferencesOfDependencies, rulesCleanHandler, rulesImpactedByEndTypeChange } from '../manager/ruleManager';
import type { RuleRuntime } from '../types/rules';

// Writes of the change of type publish no stream event of their own: the change publishes a single update event.
export const CHANGE_TYPE_SILENT_WRITE = { publishStreamEvent: false, forceDelete: true };
// Pages of relations converted at once: each page rewrites the changed entity, which holds the ids of all its relations
const PAGE_SIZE = 5000;
const AGGREGATION_SIZE = 1000;
const unique = <T>(values: T[]): T[] => [...new Set(values)];

// region plan
// What happens to the relations of one kind: same relationship type, same side of the entity, same type at the other end.
export interface ChangeTypeRelationGroup {
  relationshipType: string;
  // Side of the changed entity in the relation
  side: 'from' | 'to';
  otherType: string;
  count: number;
  // Removed: not even "related-to" is allowed between the new type and the other end
  action: RelationConversionAction | 'removed';
  newRelationshipType: string | undefined;
}

let lowercaseTypes: Map<string, string> | undefined;
// Keyword fields are indexed lowercase: aggregation keys must be mapped back to the entity types.
export const resolveTypeFromKeyword = (key: string): string | undefined => {
  if (!lowercaseTypes) {
    const types: string[] = schemaAttributesDefinition.getRegisteredTypes();
    lowercaseTypes = new Map(types.filter((type) => !isAbstract(type)).map((type) => [type.toLowerCase(), type]));
  }
  return lowercaseTypes.get(key);
};

// Relations of the entity grouped by (relationship type, side, type of the other end), in one aggregation.
// Direct STIX core relationships only: inferred ones are handled by the rule manager.
// A relation from the entity to itself can't be created, so every relation has another end.
// Options for the preview: the user's access restrictions, and the ends left out (the other entity of a merge).
export interface RelationGroupsOptions {
  index?: string;
  restrictions?: { must: unknown[]; must_not: unknown[] };
  excludedOtherIds?: string[];
}
export const computeRelationGroups = async (
  context: AuthContext,
  entityId: string,
  sourceType: string,
  targetType: string,
  opts: RelationGroupsOptions = {},
): Promise<ChangeTypeRelationGroup[]> => {
  const { index = READ_INDEX_STIX_CORE_RELATIONSHIPS, restrictions, excludedOtherIds = [] } = opts;
  const withConnection = (query: Record<string, unknown>) => ({ nested: { path: 'connections', query } });
  const query = {
    index,
    body: {
      size: 0,
      query: {
        bool: {
          filter: [withConnection({ term: { 'connections.internal_id.keyword': entityId } })],
          must: restrictions?.must ?? [],
          must_not: [
            ...(restrictions?.must_not ?? []),
            ...(excludedOtherIds.length > 0 ? [withConnection({ terms: { 'connections.internal_id.keyword': excludedOtherIds } })] : []),
          ],
        },
      },
      aggs: {
        relationship_types: {
          terms: { field: 'relationship_type.keyword', size: AGGREGATION_SIZE },
          aggs: {
            connections: {
              nested: { path: 'connections' },
              aggs: {
                other_end: {
                  filter: { bool: { must_not: [{ term: { 'connections.internal_id.keyword': entityId } }] } },
                  aggs: {
                    roles: {
                      terms: { field: 'connections.role.keyword', size: 10 },
                      aggs: {
                        types: {
                          terms: { field: 'connections.types.keyword', size: AGGREGATION_SIZE },
                          aggs: { relations: { reverse_nested: {} } },
                        },
                      },
                    },
                  },
                },
              },
            },
          },
        },
      },
    },
  };
  const data = await elRawSearch(context, SYSTEM_USER, null, query);
  const groups: ChangeTypeRelationGroup[] = [];
  for (const typeBucket of data.aggregations.relationship_types.buckets) {
    const relationshipType: string = typeBucket.key;
    // Inferred refs share the inferred relationships index: they keep pointing to the entity as they are
    if (!isStixCoreRelationship(relationshipType)) continue;
    for (const roleBucket of typeBucket.connections.other_end.roles.buckets) {
      // The role is the one of the other end: when the other end is "to", the entity is "from"
      const side = (roleBucket.key as string).endsWith('_to') ? 'from' : 'to';
      for (const typeOfOtherBucket of roleBucket.types.buckets) {
        const otherType = resolveTypeFromKeyword(typeOfOtherBucket.key);
        if (!otherType) continue;
        const fromType = side === 'from' ? sourceType : otherType;
        const toType = side === 'from' ? otherType : sourceType;
        const conversion = resolveRelationConversion({ relationshipType, fromType, toType, convertedSide: side, targetType });
        const newFromType = side === 'from' ? targetType : otherType;
        const newToType = side === 'from' ? otherType : targetType;
        const isRemoved = conversion.action === RelationConversionAction.RelatedTo
          && !checkStixCoreRelationshipMapping(newFromType, newToType, RELATION_RELATED_TO);
        groups.push({
          relationshipType,
          side,
          otherType,
          count: typeOfOtherBucket.relations.doc_count,
          action: isRemoved ? 'removed' : conversion.action,
          newRelationshipType: isRemoved ? undefined : conversion.relationshipType,
        });
      }
    }
  }
  return groups;
};
// endregion

// region checks
// The ids the entity has with the new type: an entity of that type with one of them would be the same entity
const targetIdentityIds = (entity: BasicStoreEntity | StoreEntity, targetType: string): string[] => {
  const retyped = { ...entity, entity_type: targetType };
  return [generateStandardId(targetType, retyped), ...generateAliasesIdsForInstance(retyped)];
};

// Checks of every run, a resumed one included: the flag, the permission and the user's access may have changed
// Who can change the type of an entity, or preview it: the merge permission, outside a draft
export const checkChangeTypeAllowed = (context: AuthContext, user: AuthUser) => {
  if (!isFeatureEnabled(CROSS_TYPE_MERGE_FEATURE_FLAG)) {
    throw FunctionalError('Change of type is not enabled');
  }
  if (getDraftContext(context, user)) {
    throw FunctionalError('Cannot change the type of an entity in a draft');
  }
  if (!isUserHasCapability(user, KNOWLEDGE_KNUPDATE_KNMERGE)) {
    throw ForbiddenAccess('Changing the type of an entity needs the merge permission');
  }
};

const checkChangeTypeExecution = async (context: AuthContext, user: AuthUser, entity: BasicStoreEntity) => {
  checkChangeTypeAllowed(context, user);
  const visible = await internalFindByIds<BasicStoreEntity>(context, user, [entity.internal_id]) as BasicStoreEntity[];
  if (visible.length === 0) {
    throw FunctionalError('Cannot access the entity to change', { id: entity.internal_id });
  }
  controlUserConfidenceAgainstElement(user, entity);
};

// The checks a merge of two entities of different types shares with a change of type: the existing entity of the new type
// is the one the entity is merged into, so it doesn't refuse it
export const checkTypeConversion = async (context: AuthContext, user: AuthUser, entity: BasicStoreEntity, targetType: string) => {
  await checkChangeTypeExecution(context, user, entity);
  if (!isTypeConversionAllowed(entity.entity_type, targetType)) {
    throw FunctionalError('Cannot change the type of this entity into this type', { sourceType: entity.entity_type, targetType });
  }
  // The entity keeps its confidence under the new type: check the destination type's override before any write
  controlUserConfidenceAgainstElement(user, { ...entity, entity_type: targetType });
  if (await hasPendingWorkflowTransition(context, user, entity.internal_id)) {
    throw FunctionalError('Cannot change the type of an entity while a workflow transition is running', { id: entity.internal_id, doc_code: 'CHANGE_TYPE_WORKFLOW_PENDING' });
  }
};

// Refused with the reasons of PRD 6.2. When an entity of the new type already exists, the user is told to merge instead.
export const checkChangeType = async (context: AuthContext, user: AuthUser, entity: BasicStoreEntity, targetType: string) => {
  await checkTypeConversion(context, user, entity, targetType);
  const targetIds = targetIdentityIds(entity, targetType);
  const found = await internalFindByIds<BasicStoreEntity>(context, SYSTEM_USER, targetIds, { type: targetType }) as BasicStoreEntity[];
  const existing = found.filter((e) => e.internal_id !== entity.internal_id);
  if (existing.length > 0) {
    const visible = await internalFindByIds<BasicStoreEntity>(context, user, existing.map((e) => e.internal_id)) as BasicStoreEntity[];
    if (visible.length === 0) {
      await throwRestrictedEntityExists(context, user, existing);
    }
    const [target] = visible;
    if (!controlUserConfidenceAgainstElement(user, target, true)) {
      throw FunctionalError('An entity of this type already exists, and your confidence level is too low to update it', {
        doc_code: 'CHANGE_TYPE_TARGET_CONFIDENCE', existing_id: target.internal_id, existing_name: extractEntityRepresentativeName(target),
      });
    }
    throw FunctionalError('An entity of this type already exists, merge into it instead', {
      doc_code: 'CHANGE_TYPE_TARGET_EXISTS', existing_id: target.internal_id, existing_name: extractEntityRepresentativeName(target),
    });
  }
};
// endregion

// region note
export interface DroppedValue {
  name: string;
  label: string;
  kind: 'attribute' | 'ref' | 'custom';
  // As shown to a user: names of the objects for a ref
  display: string;
  // A ref only: the markings of its objects, and, when its objects are not visible to every reader of the entity,
  // the intersection of their organizations (empty = platform organization only) for a dedicated note
  markingIds?: string[];
  organizationIds?: string[];
}

// Organizations that can see both the entity and a dropped ref target under OpenCTI's org segregation
// (empty granted_refs = platform organization only, except for types in STIX_ORGANIZATIONS_UNRESTRICTED).
// Returns undefined when every reader of the entity can already see the target (the value stays in the entity's note);
// otherwise returns the intersection (possibly empty = platform organization only), for a dedicated note.
export const refNoteOrganizations = (
  entityOrganizationIds: string[],
  target: { entity_type: string; organizationIds: string[] },
): string[] | undefined => {
  if (isOrganizationUnrestrictedForEntityType(target.entity_type)) {
    return undefined;
  }
  const effective = unique(entityOrganizationIds).filter((id) => target.organizationIds.includes(id)).sort();
  if (effective.length === unique(entityOrganizationIds).length) {
    return undefined;
  }
  return effective;
};

export const formatDisplayValue = (value: unknown): string => {
  const values = Array.isArray(value) ? value : [value];
  return values
    .map((v) => (v !== null && typeof v === 'object' ? (extractEntityRepresentativeName(v) ?? JSON.stringify(v)) : String(v)))
    .join(', ');
};

// A value is a cell of a markdown table: backslashes first, then the cell separators
const formatNoteCell = (display: string): string => display
  .replace(/\\/g, '\\\\')
  .replace(/\|/g, '\\|')
  .replace(/\r?\n/g, ' ');

export const formatCustomFieldValue = (value: CustomFieldValue) => {
  const { int_value, float_value, string_value, boolean_value, date_value, select_value, select_values } = value;
  return [int_value, float_value, string_value, boolean_value, date_value, select_value, select_values].find((v) => v !== null && v !== undefined);
};

export const isEmptyValue = (value: unknown) => value === null || value === undefined || value === ''
  || (Array.isArray(value) && value.length === 0);

// The dates that bound an interval (first seen, last seen...) hold a default when they have no value: nothing to keep or to
// write in the note. Only for them: elsewhere, 1970-01-01 is a real value (a date of birth, for example).
const isIntervalDefaultDate = (name: string, value: unknown) => {
  const date = value instanceof Date && !Number.isNaN(value.getTime()) ? value.toISOString() : value;
  return (dateForStartAttributes.includes(name) && date === FROM_START_STR) || (dateForEndAttributes.includes(name) && date === UNTIL_END_STR);
};

export const isEmptyFieldValue = (name: string, value: unknown) => isEmptyValue(value) || isIntervalDefaultDate(name, value);

// The note keeps the values the new type has no field for, with the entity's markings and author, plus the markings of
// the objects whose names it copies (a sample marked more strictly than the entity, for example).
// Created by the platform, not the user: the user may not have these markings or see the author, and the change must not
// fail for it. Published as any creation: a platform that replays the change through a stream gets the note from it
// (see mergeAsChangeOfType).
// In a merge, the notes are about the absorbed entity. If a run is retried after creating some of them and before
// changing the document, existing notes for the same audience are reused so none are duplicated or skipped.
const droppedValuesNoteAbstract = (entity: StoreEntity, survivor?: BasicStoreEntity) => {
  const name = extractEntityRepresentativeName(entity);
  return survivor ? `Values from absorbed ${entity.entity_type} ${name}` : `Values from ${entity.entity_type} ${name}`;
};

const findDroppedValuesNotes = async (context: AuthContext, entity: StoreEntity, abstract: string) => {
  const notes = await fullEntitiesList<BasicStoreEntity>(context, SYSTEM_USER, [ENTITY_TYPE_CONTAINER_NOTE], {
    filters: {
      mode: FilterMode.And,
      filters: [{ key: ['objects'], values: [entity.internal_id] }],
      filterGroups: [],
    },
  });
  return notes.filter((note) => (note as any).attribute_abstract === abstract);
};

const grantedOrganizationsKey = (organizationIds: string[]) => unique(organizationIds).sort().join(',');

export const createDroppedValuesNote = async (context: AuthContext, entity: StoreEntity, targetType: string, dropped: DroppedValues, survivor?: BasicStoreEntity) => {
  const name = extractEntityRepresentativeName(entity);
  const abstract = droppedValuesNoteAbstract(entity, survivor);
  const existingNotes = survivor ? await findDroppedValuesNotes(context, entity, abstract) : [];
  const grantedKey = buildRefRelationKey(RELATION_GRANTED_TO);
  const intro = survivor
    ? `${entity.entity_type} \`${name}\` merged into ${targetType} \`${extractEntityRepresentativeName(survivor)}\`. ${targetType} has no field for these values:`
    : `\`${name}\` changed from ${entity.entity_type} to ${targetType}. ${targetType} has no field for these values:`;
  const entityMarkingIds = (entity[INPUT_MARKINGS] ?? []).map((m) => m.internal_id);
  const createNote = (values: DroppedValue[], organizationIds: string[]) => {
    const rows = values.map(({ label, display }) => `| ${label} | ${formatNoteCell(display)} |`);
    const content = [
      intro,
      '',
      '| Field | Value |',
      '|---|---|',
      ...rows,
    ].join('\n');
    const targetOrgsKey = grantedOrganizationsKey(organizationIds);
    const existing = existingNotes.find((note) => (note as any).content === content
      && grantedOrganizationsKey((note as any)[grantedKey] ?? []) === targetOrgsKey);
    if (existing) {
      return Promise.resolve(existing);
    }
    const input = {
      attribute_abstract: abstract,
      content,
      objects: [entity.internal_id],
      objectMarking: unique([...entityMarkingIds, ...values.flatMap((value) => value.markingIds ?? [])]),
      createdBy: entity[INPUT_CREATED_BY]?.internal_id,
      objectOrganization: organizationIds,
      created: now(),
    };
    return createEntity(context, SYSTEM_USER, input, ENTITY_TYPE_CONTAINER_NOTE) as Promise<BasicStoreEntity>;
  };
  // The entity's organizations: on a platform that segregates by organization, its users still see the values
  const notes: BasicStoreEntity[] = [];
  const shared = dropped.values.filter((value) => value.organizationIds === undefined);
  if (shared.length > 0) {
    notes.push(await createNote(shared, unique((entity[INPUT_GRANTED_REFS] ?? []).map((o) => o.internal_id))));
  }
  // Values of objects not visible to every reader of the entity: a note per narrower audience (empty = platform org only)
  const restricted = new Map<string, DroppedValue[]>();
  dropped.values.filter((value) => value.organizationIds !== undefined).forEach((value) => {
    const key = (value.organizationIds as string[]).join(',');
    restricted.set(key, [...(restricted.get(key) ?? []), value]);
  });
  for (const values of restricted.values()) {
    notes.push(await createNote(values, values[0].organizationIds as string[]));
  }
  return notes;
};
// endregion

// region relations conversion
// Undated relations are stored with default dates, but their standard_id was generated without dates.
const relationDate = (value: unknown, defaultValue: string) => {
  if (isEmptyValue(value)) return undefined;
  const date = value instanceof Date ? value.toISOString() : String(value);
  return date === defaultValue ? undefined : value;
};

const relationStandardId = (relationshipType: string, fromStandardId: string, toStandardId: string, relation: BasicStoreRelation) => {
  return generateStandardId(relationshipType, {
    relationship_type: relationshipType,
    from: { standard_id: fromStandardId },
    to: { standard_id: toStandardId },
    start_time: relationDate(relation.start_time, FROM_START_STR),
    stop_time: relationDate(relation.stop_time, UNTIL_END_STR),
  });
};

const RELATION_CONVERSION_SCRIPT = "for (c in ctx._source.connections) { if (c.role.endsWith('_from')) { c.role = params.fromRole } else { c.role = params.toRole } }"
  + ' for (entry in params.replacements.entrySet()) { ctx._source[entry.getKey()] = entry.getValue(); }';
// Moves denormalized ids between rel_<type>.internal_id fields. Sets keep it linear: the changed entity can hold 100,000 ids.
const DENORMALIZED_IDS_SCRIPT = 'for (entry in params.remove.entrySet()) { def current = ctx._source[entry.getKey()];'
  + ' if (current != null) { def ids = new HashSet(entry.getValue()); current.removeIf(id -> ids.contains(id)); } }'
  + ' for (entry in params.add.entrySet()) { if (ctx._source[entry.getKey()] == null) { ctx._source[entry.getKey()] = new ArrayList(); }'
  + ' def current = ctx._source[entry.getKey()]; def existing = new HashSet(current);'
  + ' for (id in entry.getValue()) { if (existing.add(id)) { current.add(id); } } }';

interface DenormalizedMoves {
  _index: string;
  remove: Record<string, Set<string>>;
  add: Record<string, Set<string>>;
}

const pushMove = (moves: Map<string, DenormalizedMoves>, doc: BasicStoreBase, operation: 'remove' | 'add', key: string, id: string) => {
  let move = moves.get(doc.internal_id);
  if (!move) {
    move = { _index: doc._index, remove: {}, add: {} };
    moves.set(doc.internal_id, move);
  }
  move[operation][key] = (move[operation][key] ?? new Set()).add(id);
};

// Other ends still linked to the entity by a relation of the old type outside the page (another date, the other
// direction, an inference): their denormalized ids must stay.
const findRemainingPairs = async (context: AuthContext, entityId: string, relationshipType: string, otherIds: string[], pageIds: string[]) => {
  // Terms queries and an aggregation: a page holds thousands of ids, too many for one clause each
  const connectionsWith = (query: Record<string, unknown>) => ({ nested: { path: 'connections', query } });
  const data = await elRawSearch(context, SYSTEM_USER, null, {
    index: READ_RELATIONSHIPS_INDICES,
    body: {
      size: 0,
      query: {
        bool: {
          filter: [
            { term: { 'relationship_type.keyword': relationshipType } },
            connectionsWith({ term: { 'connections.internal_id.keyword': entityId } }),
            connectionsWith({ terms: { 'connections.internal_id.keyword': otherIds } }),
          ],
          must_not: [{ terms: { 'internal_id.keyword': pageIds } }],
        },
      },
      aggs: {
        connections: {
          nested: { path: 'connections' },
          aggs: { ids: { terms: { field: 'connections.internal_id.keyword', size: otherIds.length + 1 } } },
        },
      },
    },
  });
  return new Set<string>(data.aggregations.connections.ids.buckets.map((b: { key: string }) => b.key).filter((id: string) => id !== entityId));
};

const toArrays = (record: Record<string, Set<string>>) => Object.fromEntries(Object.entries(record).map(([k, v]) => [k, [...v]]));

// Relations are identical when they link the same ends in the same direction, with the same type and dates, as the
// platform checks at creation. Standard ids can't tell: a kept relation still has the one computed with the old type.
const relationEndDate = (value: unknown, defaultValue: string) => {
  if (isEmptyValue(value)) return '';
  const date = new Date(value as string).toISOString();
  return date === defaultValue ? '' : date;
};
export const relationKey = (fromId: string, toId: string, startTime: unknown, stopTime: unknown) => {
  return [fromId, toId, relationEndDate(startTime, FROM_START_STR), relationEndDate(stopTime, UNTIL_END_STR)].join('|');
};

// Relations of a type that already link the entity to some other ends, by key
const findExistingRelations = async (context: AuthContext, entityId: string, relationshipType: string, otherIds: string[]) => {
  const existing = new Map<string, string>();
  const connectionsWith = (query: Record<string, unknown>) => ({ nested: { path: 'connections', query } });
  let searchAfter: unknown[] | undefined;
  let hasMore = true;
  while (hasMore) {
    const data = await elRawSearch(context, SYSTEM_USER, null, {
      index: READ_INDEX_STIX_CORE_RELATIONSHIPS,
      body: {
        size: PAGE_SIZE,
        _source: ['internal_id', 'connections', 'start_time', 'stop_time'],
        sort: [{ 'internal_id.keyword': 'asc' }],
        ...(searchAfter ? { search_after: searchAfter } : {}),
        query: {
          bool: {
            filter: [
              { term: { 'relationship_type.keyword': relationshipType } },
              connectionsWith({ term: { 'connections.internal_id.keyword': entityId } }),
              connectionsWith({ terms: { 'connections.internal_id.keyword': otherIds } }),
            ],
          },
        },
      },
    });
    const hits = data.hits.hits as Array<{ _source: any; sort: unknown[] }>;
    hits.forEach(({ _source: relation }) => {
      const from = relation.connections.find((c: { role: string }) => c.role.endsWith('_from'));
      const to = relation.connections.find((c: { role: string }) => c.role.endsWith('_to'));
      existing.set(relationKey(from.internal_id, to.internal_id, relation.start_time, relation.stop_time), relation.internal_id);
    });
    hasMore = hits.length === PAGE_SIZE;
    searchAfter = hits.at(-1)?.sort;
  }
  return existing;
};

// Refs that point to a converted relation (a report containing it, for example) carry its type in their connections
const REFS_CONNECTIONS_SCRIPT = 'def ids = new HashSet(params.ids); for (c in ctx._source.connections) { if (ids.contains(c.internal_id)) { c.types = params.types } }';
const updateConnectionsToRelations = async (relationIds: string[], relationshipType: string) => {
  await elRawUpdateByQuery({
    index: READ_RELATIONSHIPS_INDICES,
    refresh: false,
    conflicts: 'proceed',
    wait_for_completion: true,
    body: {
      script: { source: REFS_CONNECTIONS_SCRIPT, params: { ids: relationIds, types: [relationshipType, ...getParentTypes(relationshipType)] } },
      query: { nested: { path: 'connections', query: { terms: { 'connections.internal_id.keyword': relationIds } } } },
    },
  });
};

const conversionBody = (relations: BasicStoreRelation[], newType: string, newStandardIds: Map<string, string>) => {
  const updatedAt = now();
  return relations.flatMap((relation) => [
    { update: { _index: relation._index, _id: relation.internal_id, retry_on_conflict: 5 } },
    {
      script: {
        source: RELATION_CONVERSION_SCRIPT,
        params: {
          fromRole: `${newType}_from`,
          toRole: `${newType}_to`,
          replacements: {
            relationship_type: newType,
            entity_type: newType,
            parent_types: getParentTypes(newType),
            standard_id: newStandardIds.get(relation.internal_id) ?? relation.standard_id,
            x_opencti_stix_ids: newStandardIds.has(relation.internal_id)
              ? unique([...(relation.x_opencti_stix_ids ?? []), relation.standard_id])
              : (relation.x_opencti_stix_ids ?? []),
            updated_at: updatedAt,
            modified: updatedAt,
          },
        },
      },
    },
  ]);
};

// Converts one page of relations of a group. The denormalized ids move first: if the run stops before the relations
// are converted, a replay finds the same relations again and moves the ids again, which changes nothing.
const convertRelationsPage = async (
  context: AuthContext,
  entity: BasicStoreEntity,
  group: ChangeTypeRelationGroup,
  relations: BasicStoreRelation[],
) => {
  const entityId = entity.internal_id;
  const newType = group.newRelationshipType as string;
  const pageIds = relations.map((r) => r.internal_id);
  const otherIds = unique(relations.map((r) => (r.fromId === entityId ? r.toId : r.fromId)));
  const others = await internalFindByIds<BasicStoreObject>(context, SYSTEM_USER, otherIds, { baseData: true }) as BasicStoreObject[];
  const othersById = new Map(others.map((o) => [o.internal_id, o]));
  // New deterministic standard ids. A relation whose other end is missing (deleted meanwhile, or a dangling relation) has
  // no id to compute: it is still converted, so it leaves the group, but keeps its standard id.
  const newStandardIds = new Map<string, string>();
  const danglingIds: string[] = [];
  relations.forEach((relation) => {
    const fromStandardId = relation.fromId === entityId ? entity.standard_id : othersById.get(relation.fromId)?.standard_id;
    const toStandardId = relation.toId === entityId ? entity.standard_id : othersById.get(relation.toId)?.standard_id;
    if (fromStandardId && toStandardId) {
      newStandardIds.set(relation.internal_id, relationStandardId(newType, fromStandardId, toStandardId, relation));
    } else {
      danglingIds.push(relation.internal_id);
    }
  });
  if (danglingIds.length > 0) {
    logApp.warn('[OPENCTI] Change of type: relations with a missing end keep their standard id', { entityId, relationIds: danglingIds });
  }
  // A relation identical to an existing one, or to another one of the page, is combined into it, as in a merge
  const survivors = await findExistingRelations(context, entityId, newType, otherIds);
  const converted: BasicStoreRelation[] = [];
  const duplicates: Array<{ relation: BasicStoreRelation; survivorId: string }> = [];
  relations.forEach((relation) => {
    const key = relationKey(relation.fromId, relation.toId, relation.start_time, relation.stop_time);
    const survivorId = survivors.get(key);
    if (survivorId) {
      duplicates.push({ relation, survivorId });
    } else {
      survivors.set(key, relation.internal_id);
      converted.push(relation);
    }
  });
  // 1. Denormalized ids, on both ends of every relation of the page (a combined one links the same ends as its survivor)
  const remainingPairs = await findRemainingPairs(context, entityId, group.relationshipType, otherIds, pageIds);
  const moves = new Map<string, DenormalizedMoves>();
  const addMoves = new Map<string, DenormalizedMoves>();
  relations.forEach((relation) => {
    const from = relation.fromId === entityId ? entity : othersById.get(relation.fromId);
    const to = relation.toId === entityId ? entity : othersById.get(relation.toId);
    if (!from || !to) return;
    const otherId = relation.fromId === entityId ? relation.toId : relation.fromId;
    const ends: Array<[BasicStoreBase, string, 'from' | 'to']> = [[from, to.internal_id, 'from'], [to, from.internal_id, 'to']];
    ends.forEach(([doc, linkedId, side]) => {
      if (!remainingPairs.has(otherId) && isImpactedTypeAndSide(group.relationshipType, relation.fromType, relation.toType, side)) {
        pushMove(moves, doc, 'remove', buildRefRelationKey(group.relationshipType), linkedId);
      }
      if (isImpactedTypeAndSide(newType, from.entity_type, to.entity_type, side)) {
        pushMove(moves, doc, 'add', buildRefRelationKey(newType), linkedId);
        pushMove(addMoves, doc, 'add', buildRefRelationKey(newType), linkedId);
      }
    });
  });
  const movesBody = (allMoves: Map<string, DenormalizedMoves>) => [...allMoves.entries()].flatMap(([id, move]) => [
    { update: { _index: move._index, _id: id, retry_on_conflict: 5 } },
    { script: { source: DENORMALIZED_IDS_SCRIPT, params: { remove: toArrays(move.remove), add: toArrays(move.add) } } },
  ]);
  if (moves.size > 0) {
    await elBulk(context, { refresh: false, body: movesBody(moves) });
  }
  // 2. Relation documents: same internal_id, new type, roles and standard_id, previous standard_id kept
  if (converted.length > 0) {
    await elBulk(context, { refresh: true, body: conversionBody(converted, newType, newStandardIds) });
    await updateConnectionsToRelations(converted.map((r) => r.internal_id), newType);
  }
  // 3. Each duplicate gets the new type, then is merged into its survivor: its refs (reports, markings...) and ids move.
  // One at a time, so a stop leaves at most one converted duplicate not merged.
  for (const { relation, survivorId } of duplicates) {
    await elBulk(context, { refresh: true, body: conversionBody([relation], newType, newStandardIds) });
    // Its refs move to the survivor with the new relationship type in their connections
    await updateConnectionsToRelations([relation.internal_id], newType);
    await mergeRelationsRaw(context, SYSTEM_USER, survivorId, [relation.internal_id]);
  }
  // Deleting a merged duplicate removes the ids of its ends, which its survivor still links
  if (duplicates.length > 0 && addMoves.size > 0) {
    await elBulk(context, { refresh: false, body: movesBody(addMoves) });
  }
  // The next page is read from the relationships index: converted and merged relations must have left the group
  await elRefreshIndices([READ_INDEX_STIX_CORE_RELATIONSHIPS]);
  return { converted: converted.map((r) => r.internal_id), duplicates: duplicates.map(({ relation }) => relation.internal_id) };
};

// Merge: a relation of the absorbed entity identical to one of the survivor once its end is replaced by the survivor (same
// type, other end and dates, dated ones included) is combined into it, as identical relations are combined in a change of
// type. The relations of each type are read page by page.
const combineWithSurvivor = async (context: AuthContext, entityId: string, survivorId: string, relationshipTypes: string[]) => {
  let combined = 0;
  for (const relationshipType of relationshipTypes) {
    const callback = async (relations: BasicStoreRelation[]) => {
      const otherIds = unique(relations.map((r) => (r.fromId === entityId ? r.toId : r.fromId)));
      const survivors = await findExistingRelations(context, survivorId, relationshipType, otherIds);
      for (const relation of relations) {
        const fromId = relation.fromId === entityId ? survivorId : relation.fromId;
        const toId = relation.toId === entityId ? survivorId : relation.toId;
        const survivorRelationId = survivors.get(relationKey(fromId, toId, relation.start_time, relation.stop_time));
        if (survivorRelationId) {
          await mergeRelationsRaw(context, SYSTEM_USER, survivorRelationId, [relation.internal_id]);
          combined += 1;
        }
      }
    };
    await fullRelationsList<BasicStoreRelation>(context, SYSTEM_USER, relationshipType, {
      fromOrToId: entityId,
      indices: [READ_INDEX_STIX_CORE_RELATIONSHIPS],
      callback,
    });
  }
  if (combined > 0) {
    await elRefreshIndices([READ_INDEX_STIX_CORE_RELATIONSHIPS]);
  }
  return combined;
};

const listGroupPage = (context: AuthContext, entityId: string, group: ChangeTypeRelationGroup) => {
  const ends = group.side === 'from'
    ? { fromId: entityId, toTypes: [group.otherType] }
    : { toId: entityId, fromTypes: [group.otherType] };
  return topRelationsList<any>(context, SYSTEM_USER, group.relationshipType, {
    ...ends,
    first: PAGE_SIZE,
    indices: [READ_INDEX_STIX_CORE_RELATIONSHIPS],
  } as any) as Promise<BasicStoreRelation[]>;
};

// Pages through the relations of a group until none is left: each page leaves the group once converted or removed,
// so a replay picks up where a previous run stopped.
const processGroup = async (
  context: AuthContext,
  entityId: string,
  group: ChangeTypeRelationGroup,
  processPage: (relations: BasicStoreRelation[]) => Promise<void>,
) => {
  let previousIds = new Set<string>();
  let relations = await listGroupPage(context, entityId, group);
  while (relations.length > 0) {
    if (relations.every((r) => previousIds.has(r.internal_id))) {
      throw FunctionalError('Change of type stopped: relations could not be converted', { entityId, relationshipType: group.relationshipType });
    }
    await processPage(relations);
    previousIds = new Set(relations.map((r) => r.internal_id));
    relations = await listGroupPage(context, entityId, group);
  }
};
// endregion

// region connections
const CONNECTIONS_SCRIPT = 'def conn = ctx._source.connections.find(c -> c.internal_id == params.id); '
  + 'for (change in params.changes.entrySet()) { conn[change.getKey()] = change.getValue() }';

const connectionsWithStaleTypeQuery = (entityId: string, targetType: string) => ({
  nested: {
    path: 'connections',
    query: {
      bool: {
        must: [{ term: { 'connections.internal_id.keyword': entityId } }],
        must_not: [{ term: { 'connections.types.keyword': targetType } }],
      },
    },
  },
});

// connections.types of every relation of the entity, inferred ones and refs included
const updateConnectionsTypes = async (context: AuthContext, entityId: string, targetType: string) => {
  const types = [targetType, ...getParentTypes(targetType)];
  for (let attempt = 0; attempt < 3; attempt += 1) {
    await elRawUpdateByQuery({
      index: READ_RELATIONSHIPS_INDICES,
      refresh: true,
      conflicts: 'proceed',
      slices: 'auto',
      wait_for_completion: true,
      body: {
        script: { source: CONNECTIONS_SCRIPT, params: { id: entityId, changes: { types } } },
        query: connectionsWithStaleTypeQuery(entityId, targetType),
      },
    });
    // Check pass: a relation updated concurrently is skipped by "conflicts: proceed"
    const check = await elRawSearch(context, SYSTEM_USER, null, {
      index: READ_RELATIONSHIPS_INDICES,
      body: { size: 0, track_total_hits: true, query: connectionsWithStaleTypeQuery(entityId, targetType) },
    });
    if (check.hits.total.value === 0) return;
  }
  throw FunctionalError('Change of type stopped: the type of some relation ends could not be updated', { entityId });
};
// endregion

export interface ChangeTypeProgress {
  processed: number;
  expected: number;
}

export interface ChangeTypeResult {
  sourceType: string;
  targetType: string;
  previousStandardId: string;
  standardId: string;
  relationsConverted: number;
  relationsCombined: number;
  relationsRemoved: number;
  // The notes of dropped values: more than one when some values are restricted to other organizations
  noteIds: string[];
  timings: Record<string, number>;
}

// Step 1 (entity still of its old type): every deletion goes through the middleware now, since a deletion builds the
// STIX of the deleted element even when nothing is published, and that needs the entity and its connections to agree.
// The relations are deleted silently, so the rule manager won't clean what was inferred from them: it is cleaned first,
// before each page is deleted, so that a run stopped in between cleans it again when resumed.
const deleteDroppedContent = async (
  context: AuthContext,
  entity: StoreEntity,
  targetType: string,
  removedGroups: ChangeTypeRelationGroup[],
  rules: RuleRuntime[],
  survivorId?: string,
) => {
  let removed = 0;
  // Relations between the two entities of a merge: not part of the plan, so not of the progress either
  let linked = 0;
  // Merge: the relations between the two entities would link the survivor to itself
  if (survivorId) {
    const between = (fromId: string, toId: string) => fullRelationsList<BasicStoreRelation>(context, SYSTEM_USER, ABSTRACT_STIX_CORE_RELATIONSHIP, {
      fromId, toId, baseData: true,
    });
    const linking = [...await between(entity.internal_id, survivorId), ...await between(survivorId, entity.internal_id)];
    const direct = linking.filter((relation) => !isInferredIndex(relation._index));
    await cleanupInferencesOfDependencies(direct.map((r) => r.internal_id), rules);
    for (const relation of direct) {
      await deleteElementById(context, SYSTEM_USER, relation.internal_id, relation.entity_type, CHANGE_TYPE_SILENT_WRITE);
      linked += 1;
    }
    // An inference still there (its rule or the rule engine is off, for example): only the rule user can delete it, and its
    // deletion is published, as for any inference. The cleanup above may have deleted it already.
    for (const relation of linking.filter((r) => isInferredIndex(r._index))) {
      try {
        await deleteElementById(context, RULE_MANAGER_USER, relation.internal_id, relation.entity_type);
      } catch (err: any) {
        if (err.extensions?.code !== ALREADY_DELETED_ERROR) throw err;
      }
    }
  }
  const droppedRefs = getDroppedRefs(entity.entity_type, targetType);
  for (const ref of droppedRefs) {
    const refRelations = await fullRelationsList<BasicStoreRelation>(context, SYSTEM_USER, ref.databaseName, { fromId: entity.internal_id, baseData: true });
    await cleanupInferencesOfDependencies(refRelations.map((r) => r.internal_id), rules);
    for (const refRelation of refRelations) {
      await deleteElementById(context, SYSTEM_USER, refRelation.internal_id, refRelation.entity_type, CHANGE_TYPE_SILENT_WRITE);
    }
  }
  for (const group of removedGroups) {
    await processGroup(context, entity.internal_id, group, async (relations) => {
      await cleanupInferencesOfDependencies(relations.map((r) => r.internal_id), rules);
      for (const relation of relations) {
        await deleteElementById(context, SYSTEM_USER, relation.internal_id, relation.entity_type, CHANGE_TYPE_SILENT_WRITE);
        removed += 1;
      }
    });
  }
  // The workflow instance follows the old type's workflow: the next read creates one for the new type
  await cleanupEntityWorkflow(context, SYSTEM_USER, entity);
  return { removed, linked };
};

// The rules a change of type follows: none when the rule engine runs nowhere in the cluster, as for a rule activation.
const getChangeTypeRules = async (context: AuthContext) => {
  return await isModuleActivated('RULE_ENGINE') ? getActivatedRules(context, SYSTEM_USER) : [];
};

// An error worth a retry: an unexpected one (no code), a lock timeout or a technical error. A functional error, from a
// rule for instance, fails the same way every time.
export const isChangeTypeTransientError = (error: any) => {
  const code = error?.extensions?.code;
  return !code || code === LOCK_ERROR || error?.extensions?.data?.genre === 'TECHNICAL';
};

// Rules to apply on relations once the entity is unlocked, since an inference created on the entity locks it. Queued in
// Redis before the relations are converted: a run that stops at any point applies them when resumed.
const queueRulesApplication = async (entityId: string, ids: string[], rules: RuleRuntime[]) => {
  if (ids.length > 0 && rules.length > 0) {
    await redisPushChangeTypePendingRules(entityId, { ids, ruleIds: rules.map((rule) => rule.id) });
  }
};

// Applies the queued rules, oldest first. An application leaves the queue once it has run: a transient failure stops here
// and is thrown, the next run applies the rest. A functional failure would fail again on every run: it is logged, counted
// and skipped, so that the applications after it still run. A rule deactivated in the meantime is skipped.
// One drain at a time, under a lock of its own (not the entity's, which the inferences take): two runs draining together,
// a task and a replay for instance, would both apply the head and both pop, and the second pop would drop an entry nobody applied.
// Returns the number of rule applications that failed.
export const applyQueuedRules = async (entityId: string, rules: RuleRuntime[], onApplied: (count: number) => Promise<void> = async () => {}) => {
  let failed = 0;
  if (!await redisPeekChangeTypePendingRules(entityId)) return failed;
  const rulesById = new Map(rules.map((rule) => [rule.id, rule]));
  const onError = (error: unknown, relationId: string, ruleId: string) => {
    if (isChangeTypeTransientError(error)) throw error;
    failed += 1;
    logApp.error('[OPENCTI] Change of type: a rule failed on a converted relation', { cause: error, id: entityId, relationId, ruleId });
  };
  let lock: { signal: AbortSignal; unlock: () => Promise<void> } | undefined;
  try {
    const drainLock = await lockResources([`change_type_pending_rules_${entityId}`]);
    lock = drainLock;
    let application = await redisPeekChangeTypePendingRules(entityId);
    while (application) {
      drainLock.signal.throwIfAborted();
      const toApply = application.ruleIds.map((id) => rulesById.get(id)).filter((rule): rule is RuleRuntime => !!rule);
      await applyRulesOnRelations(application.ids, toApply, onError);
      await redisShiftChangeTypePendingRules(entityId);
      await onApplied(application.ids.length);
      application = await redisPeekChangeTypePendingRules(entityId);
    }
  } catch (err: any) {
    if (err.name === TYPE_LOCK_ERROR) {
      // Waited while another run drained the queue: nothing to do if it applied everything
      if (!lock && !await redisPeekChangeTypePendingRules(entityId)) return failed;
      throw LockTimeoutError({ participantIds: [entityId] });
    }
    throw err;
  } finally {
    if (lock) await lock.unlock();
  }
  return failed;
};

// Applies what is left in the queue of an entity, with the activated rules: what a merge into it could not apply
export const applyPendingRules = async (context: AuthContext, entityId: string) => {
  return applyQueuedRules(entityId, await getChangeTypeRules(context));
};

// Inferences cleaned while the entity still has its old type: once it is retyped, an inference the new type doesn't allow
// can't be converted to STIX any more, and its deletion would publish no delete event.
// - inferences built on the relations to convert: the rules apply again to their new type once they are converted;
// - kept relations, direct or inferred, whose new end type changes what a rule does with them, for the rules that filter on
//   the types of the ends: cleaned now, applied once the entity is unlocked;
// - inferred relations of the entity that the new type doesn't allow: a rule produced them for the old type.
// Every list is processed page by page, so that a heavy entity never loads a whole group while it is locked.
const cleanInferencesBeforeRetype = async (
  context: AuthContext,
  entityId: string,
  groups: ChangeTypeRelationGroup[],
  types: { fromType: string; toType: string },
  rules: RuleRuntime[],
  // Entity whose queue gets the rules to apply: the survivor in a merge, which deletes the changed entity
  queueId: string,
) => {
  if (rules.length === 0) return;
  const { fromType, toType } = types;
  const endsOf = (group: ChangeTypeRelationGroup) => (group.side === 'from'
    ? { fromId: entityId, toTypes: [group.otherType] }
    : { toId: entityId, fromTypes: [group.otherType] });
  const recheckKept = async (group: ChangeTypeRelationGroup, index: string) => {
    const { toClean, toApply } = rulesImpactedByEndTypeChange(rules, group, fromType, toType);
    if (toClean.length === 0 && toApply.length === 0) return;
    const callback = async (relations: BasicStoreRelation[]) => {
      const ids = relations.map((r) => r.internal_id);
      await cleanupInferencesOfDependencies(ids, toClean);
      await queueRulesApplication(queueId, ids, toApply);
    };
    await fullRelationsList<BasicStoreRelation>(context, SYSTEM_USER, group.relationshipType, {
      ...endsOf(group), indices: [index], baseData: true, callback,
    });
  };
  for (const group of groups) {
    if (group.action === RelationConversionAction.Kept) {
      await recheckKept(group, READ_INDEX_STIX_CORE_RELATIONSHIPS);
    } else if (group.action !== 'removed') {
      const callback = async (relations: BasicStoreRelation[]) => {
        await cleanupInferencesOfDependencies(relations.map((r) => r.internal_id), rules);
      };
      await fullRelationsList<BasicStoreRelation>(context, SYSTEM_USER, group.relationshipType, {
        ...endsOf(group), indices: [READ_INDEX_STIX_CORE_RELATIONSHIPS], baseData: true, callback,
      });
    }
  }
  const inferredGroups = await computeRelationGroups(context, entityId, fromType, toType, { index: READ_INDEX_INFERRED_RELATIONSHIPS });
  for (const group of inferredGroups) {
    if (group.action === RelationConversionAction.Kept) {
      await recheckKept(group, READ_INDEX_INFERRED_RELATIONSHIPS);
    } else {
      const callback = async (inferred: BasicStoreRelation[]) => {
        await rulesCleanHandler(context, RULE_MANAGER_USER, inferred, rules, [entityId]);
      };
      await fullRelationsList<BasicStoreRelation>(context, SYSTEM_USER, group.relationshipType, {
        ...endsOf(group), indices: [READ_INDEX_INFERRED_RELATIONSHIPS], callback,
      });
    }
  }
};

// What the new type has no field for. The entity is loaded with the refs the caller can see: the preview shows only those.
export const computeDroppedValues = async (context: AuthContext, entity: StoreEntity, targetType: string) => {
  const sourceType = entity.entity_type;
  const droppedAttributes = Array.from(schemaAttributesDefinition.getAttributes(sourceType).values())
    .filter((attribute) => !attribute.name.startsWith('i_') && !schemaAttributesDefinition.getAttribute(targetType, attribute.name));
  const definitions = await getCustomFieldDefinitions(context, SYSTEM_USER);
  const definitionsById = new Map<string, BasicStoreEntityCustomFieldDefinition>(definitions.map((d) => [d.internal_id, d]));
  const customFieldValues: CustomFieldValue[] = (entity as any).custom_field_values ?? [];
  // A custom field with no definition left is kept as it is
  const isDroppedCustomField = (value: CustomFieldValue) => {
    const definition = definitionsById.get(value.field_id);
    return !!definition && !isCustomFieldDefinitionOfEntityType(definition, targetType);
  };
  const droppedCustomFields = customFieldValues.filter(isDroppedCustomField);
  const droppedRefs = getDroppedRefs(sourceType, targetType);
  // The objects of the refs, with their markings and organizations
  const refTargetIds = droppedRefs.flatMap((ref) => [(entity as any)[ref.name]].flat().filter(Boolean)).map((target: BasicStoreBase) => target.internal_id);
  const refTargets = refTargetIds.length > 0 ? await storeLoadByIdsWithRefs(context, SYSTEM_USER, refTargetIds) : [];
  const refTargetsById = new Map(refTargets.map((target) => [target.internal_id, target as StoreEntity]));
  const entityOrganizationIds = unique((entity[INPUT_GRANTED_REFS] ?? []).map((o) => o.internal_id));
  // Each target goes to the entity's note (undefined) or a narrower audience (intersection, possibly [] for platform org only)
  const audienceOf = (targetId: string): string[] | undefined => {
    const loaded = refTargetsById.get(targetId);
    if (!loaded) {
      return entityOrganizationIds.length > 0 ? [] : undefined;
    }
    const organizationIds = (loaded[INPUT_GRANTED_REFS] ?? []).map((o) => o.internal_id);
    return refNoteOrganizations(entityOrganizationIds, { entity_type: loaded.entity_type, organizationIds });
  };
  const refValues = (ref: { name: string; label: string }): DroppedValue[] => {
    const targets = [(entity as any)[ref.name]].flat().filter(Boolean) as BasicStoreBase[];
    const byAudience = new Map<string, { organizationIds?: string[]; group: BasicStoreBase[] }>();
    targets.forEach((target) => {
      const organizationIds = audienceOf(target.internal_id);
      const key = organizationIds === undefined ? 'shared' : `restricted:${organizationIds.join(',')}`;
      const existing = byAudience.get(key);
      if (existing) {
        existing.group.push(target);
      } else {
        byAudience.set(key, { organizationIds, group: [target] });
      }
    });
    return Array.from(byAudience.values()).map(({ organizationIds, group }) => ({
      name: ref.name,
      label: ref.label,
      kind: 'ref' as const,
      display: formatDisplayValue(Array.isArray((entity as any)[ref.name]) ? group : group[0]),
      markingIds: unique(group.flatMap((target) => (refTargetsById.get(target.internal_id)?.[INPUT_MARKINGS] ?? []).map((m) => m.internal_id))),
      ...(organizationIds !== undefined ? { organizationIds } : {}),
    }));
  };
  const values: DroppedValue[] = [
    ...droppedAttributes
      .filter((attribute) => !isEmptyFieldValue(attribute.name, (entity as any)[attribute.name]))
      .map((attribute) => ({ name: attribute.name, label: attribute.label, kind: 'attribute' as const, display: formatDisplayValue((entity as any)[attribute.name]) })),
    ...droppedRefs.flatMap(refValues),
    ...droppedCustomFields
      .filter((value) => !isEmptyValue(formatCustomFieldValue(value)))
      .map((value) => ({
        name: value.field_name,
        label: definitionsById.get(value.field_id)?.label ?? value.field_name,
        kind: 'custom' as const,
        display: formatDisplayValue(formatCustomFieldValue(value)),
      })),
  ];
  return {
    values,
    attributeNames: droppedAttributes.map((attribute) => attribute.name),
    keptCustomFieldValues: customFieldValues.filter((value) => !isDroppedCustomField(value)),
    hasDroppedCustomFields: droppedCustomFields.length > 0,
  };
};

// First status of the workflow of the type, if it has one: a change of type starts the workflow over
export const resolveInitialStatus = async (context: AuthContext, targetType: string) => {
  const statuses = await getEntitiesListFromCache<BasicWorkflowStatus>(context, SYSTEM_USER, ENTITY_TYPE_STATUS);
  return statuses.find((status) => status.type === targetType && status.scope !== StatusScope.RequestAccess);
};

// Step 2: what the entity document becomes, computed before anything is written
type DroppedValues = Awaited<ReturnType<typeof computeDroppedValues>>;
// Merge mode: the entity keeps its ids until the merge, so that no two entities share a standard id meanwhile. The merge
// moves its standard id to the survivor; its alias ids go to the redirect ids. Its status isn't copied to the survivor.
const computeDocumentChange = async (context: AuthContext, entity: StoreEntity, targetType: string, dropped: DroppedValues, isMerge = false) => {
  const standardId = isMerge ? entity.standard_id : generateStandardId(targetType, { ...entity, entity_type: targetType });
  const aliasIds: string[] = isMerge ? (entity.i_aliases_ids ?? []) : generateAliasesIdsForInstance({ ...entity, entity_type: targetType });
  const stixIds = unique([...(entity.x_opencti_stix_ids ?? []), entity.standard_id]).filter((id) => id !== standardId);
  // Alias ids are computed with the type: the old ones are kept for the redirect of later imports (opencti#20692 adds
  // them to the id lookup; until then, no lookup reads them)
  const redirectIds = unique([...((entity as any).i_redirect_ids ?? []), ...(entity.i_aliases_ids ?? [])])
    .filter((id) => isMerge || !aliasIds.includes(id));
  const status = isMerge ? undefined : await resolveInitialStatus(context, targetType);
  // Files are stored under a path that holds the type: they move with it (see moveEntityFiles)
  const filePath = (type: string) => `/${type}/${entity.internal_id}/`;
  const files = (entity.x_opencti_files ?? []).map((file) => ({ ...file, id: file.id.replace(filePath(entity.entity_type), filePath(targetType)) }));
  const updatedAt = now();
  const doc: Record<string, any> = {
    entity_type: targetType,
    parent_types: getParentTypes(targetType),
    standard_id: standardId,
    i_aliases_ids: aliasIds,
    x_opencti_stix_ids: stixIds,
    i_redirect_ids: redirectIds,
    x_opencti_workflow_id: status?.id ?? null,
    updated_at: updatedAt,
    modified: updatedAt,
    ...Object.fromEntries(dropped.attributeNames.map((name) => [name, null])),
  };
  if (files.length > 0) {
    doc.x_opencti_files = files;
  }
  if (dropped.hasDroppedCustomFields) {
    doc.custom_field_values = dropped.keptCustomFieldValues;
  }
  // The entity as it will be, for the event: the removed fields and the deleted refs are gone
  const droppedRefNames = getDroppedRefs(entity.entity_type, targetType).map((ref) => ref.name);
  const changed: Record<string, unknown> = { ...entity, ...Object.fromEntries(Object.entries(doc).filter(([, value]) => value !== null && value !== undefined)) };
  [...droppedRefNames, ...dropped.attributeNames].forEach((name) => delete changed[name]);
  return { doc, standardId, changed: changed as unknown as StoreEntity };
};

// Files are stored under <folder>/<type>/<id>: they are moved to the path of the new type. Exports aren't listed in
// x_opencti_files: the folders are listed by path, whatever the entity holds
const moveEntityFiles = async (context: AuthContext, entity: StoreEntity, targetType: string) => {
  await moveAllFilesFromEntityToAnother(context, SYSTEM_USER, entity, { ...entity, entity_type: targetType });
};

// Published as a merge of the previous identity into the entity. A platform that replays the stream gets a merge into an
// entity it doesn't know, which it runs as the same change of type (see mergeAsChangeOfType).
export const buildChangeTypeEvent = async (user: AuthUser, previous: StoreEntity, changed: StoreEntity) => {
  const event = await buildMergeEvent(user, previous, changed, [previous]);
  event.message = `changes the type of \`${extractEntityRepresentativeName(previous)}\` from ${previous.entity_type} to ${changed.entity_type}`;
  return event;
};

// The event is published once the document is written, never for a change that didn't happen. From just before the write
// until it is published, it is kept in Redis: a run that stops in between publishes it when resumed.
const publishPendingChangeTypeEvent = async (context: AuthContext, user: AuthUser, entityId: string) => {
  const event = await redisGetChangeTypePendingEvent(entityId);
  if (event) {
    await publishMergeEventToStream(context, user, event as MergeEvent);
    await redisDeleteChangeTypePendingEvent(entityId);
  }
};

// Changes the type of the entity in place. Replayable: when the entity already has the new type (a previous run stopped
// after changing it), the run publishes the event if it was left pending, resumes the relations, and doesn't create the
// note again.
export const changeEntityType = async (
  context: AuthContext,
  user: AuthUser,
  entityId: string,
  types: { fromType: string; toType: string },
  onProgress: (progress: ChangeTypeProgress) => Promise<void> = async () => {},
  // Rules whose inferences follow the change: the activated ones by default.
  // withNote is false for a replay of a change of type made on another platform: its note comes through the stream.
  // mergeInto: the first step of a merge into that entity, of the new type (see mergeAcrossTypes). Silent: the merge
  // publishes the only event, and mergeAcrossTypes drains the queued rules once the final merge releases its locks.
  // lock: held by the caller over the whole merge, which covers the entity and the ids of the new type.
  opts: { rules?: RuleRuntime[]; withNote?: boolean; mergeInto?: BasicStoreEntity; lock?: { signal: AbortSignal } } = {},
): Promise<ChangeTypeResult> => {
  const { withNote = true, mergeInto } = opts;
  const survivorId = mergeInto?.internal_id;
  const { fromType, toType } = types;
  // Duration of each step in ms, logged at the end: heavy entities can take a while
  const timings: Record<string, number> = {};
  let stepStart = Date.now();
  const endStep = (name: string) => {
    timings[name] = Date.now() - stepStart;
    stepStart = Date.now();
  };
  let lock: { signal: AbortSignal; unlock: () => Promise<void> } | undefined;
  let result: ChangeTypeResult;
  let rules: RuleRuntime[] = [];
  // The rules clean and queue inferences for deleted, converted, and impacted kept relations;
  // in a merge, mergeAcrossTypes drains the queued rules once the final merge has released its locks
  const applyRulesHere = !opts.mergeInto;
  // The progress counts the relations removed and converted, the document, then the inference steps when rules are active:
  // the cleanup before the retype, the rules applied on the converted relations and the end of the rules applied once unlocked.
  // It only reaches 100% once they are done.
  let processed = 0;
  let expected = 1;
  try {
    const loaded = await storeLoadByIdWithRefs<StoreEntity>(context, SYSTEM_USER, entityId);
    if (!loaded) {
      throw FunctionalError('Cannot find the entity to change', { id: entityId });
    }
    // The ids of the new type are locked too, as a creation locks them: an import of the new type waits for the change
    const currentLock = opts.lock ?? await lockResources([entityId, ...targetIdentityIds(loaded, toType)]);
    if (!opts.lock) lock = currentLock as { signal: AbortSignal; unlock: () => Promise<void> };
    const entity = await storeLoadByIdWithRefs<StoreEntity>(context, SYSTEM_USER, entityId);
    if (!entity) {
      throw FunctionalError('Cannot find the entity to change', { id: entityId });
    }
    const isResume = entity.entity_type === toType;
    if (!isResume && entity.entity_type !== fromType) {
      throw FunctionalError('The type of the entity changed in the meantime', { id: entityId, fromType, entityType: entity.entity_type });
    }
    if (isResume) {
      await checkChangeTypeExecution(context, user, entity as unknown as BasicStoreEntity);
    } else if (mergeInto) {
      await checkTypeConversion(context, user, entity as unknown as BasicStoreEntity, toType);
    } else {
      await checkChangeType(context, user, entity as unknown as BasicStoreEntity, toType);
    }
    endStep('load');
    rules = opts.rules ?? await getChangeTypeRules(context);
    const groups = await computeRelationGroups(context, entityId, fromType, toType, { excludedOtherIds: survivorId ? [survivorId] : [] });
    const toConvert = groups.filter((g) => g.action !== RelationConversionAction.Kept && g.action !== 'removed');
    const toRemove = groups.filter((g) => g.action === 'removed');
    const toConvertCount = toConvert.reduce((total, g) => total + g.count, 0);
    const inferenceSteps = applyRulesHere && rules.length > 0 ? toConvertCount + 2 : 0;
    expected = toRemove.reduce((total, g) => total + g.count, 1) + toConvertCount + inferenceSteps;
    await onProgress({ processed, expected });
    endStep('plan');
    let relationsRemoved = 0;
    let noteIds: string[] = [];
    let standardId: string = entity.standard_id;
    if (!isResume) {
      // The note is created before anything is deleted: a replay never loses its values, at worst creates it twice
      const dropped = await computeDroppedValues(context, entity, toType);
      if (withNote && dropped.values.length > 0) {
        const notes = await createDroppedValuesNote(context, entity, toType, dropped, mergeInto);
        noteIds = notes.map((note) => note.internal_id);
      }
      await cleanInferencesBeforeRetype(context, entityId, groups, types, rules, survivorId ?? entityId);
      const deletion = await deleteDroppedContent(context, entity, toType, toRemove, rules, survivorId);
      relationsRemoved = deletion.removed + deletion.linked;
      processed += deletion.removed;
      await moveEntityFiles(context, entity, toType);
      currentLock.signal.throwIfAborted();
      const change = await computeDocumentChange(context, entity, toType, dropped, !!mergeInto);
      if (!mergeInto) {
        await redisSetChangeTypePendingEvent(entityId, await buildChangeTypeEvent(user, entity, change.changed));
        // A merge recorded earlier that never got to this point: the new type isn't its doing, it must not be resumed
        await redisDeleteChangeTypePendingMerge(entityId);
      }
      await elReplace(context, entity._index, entity.internal_id, { doc: change.doc });
      standardId = change.standardId;
    }
    // The cleanup of the inferences, done by now (by the run resumed, when resuming)
    if (applyRulesHere && rules.length > 0) processed += 1;
    if (!mergeInto) {
      await publishPendingChangeTypeEvent(context, user, entityId);
    }
    processed += 1;
    await onProgress({ processed, expected });
    endStep('document');
    await updateConnectionsTypes(context, entityId, toType);
    endStep('connections');
    // Relations the new type doesn't allow: converted in place, page by page
    const retyped = { ...entity, entity_type: toType, standard_id: standardId } as unknown as BasicStoreEntity;
    let relationsConverted = 0;
    let relationsCombined = 0;
    for (const group of toConvert) {
      await processGroup(context, entityId, group, async (relations) => {
        currentLock.signal.throwIfAborted();
        // What was inferred from them under their old type is already cleaned. The rules apply to their new type once
        // unlocked: queued before the conversion, so that a run stopped right after it still applies them when resumed.
        // A relation combined into an identical one is gone by then and skipped.
        await queueRulesApplication(survivorId ?? entityId, relations.map((r) => r.internal_id), rules);
        const result = await convertRelationsPage(context, retyped, group, relations);
        relationsConverted += result.converted.length;
        relationsCombined += result.duplicates.length;
        processed += relations.length;
        await onProgress({ processed, expected });
      });
    }
    if (survivorId) {
      const relationshipTypes = unique(groups.filter((g) => g.action !== 'removed')
        .map((g) => (g.action === RelationConversionAction.Kept ? g.relationshipType : g.newRelationshipType as string)));
      relationsCombined += await combineWithSurvivor(context, entityId, survivorId, relationshipTypes);
    }
    endStep('relations');
    await elRefreshIndices([...READ_DATA_INDICES, ...READ_RELATIONSHIPS_INDICES]);
    endStep('end');
    result = {
      sourceType: fromType,
      targetType: toType,
      previousStandardId: entity.standard_id,
      standardId,
      relationsConverted,
      relationsCombined,
      relationsRemoved,
      noteIds,
      timings,
    };
  } catch (err: any) {
    if (err.name === TYPE_LOCK_ERROR) {
      throw LockTimeoutError({ participantIds: [entityId] });
    }
    throw err;
  } finally {
    if (lock) await lock.unlock();
  }
  const inferencesFailed = applyRulesHere
    ? await applyQueuedRules(entityId, rules, async (count) => {
        // The kept relations rechecked, or what a previous run queued, aren't counted ahead: never at 100% before the end
        processed = Math.max(processed, Math.min(processed + count, expected - 1));
        await onProgress({ processed, expected });
      })
    : 0;
  if (processed < expected) {
    processed = expected;
    await onProgress({ processed, expected });
  }
  endStep('inferences');
  const logged = Object.fromEntries(Object.entries(result).filter(([key]) => !['previousStandardId', 'standardId', 'noteIds'].includes(key)));
  logApp.info('[OPENCTI] Entity type changed', { ...logged, inferencesFailed, id: entityId });
  return result;
};

// region replay
// A merge into an entity this platform doesn't know, with a single source whose type can change into the target's: the
// stream of another platform publishes a change of type this way (see buildChangeTypeEvent). Run here as the same change
// of type. The target's type is the one that gives the source the target's id. The note isn't created: it comes through
// the stream. Returns undefined when the merge is not a change of type.
export const mergeAsChangeOfType = async (context: AuthContext, user: AuthUser, targetId: string, sourceIds: string[]) => {
  if (!isFeatureEnabled(CROSS_TYPE_MERGE_FEATURE_FLAG) || sourceIds.length !== 1) {
    return undefined;
  }
  const source = await storeLoadByIdWithRefs<StoreEntity>(context, user, sourceIds[0]);
  if (!source) {
    return undefined;
  }
  const [target] = await internalFindByIds<BasicStoreEntity>(context, user, [targetId]) as BasicStoreEntity[];
  if (target) {
    if (target.internal_id !== source.internal_id) {
      return undefined;
    }
    // The source already is the target: the same event replayed again, or a replay that stopped once the entity was
    // written. It is resumed as the task does, which converts the relations left, if any. The previous type is the one
    // that gives the entity the source's id.
    const previousType = getTypeConversionTargets(source.entity_type)
      .find((type) => generateStandardId(type, { ...source, entity_type: type }) === sourceIds[0]);
    if (previousType) {
      await changeEntityType(context, user, source.internal_id, { fromType: previousType, toType: source.entity_type }, undefined, { withNote: false });
    }
    return target;
  }
  const targetType = getTypeConversionTargets(source.entity_type)
    .find((type) => generateStandardId(type, { ...source, entity_type: type }) === targetId);
  if (!targetType) {
    return undefined;
  }
  await changeEntityType(context, user, source.internal_id, { fromType: source.entity_type, toType: targetType }, undefined, { withNote: false });
  const [changed] = await internalFindByIds<BasicStoreEntity>(context, user, [source.internal_id]) as BasicStoreEntity[];
  return changed;
};
// endregion

// region merge
// A recorded merge is resumed only once the absorbed entity took the survivor's type. Before that nothing was changed: the
// record may be days old, so the merge starts over with its checks and the entity as it is now.
const isMergeToResume = (
  pending: { targetId: string; original: any } | null,
  source: { entity_type: string },
  target: { internal_id: string; entity_type: string },
) => pending?.targetId === target.internal_id
  && source.entity_type === target.entity_type
  && pending.original?.entity_type !== source.entity_type;

// A merge of two entities of different types of the same group (opencti#20690). The absorbed entity silently takes the
// survivor's type: its relations are converted as in a change of type, those between the two entities are removed, and
// those identical to one of the survivor are combined into it. Then today's merge runs and publishes the only event and
// history entry, with the absorbed entity under its original type. Its alias ids join the survivor's redirect ids.
// One lock covers both entities and the ids the absorbed one takes, for the whole run. The merge is recorded in Redis
// before the first step, with the absorbed entity as it was: a run that stops between the two steps, then runs again
// (a retried task, a replayed event), finishes the conversion and the merge, with the same event.
// Returns undefined when the merge isn't one of entities of different types, or when the feature is off: the merge then
// goes on as today, which refuses different types.
export const mergeAcrossTypes = async (
  context: AuthContext,
  user: AuthUser,
  targetId: string,
  sourceIds: string[],
  onProgress: (progress: ChangeTypeProgress) => Promise<void> = async () => {},
  // withNote is false for a replay of the merge of another platform: its note comes through the stream
  // expectedTypes: when run from a queued task, checks that neither entity's type changed in the meantime
  opts: { withNote?: boolean; expectedTypes?: { fromType?: string; toType?: string }; rules?: RuleRuntime[] } = {},
) => {
  if (!isFeatureEnabled(CROSS_TYPE_MERGE_FEATURE_FLAG)) {
    return undefined;
  }
  const elements = await internalFindByIds<BasicStoreEntity>(context, user, [targetId, ...sourceIds]) as BasicStoreEntity[];
  const matches = (element: BasicStoreEntity, id: string) => [element.internal_id, element.standard_id, ...(element.x_opencti_stix_ids ?? [])].includes(id);
  const target = elements.find((element) => matches(element, targetId));
  const sources = sourceIds.map((id) => elements.find((element) => matches(element, id))).filter((element): element is BasicStoreEntity => !!element);
  if (!target || sources.length !== sourceIds.length) {
    return undefined;
  }
  // A merge stopped once the absorbed entity had the survivor's type: both have one type now, the record tells it apart
  const pending = sources.length === 1 ? await redisGetChangeTypePendingMerge(sources[0].internal_id) : null;
  const isResume = sources.length === 1 && isMergeToResume(pending, sources[0], target);
  if (opts.expectedTypes?.toType && target.entity_type !== opts.expectedTypes.toType) {
    throw FunctionalError('The type of the entity changed in the meantime', { id: target.internal_id, fromType: opts.expectedTypes.toType, entityType: target.entity_type });
  }
  if (!isResume && opts.expectedTypes?.fromType && sources.length === 1 && sources[0].entity_type !== opts.expectedTypes.fromType) {
    throw FunctionalError('The type of the entity changed in the meantime', { id: sources[0].internal_id, fromType: opts.expectedTypes.fromType, entityType: sources[0].entity_type });
  }
  if (!isResume && sources.every((source) => source.entity_type === target.entity_type)) {
    return undefined;
  }
  if (sources.length !== 1) {
    throw FunctionalError('Only two entities can be merged when their types differ', { targetType: target.entity_type, sourceTypes: sources.map((s) => s.entity_type) });
  }
  const [source] = sources;
  if (!isResume && !isTypeConversionAllowed(source.entity_type, target.entity_type)) {
    throw FunctionalError('Types from different groups can\'t be merged', { targetType: target.entity_type, sourceType: source.entity_type });
  }
  controlUserConfidenceAgainstElement(user, target);
  const toType = opts.expectedTypes?.toType ?? target.entity_type;
  let lock: { signal: AbortSignal; unlock: () => Promise<void> } | undefined;
  let merged: BasicStoreObject | undefined;
  let rules: RuleRuntime[] | undefined;
  try {
    const mergeLock = await lockResources([source.internal_id, target.internal_id, ...targetIdentityIds(source, toType)]);
    lock = mergeLock;
    // Re-read under the lock: a concurrent run may have finished, changed a type, or written the pending record while we waited
    const lockedPending = await redisGetChangeTypePendingMerge(source.internal_id);
    const lockedSource = await storeLoadByIdWithRefs<StoreEntity>(context, SYSTEM_USER, source.internal_id);
    const lockedTarget = await storeLoadByIdWithRefs<StoreEntity>(context, SYSTEM_USER, target.internal_id);
    if (!lockedSource || !lockedTarget) {
      throw FunctionalError('Cannot access all entities for merging', { targetId: target.internal_id, sourceId: source.internal_id });
    }
    const visibleTarget = await internalFindByIds<BasicStoreEntity>(context, user, [target.internal_id]) as BasicStoreEntity[];
    if (visibleTarget.length === 0) {
      throw FunctionalError('Cannot access all entities for merging', { targetId: target.internal_id, sourceId: source.internal_id });
    }
    controlUserConfidenceAgainstElement(user, lockedTarget);
    if (lockedTarget.entity_type !== toType) {
      throw FunctionalError('The type of the entity changed in the meantime', { id: target.internal_id, fromType: toType, entityType: lockedTarget.entity_type });
    }
    const lockedIsResume = isMergeToResume(lockedPending, lockedSource, lockedTarget);
    // The absorbed entity as it was, for the merge event: a platform that replays the stream knows it under this type
    let original = lockedIsResume ? lockedPending?.original as StoreEntity : undefined;
    if (!lockedIsResume) {
      if (opts.expectedTypes?.fromType && lockedSource.entity_type !== opts.expectedTypes.fromType) {
        throw FunctionalError('The type of the entity changed in the meantime', { id: source.internal_id, fromType: opts.expectedTypes.fromType, entityType: lockedSource.entity_type });
      }
      if (lockedSource.entity_type === lockedTarget.entity_type) {
        return undefined;
      }
      if (!isTypeConversionAllowed(lockedSource.entity_type, lockedTarget.entity_type)) {
        throw FunctionalError('Types from different groups can\'t be merged', { targetType: lockedTarget.entity_type, sourceType: lockedSource.entity_type });
      }
      // Check destination-type confidence before recording pending state or retyping the source
      controlUserConfidenceAgainstElement(user, { ...lockedSource, entity_type: toType });
      original = lockedSource;
      await redisSetChangeTypePendingMerge(source.internal_id, { targetId: target.internal_id, original });
    }
    if (!original) {
      throw FunctionalError('Cannot find the entity to change', { id: source.internal_id });
    }
    if (opts.expectedTypes?.fromType && original.entity_type !== opts.expectedTypes.fromType) {
      throw FunctionalError('The type of the entity changed in the meantime', { id: source.internal_id, fromType: opts.expectedTypes.fromType, entityType: original.entity_type });
    }
    const fromType = original.entity_type;
    rules = opts.rules ?? await getChangeTypeRules(context);
    await changeEntityType(context, user, source.internal_id, { fromType, toType }, onProgress, {
      mergeInto: lockedTarget as unknown as BasicStoreEntity,
      lock: mergeLock,
      withNote: opts.withNote,
      rules,
    });
    // Internal attributes aren't merged: the redirect ids join the survivor's before the merge, which deletes the absorbed entity
    const changed = await storeLoadByIdWithRefs<StoreEntity>(context, SYSTEM_USER, source.internal_id);
    const redirectIds: string[] = (changed as any)?.i_redirect_ids ?? [];
    if (redirectIds.length > 0) {
      const survivor = await storeLoadByIdWithRefs<StoreEntity>(context, SYSTEM_USER, target.internal_id);
      if (survivor) {
        const survivorRedirectIds = unique([...((survivor as any).i_redirect_ids ?? []), ...redirectIds])
          .filter((id) => !(survivor.i_aliases_ids ?? []).includes(id));
        await elReplace(context, survivor._index, survivor.internal_id, { doc: { i_redirect_ids: survivorRedirectIds } });
      }
    }
    mergeLock.signal.throwIfAborted();
    merged = await mergeEntities(context, user, target.internal_id, [source.internal_id], {
      eventSources: original ? [original] : undefined,
      locks: [source.internal_id, target.internal_id],
      preserveDateDistinctCoreRelations: true,
    });
    await redisDeleteChangeTypePendingMerge(source.internal_id);
  } catch (err: any) {
    if (err.name === TYPE_LOCK_ERROR) {
      throw LockTimeoutError({ participantIds: [source.internal_id, target.internal_id] });
    }
    throw err;
  } finally {
    if (lock) await lock.unlock();
  }
  // Apply rules on converted and impacted kept relations now that the merge is committed and locks are released.
  // A failure doesn't fail the merge, which is done and can't run again: what is left stays in the survivor's queue, for
  // the task (see applyPendingRules), or the next change of type of the survivor or merge into it.
  if (merged && rules && rules.length > 0) {
    try {
      await applyQueuedRules(target.internal_id, rules);
    } catch (err) {
      logApp.error('[OPENCTI] Cross-type merge: failed to apply queued rules after merge', { cause: err, id: source.internal_id, targetId: target.internal_id });
    }
  }
  return merged;
};
// endregion
