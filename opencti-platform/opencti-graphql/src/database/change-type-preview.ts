// Preview of a change of type or of a merge of two entities of different types (opencti#3571): what will happen, without
// writing anything. It follows the change-type engine: same relation groups, same note values, same combined relations.
// Only what the user can see is listed; hasHiddenContent says when something hidden will move too, with no count.
import type { AuthContext, AuthUser } from '../types/user';
import type { BasicStoreEntity, BasicWorkflowStatus, StoreEntity } from '../types/store';
import { SYSTEM_USER } from '../utils/access';
import { controlUserConfidenceAgainstElement } from '../utils/confidence-level';
import { FunctionalError } from '../config/errors';
import { storeLoadByIdWithRefs } from './middleware';
import { pageRelationsConnection } from './middleware-loader';
import { elRawSearch } from './engine';
import { buildDataRestrictions } from './engine-query-builder';
import { READ_INDEX_STIX_CORE_RELATIONSHIPS, READ_INDEX_STIX_DOMAIN_OBJECTS, READ_INDEX_STIX_SIGHTING_RELATIONSHIPS } from './utils';
import {
  type ChangeTypeRelationGroup,
  checkChangeType,
  checkChangeTypeAllowed,
  checkTypeConversion,
  computeDroppedValues,
  computeRelationGroups,
  type DroppedValue,
  formatCustomFieldValue,
  formatDisplayValue,
  isEmptyFieldValue,
  isEmptyValue,
  relationKey,
  resolveInitialStatus,
  resolveTypeFromKeyword,
} from './change-type';
import { isTypeConversionAllowed, RelationConversionAction } from './type-conversion';
import { buildRefRelationKey, INPUT_MARKINGS } from '../schema/general';
import { normalizeName, X_WORKFLOW_ID } from '../schema/identifier';
import { ENTITY_TYPE_STATUS } from '../schema/internalObject';
import { getEntitiesListFromCache } from './cache';
import { schemaAttributesDefinition } from '../schema/schema-attributes';
import { schemaRelationsRefDefinition } from '../schema/schema-relationsRef';
import { ATTRIBUTE_ADDITIONAL_NAMES, ATTRIBUTE_ALIASES, ATTRIBUTE_ALIASES_OPENCTI } from '../schema/stixDomainObject';
import { ENTITY_TYPE_INDICATOR } from '../modules/indicator/indicator-types';
import { STIX_SIGHTING_RELATIONSHIP } from '../schema/stixSightingRelationship';
import { INTERNAL_ATTRIBUTES } from '../domain/attribute-utils';
import { getCustomFieldDefinitions } from '../modules/customField/custom-field-cache';
import { mergeCustomFieldValues } from '../modules/customField/custom-field-validator';
import type { CustomFieldValue } from '../modules/customField/custom-field-types';
import { cleanMarkings } from '../utils/markingDefinition-utils';

const sum = (values: number[]): number => values.reduce((total, value) => total + value, 0);

const PAGE_SIZE = 5000;
const AGGREGATION_SIZE = 1000;
// Other ends looked up at once among the relations of a survivor, well under the limit of a terms query
const OTHER_IDS_CHUNK_SIZE = 5000;
// Fields a user doesn't edit are not listed, except the aliases and the language. The workflow status is listed on its own
// by a change of type, which starts it over; a merge keeps the survivor's as it is.
const LISTED_INTERNAL_FIELDS = ['aliases', 'lang'];
const UNLISTED_FIELDS = new Set([
  ...INTERNAL_ATTRIBUTES.filter((name) => !LISTED_INTERNAL_FIELDS.includes(name)),
  'custom_field_values',
  'x_opencti_workflow_id',
  'x_opencti_request_access',
  'x_opencti_closing_reason',
]);

// region types
export enum PreviewFieldStatus {
  Kept = 'kept',
  Merged = 'merged',
  Note = 'note',
  // Set anew: the workflow status of a change of type
  Reset = 'reset',
}

export enum PreviewRelationAction {
  Kept = 'kept',
  Changed = 'changed',
  RelatedTo = 'related_to',
  Removed = 'removed',
}

export interface PreviewField {
  name: string;
  label: string;
  kind: 'attribute' | 'ref' | 'custom';
  status: PreviewFieldStatus;
  // Survivor's value: none for a change of type
  survivorValue: string | null;
  // Value of the entity that changes type (or is absorbed)
  sourceValue: string | null;
  // Value once done: none when it goes to the note
  value: string | null;
}

export interface PreviewRelationGroup {
  // Entity whose relations these are, and the other entity of a merge, excluded from its other groups
  entityId: string;
  excludedId: string | null;
  relationshipType: string;
  side: 'from' | 'to';
  otherType: string;
  // Set when the other end is the survivor of a merge: these relations are removed
  otherId: string | null;
  action: PreviewRelationAction;
  newRelationshipType: string | null;
  count: number;
  // Relations of the group combined into an identical one: they are removed too
  combined: number;
}

export interface PreviewContent {
  entityType: string;
  count: number;
}

export interface TypeChangePreview {
  sourceId: string;
  sourceType: string;
  targetType: string;
  survivorId: string | null;
  fields: PreviewField[];
  relationGroups: PreviewRelationGroup[];
  relationsSummary: { kept: number; changed: number; relatedTo: number; removed: number };
  content: PreviewContent[];
  hasHiddenContent: boolean;
}
// endregion

// region relations
const toPreviewAction = (action: ChangeTypeRelationGroup['action']): PreviewRelationAction => {
  if (action === RelationConversionAction.Kept) return PreviewRelationAction.Kept;
  if (action === RelationConversionAction.Equivalent) return PreviewRelationAction.Changed;
  if (action === RelationConversionAction.RelatedTo) return PreviewRelationAction.RelatedTo;
  return PreviewRelationAction.Removed;
};

const groupKey = (relationshipType: string, side: string, otherType: string) => `${relationshipType}|${side}|${otherType}`;

type Restrictions = { must: unknown[]; must_not: unknown[] };
const withConnection = (query: Record<string, unknown>) => ({ nested: { path: 'connections', query } });

// Relations between the two entities of a merge: removed (PRD 5, rule 4)
const computeRelationsBetween = async (context: AuthContext, sourceId: string, survivor: BasicStoreEntity, restrictions?: Restrictions) => {
  const data = await elRawSearch(context, SYSTEM_USER, null, {
    index: READ_INDEX_STIX_CORE_RELATIONSHIPS,
    body: {
      size: 0,
      query: {
        bool: {
          filter: [
            withConnection({ term: { 'connections.internal_id.keyword': sourceId } }),
            withConnection({ term: { 'connections.internal_id.keyword': survivor.internal_id } }),
          ],
          must: restrictions?.must ?? [],
          must_not: restrictions?.must_not ?? [],
        },
      },
      aggs: {
        relationship_types: {
          terms: { field: 'relationship_type.keyword', size: AGGREGATION_SIZE },
          aggs: {
            connections: {
              nested: { path: 'connections' },
              aggs: {
                source: {
                  filter: { term: { 'connections.internal_id.keyword': sourceId } },
                  aggs: { roles: { terms: { field: 'connections.role.keyword', size: 10 }, aggs: { relations: { reverse_nested: {} } } } },
                },
              },
            },
          },
        },
      },
    },
  });
  const groups: Array<{ relationshipType: string; side: 'from' | 'to'; count: number }> = [];
  for (const typeBucket of data.aggregations.relationship_types.buckets) {
    for (const roleBucket of typeBucket.connections.source.roles.buckets) {
      groups.push({
        relationshipType: typeBucket.key,
        side: (roleBucket.key as string).endsWith('_from') ? 'from' : 'to',
        count: roleBucket.relations.doc_count,
      });
    }
  }
  return groups;
};

interface ScannedRelation {
  id: string;
  relationshipType: string;
  fromId: string;
  toId: string;
  fromTypes: string[];
  toTypes: string[];
  startTime: unknown;
  stopTime: unknown;
}

// Relations of the given types connected to the entity, read page by page with only what the keys need. With otherIds,
// only the relations whose other end is one of them.
const scanRelations = async (context: AuthContext, entityId: string, relationshipTypes: string[], restrictions: Restrictions, otherIds?: string[]) => {
  const relations: ScannedRelation[] = [];
  let searchAfter: unknown[] | undefined;
  let hasMore = true;
  while (hasMore) {
    const data = await elRawSearch(context, SYSTEM_USER, null, {
      index: READ_INDEX_STIX_CORE_RELATIONSHIPS,
      body: {
        size: PAGE_SIZE,
        _source: ['internal_id', 'relationship_type', 'connections.internal_id', 'connections.role', 'connections.types', 'start_time', 'stop_time'],
        sort: [{ 'internal_id.keyword': 'asc' }],
        ...(searchAfter ? { search_after: searchAfter } : {}),
        query: {
          bool: {
            filter: [
              { terms: { 'relationship_type.keyword': relationshipTypes } },
              withConnection({ term: { 'connections.internal_id.keyword': entityId } }),
              ...(otherIds ? [withConnection({ terms: { 'connections.internal_id.keyword': otherIds } })] : []),
            ],
            must: restrictions.must,
            must_not: restrictions.must_not,
          },
        },
      },
    });
    const hits = data.hits.hits as Array<{ _source: any; sort: unknown[] }>;
    hits.forEach(({ _source: relation }) => {
      const from = relation.connections.find((c: { role: string }) => c.role.endsWith('_from'));
      const to = relation.connections.find((c: { role: string }) => c.role.endsWith('_to'));
      relations.push({
        id: relation.internal_id,
        relationshipType: relation.relationship_type,
        fromId: from.internal_id,
        toId: to.internal_id,
        fromTypes: from.types ?? [],
        toTypes: to.types ?? [],
        startTime: relation.start_time,
        stopTime: relation.stop_time,
      });
    });
    hasMore = hits.length === PAGE_SIZE;
    searchAfter = hits.at(-1)?.sort;
  }
  return relations;
};

// Number of relations of each group that end up identical to another one and are combined into it, as the engine does:
// - change of type: a converted relation identical to an existing one of its new type, or to one converted before it;
// - merge: also a relation identical to one of the survivor, once the source's end is replaced by the survivor.
const computeCombined = async (
  context: AuthContext,
  sourceId: string,
  survivorId: string | null,
  groups: PreviewRelationGroup[],
  restrictions: Restrictions,
) => {
  const combined = new Map<string, number>();
  const moving = groups.filter((g) => g.otherId === null && g.action !== PreviewRelationAction.Removed);
  const converted = moving.filter((g) => g.newRelationshipType && g.newRelationshipType !== g.relationshipType);
  const scanned = survivorId ? moving : converted;
  if (scanned.length === 0) return combined;
  const relationshipTypes = [...new Set(scanned.flatMap((g) => [g.relationshipType, g.newRelationshipType as string]))];
  const sourceRelations = await scanRelations(context, sourceId, relationshipTypes, restrictions);
  // A relation of the survivor can only be identical to one of the source when they share their other end: only those
  // are read, not all the relations of a survivor that may have many
  const survivorRelations: ScannedRelation[] = [];
  if (survivorId) {
    const otherIds = [...new Set(sourceRelations.map((r) => (r.fromId === sourceId ? r.toId : r.fromId)))].filter((id) => id !== survivorId);
    for (let index = 0; index < otherIds.length; index += OTHER_IDS_CHUNK_SIZE) {
      const chunk = otherIds.slice(index, index + OTHER_IDS_CHUNK_SIZE);
      survivorRelations.push(...await scanRelations(context, survivorId, relationshipTypes, restrictions, chunk));
    }
  }
  const relations = [...survivorRelations, ...sourceRelations];
  const groupsByKey = new Map(moving.map((g) => [groupKey(g.relationshipType, g.side, g.otherType), g]));
  // Existing relations, by type then by key. The source's end is the survivor's once merged.
  const existing = new Map<string, Map<string, string>>();
  const endId = survivorId ?? sourceId;
  const keyOf = (r: ScannedRelation) => relationKey(r.fromId === sourceId ? endId : r.fromId, r.toId === sourceId ? endId : r.toId, r.startTime, r.stopTime);
  const add = (type: string, key: string, id: string) => {
    if (!existing.has(type)) existing.set(type, new Map());
    existing.get(type)?.set(key, id);
  };
  const keptOfSource: Array<[ScannedRelation, PreviewRelationGroup]> = [];
  const convertedOfSource = new Map<PreviewRelationGroup, ScannedRelation[]>();
  relations.forEach((relation) => {
    const isFromSource = relation.fromId === sourceId;
    const isToSource = relation.toId === sourceId;
    if (!isFromSource && !isToSource) {
      // A relation of the survivor: it stays
      add(relation.relationshipType, keyOf(relation), relation.id);
      return;
    }
    if (survivorId && (relation.fromId === survivorId || relation.toId === survivorId)) return;
    const side = isFromSource ? 'from' : 'to';
    const otherTypes = isFromSource ? relation.toTypes : relation.fromTypes;
    const group = otherTypes.map((type) => groupsByKey.get(groupKey(relation.relationshipType, side, type))).find((g) => g);
    if (!group) return;
    if (group.action === PreviewRelationAction.Kept) {
      keptOfSource.push([relation, group]);
    } else {
      // Until its group is converted, it is an existing relation of its current type
      add(relation.relationshipType, keyOf(relation), relation.id);
      if (!convertedOfSource.has(group)) convertedOfSource.set(group, []);
      convertedOfSource.get(group)?.push(relation);
    }
  });
  const countCombined = (group: PreviewRelationGroup) => {
    const key = groupKey(group.relationshipType, group.side, group.otherType);
    combined.set(key, (combined.get(key) ?? 0) + 1);
  };
  // Kept relations of the source: combined only when merged into the survivor
  keptOfSource.forEach(([relation, group]) => {
    const key = keyOf(relation);
    if (existing.get(relation.relationshipType)?.has(key)) {
      countCombined(group);
    } else {
      add(relation.relationshipType, key, relation.id);
    }
  });
  // Converted relations, group after group as the engine does
  moving.forEach((group) => {
    const relationsOfGroup = convertedOfSource.get(group) ?? [];
    relationsOfGroup.forEach((relation) => {
      const key = keyOf(relation);
      const current = existing.get(relation.relationshipType);
      if (current?.get(key) === relation.id) current.delete(key);
      const newType = group.newRelationshipType as string;
      if (existing.get(newType)?.has(key)) {
        countCombined(group);
      } else {
        add(newType, key, relation.id);
      }
    });
  });
  return combined;
};

const computeRelationPreview = async (
  context: AuthContext,
  user: AuthUser,
  source: BasicStoreEntity,
  targetType: string,
  survivor: BasicStoreEntity | null,
) => {
  const restrictions = await buildDataRestrictions(context, user);
  const excludedOtherIds = survivor ? [survivor.internal_id] : [];
  const visible = await computeRelationGroups(context, source.internal_id, source.entity_type, targetType, { restrictions, excludedOtherIds });
  const all = await computeRelationGroups(context, source.internal_id, source.entity_type, targetType, { excludedOtherIds });
  const groups: PreviewRelationGroup[] = visible.map((group) => ({
    entityId: source.internal_id,
    excludedId: survivor?.internal_id ?? null,
    relationshipType: group.relationshipType,
    side: group.side,
    otherType: group.otherType,
    otherId: null,
    action: toPreviewAction(group.action),
    newRelationshipType: group.newRelationshipType ?? null,
    count: group.count,
    combined: 0,
  }));
  let hiddenRelations = sum(all.map((g) => g.count)) > sum(visible.map((g) => g.count));
  if (survivor) {
    const between = await computeRelationsBetween(context, source.internal_id, survivor, restrictions);
    const allBetween = await computeRelationsBetween(context, source.internal_id, survivor);
    hiddenRelations = hiddenRelations || sum(allBetween.map((g) => g.count)) > sum(between.map((g) => g.count));
    groups.push(...between.map((group) => ({
      entityId: source.internal_id,
      excludedId: null,
      relationshipType: group.relationshipType,
      side: group.side,
      otherType: survivor.entity_type,
      otherId: survivor.internal_id,
      action: PreviewRelationAction.Removed,
      newRelationshipType: null,
      count: group.count,
      combined: 0,
    })));
  }
  const combined = await computeCombined(context, source.internal_id, survivor?.internal_id ?? null, groups, restrictions);
  groups.forEach((group) => {
    if (group.otherId === null) group.combined = combined.get(groupKey(group.relationshipType, group.side, group.otherType)) ?? 0;
  });
  const sumOf = (action: PreviewRelationAction) => sum(groups.filter((g) => g.action === action).map((g) => g.count - g.combined));
  const relationsSummary = {
    kept: sumOf(PreviewRelationAction.Kept),
    changed: sumOf(PreviewRelationAction.Changed),
    relatedTo: sumOf(PreviewRelationAction.RelatedTo),
    removed: sum(groups.map((g) => (g.action === PreviewRelationAction.Removed ? g.count : g.combined))),
  };
  const indicators = (list: Array<{ otherType: string; count: number }>) => sum(list.filter((g) => g.otherType === ENTITY_TYPE_INDICATOR).map((g) => g.count));
  return { groups, relationsSummary, hiddenRelations, indicators: { visible: indicators(visible), all: indicators(all) } };
};
// endregion

// region content
// Containers (reports, groupings, cases, notes, opinions...) holding the entity, by type, and its sightings
const countContent = async (context: AuthContext, entityId: string, restrictions?: Restrictions) => {
  const containers = await elRawSearch(context, SYSTEM_USER, null, {
    index: READ_INDEX_STIX_DOMAIN_OBJECTS,
    body: {
      size: 0,
      query: {
        bool: {
          filter: [{ term: { [`${buildRefRelationKey('object')}.keyword`]: entityId } }],
          must: restrictions?.must ?? [],
          must_not: restrictions?.must_not ?? [],
        },
      },
      aggs: { types: { terms: { field: 'entity_type.keyword', size: AGGREGATION_SIZE } } },
    },
  });
  const content: PreviewContent[] = containers.aggregations.types.buckets
    .map((bucket: { key: string; doc_count: number }) => ({ entityType: resolveTypeFromKeyword(bucket.key) ?? bucket.key, count: bucket.doc_count }));
  const sightings = await elRawSearch(context, SYSTEM_USER, null, {
    index: READ_INDEX_STIX_SIGHTING_RELATIONSHIPS,
    body: {
      size: 0,
      track_total_hits: true,
      query: {
        bool: {
          filter: [withConnection({ term: { 'connections.internal_id.keyword': entityId } })],
          must: restrictions?.must ?? [],
          must_not: restrictions?.must_not ?? [],
        },
      },
    },
  });
  const sightingsCount = sightings.hits.total.value as number;
  if (sightingsCount > 0) content.push({ entityType: STIX_SIGHTING_RELATIONSHIP, count: sightingsCount });
  return content;
};

const computeContentPreview = async (context: AuthContext, user: AuthUser, entityId: string, indicators: { visible: number; all: number }) => {
  const restrictions = await buildDataRestrictions(context, user);
  const visible = await countContent(context, entityId, restrictions);
  const all = await countContent(context, entityId);
  const total = (list: PreviewContent[]) => sum(list.map((c) => c.count));
  // Compared before the visible indicators join the content, so that they count once
  const hiddenContent = total(all) + indicators.all > total(visible) + indicators.visible;
  if (indicators.visible > 0) visible.push({ entityType: ENTITY_TYPE_INDICATOR, count: indicators.visible });
  return {
    content: [...visible].sort((a, b) => a.entityType.localeCompare(b.entityType)),
    hiddenContent,
  };
};
// endregion

// region fields
const isListedField = (name: string) => !name.startsWith('i_') && !UNLISTED_FIELDS.has(name);
const displayOrNull = (value: unknown, fieldName?: string) => (
  (fieldName ? isEmptyFieldValue(fieldName, value) : isEmptyValue(value)) ? null : formatDisplayValue(value)
);

// A ref's objects may be split between notes, by audience: one field each, their values joined
const noteFields = (dropped: DroppedValue[]): PreviewField[] => {
  const byName = new Map<string, PreviewField>();
  dropped.forEach((value) => {
    const listed = byName.get(value.name);
    if (listed) {
      listed.sourceValue = `${listed.sourceValue}, ${value.display}`;
      return;
    }
    byName.set(value.name, {
      name: value.name,
      label: value.label,
      kind: value.kind,
      status: PreviewFieldStatus.Note,
      survivorValue: null,
      sourceValue: value.display,
      value: null,
    });
  });
  return Array.from(byName.values());
};

// Refs the user can't see are not loaded with the entity: their count tells that something hidden moves
const hasHiddenRefs = async (context: AuthContext, visibleEntity: StoreEntity) => {
  const entity = await storeLoadByIdWithRefs<StoreEntity>(context, SYSTEM_USER, visibleEntity.internal_id);
  const refs = schemaRelationsRefDefinition.getRelationsRef(visibleEntity.entity_type);
  const countOf = (e: StoreEntity | null | undefined, name: string) => [(e as any)?.[name]].flat().filter(Boolean).length;
  return refs.some((ref) => countOf(entity, ref.name) > countOf(visibleEntity, ref.name));
};

const customFieldLabels = async (context: AuthContext) => {
  const definitions = await getCustomFieldDefinitions(context, SYSTEM_USER);
  return new Map(definitions.map((d) => [d.internal_id, d.label]));
};

// Change of type: the workflow status starts over at the first status of the new type's workflow, if it has one
const computeWorkflowField = async (context: AuthContext, entity: StoreEntity, targetType: string): Promise<PreviewField | null> => {
  const statuses = await getEntitiesListFromCache<BasicWorkflowStatus & { name?: string }>(context, SYSTEM_USER, ENTITY_TYPE_STATUS);
  const workflowStatusId = (entity as any)[X_WORKFLOW_ID];
  const current = workflowStatusId ? statuses.find((status) => status.internal_id === workflowStatusId) : undefined;
  const initial = await resolveInitialStatus(context, targetType) as (BasicWorkflowStatus & { name?: string }) | undefined;
  if (!current && !initial) return null;
  return {
    name: X_WORKFLOW_ID,
    label: schemaAttributesDefinition.getAttribute(targetType, X_WORKFLOW_ID)?.label ?? 'Workflow status',
    kind: 'attribute',
    status: PreviewFieldStatus.Reset,
    survivorValue: null,
    sourceValue: current?.name ?? null,
    value: initial?.name ?? null,
  };
};

// Change of type: every field the new type has is kept as it is, but the workflow status
const computeChangeTypeFields = async (context: AuthContext, entity: StoreEntity, targetType: string) => {
  const dropped = await computeDroppedValues(context, entity, targetType);
  const droppedNames = new Set(dropped.values.filter((v) => v.kind !== 'custom').map((v) => v.name));
  const kept = (name: string, label: string, kind: PreviewField['kind'], value: unknown): PreviewField => ({
    name, label, kind, status: PreviewFieldStatus.Kept, survivorValue: null, sourceValue: displayOrNull(value, name), value: displayOrNull(value, name),
  });
  const attributes = Array.from(schemaAttributesDefinition.getAttributes(entity.entity_type).values())
    .filter((attribute) => isListedField(attribute.name) && !droppedNames.has(attribute.name) && !isEmptyFieldValue(attribute.name, (entity as any)[attribute.name]))
    .map((attribute) => kept(attribute.name, attribute.label, 'attribute', (entity as any)[attribute.name]));
  const refs = schemaRelationsRefDefinition.getRelationsRef(entity.entity_type)
    .filter((ref) => !droppedNames.has(ref.name) && !isEmptyValue((entity as any)[ref.name]))
    .map((ref) => kept(ref.name, ref.label, 'ref', (entity as any)[ref.name]));
  const labels = await customFieldLabels(context);
  const customFields = dropped.keptCustomFieldValues
    .filter((value) => !isEmptyValue(formatCustomFieldValue(value)))
    .map((value) => kept(value.field_name, labels.get(value.field_id) ?? value.field_name, 'custom', formatCustomFieldValue(value)));
  const workflow = await computeWorkflowField(context, entity, targetType);
  return [...attributes, ...(workflow ? [workflow] : []), ...refs, ...customFields, ...noteFields(dropped.values)];
};

// Merge, as today's merge does it once the source has the survivor's type: a field with several values combines both,
// a field with one value keeps the survivor's, or takes the source's when the survivor has none.
const computeMergeFields = async (context: AuthContext, survivor: StoreEntity, source: StoreEntity) => {
  const targetType = survivor.entity_type;
  const dropped = await computeDroppedValues(context, source, targetType);
  const fields: PreviewField[] = [];
  // How today's merge tells two values of a field apart, and the values it leaves out
  type MultipleRule = { keyOf: (value: any) => unknown; isLeftOut: (value: any) => boolean };
  const byId: MultipleRule = { keyOf: (v) => v?.internal_id ?? v, isLeftOut: () => false };
  // Aliases: none with the survivor's name, and one of each, case and spaces aside (see prepareAttributesForUpdate)
  const byName: MultipleRule = { keyOf: (v) => normalizeName(v), isLeftOut: (v) => normalizeName(v) === normalizeName(survivor.name) };
  const pushField = (
    name: string,
    label: string,
    kind: PreviewField['kind'],
    multiple: MultipleRule | null,
    survivorValue: unknown,
    sourceValue: unknown,
    added: unknown[] = [],
  ) => {
    const survivorValues = [survivorValue].flat().filter((v) => !isEmptyFieldValue(name, v));
    const sourceValues = [sourceValue, ...added].flat().filter((v) => !isEmptyFieldValue(name, v));
    if (survivorValues.length === 0 && sourceValues.length === 0) return;
    let value: unknown;
    let status = PreviewFieldStatus.Kept;
    if (multiple) {
      const seen = new Set<unknown>();
      // The survivor's value wins over a source value with the same key
      const values = [...survivorValues, ...sourceValues].filter((v) => !multiple.isLeftOut(v)).filter((v) => {
        const key = multiple.keyOf(v);
        if (seen.has(key)) return false;
        seen.add(key);
        return true;
      });
      const survivorKeys = new Set(survivorValues.map(multiple.keyOf));
      if (survivorValues.length > 0 && values.some((v) => !survivorKeys.has(multiple.keyOf(v)))) status = PreviewFieldStatus.Merged;
      value = values;
    } else {
      value = survivorValues.length > 0 ? survivorValue : sourceValue;
    }
    fields.push({
      name,
      label,
      kind,
      status,
      survivorValue: displayOrNull(survivorValue, name),
      sourceValue: displayOrNull(sourceValue, name),
      value: displayOrNull(value, name),
    });
  };
  const sourceAttributes = schemaAttributesDefinition.getAttributes(source.entity_type);
  Array.from(schemaAttributesDefinition.getAttributes(targetType).values())
    .filter((attribute) => isListedField(attribute.name))
    .forEach((attribute) => {
      const sourceValue = sourceAttributes.has(attribute.name) ? (source as any)[attribute.name] : undefined;
      const isAliases = attribute.name === ATTRIBUTE_ALIASES || attribute.name === ATTRIBUTE_ALIASES_OPENCTI;
      // The source's name becomes an alias, or an additional name, of the survivor
      const added = isAliases || attribute.name === ATTRIBUTE_ADDITIONAL_NAMES ? [source.name] : [];
      const multiple = attribute.multiple ? (isAliases ? byName : byId) : null;
      pushField(attribute.name, attribute.label, 'attribute', multiple, (survivor as any)[attribute.name], sourceValue, added);
    });
  const sourceRefs = new Set(schemaRelationsRefDefinition.getRelationsRef(source.entity_type).map((ref) => ref.name));
  for (const ref of schemaRelationsRefDefinition.getRelationsRef(targetType)) {
    const sourceValue = sourceRefs.has(ref.name) ? (source as any)[ref.name] : undefined;
    if (ref.name === INPUT_MARKINGS) {
      // Highest marking of each definition type
      const survivorMarkings = survivor[INPUT_MARKINGS] ?? [];
      const markings = await cleanMarkings(context, [...survivorMarkings, ...(source[INPUT_MARKINGS] ?? [])].map((m) => m.internal_id));
      const changed = markings.length !== survivorMarkings.length || markings.some((m: { id: string }) => !survivorMarkings.some((s) => s.id === m.id));
      if (markings.length === 0) continue;
      fields.push({
        name: ref.name,
        label: ref.label,
        kind: 'ref',
        status: changed && survivorMarkings.length > 0 ? PreviewFieldStatus.Merged : PreviewFieldStatus.Kept,
        survivorValue: displayOrNull(survivorMarkings),
        sourceValue: displayOrNull(source[INPUT_MARKINGS]),
        value: displayOrNull(markings),
      });
    } else {
      pushField(ref.name, ref.label, 'ref', ref.multiple ? byId : null, (survivor as any)[ref.name], sourceValue);
    }
  }
  // Custom fields: the source's ones the survivor's type has are merged as today's merge does
  const labels = await customFieldLabels(context);
  const survivorCustom: CustomFieldValue[] = (survivor as any).custom_field_values ?? [];
  const sourceCustom = dropped.keptCustomFieldValues;
  const merged = mergeCustomFieldValues(survivorCustom, [sourceCustom]);
  merged.forEach((value) => {
    const survivorValue = survivorCustom.find((v) => v.field_id === value.field_id);
    const sourceValue = sourceCustom.find((v) => v.field_id === value.field_id);
    const display = (v: CustomFieldValue | undefined) => (v ? displayOrNull(formatCustomFieldValue(v)) : null);
    const result = display(value);
    if (result === null) return;
    const isMerged = !!survivorValue && !!sourceValue && result !== display(survivorValue);
    fields.push({
      name: value.field_name,
      label: labels.get(value.field_id) ?? value.field_name,
      kind: 'custom',
      status: isMerged ? PreviewFieldStatus.Merged : PreviewFieldStatus.Kept,
      survivorValue: display(survivorValue),
      sourceValue: display(sourceValue),
      value: result,
    });
  });
  return [...fields, ...noteFields(dropped.values)];
};
// endregion

// region entry points
const loadVisibleEntity = async (context: AuthContext, user: AuthUser, id: string) => {
  const entity = await storeLoadByIdWithRefs<StoreEntity>(context, user, id);
  if (!entity) {
    throw FunctionalError('Cannot access the entity', { id });
  }
  return entity;
};

// Refused for the same reasons as the change itself (an entity of the new type that already exists, for example)
export const previewChangeType = async (context: AuthContext, user: AuthUser, id: string, targetType: string): Promise<TypeChangePreview> => {
  checkChangeTypeAllowed(context, user);
  const entity = await loadVisibleEntity(context, user, id);
  await checkChangeType(context, user, entity as unknown as BasicStoreEntity, targetType);
  const relations = await computeRelationPreview(context, user, entity as unknown as BasicStoreEntity, targetType, null);
  const { content, hiddenContent } = await computeContentPreview(context, user, entity.internal_id, relations.indicators);
  const fields = await computeChangeTypeFields(context, entity, targetType);
  return {
    sourceId: entity.internal_id,
    sourceType: entity.entity_type,
    targetType,
    survivorId: null,
    fields,
    relationGroups: relations.groups,
    relationsSummary: relations.relationsSummary,
    content,
    hasHiddenContent: relations.hiddenRelations || hiddenContent || await hasHiddenRefs(context, entity),
  };
};

// Merge of exactly two entities whose types differ, in the same group: the source takes the survivor's type, then is
// merged into it.
export const previewMerge = async (context: AuthContext, user: AuthUser, survivorId: string, sourceId: string): Promise<TypeChangePreview> => {
  checkChangeTypeAllowed(context, user);
  const survivor = await loadVisibleEntity(context, user, survivorId);
  const source = await loadVisibleEntity(context, user, sourceId);
  if (survivor.internal_id === source.internal_id) {
    throw FunctionalError('Cannot merge an entity into itself', { id: survivorId });
  }
  // Same-type merges keep today's merge screen, with no preview
  if (survivor.entity_type === source.entity_type) {
    throw FunctionalError('A merge preview is only for entities of different types', { type: source.entity_type });
  }
  if (!isTypeConversionAllowed(source.entity_type, survivor.entity_type)) {
    throw FunctionalError('Types from different groups can\'t be merged', { sourceType: source.entity_type, targetType: survivor.entity_type });
  }
  // Both loaded with the user's access already
  controlUserConfidenceAgainstElement(user, survivor);
  const targetType = survivor.entity_type;
  // Refused for the same reasons as the merge itself: confidence under both types, workflow transition running
  await checkTypeConversion(context, user, source as unknown as BasicStoreEntity, targetType);
  const relations = await computeRelationPreview(context, user, source as unknown as BasicStoreEntity, targetType, survivor as unknown as BasicStoreEntity);
  const { content, hiddenContent } = await computeContentPreview(context, user, source.internal_id, relations.indicators);
  const fields = await computeMergeFields(context, survivor, source);
  return {
    sourceId: source.internal_id,
    sourceType: source.entity_type,
    targetType,
    survivorId: survivor.internal_id,
    fields,
    relationGroups: relations.groups,
    relationsSummary: relations.relationsSummary,
    content,
    hasHiddenContent: relations.hiddenRelations || hiddenContent || await hasHiddenRefs(context, source),
  };
};
// endregion

// Full list of the relations of a group, on demand
export const pagePreviewGroupRelations = (context: AuthContext, user: AuthUser, group: PreviewRelationGroup, args: { first?: number | null; after?: string | null }) => {
  const isFrom = group.side === 'from';
  const options: Record<string, unknown> = {
    first: args.first ?? 25,
    after: args.after,
    indices: [READ_INDEX_STIX_CORE_RELATIONSHIPS],
    [isFrom ? 'fromId' : 'toId']: group.entityId,
  };
  if (group.otherId) {
    options[isFrom ? 'toId' : 'fromId'] = group.otherId;
  } else {
    options[isFrom ? 'toTypes' : 'fromTypes'] = [group.otherType];
  }
  if (group.excludedId) {
    options.filters = { mode: 'and', filters: [{ key: ['fromOrToId'], values: [group.excludedId], operator: 'not_eq', mode: 'or' }], filterGroups: [] };
  }
  return pageRelationsConnection(context, user, group.relationshipType, options);
};
