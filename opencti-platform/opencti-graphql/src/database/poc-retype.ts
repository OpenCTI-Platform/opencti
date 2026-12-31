// PoC opencti#3571 (cross-type merge). Throwaway code: conclusions are kept, this file is not meant to be merged.
import * as R from 'ramda';
import type { AuthContext, AuthUser } from '../types/user';
import type { BasicStoreEntity, BasicStoreRelation } from '../types/store';
import { SYSTEM_USER } from '../utils/access';
import { storeLoadById, fullRelationsList, internalFindByIds } from './middleware-loader';
import { createRelation, deleteElementById } from './middleware';
import { elBulk, elRawUpdateByQuery, elRefreshIndices, elReplace } from './engine';
import { buildRefRelationKey } from '../schema/general';
import { READ_DATA_INDICES, READ_RELATIONSHIPS_INDICES } from './utils';
import { ABSTRACT_STIX_CORE_RELATIONSHIP, ABSTRACT_STIX_DOMAIN_OBJECT } from '../schema/general';
import { getParentTypes } from '../schema/schemaUtils';
import { generateAliasesIdsForInstance, generateStandardId } from '../schema/identifier';
import { schemaAttributesDefinition } from '../schema/schema-attributes';
import { checkStixCoreRelationshipMapping } from './stix';
import { RELATION_CREATED_BY, RELATION_OBJECT_MARKING } from '../schema/stixRefRelationship';
import { RELATION_RELATED_TO } from '../schema/stixCoreRelationship';

export const POC_SILENT_WRITE = { publishStreamEvent: false };

export interface PocRetypeResult {
  sourceType: string;
  targetType: string;
  previousStandardId: string;
  newStandardId: string;
  droppedAttributes: string[];
  connectionsUpdated: number;
  relationsScanned: number;
  relationsConverted: number;
  timings: Record<string, number>;
}

// Step 3: change the entity document in place (same internal_id, same index).
const retypeDocument = async (context: AuthContext, entity: BasicStoreEntity, targetType: string) => {
  const sourceType = entity.entity_type;
  const retyped = { ...entity, entity_type: targetType };
  const newStandardId = generateStandardId(targetType, retyped);
  const aliasIds = generateAliasesIdsForInstance(retyped);
  // PoC shortcut: the old alias ids go into x_opencti_stix_ids so the lookup finds them. The mapping is strict, so the real
  // feature needs a dedicated internal attribute (for example i_redirect_ids) added to IDS_ATTRIBUTES.
  const oldAliasIds = process.env.POC_ALIAS_IDS_IN_STIX_IDS === 'true' ? ((entity as any).i_aliases_ids ?? []) : [];
  const stixIds = R.uniq([...(entity.x_opencti_stix_ids ?? []), entity.standard_id, ...oldAliasIds]).filter((id) => id !== newStandardId);
  const droppedAttributes = Object.keys(entity).filter((key) => {
    return schemaAttributesDefinition.getAttribute(sourceType, key) && !schemaAttributesDefinition.getAttribute(targetType, key);
  });
  const removals = Object.fromEntries(droppedAttributes.map((key) => [key, null]));
  const doc = {
    entity_type: targetType,
    parent_types: getParentTypes(targetType),
    standard_id: newStandardId,
    i_aliases_ids: aliasIds,
    x_opencti_stix_ids: stixIds,
    ...removals,
  };
  await elReplace(context, entity._index, entity.internal_id, { doc });
  return { newStandardId, droppedAttributes };
};

// Step 4: update connections.types in every relation pointing to the entity (inferred ones included).
// Same script as elUpdateConnectionsOfElement (used for renames), but waiting for completion to measure it.
const updateConnectionsTypes = async (entityId: string, targetType: string) => {
  const source = 'def conn = ctx._source.connections.find(c -> c.internal_id == params.id); '
    + 'for (change in params.changes.entrySet()) { conn[change.getKey()] = change.getValue() }';
  const result = await elRawUpdateByQuery({
    index: READ_RELATIONSHIPS_INDICES,
    refresh: true,
    conflicts: 'proceed',
    slices: 'auto',
    wait_for_completion: true,
    body: {
      script: { source, params: { id: entityId, changes: { types: [targetType, ...getParentTypes(targetType)] } } },
      query: {
        nested: {
          path: 'connections',
          query: { bool: { must: [{ match_phrase: { 'connections.internal_id.keyword': entityId } }] } },
        },
      },
    },
  });
  return { updated: result.updated ?? 0, versionConflicts: result.version_conflicts ?? 0 };
};

// Step 5a (before the document changes): find and delete the relations the new type doesn't allow.
// They must be deleted while the entity still has its old type: deleting builds a STIX delete event even when it isn't
// published, and that conversion reloads the relation ends with the types stored in connections.
const deleteInvalidRelations = async (context: AuthContext, user: AuthUser, entityId: string, sourceType: string, targetType: string, deleteThem = true) => {
  const relations = await fullRelationsList<BasicStoreRelation>(context, SYSTEM_USER, ABSTRACT_STIX_CORE_RELATIONSHIP, { fromOrToId: entityId });
  const invalid: BasicStoreRelation[] = [];
  for (let i = 0; i < relations.length; i += 1) {
    const relation = relations[i];
    if (relation.relationship_type === RELATION_RELATED_TO) continue;
    const fromType = relation.fromId === entityId ? targetType : relation.fromType;
    const toType = relation.toId === entityId ? targetType : relation.toType;
    if (checkStixCoreRelationshipMapping(fromType, toType, relation.relationship_type)) continue;
    invalid.push(relation);
  }
  for (let i = 0; deleteThem && i < invalid.length; i += 1) {
    await deleteElementById(context, user, invalid[i].internal_id, invalid[i].entity_type, { ...POC_SILENT_WRITE, forceDelete: true });
  }
  return { scanned: relations.length, invalid, sourceType };
};

// Step 5b (after the document and connections changed): recreate them. PoC rule: everything becomes related-to, same direction.
const recreateConvertedRelations = async (context: AuthContext, user: AuthUser, invalid: BasicStoreRelation[]) => {
  let converted = 0;
  for (let i = 0; i < invalid.length; i += 1) {
    const relation = invalid[i];
    const input = {
      relationship_type: RELATION_RELATED_TO,
      fromId: relation.fromId,
      toId: relation.toId,
      start_time: relation.start_time,
      stop_time: relation.stop_time,
      confidence: relation.confidence,
      description: relation.description,
      createdBy: (relation as any)[RELATION_CREATED_BY],
      objectMarking: (relation as any)[RELATION_OBJECT_MARKING],
    };
    await createRelation(context, user, input, POC_SILENT_WRITE);
    converted += 1;
  }
  return converted;
};

// Step 5 (bulk variant): convert the relations in place. Same internal_id, new type and deterministic standard_id,
// old standard_id kept in x_opencti_stix_ids. Denormalized rel_<type>.internal_id fields moved on both ends.
const BULK_SIZE = 1000;
const RELATION_SCRIPT = "for (c in ctx._source.connections) { if (c.role.endsWith('_from')) { c.role = params.fromRole } else { c.role = params.toRole } }"
  + ' for (entry in params.replacements.entrySet()) { ctx._source[entry.getKey()] = entry.getValue(); }';
const MOVE_SCRIPT = 'def from = ctx._source[params.from]; if (from != null) { from.removeAll(params.ids); }'
  + ' if (ctx._source[params.to] == null) { ctx._source[params.to] = new ArrayList(); }'
  + ' for (id in params.ids) { if (!ctx._source[params.to].contains(id)) { ctx._source[params.to].add(id); } }';
const convertRelationsInPlace = async (context: AuthContext, entity: BasicStoreEntity, newStandardId: string, invalid: BasicStoreRelation[]) => {
  const entityId = entity.internal_id;
  const relatedToParents = getParentTypes(RELATION_RELATED_TO);
  const toKey = buildRefRelationKey(RELATION_RELATED_TO);
  // Standard ids of the other ends, needed for the deterministic id of each converted relation
  const otherIds = R.uniq(invalid.map((r) => (r.fromId === entityId ? r.toId : r.fromId)));
  const otherStandardIds = new Map<string, string>();
  for (const chunk of R.splitEvery(BULK_SIZE, otherIds)) {
    const others = await internalFindByIds(context, SYSTEM_USER, chunk) as any[];
    others.forEach((o) => otherStandardIds.set(o.internal_id, o.standard_id));
  }
  // 1. Relation documents
  for (const chunk of R.splitEvery(BULK_SIZE, invalid)) {
    const body = chunk.flatMap((relation: any) => {
      const fromStandard = relation.fromId === entityId ? newStandardId : otherStandardIds.get(relation.fromId);
      const toStandard = relation.toId === entityId ? newStandardId : otherStandardIds.get(relation.toId);
      const standardId = generateStandardId(RELATION_RELATED_TO, {
        relationship_type: RELATION_RELATED_TO, from: { standard_id: fromStandard }, to: { standard_id: toStandard },
        start_time: relation.start_time, stop_time: relation.stop_time,
      });
      return [
        { update: { _index: relation._index, _id: relation.internal_id, retry_on_conflict: 5 } },
        { script: { source: RELATION_SCRIPT, params: {
          fromRole: `${RELATION_RELATED_TO}_from`,
          toRole: `${RELATION_RELATED_TO}_to`,
          replacements: {
            relationship_type: RELATION_RELATED_TO,
            entity_type: RELATION_RELATED_TO,
            parent_types: relatedToParents,
            standard_id: standardId,
            x_opencti_stix_ids: R.uniq([...(relation.x_opencti_stix_ids ?? []), relation.standard_id]),
          },
        } } },
      ];
    });
    await elBulk(context, { refresh: false, body });
  }
  // 2. Denormalized ids on the entity itself, one move per former relationship type
  const byType = R.groupBy((r: BasicStoreRelation) => r.relationship_type, invalid);
  const entityBody = Object.entries(byType).flatMap(([relType, rels]) => [
    { update: { _index: entity._index, _id: entityId, retry_on_conflict: 5 } },
    { script: { source: MOVE_SCRIPT, params: {
      from: buildRefRelationKey(relType), to: toKey, ids: R.uniq((rels ?? []).map((r) => (r.fromId === entityId ? r.toId : r.fromId))),
    } } },
  ]);
  if (entityBody.length > 0) await elBulk(context, { refresh: false, body: entityBody });
  // 3. Denormalized ids on the other ends: one update by query per former relationship type and chunk of ids
  for (const [relType, rels] of Object.entries(byType)) {
    const ids = R.uniq((rels ?? []).map((r) => (r.fromId === entityId ? r.toId : r.fromId)));
    for (const chunk of R.splitEvery(10000, ids)) {
      await elRawUpdateByQuery({
        index: READ_DATA_INDICES,
        refresh: false,
        conflicts: 'proceed',
        wait_for_completion: true,
        body: {
          script: { source: MOVE_SCRIPT, params: { from: buildRefRelationKey(relType), to: toKey, ids: [entityId] } },
          query: { terms: { 'internal_id.keyword': chunk } },
        },
      });
    }
  }
  await elRefreshIndices([READ_DATA_INDICES].flat());
  return invalid.length;
};

export const pocRetypeEntity = async (context: AuthContext, user: AuthUser, entityId: string, targetType: string): Promise<PocRetypeResult> => {
  const timings: Record<string, number> = {};
  const time = async <T>(name: string, fn: () => Promise<T>): Promise<T> => {
    const start = Date.now();
    const result = await fn();
    timings[name] = Date.now() - start;
    return result;
  };
  const entity = await storeLoadById<BasicStoreEntity>(context, SYSTEM_USER, entityId, ABSTRACT_STIX_DOMAIN_OBJECT);
  const sourceType = entity.entity_type;
  const bulk = process.env.POC_CONVERSION === 'bulk';
  const deletion = await time(bulk ? 'scan' : 'deleteInvalid', () => deleteInvalidRelations(context, user, entity.internal_id, sourceType, targetType, !bulk));
  const { newStandardId, droppedAttributes } = await time('document', () => retypeDocument(context, entity, targetType));
  const connections = await time('connections', () => updateConnectionsTypes(entity.internal_id, targetType));
  const converted = bulk
    ? await time('convertInPlace', () => convertRelationsInPlace(context, entity, newStandardId, deletion.invalid))
    : await time('recreate', () => recreateConvertedRelations(context, user, deletion.invalid));
  const conversion = { scanned: deletion.scanned, converted };
  return {
    sourceType,
    targetType,
    previousStandardId: entity.standard_id,
    newStandardId,
    droppedAttributes,
    connectionsUpdated: connections.updated,
    relationsScanned: conversion.scanned,
    relationsConverted: conversion.converted,
    timings,
  };
};
