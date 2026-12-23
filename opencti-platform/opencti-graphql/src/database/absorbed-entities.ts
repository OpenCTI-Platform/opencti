// Permanent redirect of the entities absorbed by a change of type or a merge across types (opencti#3571, opencti#20692).
// The survivor keeps what identified them: their STIX ids join its x_opencti_stix_ids, their alias ids its i_redirect_ids,
// so that a later import finds it. absorbed_entities records which ids came from which entity.
// Not behind CROSS_TYPE_MERGE: nothing here starts a merge, and the redirects already written must work with the flag off.
import { extractEntityRepresentativeName } from './entity-representative';
import { checkStixCoreRelationshipMapping } from './stix';
import { isNotEmptyField } from './utils';
import { convertTypeToStixType } from './stix-2-1-converter';
import { getTypeConversionGroup, getTypeConversionTargets, isTypeConversionAllowed, resolveRelationConversion } from './type-conversion';
import { absorbedEntities, customFieldValues, iRedirectIds, xOpenctiStixIds } from '../schema/attribute-definition';
import { generateAliasesId, normalizeName } from '../schema/identifier';
import { schemaAttributesDefinition } from '../schema/schema-attributes';
import { schemaRelationsRefDefinition } from '../schema/schema-relationsRef';
import { isStixCoreRelationship } from '../schema/stixCoreRelationship';
import { getCustomFieldDefinitions, isCustomFieldDefinitionOfEntityType } from '../modules/customField/custom-field-cache';
import { SYSTEM_USER } from '../utils/access';
import type { AbsorbedEntity, BasicStoreEntity, StoreEntity } from '../types/store';
import type { AuthContext, AuthUser } from '../types/user';
import type { EditInput } from '../generated/graphql';

const unique = <T>(values: T[]): T[] => [...new Set(values)];

type RedirectFields = Partial<Pick<BasicStoreEntity, 'absorbed_entities' | 'i_redirect_ids' | 'i_aliases_ids' | 'x_opencti_stix_ids'>>;
interface NamedEntity { name?: string; aliases?: string[] }
type AbsorbingEntity = RedirectFields & { standard_id: string };
export interface Redirects { absorbed_entities: AbsorbedEntity[]; i_redirect_ids: string[] }

// The alias ids of the entries no longer recorded don't redirect anymore, unless another entry has them too
const withoutReleasedIds = (redirectIds: string[], released: AbsorbedEntity[], kept: AbsorbedEntity[]) => {
  const keptIds = new Set(kept.flatMap((entry) => entry.alias_ids));
  const releasedIds = new Set(released.flatMap((entry) => entry.alias_ids).filter((id) => !keptIds.has(id)));
  return redirectIds.filter((id) => !releasedIds.has(id));
};

// region record
// The redirects of an entity whose type changes: what it was becomes an entry, keyed by its former standard id.
// newStandardId: its id under the new type. An entry with that key is what the entity becomes again: it is removed.
// Not given in the first step of a merge, where the entity keeps its ids until the merge moves them to the survivor.
export const recordAbsorbedEntity = (
  user: AuthUser,
  entity: StoreEntity,
  date: string,
  becomes: { standardId?: string; aliasIds?: string[] } = {},
): Redirects => {
  const previous = entity.absorbed_entities ?? [];
  const released = previous.filter((entry) => entry.id === becomes.standardId);
  const kept = previous.filter((entry) => entry.id !== becomes.standardId && entry.id !== entity.standard_id);
  // The ids inherited from the entities absorbed earlier stay in their own entries
  const inheritedIds = new Set(previous.flatMap((entry) => [entry.id, ...entry.stix_ids]));
  const entry: AbsorbedEntity = {
    id: entity.standard_id,
    entity_type: entity.entity_type,
    name: extractEntityRepresentativeName(entity),
    stix_ids: (entity.x_opencti_stix_ids ?? []).filter((id) => !inheritedIds.has(id)),
    alias_ids: entity.i_aliases_ids ?? [],
    user_id: user.id,
    date,
  };
  const entries = [...kept, entry];
  const redirectIds = unique([...(entity.i_redirect_ids ?? []), ...entry.alias_ids]);
  return {
    absorbed_entities: entries,
    i_redirect_ids: withoutReleasedIds(redirectIds, released, entries).filter((id) => !(becomes.aliasIds ?? []).includes(id)),
  };
};

// The redirects of the survivor of a merge: those of the sources join its own, so that each absorbed entity redirects to
// one survivor only. Undefined when no source has any.
export const mergeRedirects = (survivor: AbsorbingEntity, sources: RedirectFields[]): Redirects | undefined => {
  if (sources.every((source) => (source.absorbed_entities ?? []).length === 0 && (source.i_redirect_ids ?? []).length === 0)) {
    return undefined;
  }
  const byKey = new Map<string, AbsorbedEntity>();
  [survivor, ...sources].flatMap((element) => element.absorbed_entities ?? []).forEach((entry) => {
    const known = byKey.get(entry.id);
    byKey.set(entry.id, known
      ? { ...known, stix_ids: unique([...known.stix_ids, ...entry.stix_ids]), alias_ids: unique([...known.alias_ids, ...entry.alias_ids]) }
      : entry);
  });
  // The survivor's own id is never a redirect
  const entries = [...byKey.values()];
  const kept = entries.filter((entry) => entry.id !== survivor.standard_id);
  const released = entries.filter((entry) => entry.id === survivor.standard_id);
  const redirectIds = unique([survivor, ...sources].flatMap((element) => element.i_redirect_ids ?? []));
  return {
    absorbed_entities: kept,
    i_redirect_ids: withoutReleasedIds(redirectIds, released, kept).filter((id) => !(survivor.i_aliases_ids ?? []).includes(id)),
  };
};

// Stops the redirect of an absorbed entity: its entry goes, with the ids recorded in it, except those another entry has too.
// Nothing moves back. Undefined when the element has no such entry.
export const releaseInputs = (element: RedirectFields, absorbedId: string): EditInput[] | undefined => {
  const entries = element.absorbed_entities ?? [];
  const released = entries.filter((entry) => entry.id === absorbedId);
  if (released.length === 0) {
    return undefined;
  }
  const kept = entries.filter((entry) => entry.id !== absorbedId);
  const keptStixIds = new Set(kept.flatMap((entry) => [entry.id, ...entry.stix_ids]));
  const releasedStixIds = new Set(released.flatMap((entry) => [entry.id, ...entry.stix_ids]).filter((id) => !keptStixIds.has(id)));
  const stixIds: string[] = element.x_opencti_stix_ids ?? [];
  return [
    { key: xOpenctiStixIds.name, value: stixIds.filter((id) => !releasedStixIds.has(id)) },
    { key: absorbedEntities.name, value: kept },
    { key: iRedirectIds.name, value: withoutReleasedIds(element.i_redirect_ids ?? [], released, kept) },
  ];
};

// The import of an absorbed entity, applied to its survivor
export interface RedirectedImport {
  type: string; // the type received
  ids: string[]; // the ids it is known by, its standard id first
  names: string[]; // its name and aliases
}

// The entry of the absorbed entity an import describes: by its key, then by any of its ids
const findImportedEntry = (entries: AbsorbedEntity[], { ids }: RedirectedImport) => {
  return entries.find((entry) => entry.id === ids[0])
    ?? entries.find((entry) => [entry.id, ...entry.stix_ids, ...entry.alias_ids].some((id) => ids.includes(id)));
};

// The ids an import teaches join the entry of the absorbed entity: its new STIX ids, and the ids its names have under the type
// received. Only the names the survivor has after the upsert: not those refused, or that belong to another entity.
const learnIdsFromImport = (element: RedirectFields & NamedEntity, inputs: EditInput[], redirected: RedirectedImport): EditInput[] => {
  const entries = element.absorbed_entities ?? [];
  const imported = findImportedEntry(entries, redirected);
  if (!imported) {
    return [];
  }
  const valuesOf = (key: string) => inputs.filter((input) => input.key === key).flatMap((input) => (input.value ?? []) as string[]);
  const currentIds: string[] = element.x_opencti_stix_ids ?? [];
  const newStixIds = valuesOf(xOpenctiStixIds.name).filter((id) => !currentIds.includes(id));
  const survivorNames = new Set([element.name, ...(element.aliases ?? []), ...valuesOf('name'), ...valuesOf('aliases')]
    .filter((name) => isNotEmptyField(name)).map((name) => normalizeName(name)));
  const takenNames = redirected.names.filter((name) => isNotEmptyField(name) && survivorNames.has(normalizeName(name)));
  const redirectIds = element.i_redirect_ids ?? [];
  const newAliasIds = (generateAliasesId(takenNames, { entity_type: redirected.type }) as string[])
    .filter((id) => id !== imported.id && !redirectIds.includes(id));
  if (newStixIds.length === 0 && newAliasIds.length === 0) {
    return [];
  }
  const learned = { ...imported, stix_ids: unique([...imported.stix_ids, ...newStixIds]), alias_ids: unique([...imported.alias_ids, ...newAliasIds]) };
  const learnedInputs: EditInput[] = [{ key: absorbedEntities.name, value: entries.map((entry) => (entry === imported ? learned : entry)) }];
  if (newAliasIds.length > 0) {
    learnedInputs.push({ key: iRedirectIds.name, value: [...redirectIds, ...newAliasIds] });
  }
  return learnedInputs;
};

// What an upsert of a survivor changes in its record:
// - the import of an absorbed entity teaches the new ids it is known by;
// - a perfect synchronization that removes the key of an entry removes the entry: the redirect was stopped upstream.
export const redirectInputsForUpsert = (
  element: RedirectFields & NamedEntity,
  inputs: EditInput[],
  opts: { synchronized?: boolean; redirected?: RedirectedImport },
): EditInput[] => {
  const entries = element.absorbed_entities ?? [];
  if (entries.length === 0) {
    return [];
  }
  if (opts.redirected) {
    return learnIdsFromImport(element, inputs, opts.redirected);
  }
  const stixIdsInput = inputs.find((input) => input.key === xOpenctiStixIds.name);
  if (!stixIdsInput) {
    return [];
  }
  const currentIds: string[] = element.x_opencti_stix_ids ?? [];
  const nextIds = (stixIdsInput.value ?? []) as string[];
  if (!opts.synchronized) {
    return [];
  }
  const released = entries.filter((entry) => currentIds.includes(entry.id) && !nextIds.includes(entry.id));
  if (released.length === 0) {
    return [];
  }
  const kept = entries.filter((entry) => !released.includes(entry));
  return [
    { key: absorbedEntities.name, value: kept },
    { key: iRedirectIds.name, value: withoutReleasedIds(element.i_redirect_ids ?? [], released, kept) },
  ];
};
// endregion

// region import of an entity
// The types an existing entity is looked for at the creation of an entity of this type
export const getExistenceLookupTypes = (type: string): string | string[] => getTypeConversionGroup(type)?.types ?? type;

// An entity of the received type always wins: the others are only looked at when there is none.
// This also keeps the automatic merges on entities of one type.
export const keepReceivedTypeFirst = <T extends { entity_type: string }>(type: string, found: T[]): T[] => {
  if (!getTypeConversionGroup(type)) {
    return found;
  }
  const ofReceivedType = found.filter((element) => element.entity_type === type);
  return ofReceivedType.length > 0 ? ofReceivedType : found;
};

export const isRedirectedImport = (type: string, found: { entity_type: string }[]) => {
  return found.length > 0 && !!getTypeConversionGroup(type) && found.every((element) => element.entity_type !== type);
};

// The survivor an item lands on when several entities match: the one that absorbed the entity itself, then the one that has
// its STIX id, then any other (matched by an alias)
export const selectRedirectTarget = <T extends RedirectFields>(standardId: string, stixId: string | undefined, found: T[]): T => {
  return found.find((element) => (element.absorbed_entities ?? []).some((entry) => entry.id === standardId))
    ?? found.find((element) => (element.x_opencti_stix_ids as string[] ?? []).some((id) => id === standardId || id === stixId))
    ?? found[0];
};

// Ids and status are those of the received type: they don't apply to the survivor
const RECEIVED_TYPE_FIELDS = ['standard_id', 'internal_id', 'i_aliases_ids', 'parent_types', 'x_opencti_workflow_id'];

// The input of an entity of one type, applied to a survivor of another type: without the attributes, refs and custom fields
// its type doesn't have. The survivor's STIX ids are added: an import never removes the ids that redirect to it, even in a
// perfect synchronization, where the ids received replace the others.
export const adaptInputToSurvivor = async (
  context: AuthContext,
  input: Record<string, any>,
  sourceType: string,
  survivor: RedirectFields & { entity_type: string; standard_id: string },
): Promise<Record<string, any>> => {
  const targetType = survivor.entity_type;
  const targetRefs = new Set(schemaRelationsRefDefinition.getRelationsRef(targetType).map((ref) => ref.name));
  const dropped = new Set([
    ...RECEIVED_TYPE_FIELDS,
    ...schemaAttributesDefinition.getAttributeNames(sourceType).filter((name) => !schemaAttributesDefinition.getAttribute(targetType, name)),
    ...schemaRelationsRefDefinition.getRelationsRef(sourceType).map((ref) => ref.name).filter((name) => !targetRefs.has(name)),
  ]);
  const adapted: Record<string, any> = Object.fromEntries(Object.entries(input).filter(([key]) => !dropped.has(key)));
  adapted.entity_type = targetType;
  adapted.x_opencti_stix_ids = unique([...(survivor.x_opencti_stix_ids ?? []), ...(input.x_opencti_stix_ids ?? [])])
    .filter((id) => id !== survivor.standard_id);
  if (Array.isArray(input.upsertOperations)) {
    adapted.upsertOperations = input.upsertOperations.filter((operation: EditInput) => !dropped.has(operation.key));
  }
  const values = input[customFieldValues.name];
  if (Array.isArray(values) && values.length > 0) {
    const definitions = await getCustomFieldDefinitions(context, SYSTEM_USER);
    const definitionsById = new Map(definitions.map((definition) => [definition.internal_id, definition]));
    adapted[customFieldValues.name] = values.filter((value: { field_id: string }) => {
      const definition = definitionsById.get(value.field_id);
      return !!definition && isCustomFieldDefinitionOfEntityType(definition, targetType);
    });
  }
  return adapted;
};
// endregion

// region import of a relation
interface RelationEnd { entity_type: string; absorbed_entities?: AbsorbedEntity[] }

// The type the source knows this end under: the one of the absorbed entity the id comes from. An id received after the merge
// may be in no entry: its STIX type tells. Undefined when the id isn't one of an absorbed entity.
const getAbsorbedType = (element: RelationEnd, receivedId: string | undefined): string | undefined => {
  if (!receivedId) {
    return undefined;
  }
  const entries = element.absorbed_entities ?? [];
  const entry = entries.find(({ id, stix_ids, alias_ids }) => id === receivedId || stix_ids.includes(receivedId) || alias_ids.includes(receivedId));
  if (entry) {
    return entry.entity_type;
  }
  const stixType = receivedId.split('--')[0];
  if (convertTypeToStixType(element.entity_type) === stixType) {
    return undefined;
  }
  const candidates = getTypeConversionTargets(element.entity_type).filter((type) => convertTypeToStixType(type) === stixType);
  return candidates.find((type) => entries.some((e) => e.entity_type === type)) ?? candidates[0];
};

// A relation received for an absorbed entity may not be allowed on its survivor: it becomes the one the change of type or the
// merge would have made of it. Unchanged when it is allowed, when no end was absorbed, or when nothing fits: it is then
// refused as today.
export const adaptRelationshipToSurvivors = (
  relationshipType: string,
  from: RelationEnd,
  to: RelationEnd,
  received: { fromId?: string; toId?: string },
): string => {
  if (!isStixCoreRelationship(relationshipType) || checkStixCoreRelationshipMapping(from.entity_type, to.entity_type, relationshipType)) {
    return relationshipType;
  }
  const absorbedFromType = getAbsorbedType(from, received.fromId);
  const absorbedToType = getAbsorbedType(to, received.toId);
  let adapted = relationshipType;
  if (absorbedFromType && isTypeConversionAllowed(absorbedFromType, from.entity_type)) {
    adapted = resolveRelationConversion({
      relationshipType: adapted,
      fromType: absorbedFromType,
      toType: absorbedToType ?? to.entity_type,
      convertedSide: 'from',
      targetType: from.entity_type,
    }).relationshipType;
  }
  if (absorbedToType && isTypeConversionAllowed(absorbedToType, to.entity_type)) {
    adapted = resolveRelationConversion({
      relationshipType: adapted,
      fromType: from.entity_type,
      toType: absorbedToType,
      convertedSide: 'to',
      targetType: to.entity_type,
    }).relationshipType;
  }
  return checkStixCoreRelationshipMapping(from.entity_type, to.entity_type, adapted) ? adapted : relationshipType;
};
// endregion
