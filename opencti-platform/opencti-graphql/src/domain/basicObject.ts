import { schemaRelationsRefDefinition } from '../schema/schema-relationsRef';
import { STIX_CORE_RELATIONSHIPS } from '../schema/stixCoreRelationship';
import { ME_FILTER_VALUE, SPECIAL_FILTER_KEYS_WHOSE_VALUE_TO_RESOLVE } from '../utils/filtering/filtering-constants';
import { extractFilterGroupValues } from '../utils/filtering/filtering-utils';
import { storeLoadByIds } from '../database/middleware-loader';
import { ABSTRACT_BASIC_OBJECT } from '../schema/general';
import type { AuthContext, AuthUser } from '../types/user';
import type { FilterGroup } from '../generated/graphql';
import { extractEntityRepresentativeName } from '../database/entity-representative';
import { findById as findStatusById } from './status';
import { schemaAttributesDefinition } from '../schema/schema-attributes';
import type { BasicStoreEntity, BasicStoreRelation } from '../types/store';
import { ABSTRACT_STIX_CORE_RELATIONSHIP } from '../schema/general';
import { STIX_SIGHTING_RELATIONSHIP } from '../schema/stixSightingRelationship';
import { INTERNAL_USERS } from '../utils/access';
import { hideInaccessibleEndpointNames } from './stixRelationship';
import { SELF_ID, SELF_ID_VALUE } from '../utils/fintelTemplate/__fintelTemplateWidgets';

interface FilterRepresentative {
  id: string;
  value: string;
  entity_type: string | null;
  color: string | null;
}

// region filters representatives
// return an array of the value of the ids existing in inputFilters:
// the entity representative for entities, null for deleted or restricted entities, the id for ids not corresponding to an entity
export const findFiltersRepresentatives = async (
  context: AuthContext,
  user: AuthUser,
  inputFilters: FilterGroup,
  opts?: { isMeValueForbidden?: boolean | null },
) => {
  const filtersRepresentatives: FilterRepresentative[] = [];
  // extract the ids to resolve from inputFilters
  const keysToResolve = schemaRelationsRefDefinition.getAllInputNames()
    .concat(STIX_CORE_RELATIONSHIPS)
    .concat(schemaAttributesDefinition.getIdAttributeNames())
    .concat(SPECIAL_FILTER_KEYS_WHOSE_VALUE_TO_RESOLVE);
  const idsToResolve = extractFilterGroupValues(inputFilters, keysToResolve, false, true);
  const otherIds = extractFilterGroupValues(inputFilters, keysToResolve, true, true);
  // resolve the ids
  const resolvedEntities = await storeLoadByIds<BasicStoreEntity>(context, user, idsToResolve, ABSTRACT_BASIC_OBJECT);
  const internalUsersIds = Object.keys(INTERNAL_USERS);
  if (idsToResolve.filter((e) => internalUsersIds.includes(e)).length > 0) {
    for (let index = 0; index < idsToResolve.length; index += 1) {
      if (internalUsersIds.includes(idsToResolve[index])) {
        // eslint-disable-next-line @typescript-eslint/ban-ts-comment
        // @ts-expect-error
        resolvedEntities[index] = INTERNAL_USERS[idsToResolve[index]] ?? undefined;
      }
    }
  }
  // search among relationships for unresolved ids
  // (sightings and stix core relationships, their representative is built from the names of their ends)
  const relationshipTypes = [STIX_SIGHTING_RELATIONSHIP, ABSTRACT_STIX_CORE_RELATIONSHIP];
  for (let typeIndex = 0; typeIndex < relationshipTypes.length; typeIndex += 1) {
    const unresolvedIds = idsToResolve.filter((_, index) => !resolvedEntities[index]);
    if (unresolvedIds.length === 0) break;
    const relationships = (await storeLoadByIds<BasicStoreRelation>(context, user, unresolvedIds, relationshipTypes[typeIndex])).filter((r) => r);
    // the name of an end the user cannot access is not displayed
    // (all the relationships are checked at once, so that the loads of their ends are batched)
    const sanitizedRelationships = await Promise.all(relationships.map((relationship) => hideInaccessibleEndpointNames(context, relationship)));
    sanitizedRelationships.forEach((relationship) => {
      const index = idsToResolve.findIndex((id, i) => !resolvedEntities[i] && (id === relationship.internal_id || id === relationship.id));
      if (index >= 0) {
        resolvedEntities[index] = relationship as unknown as BasicStoreEntity;
      }
    });
  }
  // resolve status ids differently
  for (let index = 0; index < resolvedEntities.length; index += 1) {
    let entity = resolvedEntities[index];
    if (entity?.entity_type === 'Status') {
      // complete the result with the cache for statuses to have all the infos to fetch the representative
      entity = await findStatusById(context, user, entity.id);
    }
    // add the entity representative in 'value', or null for deleted/restricted entities
    filtersRepresentatives.push({
      id: idsToResolve[index],
      value: (entity ? extractEntityRepresentativeName(entity) : null),
      entity_type: entity?.entity_type ?? null,
      color: entity?.color || entity?.x_opencti_color || null,
    });
  }
  // resolve SELF_ID differently
  if (idsToResolve.includes(SELF_ID)) {
    filtersRepresentatives.push({
      id: SELF_ID,
      value: SELF_ID_VALUE,
      entity_type: 'Instance',
      color: null,
    });
  }
  if (idsToResolve.includes('dynamic_regarding_of')) {
    filtersRepresentatives.push({
      id: 'dynamic_regarding_of',
      value: 'Custom filters',
      entity_type: 'Instance',
      color: null,
    });
  }
  // resolve ME_FILTER_VALUE differently
  if (!opts?.isMeValueForbidden && idsToResolve.includes(ME_FILTER_VALUE)) {
    filtersRepresentatives.push({
      id: ME_FILTER_VALUE,
      value: ME_FILTER_VALUE,
      entity_type: 'User',
      color: null,
    });
  }
  // add ids that don't require a resolution
  return filtersRepresentatives.concat(otherIds.map((id) => ({
    id,
    value: id,
    entity_type: null,
    color: null,
  })));
};
// endregion
