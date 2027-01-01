import { includes } from 'ramda';
import { ABSTRACT_STIX_CORE_RELATIONSHIP } from '../schema/general';
import { onlyStableStixIds } from '../database/stix';
import { isInferredIndex } from '../database/utils';
import { STIX_SIGHTING_RELATIONSHIP } from '../schema/stixSightingRelationship';
import { ENTITY_TYPE_USER } from '../schema/internalObject';
import { STIX_REF_RELATIONSHIP_TYPES } from '../schema/stixRefRelationship';
import { extractRepresentative } from '../database/entity-representative';
import { hideInaccessibleEndpointNames } from '../domain/stixRelationship';

const stixObjectOrStixRelationshipOrCreatorResolvers = {
  StixObject: {
    is_inferred: (object) => isInferredIndex(object._index),
    x_opencti_stix_ids: (object) => onlyStableStixIds(object.x_opencti_stix_ids || []),
    representative: (object) => extractRepresentative(object),
  },
  StixRelationship: {
    is_inferred: (object) => isInferredIndex(object._index),
    x_opencti_stix_ids: (object) => onlyStableStixIds(object.x_opencti_stix_ids || []),
    representative: async (rel, _, context) => {
      // the representative can already be given (internals set it to "Restricted"): no need to check the endpoints
      if (rel.representative) {
        return rel.representative;
      }
      return extractRepresentative(await hideInaccessibleEndpointNames(context, rel));
    },
  },
  Creator: {
    representative: (object) => extractRepresentative(object),
  },
  StixObjectOrStixRelationshipOrCreator: {
    __resolveType(obj) {
      if (STIX_REF_RELATIONSHIP_TYPES.some((type) => obj.parent_types.includes(type))) {
        return 'StixRefRelationship';
      }
      if (includes(ABSTRACT_STIX_CORE_RELATIONSHIP, obj.parent_types)) {
        return 'StixCoreRelationship';
      }
      if (STIX_SIGHTING_RELATIONSHIP === obj.entity_type) {
        return 'StixSightingRelationship';
      }
      if (obj.entity_type === ENTITY_TYPE_USER) {
        return 'Creator';
      }
      if (obj.entity_type) {
        return obj.entity_type.replace(/(?:^|-|_)(\w)/g, (matches, letter) => letter.toUpperCase());
      }
      /* v8 ignore next */
      return 'Unknown';
    },
  },
};

export default stixObjectOrStixRelationshipOrCreatorResolvers;
