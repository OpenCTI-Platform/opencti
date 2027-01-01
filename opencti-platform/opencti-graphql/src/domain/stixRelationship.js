import * as R from 'ramda';
import { GraphQLError } from 'graphql';
import { ApolloServerErrorCode } from '@apollo/server/errors';
import { deleteElementById, distributionRelations, timeSeriesBreakdownRelations, timeSeriesRelations } from '../database/middleware';
import { ABSTRACT_STIX_RELATIONSHIP } from '../schema/general';
import { buildRelationsFilter, pageRelationsConnection, storeLoadById } from '../database/middleware-loader';
import { isEmptyField, READ_INDEX_INFERRED_RELATIONSHIPS, READ_RELATIONSHIPS_INDICES, RESTRICTED_INFORMATION } from '../database/utils';
import { elCount } from '../database/engine';
import { STIX_SPEC_VERSION, stixCoreRelationshipsMapping } from '../database/stix';
import { UnsupportedError } from '../config/errors';
import { schemaTypesDefinition } from '../schema/schema-types';
import { isStixRelationship } from '../schema/stixRelationship';
import { addDynamicFromAndToToFilters } from '../utils/filtering/filtering-utils';
import { pushAll } from '../utils/arrayUtil';

// A relationship denormalizes the names of its endpoints (fromName / toName) without their access rights.
// Same check as the from / to resolvers: an endpoint the user cannot load is not accessible.
const isEndpointAccessible = async (rel, side, context) => {
  if (rel[side]) {
    return true;
  }
  const id = rel[`${side}Id`];
  if (!id) {
    return true; // nothing to check (relationship not read from the database), keep the stored name
  }
  return !!(await context.batch.idsBatchLoader.load({ id, type: rel[`${side}Type`] }));
};

// The relationship with the names of the endpoints the user cannot access hidden, to build its representative
export const hideInaccessibleEndpointNames = async (context, rel) => {
  const [isFromAccessible, isToAccessible] = await Promise.all([
    isEndpointAccessible(rel, 'from', context),
    isEndpointAccessible(rel, 'to', context),
  ]);
  return {
    ...rel,
    fromName: isFromAccessible ? rel.fromName : RESTRICTED_INFORMATION,
    toName: isToAccessible ? rel.toName : RESTRICTED_INFORMATION,
  };
};

export const findStixRelationPaginated = async (context, user, args) => {
  const filters = addDynamicFromAndToToFilters(args);
  const fullArgs = { ...args, filters };
  let relationshipTypesInput = fullArgs.relationship_type;
  if (!Array.isArray(relationshipTypesInput)) {
    relationshipTypesInput = relationshipTypesInput ? [relationshipTypesInput] : [];
  }
  const relationshipTypes = buildRelationshipTypes(relationshipTypesInput);
  return pageRelationsConnection(context, user, relationshipTypes, R.dissoc('relationship_type', fullArgs));
};

export const findById = (context, user, stixRelationshipId) => {
  return storeLoadById(context, user, stixRelationshipId, ABSTRACT_STIX_RELATIONSHIP);
};

export const stixRelationshipDelete = async (context, user, stixRelationshipId) => {
  await deleteElementById(context, user, stixRelationshipId, ABSTRACT_STIX_RELATIONSHIP);
  return stixRelationshipId;
};

// An empty list gets the default type; a list with a type outside the allowed kind is refused.
export const validateRelationshipTypes = (relationshipTypes, isAllowed, defaultType) => {
  if (isEmptyField(relationshipTypes)) {
    return [defaultType];
  }
  const isValidRelationshipTypes = relationshipTypes.every((type) => isAllowed(type));
  if (!isValidRelationshipTypes) {
    const options = { types: relationshipTypes, extensions: { code: ApolloServerErrorCode.BAD_USER_INPUT } };
    // the kind named is the one the caller expects (stix-relationship, stix-core-relationship, stix-ref-relationship)
    throw new GraphQLError(`Invalid argument: relationship_type is not a ${defaultType}`, options);
  }
  return relationshipTypes;
};

const buildRelationshipTypes = (relationshipTypes) => {
  return validateRelationshipTypes(relationshipTypes, isStixRelationship, ABSTRACT_STIX_RELATIONSHIP);
};

// region stats
export const stixRelationshipsDistribution = async (context, user, args) => {
  const relationship_type = buildRelationshipTypes(args.relationship_type);
  const filters = addDynamicFromAndToToFilters(args);
  const fullArgs = { ...args, relationship_type, filters };
  return distributionRelations(context, context.user, fullArgs);
};
export const stixRelationshipsNumber = async (context, user, args) => {
  const relationship_type = buildRelationshipTypes(args.relationship_type);
  const filters = addDynamicFromAndToToFilters(args);
  const fullArgs = { ...args, relationship_type, filters };
  const numberArgs = buildRelationsFilter(relationship_type, fullArgs);
  const indices = args.onlyInferred ? [READ_INDEX_INFERRED_RELATIONSHIPS] : [READ_RELATIONSHIPS_INDICES];
  return {
    count: elCount(context, user, indices, numberArgs),
    total: elCount(context, user, indices, R.dissoc('endDate', numberArgs)),
  };
};
export const stixRelationshipsTimeSeries = async (context, user, args) => {
  const relationship_type = buildRelationshipTypes(args.relationship_type);
  const finalArgs = { ...args, relationship_type };
  return timeSeriesRelations(context, context.user, finalArgs);
};
export const stixRelationshipsMultiTimeSeries = async (context, user, args) => {
  const relationship_type = buildRelationshipTypes(args.relationship_type);
  if (!args.timeSeriesParameters) {
    return [];
  }
  return Promise.all(args.timeSeriesParameters.map(async (timeSeriesParameter) => {
    const filters = addDynamicFromAndToToFilters(timeSeriesParameter);
    // A parameter type is validated like the global one, and replaces it only when given
    const parameterTypes = isEmptyField(timeSeriesParameter.relationship_type) ? relationship_type : buildRelationshipTypes(timeSeriesParameter.relationship_type);
    const fullArgs = { ...timeSeriesParameter, filters, relationship_type: parameterTypes };
    return { data: timeSeriesRelations(context, user, { ...args, ...fullArgs }) };
  }));
};
export const stixRelationshipsTimeSeriesBreakdown = async (context, user, args) => {
  const relationshipTypes = buildRelationshipTypes(args.relationship_type);
  // The dynamic source and target restrict the relationships as they do for stixRelationshipsMultiTimeSeries
  const filters = addDynamicFromAndToToFilters(args);
  return timeSeriesBreakdownRelations(context, user, relationshipTypes, { ...args, filters });
};
// endregion

export const getSpecVersionOrDefault = ({ spec_version }) => spec_version ?? STIX_SPEC_VERSION;

export const schemaTypesMapping = (mapping) => {
  const entries = Object.entries(mapping);
  const flatEntries = [];
  entries.forEach(([key, values]) => {
    const [fromType, toType] = key.split('_');
    const generatedEntries = flattenEntries(fromType, toType, values);
    pushAll(flatEntries, generatedEntries);
  });

  return mergeEntries(flatEntries.map(([key, values]) => {
    return {
      key,
      values: values.map((def) => def.name),
    };
  }));
};
export const schemaRelationsTypesMapping = () => {
  return schemaTypesMapping(stixCoreRelationshipsMapping);
};

const isParentType = (key) => {
  return schemaTypesDefinition.hasChildren(key);
};

const getChildren = (type) => {
  if (!isParentType(type)) {
    throw UnsupportedError(`${type} is not supported`);
  }

  return schemaTypesDefinition.get(type);
};

const flattenEntries = (fromType, toType, values) => {
  if (!isParentType(fromType) && !isParentType(toType)) {
    return [[`${fromType}_${toType}`, values]];
  }

  const entries = [];

  if (isParentType(fromType) && !isParentType(toType)) {
    const children = getChildren(fromType);
    children.forEach((child) => {
      const newEntry = flattenEntries(child, toType, values).flat();
      entries.push(newEntry);
    });
  }

  if (!isParentType(fromType) && isParentType(toType)) {
    const children = getChildren(toType);
    children.forEach((child) => {
      const newEntry = flattenEntries(fromType, child, values).flat();
      entries.push(newEntry);
    });
  }

  if (isParentType(fromType) && isParentType(toType)) {
    const toTypeChildren = getChildren(toType);
    const fromTypeChildren = getChildren(fromType);

    fromTypeChildren.forEach((fromChild) => {
      toTypeChildren.forEach((toChild) => {
        const newEntry = flattenEntries(fromChild, toChild, values).flat();
        entries.push(newEntry);
      });
    });
  }

  return entries;
};

const mergeEntries = (entries) => entries.reduce((result, currentItem) => {
  const existingItem = result.find((item) => item.key === currentItem.key);
  if (existingItem) {
    currentItem.values.forEach((value) => {
      if (!existingItem.values.includes(value)) {
        existingItem.values.push(value);
      }
    });
  } else {
    result.push({ ...currentItem });
  }
  return result;
}, []);
