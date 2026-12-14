import { defaultFieldResolver, GraphQLEnumType, getNamedType, isAbstractType, isEnumType, isObjectType } from 'graphql';
import type { GraphQLEnumValueConfigMap, GraphQLFieldConfig, GraphQLNamedType, GraphQLObjectType, GraphQLSchema } from 'graphql';
import { MapperKind, mapSchema } from '@graphql-tools/utils';
import { DATATABLE_COLUMNS_FEATURE_FLAG, isFeatureEnabled } from '../../config/conf';
import { schemaAttributesDefinition } from '../../schema/schema-attributes';
import { isStixDomainObject } from '../../schema/stixDomainObject';
import { isStixCyberObservable } from '../../schema/stixCyberObservable';
import { getDataTableSortValues } from './dataTableView-attributes';

// The lists of the entities (each with its own query and its own ordering enum, e.g. intrusionSets and IntrusionSetsOrdering)
// can be sorted by every attribute a column can display, so that the columns users add can be sorted like the default ones.
// The values are computed from the data model: an attribute added to an entity type can be sorted on without changing the API.

const ORDER_BY_ARGUMENT = 'orderBy';
const ENUM_VALUE_NAME = /^[_A-Za-z][_0-9A-Za-z]*$/;

/** The entity types of the objects a list can return, by the name of their GraphQL type (e.g. IntrusionSet: Intrusion-Set). */
const getEntityTypesByGraphqlName = () => {
  const entityTypes = new Map<string, string>();
  schemaAttributesDefinition.getRegisteredTypes()
    .filter((type) => isStixDomainObject(type) || isStixCyberObservable(type))
    .forEach((type) => entityTypes.set(type.replaceAll('-', '').toLowerCase(), type));
  return entityTypes;
};

/** The GraphQL type of the elements of a list: the node of the edges of a connection, otherwise the type itself. */
const getListedType = (type: GraphQLNamedType): GraphQLNamedType => {
  if (!isObjectType(type)) return type;
  const edges = type.getFields().edges;
  if (!edges) return type;
  const edge = getNamedType(edges.type);
  const node = isObjectType(edge) ? edge.getFields().node : undefined;
  return node ? getNamedType(node.type) : type;
};

/**
 * The values to add to each ordering enum of the lists: the attributes the entity types returned by the lists
 * can be sorted by, except the values the enum already has.
 */
export const computeDataTableOrderingValues = (schema: GraphQLSchema): Map<string, string[]> => {
  const entityTypes = getEntityTypesByGraphqlName();
  const valuesByEnum = new Map<string, Set<string>>();
  const fields = schema.getQueryType()?.getFields() ?? {};
  Object.values(fields).forEach((field) => {
    const orderBy = field.args.find(({ name }) => name === ORDER_BY_ARGUMENT);
    const orderingType = orderBy ? getNamedType(orderBy.type) : undefined;
    if (!orderingType || !isEnumType(orderingType)) return;
    const listedType = getListedType(getNamedType(field.type));
    const objectTypes: readonly GraphQLObjectType[] = isAbstractType(listedType)
      ? schema.getPossibleTypes(listedType)
      : (isObjectType(listedType) ? [listedType] : []);
    objectTypes.forEach((objectType) => {
      const entityType = entityTypes.get(objectType.name.toLowerCase());
      if (!entityType) return;
      const values = valuesByEnum.get(orderingType.name) ?? new Set<string>();
      getDataTableSortValues(entityType).forEach((value) => values.add(value));
      valuesByEnum.set(orderingType.name, values);
    });
  });
  const additions = new Map<string, string[]>();
  valuesByEnum.forEach((values, enumName) => {
    const orderingType = schema.getType(enumName) as GraphQLEnumType;
    const added = [...values].filter((value) => ENUM_VALUE_NAME.test(value) && !orderingType.getValue(value)).sort();
    if (added.length > 0) additions.set(enumName, added);
  });
  return additions;
};

/**
 * Adds to the ordering enums of the lists the attributes their entities can be sorted by (see computeDataTableOrderingValues).
 * Until the feature is enabled, a list asked to be sorted by one of them keeps its default order.
 */
export const addDataTableOrderingValues = (schema: GraphQLSchema): GraphQLSchema => {
  const additions = computeDataTableOrderingValues(schema);
  if (additions.size === 0) return schema;
  return mapSchema(schema, {
    [MapperKind.ENUM_TYPE]: (type) => {
      const added = additions.get(type.name);
      if (!added) return type;
      const config = type.toConfig();
      const values: GraphQLEnumValueConfigMap = { ...config.values };
      added.forEach((value) => {
        values[value] = { value };
      });
      return new GraphQLEnumType({ ...config, values });
    },
    [MapperKind.QUERY_ROOT_FIELD]: (fieldConfig: GraphQLFieldConfig<any, any>) => {
      const orderBy = fieldConfig.args?.[ORDER_BY_ARGUMENT];
      const added = orderBy ? additions.get(getNamedType(orderBy.type).name) : undefined;
      if (!added) return fieldConfig;
      const { resolve = defaultFieldResolver } = fieldConfig;
      return {
        ...fieldConfig,
        resolve: (source, args, context, info) => {
          const isAddedValue = [args[ORDER_BY_ARGUMENT]].flat().some((value) => added.includes(value));
          if (isAddedValue && !isFeatureEnabled(DATATABLE_COLUMNS_FEATURE_FLAG)) {
            return resolve(source, { ...args, [ORDER_BY_ARGUMENT]: undefined }, context, info);
          }
          return resolve(source, args, context, info);
        },
      };
    },
  });
};
