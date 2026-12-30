import { MapperKind, mapSchema } from '@graphql-tools/utils';
import { defaultFieldResolver, getNamedType, GraphQLError, isInputObjectType } from 'graphql';
import type { GraphQLArgument, GraphQLFieldConfig, GraphQLInputType, GraphQLSchema } from 'graphql';
import type { AuthContext } from '../types/user';
import type { FilterGroup } from '../generated/graphql';
import { checkApiFilterGroup, convertRelationRefsFilterKeys } from '../utils/filtering/filtering-utils';
import { BadUserInputError, UNSUPPORTED_ERROR } from '../config/errors';

const FILTER_GROUP_TYPE = 'FilterGroup';

// A path is a sequence of input object field names, ending on a FilterGroup value.
type ArgPath = string[];

const collectPaths = (type: GraphQLInputType, prefix: ArgPath, visited: Set<string>): ArgPath[] => {
  const named = getNamedType(type);
  if (named.name === FILTER_GROUP_TYPE) {
    return [prefix];
  }
  if (!isInputObjectType(named) || visited.has(named.name)) {
    return [];
  }
  const nextVisited = new Set(visited).add(named.name);
  return Object.values(named.getFields()).flatMap((field) => collectPaths(field.type, [...prefix, field.name], nextVisited));
};

const computeFieldPaths = (args: readonly GraphQLArgument[]): ArgPath[] => {
  return args.flatMap((arg) => collectPaths(arg.type, [arg.name], new Set()));
};

// Walk a value along a path, going through lists, and call the visitor on every value reached at the end.
const visitPath = (value: unknown, path: ArgPath, visitor: (group: FilterGroup) => void) => {
  if (value === null || value === undefined) return;
  if (Array.isArray(value)) {
    value.forEach((item) => visitPath(item, path, visitor));
    return;
  }
  if (path.length === 0) {
    visitor(value as FilterGroup);
    return;
  }
  const [head, ...rest] = path;
  visitPath((value as Record<string, unknown>)[head], rest, visitor);
};

// The data of the query builder errors: the refused filter, sometimes wrapped
interface RefusedFilterData {
  key?: string | string[];
  values?: unknown[];
  filter?: RefusedFilterData;
}

const emptyFilterKeys = (group: FilterGroup | null | undefined): string[] => {
  const emptyFilters = group?.filters?.filter((filter) => filter.values?.length === 0) ?? [];
  const nestedKeys = group?.filterGroups?.flatMap(emptyFilterKeys) ?? [];
  return emptyFilters.flatMap((filter) => filter.key).concat(nestedKeys);
};

// Only a failure on an empty list the caller sent is theirs: internal filters keep the internal error
const toCallerError = (error: unknown, sentKeys: string[]) => {
  if (!(error instanceof GraphQLError) || error.extensions.code !== UNSUPPORTED_ERROR) {
    return error;
  }
  const data = error.extensions.data as RefusedFilterData | undefined;
  const refusedFilter = data?.filter ?? data;
  const isEmptyFilter = refusedFilter?.values?.length === 0;
  const isSentByCaller = [refusedFilter?.key ?? []].flat().some((key) => sentKeys.includes(key));
  return isEmptyFilter && isSentByCaller ? BadUserInputError(error.message, { ...data, http_status: 400 }) : error;
};

const resolveWithCallerError = async (resolveField: () => unknown, sentKeys: string[]) => {
  try {
    return await resolveField();
  } catch (error) {
    throw toCallerError(error, sentKeys);
  }
};

/**
 * Check the filter keys of every FilterGroup received as an argument, wherever it sits
 * in the arguments (direct argument, field of an input object, list of input objects).
 * Argument paths are computed once, when the schema is built.
 */
export const makeFilterArgsValidationTransformer = (): (schema: GraphQLSchema) => GraphQLSchema => {
  return (schema: GraphQLSchema) => mapSchema(schema, {
    [MapperKind.OBJECT_FIELD]: (fieldConfig: GraphQLFieldConfig<any, any>) => {
      const argEntries = Object.entries(fieldConfig.args ?? {});
      const paths = computeFieldPaths(argEntries.map(([name, arg]) => ({ ...arg, name }) as GraphQLArgument));
      if (paths.length === 0) {
        return fieldConfig;
      }
      // Without user (public fields), the filter keys are checked as well, for a caller with no capability
      const checkArgs = (args: any, context: AuthContext) => {
        const user = context?.user;
        const sentKeys: string[] = [];
        paths.forEach((path) => visitPath(args, path, (group) => {
          checkApiFilterGroup(user, group);
          // The query builder receives the converted keys
          sentKeys.push(...emptyFilterKeys(group), ...emptyFilterKeys(convertRelationRefsFilterKeys(group)));
        }));
        return { sentKeys };
      };
      const { resolve = defaultFieldResolver, subscribe } = fieldConfig;
      if (subscribe) {
        // The arguments of a subscription field are evaluated when subscribing: the resolver runs for every event
        // with the same arguments, so only the subscription is wrapped
        fieldConfig.subscribe = (source: any, args: any, context: AuthContext, info: any) => {
          checkArgs(args, context);
          return subscribe(source, args, context, info);
        };
      } else {
        fieldConfig.resolve = (source: any, args: any, context: AuthContext, info: any) => {
          const { sentKeys } = checkArgs(args, context);
          const resolveField = () => resolve(source, args, context, info);
          return sentKeys.length > 0 ? resolveWithCallerError(resolveField, sentKeys) : resolveField();
        };
      }
      return fieldConfig;
    },
  });
};
