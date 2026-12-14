import { MapperKind, mapSchema } from '@graphql-tools/utils';
import { defaultFieldResolver } from 'graphql';
import type { GraphQLArgument, GraphQLFieldConfig, GraphQLInputType, GraphQLSchema } from 'graphql';
import type { AuthContext } from '../types/user';
import type { FilterGroup } from '../generated/graphql';
import { checkApiFilterGroup } from '../utils/filtering/filtering-utils';

const FILTER_GROUP_TYPE = 'FilterGroup';

// A path is a sequence of input object field names, ending on a FilterGroup value.
type ArgPath = string[];

// The types are walked structurally: on this branch the schema can be built by another copy of the graphql package,
// and the instanceof checks of getNamedType / isInputObjectType refuse the types of another copy.
const unwrapType = (type: any): any => (type.ofType ? unwrapType(type.ofType) : type);

const collectPaths = (type: GraphQLInputType, prefix: ArgPath, visited: Set<string>): ArgPath[] => {
  const named = unwrapType(type);
  if (named.name === FILTER_GROUP_TYPE) {
    return [prefix];
  }
  if (typeof named.getFields !== 'function' || visited.has(named.name)) {
    return [];
  }
  const nextVisited = new Set(visited).add(named.name);
  return Object.values<any>(named.getFields()).flatMap((field) => collectPaths(field.type, [...prefix, field.name], nextVisited));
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
        paths.forEach((path) => visitPath(args, path, (group) => checkApiFilterGroup(user, group)));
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
          checkArgs(args, context);
          return resolve(source, args, context, info);
        };
      }
      return fieldConfig;
    },
  });
};
