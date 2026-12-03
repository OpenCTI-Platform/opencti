import * as R from 'ramda';
import { elCount, elPaginate, type PaginateOpts, elCardinalityCount } from '../database/engine';
import { distributionHistory, timeSeriesBreakdownHistory, timeSeriesHistory } from '../database/middleware';
import { READ_INDEX_HISTORY } from '../database/utils';
import { ENTITY_TYPE_ACTIVITY, ENTITY_TYPE_HISTORY } from '../schema/internalObject';
import type { AuthContext, AuthUser } from '../types/user';
import { OrderingMode, type QueryAuditsArgs, type QueryAuditsTimeSeriesBreakdownArgs, type QueryLogsArgs } from '../generated/graphql';
import { addFilter } from '../utils/filtering/filtering-utils';
import { isUserHasCapability, KNOWLEDGE, SETTINGS_SECURITYACTIVITY } from '../utils/access';
import { ForbiddenAccess } from '../config/errors';
import type { BasicStoreEntity } from '../types/store';
import { type EntityOptions, pageEntitiesConnection, storeLoadById } from '../database/middleware-loader';
import type { Change } from '../types/event';

export interface StoreHistory extends BasicStoreEntity {
  context_data: {
    message: string;
    entity_type: string;
    history_changes: Change[];
  };
}

export const findHistory = async (context: AuthContext, user: AuthUser, args: QueryLogsArgs) => {
  const finalArgs: EntityOptions<StoreHistory> = {
    ...args,
    historyFiltering: true,
    orderBy: args.orderBy ?? 'timestamp',
    orderMode: args.orderMode ?? OrderingMode.Desc,
  };
  return pageEntitiesConnection(context, user, [ENTITY_TYPE_HISTORY], finalArgs);
};

export const findById = async (context: AuthContext, user: AuthUser, logId: string) => {
  return storeLoadById<StoreHistory>(context, user, logId, ENTITY_TYPE_HISTORY, { historyFiltering: true });
};

const AUDIT_TYPES = [ENTITY_TYPE_ACTIVITY, ENTITY_TYPE_HISTORY];

/**
 * Keeps only the audit types (Activity and History) among the types a caller requested, as they are registered.
 * The requested types are read whatever their case, like the engine reads them.
 *
 * @param requestedTypes The types the caller requested, in any case.
 * @returns The audit types requested, in the order requested, each once. Any other type (e.g. Report,
 *   Internal-Object, or a type that does not exist) is removed, so the result can be empty.
 */
const toAuditTypes = (requestedTypes: string[]): string[] => {
  const types = requestedTypes.flatMap((requested) => AUDIT_TYPES.filter((type) => type.toLowerCase() === requested.toLowerCase()));
  return R.uniq(types);
};

/**
 * Gives the log types an audit query reads: the requested ones, narrowed to the ones the user can see.
 *
 * - History needs the knowledge capability (`KNOWLEDGE`), Activity the security activity one (`SETTINGS_SECURITYACTIVITY`).
 * - The requested types are read as `toAuditTypes` reads them: whatever their case, keeping only the audit types.
 * - Null entries are ignored: the aggregations accept them in their types (`[String]`).
 * - Without any type requested, the default is Activity for a user with the security activity capability,
 *   History otherwise.
 *
 * @param user The user making the query.
 * @param requestedTypes The types requested by the query, if any.
 * @returns The log types to query, as registered, never empty.
 * @throws ForbiddenAccess When none of the requested types (or of the default ones) can be seen by the user.
 */
export const computeAuditTypes = (user: AuthUser, requestedTypes?: (string | null | undefined)[] | null): string[] => {
  const requested = (requestedTypes ?? []).filter((type): type is string => !!type);
  let types = requested.length > 0
    ? toAuditTypes(requested)
    : (isUserHasCapability(user, SETTINGS_SECURITYACTIVITY) ? [ENTITY_TYPE_ACTIVITY] : [ENTITY_TYPE_HISTORY]);
  if (!isUserHasCapability(user, KNOWLEDGE)) {
    types = types.filter((t) => t !== ENTITY_TYPE_HISTORY);
  }
  if (!isUserHasCapability(user, SETTINGS_SECURITYACTIVITY)) {
    types = types.filter((t) => t !== ENTITY_TYPE_ACTIVITY);
  }
  if (types.length === 0) {
    throw ForbiddenAccess();
  }
  return types;
};

export const findAudits = (context: AuthContext, user: AuthUser, args: QueryAuditsArgs) => {
  const types = computeAuditTypes(user, args.types);
  const finalArgs = { ...args, types, historyFiltering: true };
  return elPaginate(context, user, READ_INDEX_HISTORY, finalArgs as PaginateOpts);
};

export const findAuditById = async (context: AuthContext, user: AuthUser, auditId: string) => {
  const types = computeAuditTypes(user, [ENTITY_TYPE_ACTIVITY, ENTITY_TYPE_HISTORY]);
  return storeLoadById(context, user, auditId, types, { historyFiltering: true });
};

export const auditsNumber = (context: AuthContext, user: AuthUser, args: any) => {
  const types = computeAuditTypes(user, args.types);
  const finalArgs = { ...args, types, historyFiltering: true };
  if (args.unique) {
    return {
      count: elCardinalityCount(context, user, READ_INDEX_HISTORY, args.field, finalArgs),
      total: elCardinalityCount(context, user, READ_INDEX_HISTORY, args.field, R.dissoc('endDate', finalArgs)),
    };
  } else {
    return {
      count: elCount(context, user, READ_INDEX_HISTORY, finalArgs),
      total: elCount(context, user, READ_INDEX_HISTORY, R.dissoc('endDate', finalArgs)),
    };
  }
};

export const auditsTimeSeries = (context: AuthContext, user: AuthUser, args: any) => {
  const types = computeAuditTypes(user, args.types);
  const filters = args.userId ? addFilter(args.filters, '*_id', args.userId) : args.filters;
  return timeSeriesHistory(context, user, { ...args, types, historyFiltering: true, filters });
};

export const auditsMultiTimeSeries = (context: AuthContext, user: AuthUser, args: any) => {
  return Promise.all(args.timeSeriesParameters.map((timeSeriesParameter: any) => {
    const types = computeAuditTypes(user, timeSeriesParameter.types);
    return { data: timeSeriesHistory(context, user, { ...args, historyFiltering: true, ...timeSeriesParameter, types }) };
  }));
};

// Same capabilities and restrictions as auditsMultiTimeSeries: the types the user can see, with the history filtering
export const auditsTimeSeriesBreakdown = (context: AuthContext, user: AuthUser, args: QueryAuditsTimeSeriesBreakdownArgs) => {
  const types = computeAuditTypes(user, args.types);
  return timeSeriesBreakdownHistory(context, user, { ...args, types, historyFiltering: true });
};

export const auditsDistribution = async (context: AuthContext, user: AuthUser, args: any) => {
  const types = computeAuditTypes(user, args.types);
  return distributionHistory(context, user, { ...args, types, historyFiltering: true });
};
