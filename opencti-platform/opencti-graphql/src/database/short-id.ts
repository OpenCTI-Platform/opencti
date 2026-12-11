import { logApp } from '../config/conf';
import { elRawSearch } from './engine';
import { READ_INDEX_DELETED_OBJECTS, READ_INDEX_STIX_DOMAIN_OBJECTS } from './utils';
import { redisSequenceNext, redisSequenceNextOrSeed, redisSequenceRaiseTo } from './redis';
import { ENTITY_TYPE_CONTAINER_CASE_INCIDENT } from '../modules/case/case-incident/case-incident-types';
import { ENTITY_TYPE_CONTAINER_CASE_RFI } from '../modules/case/case-rfi/case-rfi-types';
import { ENTITY_TYPE_CONTAINER_CASE_RFT } from '../modules/case/case-rft/case-rft-types';
import { ENTITY_TYPE_CONTAINER_GROUPING } from '../modules/grouping/grouping-types';
import { ENTITY_TYPE_CONTAINER_TASK } from '../modules/task/task-types';
import { ENTITY_TYPE_CONTAINER_REPORT, ENTITY_TYPE_INCIDENT } from '../schema/stixDomainObject';
import { xOpenctiShortId, xOpenctiShortIdSequence } from '../schema/attribute-definition';
import { SYSTEM_USER } from '../utils/access';
import type { AuthContext, AuthUser } from '../types/user';
import { topEntitiesList } from './middleware-loader';
import { addFilter } from '../utils/filtering/filtering-utils';
import { OrderingMode } from '../generated/graphql';
import type { BasicStoreEntity } from '../types/store';

// Prefix of the short ID of each numbered type (IR-42). Each prefix is also the name of its Redis counter.
export const SHORT_ID_PREFIXES: Record<string, string> = {
  [ENTITY_TYPE_CONTAINER_CASE_INCIDENT]: 'IR',
  [ENTITY_TYPE_CONTAINER_CASE_RFI]: 'RFI',
  [ENTITY_TYPE_CONTAINER_CASE_RFT]: 'RFT',
  [ENTITY_TYPE_CONTAINER_TASK]: 'TASK',
  [ENTITY_TYPE_CONTAINER_REPORT]: 'RPT',
  [ENTITY_TYPE_CONTAINER_GROUPING]: 'GRP',
  [ENTITY_TYPE_INCIDENT]: 'INC',
};

export const isShortIdNumberedType = (type: string) => SHORT_ID_PREFIXES[type] !== undefined;

const SHORT_ID_TYPES_BY_PREFIX = new Map(Object.entries(SHORT_ID_PREFIXES).map(([type, prefix]) => [prefix, type]));
const SHORT_ID_PATTERN = /^([A-Za-z]+)-(\d+)$/;

// Most entities one short ID lookup returns: a duplicate is rare and repaired later, the oldest keeps the short ID
const SHORT_ID_LOOKUP_MAX = 50;

// The numbered type and the canonical form of a short ID (ir-042 gives Case-Incident and IR-42), null if it names no numbered type
export const parseShortId = (shortId: string): { type: string; shortId: string } | null => {
  const match = SHORT_ID_PATTERN.exec(shortId.trim());
  if (!match) {
    return null;
  }
  const prefix = match[1].toUpperCase();
  const type = SHORT_ID_TYPES_BY_PREFIX.get(prefix);
  const sequence = Number.parseInt(match[2], 10);
  if (!type || !Number.isSafeInteger(sequence) || sequence < 1) {
    return null;
  }
  return { type, shortId: `${prefix}-${sequence}` };
};

// Every entity the user can access with this short ID, oldest first. Never a single entity: a short ID is not unique
// (rare duplicates are accepted and repaired later), so it must never go through loadEntity / storeLoadById.
export const findEntitiesByShortId = async (context: AuthContext, user: AuthUser, shortId: string): Promise<BasicStoreEntity[]> => {
  const parsed = parseShortId(shortId);
  if (!parsed) {
    return [];
  }
  return topEntitiesList<BasicStoreEntity>(context, user, [parsed.type], {
    filters: addFilter(undefined, xOpenctiShortId.name, parsed.shortId),
    orderBy: 'created_at',
    orderMode: OrderingMode.Asc,
    first: SHORT_ID_LOOKUP_MAX,
  });
};

// Highest sequence stored for each numbered type, live and in the trash: a restored entity keeps its short ID,
// so a number of the trash must never be given again.
const elMaxShortIdSequences = async (context: AuthContext, types: string[]): Promise<Record<string, number>> => {
  const query = {
    index: [READ_INDEX_STIX_DOMAIN_OBJECTS, READ_INDEX_DELETED_OBJECTS],
    body: {
      size: 0,
      query: { terms: { 'entity_type.keyword': types } },
      aggs: {
        types: {
          terms: { field: 'entity_type.keyword', size: types.length },
          aggs: { highest: { max: { field: xOpenctiShortIdSequence.name } } },
        },
      },
    },
  };
  const result = await elRawSearch(context, SYSTEM_USER, types, query);
  const highest: Record<string, number> = Object.fromEntries(types.map((type) => [type, 0]));
  // The keyword normalizer lowercases the bucket keys (report for Report)
  const typeByKey = new Map(types.map((type) => [type.toLowerCase(), type]));
  const buckets: { key: string; highest: { value: number | null } }[] = result.aggregations?.types?.buckets ?? [];
  buckets.forEach((bucket) => {
    const type = typeByKey.get(bucket.key.toLowerCase());
    if (type && bucket.highest.value !== null) {
      highest[type] = Math.max(highest[type], bucket.highest.value);
    }
  });
  return highest;
};

// The next short ID of a numbered type. The counter is only lost with the Redis data: it is then seeded
// from the highest sequence stored, so the next short ID is always above every one already given.
export const generateShortId = async (context: AuthContext, type: string) => {
  const prefix = SHORT_ID_PREFIXES[type];
  let sequence = await redisSequenceNext(prefix);
  if (sequence === null) {
    const highest = await elMaxShortIdSequences(context, [type]);
    sequence = await redisSequenceNextOrSeed(prefix, highest[type]);
  }
  return { [xOpenctiShortId.name]: `${prefix}-${sequence}`, [xOpenctiShortIdSequence.name]: sequence };
};

// At the start of each node: no counter may stay below a short ID already given (restored Redis backup, new Redis).
// A counter behind the data while the nodes run (Redis backup restored live) is only raised here: restart the platform.
export const initShortIdSequences = async (context: AuthContext) => {
  const types = Object.keys(SHORT_ID_PREFIXES);
  const highest = await elMaxShortIdSequences(context, types);
  for (let i = 0; i < types.length; i += 1) {
    const type = types[i];
    await redisSequenceRaiseTo(SHORT_ID_PREFIXES[type], highest[type]);
  }
  logApp.info('[INIT] Short ID counters checked', { highest });
};
