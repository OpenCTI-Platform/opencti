import type { AuthContext, AuthUser } from '../../types/user';
import type { BasicStoreEntity } from '../../types/store';
import { createEntity } from '../../database/middleware';
import { internalLoadById, pageEntitiesConnection, storeLoadById } from '../../database/middleware-loader';
import { notify } from '../../database/redis';
import { BUS_TOPICS, THREAT_HUNTING_FEATURE_FLAG } from '../../config/conf';
import { FunctionalError } from '../../config/errors';
import { ABSTRACT_STIX_DOMAIN_OBJECT } from '../../schema/general';
import { RELATION_OBJECT_MARKING } from '../../schema/stixRefRelationship';
import { enforceEnableFeatureFlag, SYSTEM_USER } from '../../utils/access';
import { addFilter } from '../../utils/filtering/filtering-utils';
import { cleanMarkings } from '../../utils/markingDefinition-utils';
import { type HuntAddInput, type HuntRunsArgs, OrderingMode, type QueryHuntsArgs } from '../../generated/graphql';
import { addSecurityPlatform } from '../securityPlatform/securityPlatform-domain';
import {
  type BasicStoreEntityHunt,
  ENTITY_TYPE_HUNT,
  HUNT_DEFAULT_PERIOD_DAYS,
  HUNT_PERIODS_DAYS,
  INPUT_HUNT_LOOKS_FOR,
  INPUT_HUNT_SCOPE,
  INPUT_HUNT_STARTS_FROM,
} from './hunt-types';
import { type BasicStoreEntityHuntRun, ENTITY_TYPE_HUNT_RUN, type HuntItem } from './huntRun/huntRun-types';
import { extractHuntTechniques } from './hunt-extract';

export const findById = async (context: AuthContext, user: AuthUser, id: string) => {
  enforceEnableFeatureFlag(THREAT_HUNTING_FEATURE_FLAG);
  return storeLoadById<BasicStoreEntityHunt>(context, user, id, ENTITY_TYPE_HUNT);
};

export const findHuntPaginated = async (context: AuthContext, user: AuthUser, args: QueryHuntsArgs) => {
  enforceEnableFeatureFlag(THREAT_HUNTING_FEATURE_FLAG);
  return pageEntitiesConnection<BasicStoreEntityHunt>(context, user, [ENTITY_TYPE_HUNT], args);
};

const runsOf = (huntId: string) => addFilter(undefined, 'hunt_id', [huntId]);

// The runs of a hunt, the latest first. A run more restricted than its hunt is not listed to who cannot read it.
export const findRunsOfHunt = async (context: AuthContext, user: AuthUser, hunt: BasicStoreEntityHunt, args: HuntRunsArgs) => {
  return pageEntitiesConnection<BasicStoreEntityHuntRun>(context, user, [ENTITY_TYPE_HUNT_RUN], {
    ...args, filters: runsOf(hunt.internal_id), orderBy: 'created_at', orderMode: OrderingMode.Desc,
  });
};

export const addHunt = async (context: AuthContext, user: AuthUser, input: HuntAddInput): Promise<BasicStoreEntityHunt> => {
  enforceEnableFeatureFlag(THREAT_HUNTING_FEATURE_FLAG);
  const periodDays = input.hunt_period_days ?? HUNT_DEFAULT_PERIOD_DAYS;
  if (!HUNT_PERIODS_DAYS.includes(periodDays)) {
    throw FunctionalError('Unsupported hunt period', { period_days: periodDays });
  }
  if (input.huntStartsFrom.length === 0) {
    throw FunctionalError('A hunt needs at least one object to start from');
  }
  const created = await createEntity(context, user, { ...input, hunt_period_days: periodDays }, ENTITY_TYPE_HUNT);
  return notify(BUS_TOPICS[ABSTRACT_STIX_DOMAIN_OBJECT].ADDED_TOPIC, created, user);
};

// The security platform behind a source, as an identity: what a hunt searches and what its sightings are sighted by.
export const securityPlatformOf = async (context: AuthContext, user: AuthUser, sourceName: string) => {
  const platform = await addSecurityPlatform(context, user, { name: sourceName, security_platform_type: 'SIEM' });
  return platform.id as string;
};

// The hunt a launch belongs to: created the first time, found again when the same objects are hunted.
export const openHunt = async (
  context: AuthContext,
  user: AuthUser,
  { name, periodDays, inputs, items, sourceNames }: { name: string; periodDays: number; inputs: BasicStoreEntity[]; items: HuntItem[]; sourceNames: string[] },
) => {
  // Its name tells what it starts from: a hunt is at least as restricted as that.
  const markings = await cleanMarkings(context, inputs.flatMap((entity) => entity[RELATION_OBJECT_MARKING] ?? []));
  const markingIds = markings.map((marking: BasicStoreEntity) => marking.internal_id);
  const techniqueIds = await extractHuntTechniques(context, user, items, markingIds);
  const platformIds: string[] = [];
  for (const sourceName of sourceNames) {
    platformIds.push(await securityPlatformOf(context, SYSTEM_USER, sourceName));
  }
  const hunt = await addHunt(context, user, {
    name,
    hunt_period_days: periodDays,
    objectMarking: markingIds,
    [INPUT_HUNT_STARTS_FROM]: inputs.map((entity) => entity.internal_id),
    [INPUT_HUNT_LOOKS_FOR]: techniqueIds,
    [INPUT_HUNT_SCOPE]: platformIds,
  });
  // Read back: an existing hunt keeps the markings and organizations it already has.
  return internalLoadById<BasicStoreEntityHunt>(context, SYSTEM_USER, hunt.internal_id, { type: ENTITY_TYPE_HUNT });
};
