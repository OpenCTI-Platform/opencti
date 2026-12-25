import type { AuthContext, AuthUser } from '../../types/user';
import type { BasicStoreEntityConnector } from '../connector/connector-types';
import { connectorsFor, updateConnector } from '../connector/connector-domain';
import { internalFindByIds } from '../../database/middleware-loader';
import { FunctionalError } from '../../config/errors';
import { THREAT_HUNTING_FEATURE_FLAG } from '../../config/conf';
import { ENTITY_TYPE_GROUP } from '../../schema/internalObject';
import { CONNECTOR_INTERNAL_HUNT } from '../../schema/general';
import { enforceEnableFeatureFlag, isBypassUser, SYSTEM_USER } from '../../utils/access';
import { HUNT_OBSERVABLE_KINDS, HUNT_RULE_LANGUAGES, type HuntObservableKind, type HuntRuleLanguage } from './huntRun/huntRun-types';

// A hunt source is a security platform (SIEM, EDR) reached through a hunt connector: a connector of type
// INTERNAL_HUNT. The connector holds the credentials and runs the searches next to the platform it serves;
// OpenCTI only sends it values and rules to look for and reads back normalized results. The contract:
//
// - Registration: the connector scope lists the kinds of value and the rule languages it can search
//   ("ipv4,domain,sha256,sigma,logscale").
// - Request, on the connector queue: { internal: { work_id }, event: HuntRequest }, see huntRun-domain.
//   Mode "prepare" translates the rules and searches nothing; mode "run" searches.
// - Report: one huntExecutionReport per request, with what came of every item.
//
// The connector heartbeat tells whether a source is available: a hunt is never sent to a connector that is down.

export interface HuntSource {
  id: string;
  name: string;
  type: string;
  active: boolean;
  supported_kinds: HuntObservableKind[];
  supported_languages: HuntRuleLanguage[];
  group_ids: string[]; // the groups allowed to search it: none means everyone allowed to hunt
}

const scopeOf = (connector: BasicStoreEntityConnector): string[] => {
  const scope = (connector.connector_scope ?? []) as unknown as string[] | string;
  return (Array.isArray(scope) ? scope : String(scope).split(',')).map((entry) => entry.trim().toLowerCase());
};

export const huntSourceOf = (connector: BasicStoreEntityConnector): HuntSource => {
  const declared = scopeOf(connector);
  return {
    id: connector.internal_id,
    name: (connector as unknown as { title?: string }).title ?? connector.name,
    type: CONNECTOR_INTERNAL_HUNT,
    active: (connector as unknown as { active?: boolean }).active === true,
    supported_kinds: HUNT_OBSERVABLE_KINDS.filter((kind) => declared.includes(kind)),
    supported_languages: HUNT_RULE_LANGUAGES.filter((language) => declared.includes(language)),
    group_ids: (connector as unknown as { hunt_group_ids?: string[] }).hunt_group_ids ?? [],
  };
};

export const canUseHuntSource = (user: AuthUser, source: Pick<HuntSource, 'group_ids'>) => {
  return source.group_ids.length === 0 || isBypassUser(user) || (user.groups ?? []).some((group) => source.group_ids.includes(group.internal_id));
};

// Read as the platform: listing connectors is an administrator right, but which sources exist is not a secret
// to an analyst allowed to hunt. Only the id, name, liveness and capabilities of a source are exposed.
export const getHuntSourceConnectors = async (context: AuthContext): Promise<BasicStoreEntityConnector[]> => {
  return connectorsFor(context, SYSTEM_USER, CONNECTOR_INTERNAL_HUNT, null);
};

// The sources a user may search.
export const getHuntSources = async (context: AuthContext, user: AuthUser): Promise<HuntSource[]> => {
  const connectors = await getHuntSourceConnectors(context);
  return connectors.map(huntSourceOf).filter((source) => canUseHuntSource(user, source)).sort((a, b) => a.name.localeCompare(b.name));
};

// Limits a source to some groups. Without any, everyone allowed to hunt can search it.
export const restrictHuntSource = async (context: AuthContext, user: AuthUser, id: string, groupIds: string[]) => {
  enforceEnableFeatureFlag(THREAT_HUNTING_FEATURE_FLAG);
  const connectors = await getHuntSourceConnectors(context);
  if (!connectors.some((connector) => connector.internal_id === id)) throw FunctionalError('Unknown hunt source', { source_id: id });
  const uniqueIds = Array.from(new Set(groupIds));
  const groups = uniqueIds.length > 0 ? await internalFindByIds(context, SYSTEM_USER, uniqueIds, { type: ENTITY_TYPE_GROUP }) as Array<{ internal_id: string }> : [];
  if (groups.length !== uniqueIds.length) throw FunctionalError('Unknown group', { group_ids: uniqueIds });
  return updateConnector(context, user, id, [{ key: 'hunt_group_ids', value: groups.map(({ internal_id }) => internal_id) }]);
};
