import type { AuthContext } from '../../types/user';
import type { BasicStoreEntityConnector } from '../connector/connector-types';
import { connectorsFor } from '../connector/connector-domain';
import { CONNECTOR_INTERNAL_HUNT } from '../../schema/general';
import { SYSTEM_USER } from '../../utils/access';
import { HuntQueryType } from '../../generated/graphql';
import { HUNT_OBSERVABLE_KINDS, HUNT_QUERY_TYPES, type HuntObservableKind } from './hunt-types';

// A hunt source is a security platform (SIEM, EDR) reached through a hunt connector: a connector of type
// INTERNAL_HUNT. The connector holds the credentials and runs the searches next to the platform it serves;
// OpenCTI only sends it values to look for and reads back normalized results. The contract:
//
// - Registration: the connector scope lists the kinds of value it can search ("ipv4,domain,sha256") and,
//   later, the query types it runs ("sigma", "kql"...). A source with kinds of value runs atomic hunts.
// - Request, on the connector queue: { internal: { work_id }, event: { event_type: "INTERNAL_HUNT", hunt_id, values, period } }
// - Report: the connector calls the huntExecutionReport mutation with what it searched, how, and what it found.
//
// The connector heartbeat tells whether a source is available: a hunt is never sent to a connector that is down.

export interface HuntSource {
  id: string;
  name: string;
  type: string;
  active: boolean;
  supported_kinds: HuntObservableKind[];
  query_types: HuntQueryType[];
}

const scopeOf = (connector: BasicStoreEntityConnector): string[] => {
  const scope = (connector.connector_scope ?? []) as unknown as string[] | string;
  return (Array.isArray(scope) ? scope : String(scope).split(',')).map((entry) => entry.trim().toLowerCase());
};

const supportedKindsOf = (connector: BasicStoreEntityConnector): HuntObservableKind[] => {
  const declared = scopeOf(connector);
  return HUNT_OBSERVABLE_KINDS.filter((kind) => declared.includes(kind));
};

const queryTypesOf = (connector: BasicStoreEntityConnector, kinds: HuntObservableKind[]): HuntQueryType[] => {
  const declared = scopeOf(connector);
  return HUNT_QUERY_TYPES.filter((type) => declared.includes(type) || (type === HuntQueryType.Atomic && kinds.length > 0));
};

const toHuntSource = (connector: BasicStoreEntityConnector): HuntSource => {
  const kinds = supportedKindsOf(connector);
  return {
    id: connector.internal_id,
    name: (connector as unknown as { title?: string }).title ?? connector.name,
    type: CONNECTOR_INTERNAL_HUNT,
    active: (connector as unknown as { active?: boolean }).active === true,
    supported_kinds: kinds,
    query_types: queryTypesOf(connector, kinds),
  };
};

// Read as the platform: listing connectors is an administrator right, but which sources exist is not a secret
// to an analyst allowed to hunt. Only the id, name, liveness and capabilities of a source are exposed.
export const getHuntSourceConnectors = async (context: AuthContext): Promise<BasicStoreEntityConnector[]> => {
  return connectorsFor(context, SYSTEM_USER, CONNECTOR_INTERNAL_HUNT, null);
};

export const getHuntSources = async (context: AuthContext): Promise<HuntSource[]> => {
  const connectors = await getHuntSourceConnectors(context);
  return connectors.map(toHuntSource).sort((a, b) => a.name.localeCompare(b.name));
};

export const getHuntSourceConnector = async (context: AuthContext, id: string) => {
  const connectors = await getHuntSourceConnectors(context);
  return connectors.find((connector) => connector.internal_id === id) ?? null;
};

export const huntSourceOf = (connector: BasicStoreEntityConnector) => toHuntSource(connector);
