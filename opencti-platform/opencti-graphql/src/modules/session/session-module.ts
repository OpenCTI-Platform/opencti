import type { ModuleDescriptor } from '../module-descriptor';
import sessionPresenceTypeDefs from './session-presence.graphql';
import sessionPresenceResolvers from './session-presence-resolvers';
import { sessionPresenceSettingsAttribute } from './session-presence-attributes';
import { SESSION_PRESENCE_MANAGER_DEFINITION } from './session-presence-manager';

const sessionModule: ModuleDescriptor = {
  id: 'session',
  // The session presence settings are stored in the platform settings, read and edited through session-presence-domain
  settingsAttributes: [sessionPresenceSettingsAttribute],
  graphqlSchemas: [{ schema: sessionPresenceTypeDefs, resolver: sessionPresenceResolvers }],
  managers: [SESSION_PRESENCE_MANAGER_DEFINITION],
};

export default sessionModule;
