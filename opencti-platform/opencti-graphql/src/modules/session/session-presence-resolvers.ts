import type { Resolvers } from '../../generated/graphql';
import { getSessionPresenceSettings, sessionPresenceSettingsEdit } from './session-presence-domain';

const sessionPresenceResolvers: Resolvers = {
  Query: {
    sessionPresenceSettings: (_, __, context) => getSessionPresenceSettings(context, context.user!),
  },
  Mutation: {
    sessionPresenceSettingsEdit: (_, { input }, context) => sessionPresenceSettingsEdit(context, context.user!, input),
  },
};

export default sessionPresenceResolvers;
