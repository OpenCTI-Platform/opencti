import { registerGraphqlSchema } from '../../graphql/schema';
import sessionPresenceTypeDefs from './session-presence.graphql';
import sessionPresenceResolvers from './session-presence-resolvers';

registerGraphqlSchema({
  schema: sessionPresenceTypeDefs,
  resolver: sessionPresenceResolvers,
});
