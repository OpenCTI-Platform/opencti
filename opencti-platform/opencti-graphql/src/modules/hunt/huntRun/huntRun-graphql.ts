import { registerGraphqlSchema } from '../../../graphql/schema';
import huntRunTypeDefs from './huntRun.graphql';
import huntRunResolvers from './huntRun-resolvers';

registerGraphqlSchema({
  schema: huntRunTypeDefs,
  resolver: huntRunResolvers,
});
