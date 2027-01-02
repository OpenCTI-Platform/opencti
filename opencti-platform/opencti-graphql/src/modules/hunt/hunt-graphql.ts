import { registerGraphqlSchema } from '../../graphql/schema';
import huntTypeDefs from './hunt.graphql';
import huntResolvers from './hunt-resolvers';

registerGraphqlSchema({
  schema: huntTypeDefs,
  resolver: huntResolvers,
});
