import type { Resolvers } from '../../generated/graphql';
import { loadThroughDenormalized } from '../../resolvers/stix';
import { addHunt, findById, findHuntPaginated, findRunsOfHunt } from './hunt-domain';
import { deleteHunt } from './huntRun/huntRun-domain';
import { INPUT_HUNT_LOOKS_FOR, INPUT_HUNT_SCOPE, INPUT_HUNT_STARTS_FROM } from './hunt-types';

const huntResolvers: Resolvers = {
  Query: {
    hunt: (_, { id }, context) => findById(context, context.user, id),
    hunts: (_, args, context) => findHuntPaginated(context, context.user, args),
  },
  Hunt: {
    huntStartsFrom: (hunt, _, context) => loadThroughDenormalized(context, context.user, hunt, INPUT_HUNT_STARTS_FROM),
    huntLooksFor: (hunt, _, context) => loadThroughDenormalized(context, context.user, hunt, INPUT_HUNT_LOOKS_FOR),
    huntScope: (hunt, _, context) => loadThroughDenormalized(context, context.user, hunt, INPUT_HUNT_SCOPE),
    runs: (hunt, args, context) => findRunsOfHunt(context, context.user, hunt, args),
  },
  Mutation: {
    huntAdd: (_, { input }, context) => addHunt(context, context.user, input),
    huntDelete: (_, { id }, context) => deleteHunt(context, context.user, id),
  },
};

export default huntResolvers;
