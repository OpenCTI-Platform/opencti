import type { Resolvers } from '../../generated/graphql';
import {
  createHuntCase,
  createHuntSightings,
  deleteHunt,
  findById,
  findHuntPaginated,
  findHuntSuggestions,
  findLastHuntOf,
  huntCoverageOf,
  huntInputsOf,
  huntObservablesOf,
  huntPreview,
  huntResultsOf,
  huntStats,
  huntStatusOf,
  huntTriggerOf,
  huntValuesOf,
  launchHunt,
  listHuntSources,
  reportHuntExecution,
  rerunHunt,
} from './hunt-domain';
import type { BasicStoreEntityHunt } from './hunt-types';

const huntResolvers: Resolvers = {
  Query: {
    hunt: (_, { id }, context) => findById(context, context.user, id),
    hunts: (_, args, context) => findHuntPaginated(context, context.user, args),
    huntLast: (_, { entity_id }, context) => findLastHuntOf(context, context.user, entity_id),
    huntSources: (_, __, context) => listHuntSources(context),
    huntPreview: (_, { input_ids }, context) => huntPreview(context, context.user, input_ids),
    huntSuggestions: (_, { first }, context) => findHuntSuggestions(context, context.user, first ?? undefined),
    huntStats: (_, { days }, context) => huntStats(context, context.user, days ?? undefined),
  },
  Hunt: {
    hunt_status: (hunt) => huntStatusOf(hunt as BasicStoreEntityHunt),
    hunt_trigger: (hunt) => huntTriggerOf(hunt as BasicStoreEntityHunt),
    observables: (hunt) => huntObservablesOf(hunt as BasicStoreEntityHunt),
    executions: (hunt) => huntResultsOf(hunt as BasicStoreEntityHunt).executions.map((execution) => ({
      ...execution,
      fields: Object.entries(execution.fields ?? {}).map(([kind, fields]) => ({ kind, fields: fields ?? [] })),
    })),
    matches: (hunt) => {
      const { executions, matches } = huntResultsOf(hunt as BasicStoreEntityHunt);
      const sourceNames = new Map(executions.map((execution) => [execution.source_id, execution.source_name]));
      return matches.map((match) => ({ ...match, host_events: match.host_events ?? [], source_name: sourceNames.get(match.source_id) ?? match.source_id }));
    },
    coverage: (hunt) => huntCoverageOf(hunt as BasicStoreEntityHunt),
    values: (hunt) => huntValuesOf(hunt as BasicStoreEntityHunt),
    inputs: (hunt, _, context) => huntInputsOf(context, context.user, hunt as BasicStoreEntityHunt),
    hunt_sighting_ids: (hunt) => (hunt as BasicStoreEntityHunt).hunt_sighting_ids ?? [],
  },
  Mutation: {
    huntExecutionReport: (_, { id, input }, context) => reportHuntExecution(context, context.user, id, input),
    huntCreateSightings: (_, { id }, context) => createHuntSightings(context, context.user, id),
    huntCreateCase: (_, { id }, context) => createHuntCase(context, context.user, id),
    huntLaunch: (_, { input }, context) => launchHunt(context, context.user, input),
    huntRerun: (_, { id }, context) => rerunHunt(context, context.user, id),
    huntDelete: (_, { id }, context) => deleteHunt(context, context.user, id),
  },
};

export default huntResolvers;
