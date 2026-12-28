import type { Resolvers } from '../../../generated/graphql';
import {
  approveHuntRun,
  cancelHuntRun,
  createHuntRunSightings,
  deleteHuntRun,
  findById,
  findHuntRunPaginated,
  findLastHuntRunOf,
  huntInputsOf,
  huntPreview,
  huntRunQueriesOf,
  huntUserOf,
  launchHunt,
  listHuntSources,
  reportHuntExecution,
  rerunHuntRun,
  setHuntRunVerdict,
} from './huntRun-domain';
import { findById as findHuntById } from '../hunt-domain';
import { restrictHuntSource } from '../hunt-sources';
import { huntDetailsOf, huntItemsOf } from './huntRun-outcomes';
import type { BasicStoreEntityHuntRun } from './huntRun-types';

const storedRun = (run: unknown) => run as BasicStoreEntityHuntRun;

const huntRunResolvers: Resolvers = {
  Query: {
    huntRun: (_, { id }, context) => findById(context, context.user, id),
    huntRuns: (_, args, context) => findHuntRunPaginated(context, context.user, args),
    huntRunLast: (_, { entity_id }, context) => findLastHuntRunOf(context, context.user, entity_id),
    huntSources: (_, __, context) => listHuntSources(context, context.user),
    huntPreview: (_, { input_ids }, context) => huntPreview(context, context.user, input_ids),
  },
  HuntRun: {
    hunt: (run, _, context) => findHuntById(context, context.user, storedRun(run).hunt_id),
    objectMarking: (run, _, context) => context.batch.markingsBatchLoader.load(run),
    launched_by: (run, _, context) => huntUserOf(context, [storedRun(run).creator_id].flat()[0]),
    sources: (run) => huntDetailsOf(storedRun(run)).sources.map(({ id, name }) => ({ id, name })),
    items: (run) => huntItemsOf(storedRun(run)),
    skipped: (run) => huntDetailsOf(storedRun(run)).skipped,
    skipped_count: (run) => huntDetailsOf(storedRun(run)).skipped_count,
    queries: (run) => huntRunQueriesOf(storedRun(run)),
    executions: (run) => {
      const { executions, sources } = huntDetailsOf(storedRun(run));
      const names = new Map(sources.map(({ id, name }) => [id, name]));
      return executions.map((execution) => ({ ...execution, source_name: names.get(execution.source_id) ?? execution.source_id }));
    },
    inputs: (run, _, context) => huntInputsOf(context, context.user, storedRun(run)),
    saw: (run, { entity_id }) => (storedRun(run).hunt_seen_ids ?? []).includes(entity_id),
    hunt_sighting_ids: (run) => storedRun(run).hunt_sighting_ids ?? [],
  },
  HuntItem: {
    verdict_author: (item, _, context) => huntUserOf(context, (item as unknown as { verdict_author_id?: string | null }).verdict_author_id),
  },
  Mutation: {
    huntExecutionReport: (_, { id, input }, context) => reportHuntExecution(context, context.user, id, input),
    huntLaunch: (_, { input }, context) => launchHunt(context, context.user, input),
    huntRunApprove: (_, { id }, context) => approveHuntRun(context, context.user, id),
    huntRunCancel: (_, { id }, context) => cancelHuntRun(context, context.user, id),
    huntRunRerun: (_, { id }, context) => rerunHuntRun(context, context.user, id),
    huntRunVerdict: (_, { id, input }, context) => setHuntRunVerdict(context, context.user, id, input),
    huntRunCreateSightings: (_, { id }, context) => createHuntRunSightings(context, context.user, id),
    huntRunDelete: (_, { id }, context) => deleteHuntRun(context, context.user, id),
    huntSourceGroups: (_, { id, group_ids }, context) => restrictHuntSource(context, context.user, id, group_ids),
  },
};

export default huntRunResolvers;
