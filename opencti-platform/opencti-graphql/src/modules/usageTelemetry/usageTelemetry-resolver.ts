import type { Resolvers } from '../../generated/graphql';
import { trackUsageEvent } from './usageTelemetry-domain';

const usageTelemetryResolver: Resolvers = {
  Mutation: {
    trackUsage: (_, { event }) => trackUsageEvent(event),
  },
};

export default usageTelemetryResolver;
