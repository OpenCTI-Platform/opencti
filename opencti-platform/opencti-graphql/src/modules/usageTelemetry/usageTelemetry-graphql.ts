import { registerGraphqlSchema } from '../../graphql/schema';
import usageTelemetryResolver from './usageTelemetry-resolver';
import usageTelemetryTypeDefs from './usageTelemetry.graphql';

registerGraphqlSchema({
  schema: usageTelemetryTypeDefs,
  resolver: usageTelemetryResolver,
});
