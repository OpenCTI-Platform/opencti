import { registerGraphqlSchema } from '../../graphql/schema';
import colorPaletteResolvers from './colorPalette-resolver';
import colorPaletteTypeDefs from './colorPalette.graphql';

registerGraphqlSchema({
  schema: colorPaletteTypeDefs,
  resolver: colorPaletteResolvers,
});
