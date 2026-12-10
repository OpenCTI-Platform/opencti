import type { Resolvers } from '../../generated/graphql';
import { loadCreators } from '../../database/members';
import { findColorPaletteUsage } from './colorPalette-usage';
import { addColorPalette, canManageColorPalette, colorPaletteDelete, colorPaletteEditField, findColorPaletteById, findColorPalettesPaginated } from './colorPalette-domain';

const colorPaletteResolvers: Resolvers = {
  ColorPalette: {
    creators: (palette, _, context) => loadCreators(context, context.user, palette),
    canManage: (palette, _, context) => canManageColorPalette(context.user, palette),
    usage: (palette, _, context) => findColorPaletteUsage(context, context.user, palette.id),
  },
  Query: {
    colorPalette: (_, { id }, context) => findColorPaletteById(context, context.user, id),
    colorPalettes: (_, args, context) => findColorPalettesPaginated(context, context.user, args),
  },
  Mutation: {
    colorPaletteAdd: (_, { input }, context) => addColorPalette(context, context.user, input),
    colorPaletteFieldPatch: (_, { id, input }, context) => colorPaletteEditField(context, context.user, id, input),
    colorPaletteDelete: (_, { id }, context) => colorPaletteDelete(context, context.user, id),
  },
};

export default colorPaletteResolvers;
