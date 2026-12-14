// TAS-1466 (US.4): saved color palettes, shared with every user of the platform.
import type { AuthContext, AuthUser } from '../../types/user';
import { type EntityOptions, fullEntitiesList, pageEntitiesConnection, storeLoadById } from '../../database/middleware-loader';
import { type BasicStoreEntityColorPalette, ENTITY_TYPE_COLOR_PALETTE, type StoreEntityColorPalette } from './colorPalette-types';
import type { ColorPaletteAddInput, EditInput } from '../../generated/graphql';
import { createEntity, deleteElementById, updateAttribute } from '../../database/middleware';
import { publishUserAction } from '../../listener/UserActionListener';
import { BUS_TOPICS, DASHBOARD_COLORS_FEATURE_FLAG } from '../../config/conf';
import { notify } from '../../database/redis';
import { ForbiddenAccess, FunctionalError } from '../../config/errors';
import { enforceEnableFeatureFlag, isUserHasCapability, SETTINGS_SETCUSTOMIZATION } from '../../utils/access';

export const COLOR_PALETTE_RULES = {
  minColors: 1,
  maxColors: 20,
  nameMaxLength: 50,
  colorFormat: /^#[0-9a-fA-F]{6}$/,
};

export const findColorPaletteById = (context: AuthContext, user: AuthUser, id: string) => {
  return storeLoadById<BasicStoreEntityColorPalette>(context, user, id, ENTITY_TYPE_COLOR_PALETTE);
};

export const findColorPalettesPaginated = (context: AuthContext, user: AuthUser, opts: EntityOptions<BasicStoreEntityColorPalette>) => {
  return pageEntitiesConnection<BasicStoreEntityColorPalette>(context, user, [ENTITY_TYPE_COLOR_PALETTE], opts);
};

// The creator of a palette, or a user who can manage the customization of the platform
export const canManageColorPalette = (user: AuthUser, palette: Pick<BasicStoreEntityColorPalette, 'creator_id'>) => {
  const creatorIds = Array.isArray(palette.creator_id) ? palette.creator_id : [palette.creator_id];
  return creatorIds.includes(user.id) || isUserHasCapability(user, SETTINGS_SETCUSTOMIZATION);
};

const normalizeColors = (colors: readonly string[] | null | undefined) => {
  const values = (colors ?? []).map((color) => String(color).trim());
  if (values.length < COLOR_PALETTE_RULES.minColors || values.length > COLOR_PALETTE_RULES.maxColors) {
    throw FunctionalError(`A color palette holds ${COLOR_PALETTE_RULES.minColors} to ${COLOR_PALETTE_RULES.maxColors} colors`, { count: values.length });
  }
  const invalid = values.filter((color) => !COLOR_PALETTE_RULES.colorFormat.test(color));
  if (invalid.length > 0) {
    throw FunctionalError('The colors of a palette are written #rrggbb', { invalid });
  }
  return values.map((color) => color.toLowerCase());
};

// The name is unique, whatever its case
const checkNameIsFree = async (context: AuthContext, user: AuthUser, name: string, exceptId?: string) => {
  const trimmed = name.trim();
  if (!trimmed || trimmed.length > COLOR_PALETTE_RULES.nameMaxLength) {
    throw FunctionalError(`The name of a palette holds 1 to ${COLOR_PALETTE_RULES.nameMaxLength} characters`);
  }
  // Few objects: read them all rather than rely on the analysis of the name field
  const palettes = await fullEntitiesList<BasicStoreEntityColorPalette>(context, user, [ENTITY_TYPE_COLOR_PALETTE]);
  if (palettes.some((palette) => palette.id !== exceptId && (palette.name ?? '').trim().toLowerCase() === trimmed.toLowerCase())) {
    throw FunctionalError('A color palette with this name already exists', { name: trimmed, doc_code: 'COLOR_PALETTE_NAME_TAKEN' });
  }
  return trimmed;
};

export const addColorPalette = async (context: AuthContext, user: AuthUser, input: ColorPaletteAddInput) => {
  enforceEnableFeatureFlag(DASHBOARD_COLORS_FEATURE_FLAG);
  const name = await checkNameIsFree(context, user, input.name);
  const colors = normalizeColors(input.colors);
  const created = await createEntity(context, user, { name, description: input.description, colors }, ENTITY_TYPE_COLOR_PALETTE);
  await publishUserAction({
    user,
    event_type: 'mutation',
    event_scope: 'create',
    event_access: 'administration',
    message: `creates color palette \`${name}\``,
    context_data: { id: created.id, entity_type: ENTITY_TYPE_COLOR_PALETTE, input: { name, colors } },
  });
  return notify(BUS_TOPICS[ENTITY_TYPE_COLOR_PALETTE].ADDED_TOPIC, created, user);
};

const loadManageable = async (context: AuthContext, user: AuthUser, id: string) => {
  const palette = await findColorPaletteById(context, user, id);
  if (!palette) {
    throw FunctionalError('Color palette cannot be found', { id });
  }
  if (!canManageColorPalette(user, palette)) {
    throw ForbiddenAccess('Only its creator or a user who can manage the customization can change this palette');
  }
  return palette;
};

export const colorPaletteEditField = async (context: AuthContext, user: AuthUser, id: string, input: EditInput[]) => {
  enforceEnableFeatureFlag(DASHBOARD_COLORS_FEATURE_FLAG);
  const palette = await loadManageable(context, user, id);
  const allowedKeys = ['name', 'description', 'colors'];
  const refused = input.filter(({ key }) => !allowedKeys.includes(key));
  if (refused.length > 0) {
    throw FunctionalError('Only the name, description and colors of a palette can be changed', { keys: refused.map(({ key }) => key) });
  }
  const finalInput = await Promise.all(input.map(async (edit) => {
    if (edit.key === 'name') return { ...edit, value: [await checkNameIsFree(context, user, String(edit.value?.[0] ?? ''), palette.id)] };
    if (edit.key === 'colors') return { ...edit, value: normalizeColors(edit.value as string[]) };
    return edit;
  }));
  const { element } = await updateAttribute<StoreEntityColorPalette>(context, user, id, ENTITY_TYPE_COLOR_PALETTE, finalInput);
  await publishUserAction({
    user,
    event_type: 'mutation',
    event_scope: 'update',
    event_access: 'administration',
    message: `updates ${finalInput.map(({ key }) => key).join(', ')} for color palette \`${element.name}\``,
    context_data: { id: element.id, entity_type: ENTITY_TYPE_COLOR_PALETTE, input: finalInput },
  });
  return notify(BUS_TOPICS[ENTITY_TYPE_COLOR_PALETTE].EDIT_TOPIC, element, user);
};

// The widgets, dashboards and themes using a deleted palette keep the snapshot of its colors they hold
export const colorPaletteDelete = async (context: AuthContext, user: AuthUser, id: string) => {
  enforceEnableFeatureFlag(DASHBOARD_COLORS_FEATURE_FLAG);
  await loadManageable(context, user, id);
  const deleted = await deleteElementById<StoreEntityColorPalette>(context, user, id, ENTITY_TYPE_COLOR_PALETTE);
  await publishUserAction({
    user,
    event_type: 'mutation',
    event_scope: 'delete',
    event_access: 'administration',
    message: `deletes color palette \`${deleted.name}\``,
    context_data: { id: deleted.id, entity_type: ENTITY_TYPE_COLOR_PALETTE, input: deleted },
  });
  return notify(BUS_TOPICS[ENTITY_TYPE_COLOR_PALETTE].DELETE_TOPIC, deleted, user).then(() => id);
};
