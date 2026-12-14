import { z } from 'zod';

// The rules of a theme to import, whatever the source (a theme file, a configuration preset): strict, unknown keys are rejected,
// because the values reach CSS and url() on the login page, and the platform does not check them elsewhere.
export const THEME_NAME_MAX_LENGTH = 255;
const MAX_URL_LENGTH = 2048;
const MAX_DATA_IMAGE_LENGTH = 1_000_000;

export const THEME_STANDARD_ID_PATTERN = /^theme--[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;

// An absolute http(s) URL, whatever the case of its scheme, or a path of this platform (the theme form accepts one, and its export must import back).
// It reaches CSS (url()) on the login page, unquoted: none of ()'";{} or \ or whitespace. `//host` is another host, not a path.
const imageUrl = z.string().max(MAX_URL_LENGTH).regex(/^(?:https?:\/\/|\/(?!\/))[^\s()'";{}\\]+$/i, 'Must be an http(s) URL or a path starting with /');
const imageValue = z.union([
  z.literal(''),
  imageUrl,
  z.string().max(MAX_DATA_IMAGE_LENGTH).regex(/^data:image\/(png|jpe?g|gif|webp|svg\+xml);base64,[A-Za-z0-9+/=]+$/, 'Must be an image data URL'),
]);
const colorValue = z.string().regex(/^#([0-9a-fA-F]{3,4}|[0-9a-fA-F]{6}|[0-9a-fA-F]{8})$/, 'Must be a hex color');
const optionalColor = z.union([z.literal(''), colorValue]).nullable().optional();

const hexColor = /^#[0-9a-fA-F]{6}$/;
const chartJson = (ids: string[]) => z.string().max(4096).refine((value) => {
  try {
    const parsed = JSON.parse(value);
    if (!parsed || !ids.includes(parsed.id)) return false;
    const colors = [...(parsed.colors ?? []), ...(parsed.start ? [parsed.start] : []), ...(parsed.end ? [parsed.end] : [])];
    return colors.length <= 20 && colors.every((color: unknown) => typeof color === 'string' && hexColor.test(color));
  } catch {
    return false;
  }
}, 'Must be a chart palette or gradient');

export const themeImportSchema = z.strictObject({
  // Always exported, but optional: a theme file exported before it was added has none, and the platform gives the theme its own.
  // Checked where it is needed: required to overwrite a theme, and the id of the item in a configuration preset bundle.
  standard_id: z.string().regex(THEME_STANDARD_ID_PATTERN, 'Must be a theme standard id').optional(),
  name: z.string().min(1, 'Theme name is required').max(THEME_NAME_MAX_LENGTH),
  theme_background: colorValue,
  theme_paper: colorValue,
  theme_nav: colorValue,
  theme_primary: colorValue,
  theme_secondary: colorValue,
  theme_accent: colorValue,
  theme_text_color: colorValue,
  theme_logo: imageValue.optional(),
  theme_logo_collapsed: imageValue.optional(),
  theme_logo_login: imageValue.optional(),
  theme_login_aside_color: optionalColor,
  theme_login_aside_gradient_start: optionalColor,
  theme_login_aside_gradient_end: optionalColor,
  theme_login_aside_image: imageValue.nullable().optional(),
  // TAS-1466 US.7: JSON of the chart palette ({ id, colors? }) and gradient ({ id, start?, end? }); a saved palette
  // travels with the snapshot of its colors, so that the theme renders the same on another platform
  theme_chart_palette: chartJson(['default', 'colorblind', 'custom', 'saved']).nullable().optional(),
  theme_chart_gradient: chartJson(['default', 'custom']).nullable().optional(),
});

export type ThemeImportConfiguration = z.infer<typeof themeImportSchema>;
