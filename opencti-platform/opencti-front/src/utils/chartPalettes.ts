// TAS-1466 (#15806, #15469): consistent colors per value and customizable palettes in dashboard widgets.
// One resolver for every distribution and multi-series widget: a value takes its own color (label, marking, status),
// else the color of its vocabulary entry, else a color derived from the value itself in the widget palette, never
// from its rank. Same rule as the time series breakdown, which it generalizes.
import { getBreakdownPalette, getReadableOwnColor } from '../components/dashboard/timeSeriesBreakdownRendering';

export type ThemeMode = 'dark' | 'light';

export type PredefinedPaletteId = 'default' | 'colorblind';

// The "Color palette" parameter of a widget. Absent: the dashboard palette (for the POC, the platform Default).
// A saved palette (US.4) is referenced by its id, with a snapshot of its colors: a deleted palette, an import on another
// platform or a public dashboard never breaks the widget, which then draws its snapshot.
export type WidgetColorPalette =
  | { id: PredefinedPaletteId; colors?: null }
  | { id: 'custom'; colors: string[] }
  | { id: 'saved'; paletteId: string; name: string; colors: string[] };

// Colorblind-safe = Okabe-Ito without black. Light variant: same hues, darkened to >= 3:1 on a white card.
export const COLORBLIND_PALETTE: Record<ThemeMode, string[]> = {
  dark: ['#e69f00', '#56b4e9', '#009e73', '#f0e442', '#0072b2', '#d55e00', '#cc79a7'],
  light: ['#c58800', '#229de2', '#009e73', '#a1960d', '#0072b2', '#d55e00', '#cc79a7'],
};

export const PREDEFINED_PALETTES: ReadonlyArray<{ id: PredefinedPaletteId; label: string; hint: string }> = [
  { id: 'default', label: 'Default', hint: 'Platform palette' },
  { id: 'colorblind', label: 'Colorblind-safe', hint: 'Okabe-Ito' },
];

export const CUSTOM_PALETTE_RULES = {
  minColors: 1, // 1 color: every value without own or vocabulary color is drawn in it (covers PR #16269)
  maxColors: 20,
  colorFormat: /^#[0-9a-fA-F]{6}$/,
};
// The custom editor starts from the first colors of the palette selected before
export const CUSTOM_EDITOR_START_COUNT = 5;

// A #rrggbb color mixed with white (amount > 0) or black (amount < 0)
const mixColor = (color: string, amount: number) => {
  const target = amount > 0 ? 255 : 0;
  const weight = Math.abs(amount);
  const channels = [1, 3, 5].map((start) => parseInt(color.slice(start, start + 2), 16));
  return `#${channels.map((channel) => Math.round(channel + (target - channel) * weight).toString(16).padStart(2, '0')).join('')}`;
};

// As the Default palette: the next shade is lighter on a dark theme and darker on a light one, then the opposite
const DERIVED_SHADES: Record<ThemeMode, number[]> = { dark: [0.4, -0.35], light: [-0.35, 0.4] };

/**
 * The colors of a palette in shades, the first shade holding the colors a value is hashed to, the next ones tried when
 * the first is used up (as the breakdown does). A custom or saved palette is first the colors as entered, then two
 * shades derived from them, so that more values than colors stay apart; one color is kept alone, as a single-hue choice.
 */
export const getPaletteShades = (palette: WidgetColorPalette | null | undefined, mode: ThemeMode): string[][] => {
  if (palette?.id === 'colorblind') return [COLORBLIND_PALETTE[mode]];
  if (palette?.id === 'custom' || palette?.id === 'saved') {
    const colors = (palette.colors ?? [])
      .filter((color) => CUSTOM_PALETTE_RULES.colorFormat.test(color))
      .map((color) => color.toLowerCase());
    if (colors.length === 1) return [colors];
    if (colors.length > 1) {
      const seen = new Set(colors);
      const derived = DERIVED_SHADES[mode].map((amount) => colors.map((color) => mixColor(color, amount)).filter((color) => {
        if (seen.has(color)) return false;
        seen.add(color);
        return true;
      }));
      return [colors, ...derived.filter((shade) => shade.length > 0)];
    }
  }
  return getBreakdownPalette(mode);
};

// The first colors of a palette, to preview it in a menu or to seed the custom editor
export const getPalettePreview = (palette: WidgetColorPalette | null | undefined, mode: ThemeMode, count = 6) => (
  getPaletteShades(palette, mode)[0].slice(0, count)
);

export interface ColoredValue {
  // What the color is derived from: the value itself (its label, or the id of its entity), never its rank
  key: string;
  // Own color of the value: label, marking definition, workflow status
  ownColor?: string | null;
  // Color an administrator set on the vocabulary entry of the value
  vocabularyColor?: string | null;
  // Position of the value in the WHOLE vocabulary of its attribute (all its entries, not the ones of the widget):
  // a value without color takes the palette color at this position, the same in every widget
  vocabularyIndex?: number | null;
  // The "Other" series of a breakdown: neutral grey, which no value takes
  isOther?: boolean;
}

const HEX_COLOR = /^#([0-9a-f]{3}|[0-9a-f]{6})$/i;
const toHex6 = (color: string) => (color.length === 4
  ? `#${color.slice(1).split('').map((digit) => digit + digit).join('')}`
  : color).toLowerCase();

// Same key, same number, whatever the widget (same hash as the time series breakdown)
const hashKey = (key: string) => {
  let hash = 0;
  for (let i = 0; i < key.length; i += 1) {
    hash = (Math.imul(hash, 31) + key.charCodeAt(i)) >>> 0;
  }
  return hash;
};

/**
 * The color of each value, in the order given, from the value itself and never from the widget:
 * 1. its own color (label, marking, status, entity type family), as is;
 * 2. else the color an administrator set on its vocabulary entry, as is, even when two entries share it;
 * 3. else, for a vocabulary value, the palette color at its position in the whole vocabulary: stable everywhere;
 * 4. else (values outside any vocabulary) a hash of the value in the palette; two such values of a widget never
 *    share a color while the palette has free ones (they may then differ between two widgets: the residual case).
 * The "Other" series takes `otherColor`, which the hashed values never take.
 */
export const resolveValueColors = (
  values: ReadonlyArray<ColoredValue>,
  palette: WidgetColorPalette | null | undefined,
  mode: ThemeMode,
  otherColor: string = '#9e9e9e',
): string[] => {
  const shades = getPaletteShades(palette, mode);
  const sequence = shades.flat().map((color) => color.toLowerCase());
  const colors: string[] = values.map(() => '');
  const taken = new Set<string>([HEX_COLOR.test(otherColor) ? toHex6(otherColor) : otherColor.toLowerCase()]);
  // 1 to 3: colors that only depend on the value, never moved to keep a widget free of duplicates
  values.forEach(({ ownColor, vocabularyColor, vocabularyIndex, isOther }, index) => {
    if (isOther) {
      colors[index] = otherColor;
      return;
    }
    const fixed = [ownColor, vocabularyColor].find((color) => !!color && HEX_COLOR.test(color));
    if (fixed) {
      colors[index] = getReadableOwnColor(toHex6(fixed), mode) ?? toHex6(fixed);
    } else if (vocabularyIndex !== null && vocabularyIndex !== undefined && vocabularyIndex >= 0 && sequence.length > 0) {
      colors[index] = sequence[vocabularyIndex % sequence.length];
    }
    if (colors[index]) taken.add(colors[index]);
  });
  // 4: hashed values, in the order of their keys so that the result does not depend on the ranks
  const firstShadeSize = Math.max(1, shades[0]?.length ?? 0);
  values
    .map((value, index) => ({ ...value, index }))
    .filter(({ index }) => !colors[index])
    .sort((a, b) => {
      if (a.key === b.key) return 0;
      return a.key < b.key ? -1 : 1;
    })
    .forEach(({ key, index }) => {
      const start = hashKey(key) % firstShadeSize;
      for (let probe = 0; probe < sequence.length; probe += 1) {
        const color = sequence[(start + probe) % sequence.length];
        if (!taken.has(color)) {
          taken.add(color);
          colors[index] = color;
          return;
        }
      }
      // More values than colors: the hashed one is shared
      colors[index] = sequence[start] ?? otherColor;
    });
  return colors;
};

// ---- US.5 Gradients of the heatmap and map widgets -------------------------------------------------------------

// The "Color gradient" of a widget or a dashboard. Absent: the dashboard gradient (widget), the theme gradient
// (dashboard, the platform Default for the POC).
export type ColorGradient =
  | { id: 'default'; start?: null; end?: null }
  | { id: 'custom'; start: string; end: string };

// Index 0 is the color of the value 0 (empty cell), then ten ranges from low to high values.
export const HEATMAP_DEFAULT_GRADIENT: Record<ThemeMode, string[]> = {
  dark: ['#001e3c', '#023362', '#02407a', '#045198', '#0561b4', '#0b75d9', '#2986e7', '#3a95f3', '#4da3ff', '#76bbff', '#9eccff'],
  light: ['#f3f6f9', '#76bbff', '#4da3ff', '#3a95f3', '#2986e7', '#0b75d9', '#0561b4', '#02407a', '#023362', '#001e3c', '#021428'],
};
// Ten levels, from the least to the most targeted country
export const MAP_DEFAULT_GRADIENT = ['#fff59d', '#ffe082', '#ffb300', '#ffb74d', '#fb8c00', '#d95f00', '#e64a19', '#f44336', '#d32f2f', '#b71c1c'];

const toRgb = (hex: string) => [1, 3, 5].map((i) => parseInt(hex.slice(i, i + 2), 16));
const toHex = (rgb: number[]) => `#${rgb.map((v) => Math.round(v).toString(16).padStart(2, '0')).join('')}`;

// Steps from start (low values) to end (high values), interpolated in sRGB
export const buildCustomGradient = (start: string, end: string, steps = 10): string[] => {
  const a = toRgb(start);
  const b = toRgb(end);
  return Array.from({ length: steps }, (_, i) => {
    const t = steps === 1 ? 1 : i / (steps - 1);
    return toHex(a.map((v, k) => v + (b[k] - v) * t));
  });
};

const isCustomGradient = (gradient: ColorGradient | null | undefined): gradient is { id: 'custom'; start: string; end: string } => (
  gradient?.id === 'custom'
  && CUSTOM_PALETTE_RULES.colorFormat.test(gradient.start ?? '')
  && CUSTOM_PALETTE_RULES.colorFormat.test(gradient.end ?? '')
);

// Heatmap: [color of 0, ...ten range colors]; 0 keeps the neutral color of the Default gradient
export const heatmapGradient = (mode: ThemeMode, gradient: ColorGradient | null | undefined): string[] => (isCustomGradient(gradient)
  ? [HEATMAP_DEFAULT_GRADIENT[mode][0], ...buildCustomGradient(gradient.start, gradient.end, 10)]
  : HEATMAP_DEFAULT_GRADIENT[mode]);

/**
 * The color of a country on the map from its level (0 to 9, linear or log scale: computeLogLevel since #19498), along the
 * gradient. Level 0 is the lowest band, drawn in the first color: it is a level, not a missing one. A country without a
 * level keeps the middle color, as before.
 */
export const mapLevelColor = (level: number | null | undefined, colors: ReadonlyArray<string>): string => {
  if (level === null || level === undefined || Number.isNaN(level)) return colors[Math.floor(colors.length / 2)];
  return colors[Math.min(Math.max(Math.trunc(level), 0), colors.length - 1)];
};

// Map: the ten level colors; the scale rule of the map (its levels) does not change
export const mapGradient = (gradient: ColorGradient | null | undefined): string[] => (isCustomGradient(gradient)
  ? buildCustomGradient(gradient.start, gradient.end, MAP_DEFAULT_GRADIENT.length)
  : MAP_DEFAULT_GRADIENT);
