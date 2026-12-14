// TAS-1466 (#15806): the colors of the values of a distribution widget, from one resolver.
import { createContext, useContext, useMemo, useSyncExternalStore } from 'react';
import { useTheme } from '@mui/material/styles';
import type { Theme } from '../../components/Theme';
import { fetchQuery } from '../../relay/environment';
import { vocabularyEntriesQuery } from './useVocabularyEntries';
import type { useVocabularyEntriesQuery, VocabularyCategory } from './__generated__/useVocabularyEntriesQuery.graphql';
import { openVocabListCategories, openVocabSingleCategories } from '../widget/widgetOpenVocabRendererUtils';
import { vocabularyColor } from '../vocabulary/vocabularyDisplay';
import { getBreakdownSeriesColors, getEntityTypeColor } from '../../components/dashboard/timeSeriesBreakdownRendering';
import { isFieldForIdentifier } from '../defaultRepresentatives';
import { findFiltersFromKeys } from '../filters/filtersUtils';
import type { Widget } from '../widget/widget';
import useSavedColorPalettes from './useSavedColorPalettes';
import { UserContext } from './useAuth';
import { isFeatureEnable } from '../platformModulesHelper';
import { type ColoredValue, type ColorGradient, getPaletteShades, resolveValueColors, type ThemeMode, type WidgetColorPalette } from '../chartPalettes';

// ---- Feature flag ------------------------------------------------------------------------------------------------

// TAS-1466: every color change of the dashboards (colors per value, vocabulary colors in charts, palettes, gradients)
export const DASHBOARD_COLORS_FEATURE_FLAG = 'DASHBOARD_COLORS';
// Set by the public dashboard, whose anonymous visitors have no settings to read the flag from
export const DashboardColorsEnabledContext = createContext<boolean | undefined>(undefined);
/** Whether DASHBOARD_COLORS is on. Off: every chart is colored as before the feature. */
export const useDashboardColorsEnabled = () => {
  const given = useContext(DashboardColorsEnabledContext);
  const { settings } = useContext(UserContext);
  if (given !== undefined) return given;
  return !!settings && isFeatureEnable(settings, DASHBOARD_COLORS_FEATURE_FLAG);
};

// The "Color palette" of the widget being rendered, set once by the dashboard renderers (private and public) so
// that every widget wrapper does not have to pass it down. Outside a dashboard (entity pages): the platform Default.
export const WidgetPaletteContext = createContext<WidgetColorPalette | null | undefined>(null);
/**
 * US.4: a saved palette draws its current colors (it may have been edited since the widget was saved), or the
 * snapshot the widget holds when it is gone or cannot be read (deleted, other platform, public dashboard).
 */
export const useResolvedPalette = (palette: WidgetColorPalette | null | undefined): WidgetColorPalette | null | undefined => {
  const saved = useSavedColorPalettes(palette?.id === 'saved');
  const current = palette?.id === 'saved' ? saved.find(({ id }) => id === palette.paletteId) : undefined;
  // The same object while nothing changes, so that the charts memoized on it are not drawn again
  return useMemo(() => (
    palette?.id === 'saved' && current ? { ...palette, name: current.name, colors: [...current.colors] } : palette
  ), [palette, current]);
};
export const useWidgetPalette = () => {
  const palette = useContext(WidgetPaletteContext);
  return useResolvedPalette(useDashboardColorsEnabled() ? palette : null);
};
// US.5: the gradient of the heatmap / map widget being rendered, set the same way
export const WidgetGradientContext = createContext<ColorGradient | null | undefined>(null);
export const useWidgetGradient = () => {
  const gradient = useContext(WidgetGradientContext);
  return useDashboardColorsEnabled() ? gradient : null;
};

// US.6: the palette and gradient of the dashboard, that every widget without its own follows
export interface DashboardColors {
  palette?: WidgetColorPalette | null;
  gradient?: ColorGradient | null;
}
export const DashboardColorsContext = createContext<DashboardColors>({});
export const useDashboardColors = () => useContext(DashboardColorsContext);

// US.7: the default chart palette and gradient of the viewer's theme, the last level before the platform Default
export const ThemeChartColorsContext = createContext<DashboardColors>({});
export const useThemeChartColors = () => useContext(ThemeChartColorsContext);

// A chart palette or gradient stored as JSON on a theme; anything unreadable is the platform Default
export const parseChartJson = <T extends { id: string }>(value: string | null | undefined): T | null => {
  if (!value) return null;
  try {
    const parsed = JSON.parse(value);
    return parsed && typeof parsed.id === 'string' ? parsed as T : null;
  } catch {
    return null;
  }
};

// ---- Vocabulary colors, read once per category for every widget ------------------------------------------------

// Every entry of a vocabulary, by lower-cased name: its admin color, and its position in the whole vocabulary
export type VocabularyColors = ReadonlyMap<string, { color?: string; index: number }>;
const vocabularyColors = new Map<string, VocabularyColors>();
const loading = new Set<string>();
const listeners = new Set<() => void>();
let version = 0;
const notify = () => {
  version += 1;
  listeners.forEach((listener) => listener());
};

// US.2: the entity types the widget being rendered counts (the entity_type filters of its selections), set by the
// dashboard renderers (private and public). Empty outside a dashboard, or when the widget does not filter on a type.
export const WidgetEntityTypesContext = createContext<ReadonlyArray<string>>([]);
export const widgetEntityTypes = (widget: Pick<Widget, 'dataSelection'>): string[] => [...new Set(
  (widget.dataSelection ?? []).flatMap((selection) => findFiltersFromKeys(selection.filters?.filters ?? [], ['entity_type'])
    .flatMap(({ values }) => (values ?? []).map(String))),
)];

// The attributes whose vocabulary depends on the entity type: the other types take the one of openVocabSingleCategories
const CATEGORY_BY_ENTITY_TYPE: Record<string, Record<string, VocabularyCategory>> = {
  severity: { Incident: 'incident_severity_ov' },
};

/**
 * The vocabulary category of an attribute a widget groups by, or undefined when its values have none. An attribute
 * shared by several vocabularies (severity: incident_severity_ov for incidents, case_severity_ov for the cases) takes
 * the vocabulary of the entity types of the widget when they all agree on it, the default one otherwise.
 */
export const vocabularyCategoryOf = (
  attribute: string | null | undefined,
  entityTypes: ReadonlyArray<string> = [],
): VocabularyCategory | undefined => {
  if (!attribute) return undefined;
  const byType = CATEGORY_BY_ENTITY_TYPE[attribute];
  if (byType && entityTypes.length > 0) {
    const categories = new Set(entityTypes.map((type) => byType[type]));
    const [only] = [...categories];
    if (categories.size === 1 && only) return only;
  }
  const category = openVocabSingleCategories[attribute] ?? openVocabListCategories[attribute];
  return category && category !== 'observable_types_ov' ? category : undefined;
};

const loadCategory = (category: VocabularyCategory) => {
  if (vocabularyColors.has(category) || loading.has(category)) return;
  loading.add(category);
  fetchQuery<useVocabularyEntriesQuery>(vocabularyEntriesQuery, { category })
    .toPromise()
    .then((data) => {
      const colors = new Map<string, { color?: string; index: number }>();
      // In the order of the vocabulary (its `order`, then as the platform lists it): the same for every widget
      (data?.vocabularies?.edges ?? []).forEach(({ node }, index) => {
        // Distribution labels come back pascalized (high → High): matched case-insensitively
        colors.set(node.name.toLowerCase(), { color: vocabularyColor(node.color), index });
      });
      vocabularyColors.set(category, colors);
    })
    // No access to the vocabularies (public dashboard, missing capability): the palette colors apply
    .catch(() => vocabularyColors.set(category, new Map()))
    .finally(() => {
      loading.delete(category);
      notify();
    });
};

const subscribe = (listener: () => void) => {
  listeners.add(listener);
  return () => listeners.delete(listener);
};

/**
 * Reads the vocabulary colors of an attribute, loading its category the first time (the widgets showing it
 * are drawn again once it is loaded). Re-renders the caller when any category finishes loading.
 */
export const useVocabularyColorStore = () => {
  useSyncExternalStore(subscribe, () => version);
  const entityTypes = useContext(WidgetEntityTypesContext);
  return (attribute: string | null | undefined): VocabularyColors | undefined => {
    const category = vocabularyCategoryOf(attribute, entityTypes);
    if (!category) return undefined;
    if (!vocabularyColors.has(category)) queueMicrotask(() => loadCategory(category));
    return vocabularyColors.get(category);
  };
};

// ---- The resolver applied to the series of a multi-series widget -------------------------------------------------

/**
 * US.1 / US.3: the series of the lines, areas and vertical bars widgets take their color from their name in the
 * palette of the widget, with the rule of the time series breakdown: same name, same color, whatever its position;
 * two series of a widget never share a color while the palette has free ones. A series that already has its color
 * (the breakdown, with own colors and its "Other" grey) keeps it. A single series without any palette set on the
 * widget, the dashboard or the theme keeps the main color of the theme, as before.
 */
export const useSeriesColors = <S extends { name?: string; color?: string }>(series: ReadonlyArray<S>): S[] => {
  const theme = useTheme<Theme>();
  const isEnabled = useDashboardColorsEnabled();
  const isPaletteSet = !!useContext(WidgetPaletteContext);
  const palette = useWidgetPalette();
  return useMemo(() => {
    // Without DASHBOARD_COLORS: the series keep the colors of the chart, by position, as before
    if (!isEnabled) return [...series];
    if (series.every(({ color }) => !!color) || (series.length < 2 && !isPaletteSet)) return [...series];
    const colors = getBreakdownSeriesColors(
      series.map(({ name }, index) => ({ key: (name ?? `serie-${index}`).toLowerCase(), isOther: false })),
      getPaletteShades(palette, theme.palette.mode),
      theme.palette.common?.grey,
    );
    return series.map((serie, index) => (serie.color ? serie : { ...serie, color: colors[index] }));
  }, [series, isEnabled, isPaletteSet, palette, theme]);
};

// ---- The resolver applied to a distribution ----------------------------------------------------------------------

export interface DistributionColorNode {
  readonly label: string;
  readonly entity?: {
    readonly id?: string;
    readonly entity_type?: string;
    readonly color?: string | null;
    readonly x_opencti_color?: string | null;
    readonly template?: { readonly color?: string | null } | null;
  } | null;
}

const BOOLEAN_COLORS: Record<string, string> = { true: '#2e7d32', false: '#bf360c' };

/**
 * One color per node, in the order given: own color (label, marking, status; entity type family; booleans) ›
 * vocabulary color › hash of the value in the palette. Never from the rank of the node.
 */
export const resolveDistributionColors = (
  data: ReadonlyArray<DistributionColorNode | null | undefined>,
  groupBy: string | null | undefined,
  palette: WidgetColorPalette | null | undefined,
  mode: ThemeMode,
  vocabulary?: VocabularyColors,
  otherColor?: string,
): string[] => {
  const isIdentifier = isFieldForIdentifier(groupBy ?? undefined);
  const values: ColoredValue[] = data.map((node, index) => {
    if (!node) return { key: `unknown-${index}` };
    const label = node.label ?? '';
    const ownColor = node.entity?.color
      ?? node.entity?.x_opencti_color
      ?? node.entity?.template?.color
      ?? (groupBy === 'entity_type' ? getEntityTypeColor(label) : undefined)
      ?? BOOLEAN_COLORS[label.toLowerCase()];
    const entry = vocabulary?.get(label.toLowerCase());
    return {
      // An entity is the same value whatever its name; a plain value whatever its case
      key: isIdentifier && node.entity?.id ? node.entity.id : label.toLowerCase(),
      ownColor,
      vocabularyColor: entry?.color,
      vocabularyIndex: entry?.index,
    };
  });
  return resolveValueColors(values, palette, mode, otherColor);
};
