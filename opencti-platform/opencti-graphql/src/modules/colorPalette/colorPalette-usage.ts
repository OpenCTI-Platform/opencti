// TAS-1466 (US.8): where each saved palette is used: the widgets and dashboards that reference it, and the themes.
import type { AuthContext, AuthUser } from '../../types/user';
import { fullEntitiesList } from '../../database/middleware-loader';
import { SYSTEM_USER } from '../../utils/access';
import { fromB64 } from '../../utils/base64';
import { FilterMode } from '../../generated/graphql';
import { ENTITY_TYPE_WORKSPACE, type BasicStoreEntityWorkspace } from '../workspace/workspace-types';
import { type BasicStoreEntityTheme } from '../theme/theme-types';
import { ENTITY_TYPE_THEME } from '../../schema/internalObject';

export interface ColorPaletteDashboardUsage {
  id: string;
  name: string;
  widgets: number;
  dashboard_palette: boolean;
}

export interface ColorPaletteUsage {
  widgets_count: number;
  dashboards_count: number;
  themes_count: number;
  // The dashboards the caller can open: the others are only counted
  dashboards: ColorPaletteDashboardUsage[];
  hidden_dashboards_count: number;
  themes: { id: string; name: string }[];
}

const emptyUsage = (): ColorPaletteUsage => ({
  widgets_count: 0,
  dashboards_count: 0,
  themes_count: 0,
  dashboards: [],
  hidden_dashboards_count: 0,
  themes: [],
});

// The saved palette a widget, dashboard or theme palette references, if any
const savedPaletteIdOf = (palette: unknown): string | undefined => {
  if (!palette || typeof palette !== 'object') return undefined;
  const { id, paletteId } = palette as { id?: unknown; paletteId?: unknown };
  return id === 'saved' && typeof paletteId === 'string' ? paletteId : undefined;
};

const computeUsages = async (context: AuthContext, user: AuthUser): Promise<Map<string, ColorPaletteUsage>> => {
  const usages = new Map<string, ColorPaletteUsage>();
  const usageOf = (paletteId: string) => {
    const usage = usages.get(paletteId) ?? emptyUsage();
    usages.set(paletteId, usage);
    return usage;
  };
  const dashboardFilters = { mode: FilterMode.And, filters: [{ key: ['type'], values: ['dashboard'] }], filterGroups: [] };
  // Every dashboard is counted, whoever can open it; the caller only sees the ones it can open
  const [allDashboards, visibleDashboards, themes] = await Promise.all([
    fullEntitiesList<BasicStoreEntityWorkspace>(context, SYSTEM_USER, [ENTITY_TYPE_WORKSPACE], { filters: dashboardFilters }),
    fullEntitiesList<BasicStoreEntityWorkspace>(context, user, [ENTITY_TYPE_WORKSPACE], { filters: dashboardFilters, baseData: true }),
    fullEntitiesList<BasicStoreEntityTheme>(context, user, [ENTITY_TYPE_THEME]),
  ]);
  const visibleIds = new Set(visibleDashboards.map(({ id }) => id));
  allDashboards.forEach((dashboard) => {
    let manifest: { config?: { colorPalette?: unknown }; widgets?: Record<string, { parameters?: { colorPalette?: unknown } }> };
    try {
      manifest = fromB64(dashboard.manifest);
    } catch {
      return;
    }
    const perPalette = new Map<string, { widgets: number; dashboardPalette: boolean }>();
    const entry = (paletteId: string) => {
      const value = perPalette.get(paletteId) ?? { widgets: 0, dashboardPalette: false };
      perPalette.set(paletteId, value);
      return value;
    };
    const dashboardPaletteId = savedPaletteIdOf(manifest?.config?.colorPalette);
    if (dashboardPaletteId) entry(dashboardPaletteId).dashboardPalette = true;
    Object.values(manifest?.widgets ?? {}).forEach((widget) => {
      const paletteId = savedPaletteIdOf(widget?.parameters?.colorPalette);
      if (paletteId) entry(paletteId).widgets += 1;
    });
    perPalette.forEach(({ widgets, dashboardPalette }, paletteId) => {
      const usage = usageOf(paletteId);
      usage.widgets_count += widgets;
      usage.dashboards_count += 1;
      if (visibleIds.has(dashboard.id)) {
        usage.dashboards.push({ id: dashboard.id, name: dashboard.name, widgets, dashboard_palette: dashboardPalette });
      } else {
        usage.hidden_dashboards_count += 1;
      }
    });
  });
  themes.forEach((theme) => {
    let palette: unknown;
    try {
      palette = theme.theme_chart_palette ? JSON.parse(theme.theme_chart_palette) : undefined;
    } catch {
      return;
    }
    const paletteId = savedPaletteIdOf(palette);
    if (!paletteId) return;
    const usage = usageOf(paletteId);
    usage.themes_count += 1;
    usage.themes.push({ id: theme.id, name: theme.name });
  });
  return usages;
};

// One scan per request, whatever the number of palettes the caller asks the usage of
const usagesPerRequest = new WeakMap<AuthContext, Promise<Map<string, ColorPaletteUsage>>>();

export const findColorPaletteUsage = async (context: AuthContext, user: AuthUser, paletteId: string): Promise<ColorPaletteUsage> => {
  let usages = usagesPerRequest.get(context);
  if (!usages) {
    usages = computeUsages(context, user);
    usagesPerRequest.set(context, usages);
  }
  return (await usages).get(paletteId) ?? emptyUsage();
};
