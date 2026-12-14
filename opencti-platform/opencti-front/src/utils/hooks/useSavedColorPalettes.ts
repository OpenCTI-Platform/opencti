// TAS-1466 (US.4): the color palettes saved on the platform, shared by every widget, dashboard and theme.
import { useSyncExternalStore } from 'react';
import { graphql } from 'react-relay';
import { commitMutation, fetchQuery } from '../../relay/environment';
import { fromB64 } from '../String';
import type { useSavedColorPalettesQuery, useSavedColorPalettesQuery$data } from './__generated__/useSavedColorPalettesQuery.graphql';

export const savedColorPalettesQuery = graphql`
  query useSavedColorPalettesQuery {
    colorPalettes(first: 500, orderBy: name, orderMode: asc) {
      edges {
        node {
          id
          name
          description
          colors
          canManage
          # US.4: shown in the Color palette menu, and before an edit or a deletion
          usage {
            widgets_count
            dashboards_count
            themes_count
          }
          creators {
            id
            name
          }
        }
      }
    }
  }
`;

const addMutation = graphql`
  mutation useSavedColorPalettesAddMutation($input: ColorPaletteAddInput!) {
    colorPaletteAdd(input: $input) {
      id
      name
      colors
    }
  }
`;

const patchMutation = graphql`
  mutation useSavedColorPalettesPatchMutation($id: ID!, $input: [EditInput!]!) {
    colorPaletteFieldPatch(id: $id, input: $input) {
      id
      name
      colors
    }
  }
`;

const deleteMutation = graphql`
  mutation useSavedColorPalettesDeleteMutation($id: ID!) {
    colorPaletteDelete(id: $id)
  }
`;

/**
 * Where a saved palette is used, in one line: "3 dashboards (6 widgets) · 1 theme", or "Not used". A palette used only
 * as the palette of a dashboard is in no widget of its own: its dashboards are counted, not "0 widgets".
 */
export const usageSummary = (
  usage: { readonly widgets_count: number; readonly dashboards_count: number; readonly themes_count: number } | null | undefined,
  t_i18n: (s: string) => string,
) => {
  if (!usage || (usage.dashboards_count === 0 && usage.themes_count === 0)) return t_i18n('Not used');
  const parts: string[] = [];
  if (usage.dashboards_count > 0) {
    const widgets = usage.widgets_count > 0 ? ` (${usage.widgets_count} ${t_i18n(usage.widgets_count > 1 ? 'widgets' : 'widget')})` : '';
    parts.push(`${usage.dashboards_count} ${t_i18n(usage.dashboards_count > 1 ? 'dashboards' : 'dashboard')}${widgets}`);
  }
  if (usage.themes_count > 0) parts.push(`${usage.themes_count} ${t_i18n(usage.themes_count > 1 ? 'themes' : 'theme')}`);
  return parts.join(' · ');
};

export type SavedColorPalette = NonNullable<useSavedColorPalettesQuery$data['colorPalettes']>['edges'][number]['node'];

// ---- One list for the whole application, read once and read again after each change ------------------------------
let palettes: ReadonlyArray<SavedColorPalette> = [];
let loaded = false;
let loading = false;
// A refresh asked while one runs: its answer may predate the change, it runs again once done
let stale = false;
const listeners = new Set<() => void>();
let version = 0;
const notify = () => {
  version += 1;
  listeners.forEach((listener) => listener());
};

export const refreshSavedColorPalettes = () => {
  if (loading) {
    stale = true;
    return;
  }
  loading = true;
  fetchQuery<useSavedColorPalettesQuery>(savedColorPalettesQuery, {}, { fetchPolicy: 'network-only' })
    .toPromise()
    .then((data) => {
      palettes = (data?.colorPalettes?.edges ?? []).map(({ node }) => node);
    })
    // Public dashboards and users without access: no saved palette, the widgets keep their snapshot
    .catch(() => {
      palettes = [];
    })
    .finally(() => {
      loaded = true;
      loading = false;
      notify();
      if (stale) {
        stale = false;
        refreshSavedColorPalettes();
      }
    });
};

/**
 * The saved palettes a dashboard manifest references, in its config or its widgets, as one comparable key: the usage
 * of the palettes changes when this key does.
 */
export const savedPaletteReferencesOf = (manifestEncoded: string | null | undefined): string => {
  if (!manifestEncoded) return '';
  try {
    const manifest = JSON.parse(fromB64(manifestEncoded));
    const idOf = (palette: unknown) => {
      const { id, paletteId } = (palette ?? {}) as { id?: unknown; paletteId?: unknown };
      return id === 'saved' && typeof paletteId === 'string' ? paletteId : null;
    };
    const widgets = Object.values<{ parameters?: { colorPalette?: unknown } }>(manifest?.widgets ?? {});
    return [idOf(manifest?.config?.colorPalette), ...widgets.map((widget) => idOf(widget?.parameters?.colorPalette))]
      .filter((id): id is string => id !== null)
      .sort()
      .join(',');
  } catch {
    return '';
  }
};

const subscribe = (listener: () => void) => {
  listeners.add(listener);
  return () => listeners.delete(listener);
};

/** The saved palettes, loaded the first time a component asks for them (`enabled`: only when it needs them). */
const useSavedColorPalettes = (enabled = true): ReadonlyArray<SavedColorPalette> => {
  useSyncExternalStore(subscribe, () => version);
  if (enabled && !loaded && !loading) queueMicrotask(refreshSavedColorPalettes);
  return palettes;
};

export default useSavedColorPalettes;

// ---- Changes ---------------------------------------------------------------------------------------------------

const commit = <T>(mutation: Parameters<typeof commitMutation>[0]['mutation'], variables: Record<string, unknown>) => new Promise<T>((resolve, reject) => {
  commitMutation({
    mutation,
    variables,
    updater: undefined,
    optimisticUpdater: undefined,
    optimisticResponse: undefined,
    setSubmitting: undefined,
    onCompleted: (response: unknown) => {
      refreshSavedColorPalettes();
      resolve(response as T);
    },
    onError: (error: Error) => reject(error),
  });
});

export const createSavedColorPalette = (name: string, colors: string[]) => (
  commit<{ colorPaletteAdd: { id: string; name: string; colors: readonly string[] } }>(addMutation, { input: { name, colors } })
    .then((response) => response.colorPaletteAdd)
);

export const updateSavedColorPaletteColors = (id: string, colors: string[]) => (
  commit(patchMutation, { id, input: [{ key: 'colors', value: colors }] })
);

export const deleteSavedColorPalette = (id: string) => commit(deleteMutation, { id });
