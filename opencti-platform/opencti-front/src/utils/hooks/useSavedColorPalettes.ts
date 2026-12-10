// TAS-1466 (US.4): the color palettes saved on the platform, shared by every widget, dashboard and theme.
import { useSyncExternalStore } from 'react';
import { graphql } from 'react-relay';
import { commitMutation, fetchQuery } from '../../relay/environment';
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

export type SavedColorPalette = NonNullable<useSavedColorPalettesQuery$data['colorPalettes']>['edges'][number]['node'];

// ---- One list for the whole application, read once and read again after each change ------------------------------
let palettes: ReadonlyArray<SavedColorPalette> = [];
let loaded = false;
let loading = false;
const listeners = new Set<() => void>();
let version = 0;
const notify = () => {
  version += 1;
  listeners.forEach((listener) => listener());
};

export const refreshSavedColorPalettes = () => {
  if (loading) return;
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
    });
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
