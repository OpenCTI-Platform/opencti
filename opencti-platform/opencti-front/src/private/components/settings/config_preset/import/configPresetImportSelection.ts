import type { ConfigPresetSelection } from '../configPresetSelection';
import { ConfigImportModes, configImportModeKey, isConfigImportMode } from '../configImportMode';

// The selection as the session stores it, by type
export interface ConfigPresetSessionSelection {
  readonly type: string;
  readonly items?: ReadonlyArray<string> | null;
  readonly excluded_items?: ReadonlyArray<string> | null;
  // The items that are not imported with the default mode
  readonly item_modes?: ReadonlyArray<{ readonly key: string; readonly mode: string }> | null;
}

// The saved selection of the session as the selection of the list: every item but the excluded ones ('all'), or only the listed ones
export const toConfigPresetSelection = (selections: ReadonlyArray<ConfigPresetSessionSelection>): ConfigPresetSelection => {
  return Object.fromEntries(selections.map(({ type, items, excluded_items }) => [
    type,
    items ? { mode: 'some', ids: [...items] } : { mode: 'all', ids: [...(excluded_items ?? [])] },
  ]));
};

// The modes of the session by item. Every saved mode is kept: OVERWRITE is the choice of the user for a type whose default is COPY
export const toConfigImportModes = (selections: ReadonlyArray<ConfigPresetSessionSelection>): ConfigImportModes => {
  return Object.fromEntries(selections.flatMap(({ type, item_modes: itemModes }) => (itemModes ?? [])
    .flatMap(({ key, mode }) => (isConfigImportMode(mode) ? [[configImportModeKey(type, key), mode]] : []))));
};
