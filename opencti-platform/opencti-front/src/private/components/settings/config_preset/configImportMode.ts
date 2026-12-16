// What an import does with an item that already exists: patches it, or adds it under a free name.
// The values of the ConfigImportMode enum of the schema that a type offers (ADD is for the import of a single item)
export type ConfigImportMode = 'OVERWRITE' | 'COPY';

// By item, `<type key>/<item key>`; an item with the default mode of its type has no entry, that is what the backend does when there is no mode
export type ConfigImportModes = Record<string, ConfigImportMode>;

// The default mode of a type that does not say otherwise (the default_mode of a type of the preview)
export const DEFAULT_CONFIG_IMPORT_MODE: ConfigImportMode = 'OVERWRITE';

export const CONFIG_IMPORT_MODE_LABELS: Record<ConfigImportMode, string> = {
  OVERWRITE: 'Overwrite',
  COPY: 'Add as a copy',
};

export const isConfigImportMode = (mode: string): mode is ConfigImportMode => mode in CONFIG_IMPORT_MODE_LABELS;

export const configImportModeKey = (typeKey: string, itemKey: string) => `${typeKey}/${itemKey}`;

// The mode of an item, without the default one of its type
export const withConfigImportMode = (
  modes: ConfigImportModes,
  typeKey: string,
  itemKey: string,
  mode: ConfigImportMode,
  defaultMode: ConfigImportMode = DEFAULT_CONFIG_IMPORT_MODE,
): ConfigImportModes => {
  const { [configImportModeKey(typeKey, itemKey)]: _previous, ...others } = modes;
  return mode === defaultMode ? others : { ...others, [configImportModeKey(typeKey, itemKey)]: mode };
};

// The mode of an item, the default one of its type when it has none
export const configImportModeOf = (modes: ConfigImportModes, typeKey: string, itemKey: string, defaultMode: ConfigImportMode = DEFAULT_CONFIG_IMPORT_MODE) => {
  return modes[configImportModeKey(typeKey, itemKey)] ?? defaultMode;
};

// The modes of the items of a type, as the mutation takes them
export const toItemModes = (modes: ConfigImportModes, typeKey: string): { key: string; mode: ConfigImportMode }[] => {
  const prefix = configImportModeKey(typeKey, '');
  return Object.entries(modes).filter(([key]) => key.startsWith(prefix)).map(([key, mode]) => ({ key: key.slice(prefix.length), mode }));
};

// The mode of several items at once, the ones of a type that conflict
export const withConfigImportModeForItems = (
  modes: ConfigImportModes,
  typeKey: string,
  itemKeys: ReadonlyArray<string>,
  mode: ConfigImportMode,
  defaultMode: ConfigImportMode = DEFAULT_CONFIG_IMPORT_MODE,
): ConfigImportModes => {
  return itemKeys.reduce((current, itemKey) => withConfigImportMode(current, typeKey, itemKey, mode, defaultMode), modes);
};

// The mode the items share, null when they differ
export const sharedConfigImportMode = (
  modes: ConfigImportModes,
  typeKey: string,
  itemKeys: ReadonlyArray<string>,
  defaultMode: ConfigImportMode = DEFAULT_CONFIG_IMPORT_MODE,
): ConfigImportMode | null => {
  const shared = new Set(itemKeys.map((itemKey) => configImportModeOf(modes, typeKey, itemKey, defaultMode)));
  return shared.size === 1 ? [...shared][0] : null;
};
