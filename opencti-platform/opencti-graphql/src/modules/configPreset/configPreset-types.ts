import type { AuthContext, AuthUser } from '../../types/user';
import type { BasicConnection } from '../../types/store';
import type { ConfigPresetImporter } from './import/configPreset-import-types';
import type { ConfigImportMode } from '../configImport/configImport-types';

export type ConfigPresetConfiguration = Record<string, unknown>;

// Content of the JSON file written for one item
export interface ConfigPresetItemFile {
  openCTI_version: string;
  // `<group id>.<category id>`
  type: string;
  // Id of the item, the same on every platform
  id: string;
  configuration: ConfigPresetConfiguration;
  // Path from the zip root of the attachment written next to this file (the values of an exclusion list), when the item has one
  attachment?: string;
}

// An item of a type, by API ids
export interface ConfigPresetItemReference {
  type: string;
  id: string;
}

export interface ConfigPresetItemDefinition {
  // The category id for a singleton, the standard id for an entity: the same in the API and in the bundle, and on every platform
  id: string;
  label: string;
  // True when the label is a static string the UI translates; false when it is user data (an entity name)
  translatable: boolean;
  // File name of the item in the family folder, `${id}.json` when absent
  fileName?: string;
  // The platform default (the default theme)
  isDefault?: boolean;
  // A setting that is on or off: whether it is on, shown under its label; null when it is not set
  isEnabled?: boolean | null;
  // Items exported with this one, whatever the selection
  dependsOn?: ConfigPresetItemReference[];
  // Returns the allowlisted configuration of the item, never secrets
  exporter: (context: AuthContext, user: AuthUser) => Promise<ConfigPresetConfiguration>;
  // A file written as is next to the JSON of the item, in the folder of the family: it is not JSON, or too big for the configuration
  // (a JSON entry of the bundle holds 5 MB at most: an attachment has its own limit)
  attachment?: ConfigPresetItemAttachment;
}

export interface ConfigPresetItemAttachment {
  // File name in the folder of the family
  name: string;
  // The bytes of the attachment, read when the item is written in the zip
  read: (context: AuthContext, user: AuthUser) => Promise<Buffer>;
}

export interface ConfigPresetListItemsArgs {
  first?: number | null;
  after?: string | null;
  search?: string | null;
  // Only these items
  ids?: string[] | null;
  // Every item but these
  excludedIds?: string[] | null;
}

// An export group of the spec table (Platform settings, Data model...): it groups categories in the export dialog
interface ConfigPresetGroupDefinition {
  id: string;
  label: string;
}

// A family is a category of the spec table (Platform, Messages, Hidden entity types...), in one export group.
// A category whose only item has the id of the category is a singleton: the dialog shows it as one checkbox.
// The items of an entity category are entities, whose ids are never a category id.
export interface ConfigPresetFamilyDefinition {
  id: string;
  label: string;
  // What the category holds, a static string the UI translates
  description: string;
  group: ConfigPresetGroupDefinition;
  // Folder of the family in the exported bundle: the group folder for a singleton category
  // (platform_settings, data_model), `<group folder>/<category folder>` for an entity category
  directory: string;
  // A page of the exportable items, in a stable order; an entity family delegates to the listing of its domain
  listItems: (context: AuthContext, user: AuthUser, args: ConfigPresetListItemsArgs) => Promise<BasicConnection<ConfigPresetItemDefinition>>;
  // Every exportable item (ids null) or only the given ones, without the excluded ones: what the export writes
  resolveItems: (context: AuthContext, user: AuthUser, ids: string[] | null, excludedIds: string[]) => Promise<ConfigPresetItemDefinition[]>;
  // How the items of this family are imported; a family without importer is reported as not importable
  importer?: ConfigPresetImporter;
  // What an import can do with the items that already exist: OVERWRITE when absent. The dialog offers a choice from two modes.
  importModes?: ConfigImportMode[];
  // The mode of an item in conflict that the user did not choose one for, one of importModes: OVERWRITE when absent
  defaultImportMode?: ConfigImportMode;
  // The import dialog lists the items of this family page by page when a bundle holds many of them (see listPagedConfigPresetImportTypes).
  // Only for a family whose items ask the user for nothing: no credential, no service account, a single import mode.
  importPaged?: boolean;
  // A real import may write several items of this family at the same time (CONFIG_PRESET_IMPORT_CONCURRENCY). Only for a family whose
  // items do not depend on each other, and whose importer never reads the plan, waits, then writes it back (a count, a list rebuilt): the
  // pool keeps two items with the same id one after the other, nothing else. Not for a family that writes the Settings, picks copy
  // names (name (1)) or has side effects outside the platform. One item at a time when absent.
  concurrent?: boolean;
  // The family is part of the Enterprise Edition: a platform without it neither exports its items nor imports them
  requiresEnterpriseEdition?: boolean;
  // The family is behind a feature flag: a platform without the flag does not know it at all, neither for the export nor for the import
  featureFlag?: string;
  // The oldest version whose export of the family the importer still reads: CONFIG_PRESET_MINIMAL_COMPATIBLE_VERSION when absent
  minimalCompatibleVersion?: string;
  // The key of the configuration of an item that a partial import can be scoped to (`target_entity_type` for the custom views): a family without it cannot be scoped
  scopeKey?: string;
}
