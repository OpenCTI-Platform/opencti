import type { FieldOption } from '../../../../../utils/field';

// The secrets and service accounts the session does not save: kept in memory for the bundle, so that closing the wizard loses nothing
export interface ConfigPresetImportOptions {
  credentials: Record<string, Record<string, string>>;
  serviceAccounts: Record<string, FieldOption>;
}

let stored: { fileId: string; options: ConfigPresetImportOptions } | null = null;

export const readConfigPresetImportOptions = (fileId: string): ConfigPresetImportOptions | null => {
  return stored?.fileId === fileId ? stored.options : null;
};

export const writeConfigPresetImportOptions = (fileId: string, options: ConfigPresetImportOptions) => {
  stored = { fileId, options };
};

export const clearConfigPresetImportOptions = () => {
  stored = null;
};
