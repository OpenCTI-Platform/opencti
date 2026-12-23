import { z } from 'zod';
import { ForbiddenAccess, FunctionalError } from '../../config/errors';
import type { FileUploadData } from '../../database/file-storage';
import type { AuthContext, AuthUser } from '../../types/user';
import { ConfigImportMode } from '../configImport/configImport-types';
import { configImportValidationReason } from '../configImport/configImport-utils';
import { configPresetFamilyType, exportConfigPresetItem, isConfigPresetFamilyEnabled } from '../configPreset/configPreset-registry';
import { getConfigPresetItemIncompatibility } from '../configPreset/import/configPreset-import-version';
import { checkConfigPresetImportAccess } from '../configPreset/import/configPreset-import-utils';
import { CONFIG_PRESET_IMPORT_MAX_ENTRY_SIZE, readStreamWithLimit } from '../configPreset/import/configPreset-import-bundle';
import { attributesFamily } from '../configPreset/registry/attributes-configPreset-registry';
import { findByType } from './entitySetting-domain';
import type { BasicStoreEntityEntitySetting } from './entitySetting-types';
import { importAttributesConfiguration } from './entitySetting-import';

// The attribute settings of one entity type as one JSON file: the same file as its entry in a configuration bundle

const attributesFileSchema = z.object({
  openCTI_version: z.string(),
  type: z.literal(configPresetFamilyType(attributesFamily)),
  id: z.string(),
  configuration: z.record(z.string(), z.unknown()),
});

export interface AttributesConfigurationFileImport {
  status: string;
  reason?: string;
  entitySetting: BasicStoreEntityEntitySetting;
}

const checkAttributesFamilyEnabled = () => {
  if (!isConfigPresetFamilyEnabled(attributesFamily)) {
    throw ForbiddenAccess('Feature is disabled', { type: attributesFamily.id });
  }
};

const loadAttributesSetting = async (context: AuthContext, user: AuthUser, targetType: string) => {
  const items = await attributesFamily.resolveItems(context, user, [targetType], []);
  const item = items.find(({ id }) => id === targetType);
  if (!item) {
    throw FunctionalError('Entity type without attribute settings', { target_type: targetType });
  }
  return item;
};

export const exportAttributesConfigurationFile = async (context: AuthContext, user: AuthUser, targetType: string) => {
  checkAttributesFamilyEnabled();
  const item = await loadAttributesSetting(context, user, targetType);
  return JSON.stringify(await exportConfigPresetItem(context, user, attributesFamily, item), null, 2);
};

const readAttributesFile = async (file: Promise<FileUploadData>) => {
  const { createReadStream } = await file;
  const content = await readStreamWithLimit(createReadStream(), CONFIG_PRESET_IMPORT_MAX_ENTRY_SIZE, () => {
    return FunctionalError('The file is too large', { limit: CONFIG_PRESET_IMPORT_MAX_ENTRY_SIZE });
  });
  let json: unknown;
  try {
    json = JSON.parse(content.toString('utf8'));
  } catch {
    throw FunctionalError('The file is not a valid JSON file');
  }
  const parsed = attributesFileSchema.safeParse(json);
  if (!parsed.success) {
    throw FunctionalError('The file is not an attribute settings export', { reason: configImportValidationReason(parsed.error) });
  }
  return parsed.data;
};

// Only the settings of the entity type of the screen: the file of another type is refused. The settings of the type are replaced.
export const importAttributesConfigurationFile = async (
  context: AuthContext,
  user: AuthUser,
  targetType: string,
  file: Promise<FileUploadData>,
): Promise<AttributesConfigurationFileImport> => {
  checkConfigPresetImportAccess(context, user);
  checkAttributesFamilyEnabled();
  const data = await readAttributesFile(file);
  const incompatibility = getConfigPresetItemIncompatibility(attributesFamily, data.openCTI_version);
  if (incompatibility) {
    throw FunctionalError(incompatibility, { version: data.openCTI_version });
  }
  const fileType = data.id !== targetType ? data.id : String(data.configuration.target_type ?? data.id).trim();
  if (fileType !== targetType) {
    throw FunctionalError(`The file holds the attribute settings of another entity type: ${fileType}`, { target_type: targetType });
  }
  const result = await importAttributesConfiguration(context, user, data.configuration, { mode: ConfigImportMode.Overwrite });
  if (result.status === 'failed') {
    throw FunctionalError(result.reason ?? 'The attribute settings cannot be imported', { code: result.code });
  }
  const unchanged = result.code === 'unchanged';
  const reason = unchanged ? result.reason?.replace(/^Already up to date\.?\s*/, '') : result.reason;
  const entitySetting = await findByType(context, user, targetType);
  return { status: unchanged ? 'unchanged' : result.status, ...(reason ? { reason } : {}), entitySetting };
};
