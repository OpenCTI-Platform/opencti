import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import crypto from 'node:crypto';
import { finished } from 'node:stream/promises';
import { ZipArchive } from 'archiver';
import { logApp, PLATFORM_VERSION } from '../../../config/conf';
import { ForbiddenAccess, FunctionalError, UnsupportedError } from '../../../config/errors';
import { BYPASS, isUserHasCapability } from '../../../utils/access';
import { getDraftContext } from '../../../utils/draftContext';
import type { AuthContext, AuthUser } from '../../../types/user';
import type {
  ConfigPresetExportableItem,
  ConfigPresetExportableItemConnection,
  ConfigPresetExportableType,
  ConfigPresetSelectionInput,
  QueryConfigPresetExportableItemsArgs,
} from '../../../generated/graphql';
import { deleteFile, type LoadedFile, uploadToStorage } from '../../../database/file-storage';
import { allFilesForPaths } from '../../internal/document/document-domain';
import { CONFIG_PRESET_EXPORT_PATH } from '../../internal/document/document-types';
import { type ConfigPresetExportSummary, publishUserAction } from '../../../listener/UserActionListener';
import { addConfigPresetExportCount } from '../../../manager/telemetryManager';
import {
  configPresetFamilyType,
  configPresetItemAttachmentPath,
  configPresetItemFilePath,
  exportConfigPresetItem,
  getConfigPresetFamilies,
  isConfigPresetFamilyAvailable,
} from '../configPreset-registry';
import type { ConfigPresetFamilyDefinition, ConfigPresetItemDefinition } from '../configPreset-types';
import { CONFIG_PRESET_IMPORT_MAX_ENTRY_SIZE, CONFIG_PRESET_IMPORT_MAX_TOTAL_SIZE, CONFIG_PRESET_IMPORT_MAX_ZIP_SIZE } from '../import/configPreset-import-bundle';
import { buildConfigPresetFileName, CONFIG_PRESET_DEPENDENCIES_FILE, CONFIG_PRESET_METADATA_FILE, sanitizeBundleName } from '../configPreset-utils';

// The dialog shows a type inline when its first page is its only one
export const CONFIG_PRESET_FIRST_PAGE_SIZE = 10;

const toExportableItem = (item: ConfigPresetItemDefinition): ConfigPresetExportableItem => ({
  key: item.id,
  label: item.label,
  translatable: item.translatable,
  dependsOn: (item.dependsOn ?? []).map(({ type, id }) => ({ type, key: id })),
  isDefault: item.isDefault ?? false,
  isEnabled: item.isEnabled ?? null,
});

const findConfigPresetFamily = (type: string) => {
  const family = getConfigPresetFamilies().find(({ id }) => id === type);
  if (!family) {
    throw FunctionalError('Unknown configuration preset type', { type });
  }
  return family;
};

// A family the platform cannot export (its Enterprise Edition is missing) is refused like the Enterprise Edition features are
const findAvailableConfigPresetFamily = async (context: AuthContext, type: string) => {
  const family = findConfigPresetFamily(type);
  if (!(await isConfigPresetFamilyAvailable(context, family))) {
    throw UnsupportedError('Enterprise edition is not enabled', { type });
  }
  return family;
};

const NO_ITEMS_PAGE_INFO = { startCursor: '', endCursor: '', hasNextPage: false, hasPreviousPage: false, globalCount: 0 };

// A family the platform cannot export is listed without its items, and its items are never read: the dialog shows it as locked.
// A family with nothing to export is listed too, with no item: the dialog shows it disabled, so that the user knows it can be exported.
export const findConfigPresetExportableTypes = async (context: AuthContext, user: AuthUser): Promise<ConfigPresetExportableType[]> => {
  return Promise.all(getConfigPresetFamilies().map(async (family): Promise<ConfigPresetExportableType> => {
    const isAvailable = await isConfigPresetFamilyAvailable(context, family);
    const page = isAvailable ? await family.listItems(context, user, { first: CONFIG_PRESET_FIRST_PAGE_SIZE }) : null;
    return {
      key: family.id,
      label: family.label,
      description: family.description,
      group: { key: family.group.id, label: family.group.label },
      lockedByEnterpriseEdition: !isAvailable,
      items: (page?.edges ?? []).map(({ node }) => toExportableItem(node)),
      itemsPageInfo: page?.pageInfo ?? NO_ITEMS_PAGE_INFO,
    };
  }));
};

export const findConfigPresetExportableItems = async (
  context: AuthContext,
  user: AuthUser,
  { type, ...args }: QueryConfigPresetExportableItemsArgs,
): Promise<ConfigPresetExportableItemConnection> => {
  const page = await (await findAvailableConfigPresetFamily(context, type)).listItems(context, user, args);
  return { ...page, edges: page.edges.map(({ cursor, node }) => ({ cursor, node: toExportableItem(node) })) };
};

export const CONFIG_PRESET_EXPORT_RETENTION_MS = 60 * 60 * 1000;

type SelectedConfigPresetFamily = ConfigPresetFamilyDefinition & { items: ConfigPresetItemDefinition[] };

// Keeps the registry order, merges duplicated types and rejects anything the registry does not know.
// A selection without items (null) takes every item the family lists at export time but its excluded_items;
// an empty list takes none. Selections of the same type add up.
export const resolveConfigPresetSelections = async (
  context: AuthContext,
  user: AuthUser,
  selections: ConfigPresetSelectionInput[],
): Promise<SelectedConfigPresetFamily[]> => {
  for (let i = 0; i < selections.length; i += 1) {
    const { type, items, excluded_items } = selections[i];
    await findAvailableConfigPresetFamily(context, type);
    if (items && excluded_items && excluded_items.length > 0) {
      throw FunctionalError('Excluded items require a selection of every item of the type', { type });
    }
  }
  const resolved: SelectedConfigPresetFamily[] = [];
  const families = getConfigPresetFamilies();
  for (let i = 0; i < families.length; i += 1) {
    const family = families[i];
    const familySelections = selections.filter(({ type }) => type === family.id);
    if (familySelections.length > 0) {
      const requestedIds = [...new Set(familySelections.flatMap(({ items }) => items ?? []))];
      let items = requestedIds.length > 0 ? await family.resolveItems(context, user, requestedIds, []) : [];
      const resolvedIds = new Set(items.map((item) => item.id));
      const unknownId = requestedIds.find((itemId) => !resolvedIds.has(itemId));
      if (unknownId) {
        throw FunctionalError('Unknown configuration preset item', { type: family.id, item: unknownId });
      }
      const exclusions = familySelections.filter(({ items: selectedItems }) => !selectedItems).map(({ excluded_items }) => excluded_items ?? []);
      if (exclusions.length > 0) {
        // Excluded only when every selection of all the items excludes it and no list selects it
        const [firstExclusion, ...otherExclusions] = exclusions;
        const excludedIds = firstExclusion.filter((itemId) => otherExclusions.every((ids) => ids.includes(itemId)) && !requestedIds.includes(itemId));
        items = await family.resolveItems(context, user, null, excludedIds);
      }
      if (items.length > 0) {
        resolved.push({ ...family, items });
      }
    }
  }
  if (resolved.length === 0) {
    throw FunctionalError('Select at least one configuration item to export');
  }
  return resolved;
};

const referenceKey = (type: string, id: string) => `${type}/${id}`;

// Adds, depth first, the items the selected ones depend on, whatever the selection excluded.
// The visited set stops on cycles; a dependency the registry cannot export fails the export, and so does one of a family the platform has no license for.
export const addConfigPresetDependencies = async (
  context: AuthContext,
  user: AuthUser,
  families: SelectedConfigPresetFamily[],
): Promise<SelectedConfigPresetFamily[]> => {
  const itemsByFamily = new Map(families.map((family) => [family.id, [...family.items]]));
  const visited = new Set(families.flatMap((family) => family.items.map((item) => referenceKey(family.id, item.id))));
  const pending = families.flatMap((family) => family.items.flatMap((item) => item.dependsOn ?? []));
  while (pending.length > 0) {
    const reference = pending.pop()!;
    if (!visited.has(referenceKey(reference.type, reference.id))) {
      visited.add(referenceKey(reference.type, reference.id));
      const family = getConfigPresetFamilies().find(({ id }) => id === reference.type);
      // The items of a family the platform cannot export are never read, a dependency on one included: the export is refused for its license
      if (family && !(await isConfigPresetFamilyAvailable(context, family))) {
        throw UnsupportedError('Enterprise edition is not enabled', { type: reference.type, item: reference.id });
      }
      const [item] = family ? await family.resolveItems(context, user, [reference.id], []) : [];
      if (!item) {
        throw FunctionalError('A configuration preset dependency cannot be exported', { type: reference.type, item: reference.id });
      }
      itemsByFamily.set(reference.type, [...(itemsByFamily.get(reference.type) ?? []), item]);
      pending.push(...(item.dependsOn ?? []));
    }
  }
  return getConfigPresetFamilies().filter((family) => itemsByFamily.has(family.id)).map((family) => ({
    ...family,
    items: itemsByFamily.get(family.id)!,
  }));
};

// For each exported item that has dependencies, under its type (`<group id>.<category id>`) and its id:
// the id of each dependency and the path of its file from the zip root. Registry order, then item order.
export const buildConfigPresetDependencies = (families: SelectedConfigPresetFamily[]) => {
  const files = new Map(families.flatMap((family) => family.items.map((item) => [
    referenceKey(family.id, item.id),
    [item.id, configPresetItemFilePath(family, item)] as const,
  ])));
  const dependencies: Record<string, Record<string, Record<string, string>>> = {};
  families.forEach((family) => family.items.filter((item) => (item.dependsOn ?? []).length > 0).forEach((item) => {
    const type = configPresetFamilyType(family);
    // The closure exported every dependency
    const itemDependencies = (item.dependsOn ?? []).map((reference) => files.get(referenceKey(reference.type, reference.id))!);
    dependencies[type] = { ...dependencies[type], [item.id]: Object.fromEntries(itemDependencies) };
  }));
  return dependencies;
};

// Called by the garbage collection manager. A failed deletion does not stop the others: the next run retries it.
// Lists the export folders only: the pending imports and the import history have their own retention (see the import domain).
export const deleteExpiredConfigPresetExports = async (context: AuthContext, user: AuthUser) => {
  try {
    const notModifiedSince = new Date(Date.now() - CONFIG_PRESET_EXPORT_RETENTION_MS).toISOString();
    const expiredFiles = await allFilesForPaths(context, user, [CONFIG_PRESET_EXPORT_PATH], { notModifiedSince });
    for (let i = 0; i < expiredFiles.length; i += 1) {
      const fileId = expiredFiles[i].id;
      try {
        await deleteFile(context, user, fileId);
      } catch (err) {
        logApp.warn('[CONFIG PRESET] Failed to delete an expired export', { cause: err, file_id: fileId });
      }
    }
  } catch (err) {
    logApp.warn('[CONFIG PRESET] Failed to delete expired exports', { cause: err });
  }
};

// Content of metadata.json
interface ConfigPresetMetadata {
  openCTI_version: string;
  generated_at: string;
  bundle_name: string | null;
}

const writeConfigPresetZip = async (
  context: AuthContext,
  user: AuthUser,
  families: SelectedConfigPresetFamily[],
  zipPath: string,
  metadataBase: Pick<ConfigPresetMetadata, 'generated_at' | 'bundle_name'>,
): Promise<ConfigPresetExportSummary> => {
  const archive = new ZipArchive();
  // Readable by the platform user only
  const output = fs.createWriteStream(zipPath, { mode: 0o600 });
  const written = new Promise<void>((resolve, reject) => {
    output.on('close', resolve);
    output.on('error', reject);
    archive.on('error', reject);
  });
  // A stream error can happen while the items are exported, before written is awaited: never an unhandled rejection,
  // and the remaining items are not exported
  let streamError: unknown;
  written.catch((err) => {
    streamError = err;
  });
  archive.pipe(output);
  // The platform must be able to read its own export: the import refuses a bundle whose entries add up to more than its limit once extracted
  let extractedSize = 0;
  const append = (content: string | Buffer, name: string) => {
    extractedSize += Buffer.byteLength(content);
    if (extractedSize > CONFIG_PRESET_IMPORT_MAX_TOTAL_SIZE) {
      throw FunctionalError('The export is too large to be imported back, select fewer items', { limit: CONFIG_PRESET_IMPORT_MAX_TOTAL_SIZE, size: extractedSize });
    }
    archive.append(content, { name });
  };
  // The import reads a JSON entry up to its own limit, whatever the size of the bundle: a bigger one is an export it could not read back.
  // The files an item carries have their own limit, checked when they are read.
  const appendJson = (content: string, name: string) => {
    const size = Buffer.byteLength(content);
    if (size > CONFIG_PRESET_IMPORT_MAX_ENTRY_SIZE) {
      throw FunctionalError('The export is too large to be imported back, select fewer items', { limit: CONFIG_PRESET_IMPORT_MAX_ENTRY_SIZE, size, name });
    }
    append(content, name);
  };
  try {
    const counts: Record<string, number> = {};
    for (let i = 0; i < families.length; i += 1) {
      const family = families[i];
      counts[family.id] = 0;
      for (let j = 0; j < family.items.length; j += 1) {
        if (streamError) {
          throw streamError;
        }
        const item = family.items[j];
        const file = await exportConfigPresetItem(context, user, family, item);
        appendJson(JSON.stringify(file, null, 2), configPresetItemFilePath(family, item));
        // The attachment of the item (the values of an exclusion list) as it is stored, next to its JSON
        if (item.attachment) {
          append(await item.attachment.read(context, user), configPresetItemAttachmentPath(family, item.attachment));
        }
        counts[family.id] += 1;
      }
    }
    const metadata: ConfigPresetMetadata = {
      openCTI_version: PLATFORM_VERSION,
      generated_at: metadataBase.generated_at,
      bundle_name: metadataBase.bundle_name,
    };
    appendJson(JSON.stringify(metadata, null, 2), CONFIG_PRESET_METADATA_FILE);
    appendJson(JSON.stringify(buildConfigPresetDependencies(families), null, 2), CONFIG_PRESET_DEPENDENCIES_FILE);
    // Awaited together: when the output fails, the archive is no longer drained and finalize never resolves
    await Promise.all([archive.finalize(), written]);
    // Attached files can hardly be compressed: the zip itself must be small enough for the import to take it
    const { size } = await fs.promises.stat(zipPath);
    if (size > CONFIG_PRESET_IMPORT_MAX_ZIP_SIZE) {
      throw FunctionalError('The export is too large to be imported back, select fewer items', { limit: CONFIG_PRESET_IMPORT_MAX_ZIP_SIZE, size });
    }
    return {
      entity_types: families.map((family) => family.id),
      counts,
      // The bundle ids of the items written in the zip: families in registry order; in a family, the selected items then their dependencies
      items: Object.fromEntries(families.map((family) => [family.id, family.items.map((item) => item.id)])),
    };
  } catch (err) {
    // The original error is the one reported, a stream error caused by the abort is ignored
    archive.abort();
    output.destroy();
    // Wait for the file to be closed, otherwise it could be created after the caller removed it
    await finished(output).catch(() => undefined);
    throw err;
  }
};

export const configPresetExport = async (
  context: AuthContext,
  user: AuthUser,
  selections: ConfigPresetSelectionInput[],
  bundleName?: string | null,
): Promise<LoadedFile> => {
  if (!isUserHasCapability(user, BYPASS)) {
    throw ForbiddenAccess();
  }
  if (getDraftContext(context, user)) {
    throw UnsupportedError('Cannot export configuration presets in draft');
  }
  const families = await addConfigPresetDependencies(context, user, await resolveConfigPresetSelections(context, user, selections));
  const generatedAt = new Date();
  const sanitizedBundleName = sanitizeBundleName(bundleName);
  const fileName = buildConfigPresetFileName(generatedAt, sanitizedBundleName);
  // Each export in its own folder, like support packages
  const exportFolder = `${CONFIG_PRESET_EXPORT_PATH}/${crypto.randomUUID()}`;
  const tmpZipPath = path.join(os.tmpdir(), `opencti-config-preset-${crypto.randomUUID()}.zip`);
  try {
    const summary = await writeConfigPresetZip(context, user, families, tmpZipPath, {
      generated_at: generatedAt.toISOString(),
      bundle_name: sanitizedBundleName,
    });
    const { upload } = await uploadToStorage(
      context,
      user,
      exportFolder,
      { createReadStream: () => fs.createReadStream(tmpZipPath), filename: fileName },
      { noTriggerImport: true, meta: { description: 'Configuration preset export' } },
    );
    // The zip is already stored: if the publication fails, the export stays as an orphan until
    // the garbage collection manager removes it once expired
    await publishUserAction({
      user,
      event_type: 'command',
      event_access: 'administration',
      event_scope: 'export',
      context_data: {
        path: exportFolder,
        file_name: upload.name,
        input: summary,
      },
    });
    addConfigPresetExportCount();
    return upload;
  } finally {
    await fs.promises.rm(tmpZipPath, { force: true }).catch((err) => {
      logApp.warn('[CONFIG PRESET] Failed to remove the temporary export file', { cause: err, tmpZipPath });
    });
  }
};
