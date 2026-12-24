import crypto from 'node:crypto';
import { logApp } from '../../../config/conf';
import { FunctionalError } from '../../../config/errors';
import { downloadFile } from '../../../database/raw-file-storage';
import { deleteFile, type FileUploadData, loadFile, type LoadedFile, uploadToStorage } from '../../../database/file-storage';
import type { AuthContext, AuthUser } from '../../../types/user';
import type {
  ConfigPresetImportExpected,
  ConfigPresetImportItem,
  ConfigPresetImportItemConnection,
  ConfigPresetImportPreview,
  ConfigPresetImportRun,
  ConfigPresetImportRunKind as GraphqlRunKind,
  ConfigPresetImportRunStatus as GraphqlRunStatus,
  ConfigPresetImportType,
  QueryConfigPresetImportItemsArgs,
} from '../../../generated/graphql';
import type { ConfigImportMode } from '../../configImport/configImport-types';
import { allFilesForPaths } from '../../internal/document/document-domain';
import { CONFIG_PRESET_HISTORY_PATH, CONFIG_PRESET_IMPORT_PATH } from '../../internal/document/document-types';
import type { ConfigPresetFamilyDefinition } from '../configPreset-types';
import { configPresetFamilyType, getConfigPresetFamilies, isConfigPresetFamilyAvailable } from '../configPreset-registry';
import { CONFIG_PRESET_FIRST_PAGE_SIZE } from '../export/configPreset-export-domain';
import {
  type ConfigPresetImportRunKind,
  type ConfigPresetImportRunState,
  type ConfigPresetImportRunTools,
  dropConfigPresetImportRunsOfUser,
  readConfigPresetImportRunResult,
  readConfigPresetImportRunState,
  startConfigPresetImportRun,
} from './configPreset-import-run';
import {
  checkConfigPresetImportAccess,
  CONFIG_PRESET_RESULT_STATUSES,
  configPresetImportMode,
  getConfigPresetFamilyDefaultMode,
  getConfigPresetFamilyModes,
  getConfigPresetPlatformId,
  detachConfigPresetImportContext,
  throwIfConfigPresetRequestAborted,
} from './configPreset-import-utils';
import { applyConfigPresetImportEvent, checkConfigPresetImportNotApplying } from './configPreset-import-session-domain';
import { dropConfigPresetImportCacheOfUser, getConfigPresetImportIndex, getConfigPresetImportSnapshot, setConfigPresetImportIndex } from './configPreset-import-cache';
import {
  CONFIG_PRESET_IMPORT_MAX_ZIP_SIZE,
  type ConfigPresetItemKey,
  limitStream,
  readConfigPresetBundle,
  createConfigPresetBundleSnapshot,
  restoreConfigPresetBundle,
  readStreamWithLimit,
  resolveBundleDependencies,
} from './configPreset-import-bundle';
import { computeIncompatibleConfigPresetItem } from './configPreset-import-version';
import {
  CONFIG_PRESET_CODE_INCOMPATIBLE_VERSION,
  CONFIG_PRESET_REASON_ENTERPRISE_EDITION_REQUIRED,
  CONFIG_PRESET_REASON_FILE_MISSING,
  type ConfigPresetBundle,
  type ConfigPresetBundleItem,
  type ConfigPresetComputedItem,
  type ConfigPresetImportCredentials,
  type ConfigPresetImportIndex,
  type ConfigPresetImportPlan,
  recordConfigPresetTarget,
} from './configPreset-import-types';
import {
  type ConfigPresetImportLog,
  describeConfigPresetItemShape,
  endConfigPresetImportLog,
  logConfigPresetImportFailure,
  recordConfigPresetImportBundle,
  recordConfigPresetImportItem,
  recordConfigPresetImportStep,
  startConfigPresetImportLog,
} from './configPreset-import-log';

const fileMissing = () => FunctionalError('The uploaded file no longer exists', { reason: CONFIG_PRESET_REASON_FILE_MISSING });

// One pending upload per user: the previous ones are deleted, a failed deletion never fails the upload
const deleteOtherUploads = async (context: AuthContext, user: AuthUser, keepId: string) => {
  try {
    const files = await allFilesForPaths(context, user, [CONFIG_PRESET_IMPORT_PATH], { creator_id: user.id });
    for (let i = 0; i < files.length; i += 1) {
      if (files[i].id !== keepId) {
        try {
          await deleteFile(context, user, files[i].id, { forceDelete: true });
        } catch (err) {
          logApp.warn('[CONFIG PRESET] Failed to delete a previous import upload', { cause: err, file_id: files[i].id });
        }
      }
    }
  } catch (err) {
    logApp.warn('[CONFIG PRESET] Failed to list the previous import uploads', { cause: err });
  }
};

// An upload that was never imported is not kept: a wizard session is a matter of minutes. The history (the report and the zip it
// was made from) is what an administrator may want to download again, so it is kept longer.
export const CONFIG_PRESET_IMPORT_UPLOAD_RETENTION_MS = 24 * 60 * 60 * 1000;
export const CONFIG_PRESET_IMPORT_HISTORY_RETENTION_MS = 30 * 24 * 60 * 60 * 1000;

const deleteExpiredFiles = async (context: AuthContext, user: AuthUser, path: string, retentionMs: number) => {
  try {
    const notModifiedSince = new Date(Date.now() - retentionMs).toISOString();
    const expiredFiles = await allFilesForPaths(context, user, [path], { notModifiedSince });
    for (let i = 0; i < expiredFiles.length; i += 1) {
      try {
        await deleteFile(context, user, expiredFiles[i].id, { forceDelete: true });
      } catch (err) {
        logApp.warn('[CONFIG PRESET] Failed to delete an expired import file', { cause: err, file_id: expiredFiles[i].id });
      }
    }
  } catch (err) {
    logApp.warn('[CONFIG PRESET] Failed to delete the expired import files', { cause: err, path });
  }
};

// Called by the garbage collection manager. A failed deletion does not stop the others: the next run retries it.
// A session whose pending zip is gone reads it as a missing file and goes back to the upload.
export const deleteExpiredConfigPresetImportFiles = async (context: AuthContext, user: AuthUser) => {
  await deleteExpiredFiles(context, user, CONFIG_PRESET_IMPORT_PATH, CONFIG_PRESET_IMPORT_UPLOAD_RETENTION_MS);
  await deleteExpiredFiles(context, user, CONFIG_PRESET_HISTORY_PATH, CONFIG_PRESET_IMPORT_HISTORY_RETENTION_MS);
};

export const configPresetImportUpload = async (context: AuthContext, user: AuthUser, file: Promise<FileUploadData>): Promise<LoadedFile> => {
  checkConfigPresetImportAccess(context, user);
  // Refused before anything is stored: the deletion of the previous uploads would delete the zip being imported
  await checkConfigPresetImportNotApplying(context, user);
  const { createReadStream, filename } = await file;
  const { upload } = await uploadToStorage(
    context,
    user,
    `${CONFIG_PRESET_IMPORT_PATH}/${crypto.randomUUID()}`,
    { createReadStream: () => limitStream(createReadStream(), CONFIG_PRESET_IMPORT_MAX_ZIP_SIZE), filename },
    { noTriggerImport: true, meta: { description: 'Configuration preset import' } },
  );
  try {
    await applyConfigPresetImportEvent(context, user, 'UPLOAD', { platform_id: await getConfigPresetPlatformId(context), file_id: upload.id });
  } catch (err) {
    await deleteFile(context, user, upload.id, { forceDelete: true }).catch((deleteErr) => logApp.warn('[CONFIG PRESET] Failed to delete a refused upload', { cause: deleteErr }));
    throw err;
  }
  await deleteOtherUploads(context, user, upload.id);
  // What was kept of the previous zip is of no use any more
  dropConfigPresetImportCacheOfUser(user.id);
  await dropConfigPresetImportRunsOfUser(user.id);
  return upload;
};

// The stored zip of the calling user: the path and the creator are checked on the resolved id, as loadFile
// matches case-insensitively and does not check the creator
export const loadConfigPresetImportZip = async (context: AuthContext, user: AuthUser, fileId: string): Promise<Buffer> => {
  const file = await loadFile(context, user, fileId, { dontThrow: true });
  const resolvedId = file?.internal_id ?? file?.id;
  if (!file || !resolvedId?.startsWith(`${CONFIG_PRESET_IMPORT_PATH}/`) || file.metaData.creator_id !== user.id) {
    throw fileMissing();
  }
  const stream = await downloadFile(resolvedId);
  if (!stream) {
    throw fileMissing();
  }
  return readStreamWithLimit(stream, CONFIG_PRESET_IMPORT_MAX_ZIP_SIZE, () => FunctionalError('The configuration bundle is too large', { reason: 'bundle_refused' }));
};

// The bundle of an uploaded zip. The preview and the dry runs read it through the snapshot kept for a few minutes (the zip is not read again),
// the import reads the zip itself (fresh): what it writes is read from the file as it is when it runs, never from what was kept.
// Hit or miss, the bundle comes from the snapshot: both give the same one.
export const readConfigPresetImportBundle = async (
  context: AuthContext,
  user: AuthUser,
  fileId: string,
  { fresh = false }: { fresh?: boolean } = {},
): Promise<ConfigPresetBundle> => {
  checkConfigPresetImportAccess(context, user);
  const openZip = () => loadConfigPresetImportZip(context, user, fileId);
  if (fresh) {
    return readConfigPresetBundle(await openZip());
  }
  // The snapshot is shared by the requests that ask for it while it is read: its read is not the one of the first of them, which can be
  // cancelled (and is, when the dialog closes) while another one waits for it
  const readZip = () => loadConfigPresetImportZip(detachConfigPresetImportContext(context), user, fileId);
  const snapshot = await getConfigPresetImportSnapshot(user.id, fileId, async () => createConfigPresetBundleSnapshot(await readZip()));
  return restoreConfigPresetBundle(snapshot, openZip);
};

// Whether the platform can use each family of the items, by family id. Read once for a computation, so that its items and its types agree
export const getConfigPresetFamiliesAvailability = async (context: AuthContext, items: ConfigPresetBundleItem[]) => {
  const families = getConfigPresetFamilies().filter((family) => items.some((item) => item.type === family.id));
  return new Map(await Promise.all(families.map(async (family) => [family.id, await isConfigPresetFamilyAvailable(context, family)] as const)));
};

// What the importer of the family decides for an item. A family that requires the Enterprise Edition skips its items on a platform
// without it. Without isAvailable the platform is read at each call: the real import computes each item just before it writes it,
// and a license applied since the preview is taken into account.
export const computeConfigPresetItem = async (
  context: AuthContext,
  user: AuthUser,
  family: ConfigPresetFamilyDefinition,
  item: ConfigPresetBundleItem,
  plan: ConfigPresetImportPlan,
  mode: ConfigImportMode,
  isAvailable?: boolean,
): Promise<ConfigPresetComputedItem> => {
  const incompatible = computeIncompatibleConfigPresetItem(family, item);
  if (incompatible) {
    // Not written: the items that depend on it never get the local item with its bundle id (a group the local role)
    recordConfigPresetTarget(plan, item.type, item.id, null);
    return incompatible;
  }
  // The importer of a family the platform cannot import is never called: it may read through domain functions that refuse without
  // the Enterprise Edition, and what it would validate or find is of no use. The item is named after its family.
  if (!(isAvailable ?? await isConfigPresetFamilyAvailable(context, family))) {
    return { label: family.label, translatable: true, exists: false, conflict: false, status: 'skipped', reason: CONFIG_PRESET_REASON_ENTERPRISE_EDITION_REQUIRED };
  }
  return family.importer!.compute(context, user, item, plan, mode);
};

// Lets the importers that have a prepare read, in one query per family, what their items need: only the families the platform can use
// (the importer of another one is never called), and only the ones that have items. A family whose read fails does not stop the others:
// it leaves nothing read ahead (the contract of prepare), the next ones still read theirs, so that none keeps what an earlier call read
// (a slice before, in a real import). The first error is thrown once every family is prepared.
export const prepareConfigPresetItems = async (
  context: AuthContext,
  user: AuthUser,
  items: ConfigPresetBundleItem[],
  plan: ConfigPresetImportPlan,
  availability: Map<string, boolean>,
  // How far the preparation has got, from 0 to 1, as the importers tell it
  onProgress?: (fraction: number) => void,
  // The logs of a preview or a dry run: told which family failed
  log?: ConfigPresetImportLog,
) => {
  const families = getConfigPresetFamilies().filter((family) => family.importer?.prepare && availability.get(family.id));
  let failure: { error: unknown } | undefined;
  for (let i = 0; i < families.length; i += 1) {
    const familyItems = items.filter((item) => item.type === families[i].id);
    if (familyItems.length > 0) {
      plan.onPrepared = (done, total) => onProgress?.((i + done / total) / families.length);
      const familyStartedAt = performance.now();
      try {
        await families[i].importer!.prepare!(context, user, familyItems, plan);
      } catch (error) {
        logConfigPresetImportFailure(log, context, 'The items of a family could not be read ahead', error, {
          family: families[i].id,
          family_items: familyItems.length,
          family_ms: Math.round(performance.now() - familyStartedAt),
        });
        failure ??= { error };
      } finally {
        plan.onPrepared = undefined;
      }
    }
  }
  if (failure) {
    throw failure.error;
  }
};

// The counterpart of prepareConfigPresetItems, at the end of a real import: the importers that have a finalize run it once, for the
// families that had items. Whatever they do (a refresh of an index) never fails the import: it is logged.
export const finalizeConfigPresetItems = async (
  context: AuthContext,
  user: AuthUser,
  items: ConfigPresetBundleItem[],
  plan: ConfigPresetImportPlan,
  availability: Map<string, boolean>,
) => {
  const families = getConfigPresetFamilies().filter((family) => family.importer?.finalize && availability.get(family.id));
  for (let i = 0; i < families.length; i += 1) {
    if (items.some((item) => item.type === families[i].id)) {
      try {
        await families[i].importer!.finalize!(context, user, plan);
      } catch (err) {
        logApp.warn('[CONFIG PRESET] The end of the import of a family failed', { cause: err, family: families[i].id });
      }
    }
  }
};

// What the preparation weighs in the computation of a big bundle (the labels are looked up in batches before any item is computed), and how
// often the items tell how far they have got
const COMPUTE_PREPARE_SHARE = 0.65;
const PROGRESS_EVERY = 500;

// compute of every item, required dependencies first: reads only, the plan records what would be created
// modes: the mode of each item, defaultMode for the items that have none (the one of their family when absent: the preview, the dependencies)
// availability: the families the platform can use, when the caller has read it already
export const computeConfigPresetItems = async (
  context: AuthContext,
  user: AuthUser,
  items: ConfigPresetBundleItem[],
  { modes = new Map(), availability, defaultMode, credentials = new Map(), serviceAccounts = new Map(), onProgress, log }: {
    modes?: Map<string, ConfigImportMode>;
    availability?: Map<string, boolean>;
    // How far the computation has got, from 0 to 1: the preparation is about two thirds of it, the items the rest
    onProgress?: (fraction: number) => void;
    defaultMode?: ConfigImportMode;
    credentials?: ConfigPresetImportCredentials;
    serviceAccounts?: Map<string, string>;
    // The logs of a preview or a dry run: the time per type, and the item a failure comes from
    log?: ConfigPresetImportLog;
  } = {},
): Promise<{ item: ConfigPresetBundleItem; computed: ConfigPresetComputedItem }[]> => {
  const familiesAvailability = availability ?? await getConfigPresetFamiliesAvailability(context, items);
  const plan: ConfigPresetImportPlan = {
    created: new Set(),
    themeNames: new Set(),
    releasedThemeNames: new Set(),
    emailTemplateNames: new Set(),
    roleIds: new Set(),
    groupIds: new Set(),
    groupNames: new Map(),
    roleSensitiveRights: new Map(),
    plannedMarkings: new Map(),
    targets: new Map(),
    connectorNames: new Set(),
    fintelDesignNames: new Set(),
    renamedFintelDesignIds: new Set(),
    fintelTemplateNames: new Set(),
    renamedFintelTemplateIds: new Set(),
    credentials,
    serviceAccounts,
  };
  const prepareStartedAt = performance.now();
  await prepareConfigPresetItems(context, user, items, plan, familiesAvailability, (fraction) => onProgress?.(fraction * COMPUTE_PREPARE_SHARE), log);
  recordConfigPresetImportStep(log, 'prepare_ms', prepareStartedAt);
  onProgress?.(COMPUTE_PREPARE_SHARE);
  const computeStartedAt = performance.now();
  const results: { item: ConfigPresetBundleItem; computed: ConfigPresetComputedItem }[] = [];
  const families = getConfigPresetFamilies();
  for (let i = 0; i < items.length; i += 1) {
    const item = items[i];
    if (i % PROGRESS_EVERY === 0) {
      onProgress?.(COMPUTE_PREPARE_SHARE + (1 - COMPUTE_PREPARE_SHARE) * (i / items.length));
    }
    const family = families.find(({ id }) => id === item.type)!;
    const mode = configPresetImportMode(modes, item.type, item.id, defaultMode ?? getConfigPresetFamilyDefaultMode(family));
    try {
      throwIfConfigPresetRequestAborted(context);
    } catch (err) {
      recordConfigPresetImportStep(log, 'compute_ms', computeStartedAt);
      // Cut between two items: the next one never started, so none is named
      logConfigPresetImportFailure(log, context, 'The request was cut between two items of the bundle', err, { computed_items: `${i}/${items.length}` });
      throw err;
    }
    const itemStartedAt = performance.now();
    let computed: ConfigPresetComputedItem;
    try {
      computed = await computeConfigPresetItem(context, user, family, item, plan, mode, familiesAvailability.get(family.id));
    } catch (err) {
      recordConfigPresetImportStep(log, 'compute_ms', computeStartedAt);
      // The shape of the item, never its values: a configuration can hold credentials
      logConfigPresetImportFailure(log, context, 'An item of the bundle could not be computed', err, {
        item_type: item.type,
        item_id: item.id,
        item_path: item.path,
        item_mode: mode,
        item_ms: Math.round(performance.now() - itemStartedAt),
        position: `${i + 1}/${items.length}`,
        item_shape: describeConfigPresetItemShape(item.configuration),
      });
      throw err;
    }
    recordConfigPresetImportItem(log, item, performance.now() - itemStartedAt, computed.exists);
    results.push({ item, computed });
  }
  recordConfigPresetImportStep(log, 'compute_ms', computeStartedAt);
  return results;
};

const pageInfoOf = (globalCount: number, hasNextPage = false) => ({ startCursor: '', endCursor: '', hasNextPage, hasPreviousPage: false, globalCount });

// The types of the computed items, in registry order, each with its items: what already exists, the values they would write
// and their required dependencies. A family the platform cannot import is locked, without its items.
// Shared by the preview of the wizard and the one of a partial import: every item is listed, the wizard pages some types afterwards.
export const buildConfigPresetImportTypes = (
  bundle: ConfigPresetBundle,
  results: { item: ConfigPresetBundleItem; computed: ConfigPresetComputedItem }[],
  availability: Map<string, boolean>,
): ConfigPresetImportType[] => {
  const defaultThemeId = bundle.items.find((item) => item.type === 'platform')?.configuration.default_theme as { standard_id?: string } | null | undefined;
  const families = getConfigPresetFamilies().filter((family) => results.some(({ item }) => item.type === family.id));
  // The position of each item of the bundle by its path, read once: a search of the whole bundle for each item is the square of its size
  const itemIndexByPath = new Map(bundle.items.map((item, index) => [item.path, index]));
  return families.map((family) => {
    // The items of a family the platform cannot import are not shown: the dialog shows the type as locked
    const items = !availability.get(family.id) ? [] : results.filter(({ item }) => item.type === family.id).map(({ item, computed }) => {
      const dependencyPaths = Object.values(bundle.dependencies[configPresetFamilyType(family)]?.[item.id] ?? {});
      return {
        key: item.id,
        label: computed.label,
        translatable: computed.translatable,
        // The default theme is the one the platform item points to; any other default is said by the item itself
        isDefault: computed.isDefault ?? (family.id === 'branding' && defaultThemeId?.standard_id === item.id),
        exists: computed.exists,
        existsAsDefault: computed.existsAsDefault ?? false,
        conflict: computed.conflict,
        fields: computed.fields ?? [],
        isEnabled: computed.isEnabled ?? null,
        credentials: computed.credentials ?? [],
        serviceAccountRequired: computed.serviceAccountRequired ?? false,
        incompatibility: computed.code === CONFIG_PRESET_CODE_INCOMPATIBLE_VERSION ? computed.reason : null,
        // In the order of the bundle, each dependency once; one that is not in the bundle is not listed
        dependsOn: [...new Set(dependencyPaths.flatMap((path) => itemIndexByPath.get(path) ?? []))]
          .sort((a, b) => a - b)
          .map((index) => ({ type: bundle.items[index].type, key: bundle.items[index].id })),
      };
    });
    return {
      key: family.id,
      label: family.label,
      description: family.description,
      group: { key: family.group.id, label: family.group.label },
      lockedByEnterpriseEdition: !availability.get(family.id),
      modes: getConfigPresetFamilyModes(family),
      defaultMode: getConfigPresetFamilyDefaultMode(family),
      items,
      itemsPageInfo: pageInfoOf(items.length),
      conflictsCount: items.filter(({ conflict }) => conflict).length,
      incompatibleCount: items.filter(({ incompatibility }) => incompatibility !== null).length,
    };
  });
};

// A type with more items than this is listed page by page, when its family allows it (importPaged)
export const CONFIG_PRESET_IMPORT_PAGED_FROM = 200;
// What a paged type lists in the preview: the next pages come from configPresetImportItems
export const CONFIG_PRESET_IMPORT_FIRST_PAGE_SIZE = CONFIG_PRESET_FIRST_PAGE_SIZE;
const CONFIG_PRESET_IMPORT_DEFAULT_PAGE_SIZE = 25;
const CONFIG_PRESET_IMPORT_MAX_PAGE_SIZE = 200;

// What reading the zip weighs in the preview of a bundle that is not kept yet
const PREVIEW_READ_SHARE = 0.25;

// The types of the bundle that are listed page by page, the ones whose items a dry run does not return. Decided from the bundle and the
// families alone, nothing is computed: the preview and the dry run ask the same question, and a dry run never needs what the preview kept.
// A family asks the user for nothing when it allows paging (importPaged): a credential, a service account and a mode are chosen item by
// item in the dialog, which needs those items in hand.
// availability: the families the platform can use, for the families of the bundle (a locked family lists no item)
export const listPagedConfigPresetImportTypes = (bundle: ConfigPresetBundle, availability: Map<string, boolean>): Set<string> => {
  const counts = new Map<string, number>();
  bundle.items.forEach(({ type }) => counts.set(type, (counts.get(type) ?? 0) + 1));
  return new Set(getConfigPresetFamilies()
    .filter((family) => family.importPaged
      && availability.get(family.id) === true
      && getConfigPresetFamilyModes(family).length <= 1
      && (counts.get(family.id) ?? 0) > CONFIG_PRESET_IMPORT_PAGED_FROM)
    .map(({ id }) => id));
};

// The preview of a bundle: every type, a paged one with its first page only. The index holds all the items of the paged types.
// Reads the platform for each item of the bundle once: this is what the preview costs.
const computeConfigPresetImportPreviewTypes = async (
  context: AuthContext,
  user: AuthUser,
  bundle: ConfigPresetBundle,
  log: ConfigPresetImportLog,
  onProgress?: (fraction: number) => void,
) => {
  const keys: ConfigPresetItemKey[] = bundle.items;
  const ordered = resolveBundleDependencies(bundle, keys);
  const availability = await getConfigPresetFamiliesAvailability(context, ordered);
  const results = await computeConfigPresetItems(context, user, ordered, { availability, onProgress, log });
  const buildStartedAt = performance.now();
  const pagedTypes = listPagedConfigPresetImportTypes(bundle, availability);
  const index: ConfigPresetImportIndex = new Map();
  // What the import would do with each item when everything is selected, with the default modes and no credential: the rows of a paged type
  // show it (a dry run does not return them), and for the other types it is the result of the first dry run of a new upload, which the
  // wizard does not need to send
  const expected = new Map(results.map(({ item, computed }) => [`${item.type}/${item.id}`, { status: CONFIG_PRESET_RESULT_STATUSES[computed.status] as ConfigPresetImportExpected['status'], reason: computed.reason ?? null, code: computed.code ?? null }]));
  const types = buildConfigPresetImportTypes(bundle, results, availability).map((built) => {
    const items = built.items.map((item) => ({ ...item, expected: expected.get(`${built.key}/${item.key}`) ?? null }));
    const type = { ...built, items };
    if (!pagedTypes.has(type.key)) {
      return type;
    }
    index.set(type.key, items);
    return { ...type, items: items.slice(0, CONFIG_PRESET_IMPORT_FIRST_PAGE_SIZE), itemsPageInfo: pageInfoOf(items.length, true) };
  });
  recordConfigPresetImportStep(log, 'build_ms', buildStartedAt);
  return { types, index };
};

// What a preview run keeps in Redis: the preview the wizard shows, and the index of the paged types its pages are read from
interface ConfigPresetImportPreviewRunResult {
  preview: ConfigPresetImportPreview;
  index: [string, ConfigPresetImportItem[]][];
}

// The reason of a page asked while the preview of its file is still computed: the wizard follows the run, then asks again
export const CONFIG_PRESET_REASON_PREVIEW_RUNNING = 'preview_running';

// The items of the zip per family, with what already exists, the values they would write and their required dependencies, and the index of
// the paged types. Reads the zip (through the snapshot) and the platform for each item: this is what the preview costs.
export const computeConfigPresetImportPreview = async (
  context: AuthContext,
  user: AuthUser,
  fileId: string,
  { runId, onProgress }: ConfigPresetImportRunTools,
): Promise<ConfigPresetImportPreviewRunResult> => {
  const log = startConfigPresetImportLog(context, user, 'preview', fileId, runId);
  // Reading the zip is the first quarter, checking the items against the platform the rest
  const bundle = await readConfigPresetImportBundle(context, user, fileId);
  recordConfigPresetImportBundle(log, bundle);
  recordConfigPresetImportStep(log, 'read_ms', log.startedAt);
  onProgress(PREVIEW_READ_SHARE);
  const { types, index } = await computeConfigPresetImportPreviewTypes(context, user, bundle, log, (fraction) => {
    onProgress(PREVIEW_READ_SHARE + (1 - PREVIEW_READ_SHARE) * fraction);
  });
  endConfigPresetImportLog(log);
  return {
    preview: {
      bundle_name: bundle.metadata.bundle_name,
      openCTI_version: bundle.metadata.openCTI_version,
      generated_at: bundle.metadata.generated_at,
      types,
      ignored: bundle.ignored,
    },
    index: [...index.entries()],
  };
};

// The state of a run as the API gives it: the same values, typed with the enums of the schema
export const toGraphqlRun = (state: ConfigPresetImportRunState): ConfigPresetImportRun => ({
  ...state,
  kind: state.kind as GraphqlRunKind,
  status: state.status as GraphqlRunStatus,
});

// Starts the preview of the file in the background, or answers the one that runs or is done for it (unless restart)
export const startConfigPresetImportPreview = async (
  context: AuthContext,
  user: AuthUser,
  fileId: string,
  { restart = false }: { restart?: boolean } = {},
): Promise<ConfigPresetImportRunState> => {
  checkConfigPresetImportAccess(context, user);
  return startConfigPresetImportRun(context, user, {
    kind: 'PREVIEW',
    fileId,
    reuse: !restart,
    meta: { restart },
    compute: (runContext, tools) => computeConfigPresetImportPreview(runContext, user, fileId, tools),
  });
};

export const findConfigPresetImportRun = async (context: AuthContext, user: AuthUser, fileId: string, kind: ConfigPresetImportRunKind | GraphqlRunKind) => {
  checkConfigPresetImportAccess(context, user);
  const state = await readConfigPresetImportRunState(context, user, kind as ConfigPresetImportRunKind, fileId);
  return state ? toGraphqlRun(state) : null;
};

export const configPresetImportPreviewStart = async (context: AuthContext, user: AuthUser, fileId: string, restart: boolean) => {
  return toGraphqlRun(await startConfigPresetImportPreview(context, user, fileId, { restart }));
};

export const findConfigPresetImportPreviewResult = async (context: AuthContext, user: AuthUser, fileId: string, runId: string) => {
  checkConfigPresetImportAccess(context, user);
  const result = await readConfigPresetImportRunResult<ConfigPresetImportPreviewRunResult>(context, user, 'PREVIEW', fileId, runId);
  return result?.preview ?? null;
};

// The error of a preview that failed, for a page that needs it: the front reads the same reason as on the run
const runFailure = (state: ConfigPresetImportRunState) => {
  return FunctionalError(state.error_message ?? 'The preview of the configuration bundle failed', { reason: state.error_reason ?? undefined });
};

// The index of a file: the one of the preview run followed for it. A node reads it from the result of the run the first time, and keeps it.
// No preview, or one that was lost: one is started and waited for a few seconds, so that a small bundle is paged at once after
// the run expired. A preview still running is refused with preview_running: the wizard follows it and asks again.
const loadConfigPresetImportIndex = async (context: AuthContext, user: AuthUser, fileId: string): Promise<ConfigPresetImportIndex> => {
  let state = await readConfigPresetImportRunState(context, user, 'PREVIEW', fileId);
  // A failed preview is not computed again: its failure (too large, an invalid bundle) would come back the same
  if (!state || state.status === 'LOST') {
    state = await startConfigPresetImportPreview(context, user, fileId, { restart: true });
  }
  if (state.status === 'FAILED') {
    throw runFailure(state);
  }
  if (state.status !== 'DONE') {
    throw FunctionalError('The preview of the configuration bundle is being computed', { reason: CONFIG_PRESET_REASON_PREVIEW_RUNNING, run_id: state.run_id });
  }
  const { run_id: runId } = state;
  const kept = getConfigPresetImportIndex(user.id, fileId, runId);
  if (kept) {
    return kept;
  }
  // Kept at once, so that the pages that ask while it is read share it; a read that fails is not kept
  const reading = readConfigPresetImportRunResult<ConfigPresetImportPreviewRunResult>(context, user, 'PREVIEW', fileId, runId).then((result) => {
    if (!result) {
      throw FunctionalError('The preview of the configuration bundle was replaced', { reason: CONFIG_PRESET_REASON_PREVIEW_RUNNING });
    }
    return new Map(result.index);
  });
  setConfigPresetImportIndex(user.id, fileId, runId, reading);
  return reading;
};

// One page of the items of a paged type, searched and filtered in memory: nothing is computed, the preview did. The cursor is the position
// of the last item of the page among the matching ones.
export const findConfigPresetImportItems = async (
  context: AuthContext,
  user: AuthUser,
  { file_id: fileId, type, first, after, search, ids, excludedIds, conflictsOnly }: QueryConfigPresetImportItemsArgs,
): Promise<ConfigPresetImportItemConnection> => {
  checkConfigPresetImportAccess(context, user);
  if (!getConfigPresetFamilies().some((family) => family.id === type)) {
    throw FunctionalError('Unknown configuration preset type', { type });
  }
  const items = (await loadConfigPresetImportIndex(context, user, fileId)).get(type);
  if (!items) {
    throw FunctionalError('The type is not listed page by page', { type });
  }
  const idSet = ids ? new Set(ids) : null;
  const excludedSet = excludedIds && excludedIds.length > 0 ? new Set(excludedIds) : null;
  const needle = search?.trim().toLowerCase();
  const matching = items.filter((item) => {
    return (!idSet || idSet.has(item.key))
      && (!excludedSet || !excludedSet.has(item.key))
      && (!conflictsOnly || item.conflict)
      && (!needle || item.label.toLowerCase().includes(needle));
  });
  const offset = Math.max(0, Number.parseInt(after ?? '', 10) || 0);
  const size = Math.min(Math.max(first ?? CONFIG_PRESET_IMPORT_DEFAULT_PAGE_SIZE, 1), CONFIG_PRESET_IMPORT_MAX_PAGE_SIZE);
  const edges = matching.slice(offset, offset + size).map((node, position) => ({ cursor: String(offset + position + 1), node }));
  return {
    edges,
    pageInfo: {
      startCursor: edges[0]?.cursor ?? '',
      endCursor: edges[edges.length - 1]?.cursor ?? '',
      hasNextPage: offset + size < matching.length,
      hasPreviousPage: offset > 0,
      globalCount: matching.length,
    },
  };
};
