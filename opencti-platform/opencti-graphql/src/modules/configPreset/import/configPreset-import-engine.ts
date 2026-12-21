import { logApp } from '../../../config/conf';
import { FunctionalError } from '../../../config/errors';
import { getSettings, setPlatformBootstrapStatus } from '../../../domain/settings';
import { findAllEntitySettings } from '../../entitySetting/entitySetting-domain';
import type { BasicStoreEntityEntitySetting } from '../../entitySetting/entitySetting-types';
import type { AuthContext, AuthUser } from '../../../types/user';
import type { ConfigImportMode, ConfigImportStatus } from '../../configImport/configImport-types';
import type { ConfigPresetItemCredentialsInput, ConfigPresetItemServiceAccountInput, ConfigPresetSelectionInput, ResolversTypes } from '../../../generated/graphql';
import { getConfigPresetFamilies } from '../configPreset-registry';
import {
  checkConfigPresetImportAccess,
  checkConfigPresetItemModes,
  CONFIG_PRESET_RESULT_STATUSES,
  configPresetFamilyDefaultModes,
  configPresetImportMode,
  configPresetImportModes,
  findConfigPresetFamily,
  pickConfigPresetTypeItems,
  publishConfigPresetImportAction,
  reloadConfigPresetImportUser,
  toConfigPresetItemOptions,
} from './configPreset-import-utils';
import {
  computeConfigPresetItem,
  computeConfigPresetItems,
  finalizeConfigPresetItems,
  getConfigPresetFamiliesAvailability,
  listPagedConfigPresetImportTypes,
  prepareConfigPresetItems,
  readConfigPresetImportBundle,
  toGraphqlRun,
} from './configPreset-import-domain';
import { resolveBundleDependencies } from './configPreset-import-bundle';
import {
  type ConfigPresetImportLog,
  endConfigPresetImportLog,
  endConfigPresetImportFamilyTimings,
  recordConfigPresetImportBundle,
  recordConfigPresetImportItemTiming,
  recordConfigPresetImportStep,
  startConfigPresetImportLog,
  startConfigPresetImportTimings,
} from './configPreset-import-log';
import { dropConfigPresetImportCacheOfUser } from './configPreset-import-cache';
import {
  type ConfigPresetImportRunTools,
  dropConfigPresetImportRunsOfUser,
  readConfigPresetImportRunResult,
  readConfigPresetImportRunState,
  startConfigPresetImportRun,
} from './configPreset-import-run';
import { writeConfigPresetImportReport } from './configPreset-import-report';
import { withConfigPresetImportLock } from './configPreset-import-lock';
import { endConfigPresetImportRunning, findConfigPresetImportRunning, startConfigPresetImportRunning } from './configPreset-import-running';
import { createConfigPresetImportResultWriter } from './configPreset-import-result-writer';
import { CONFIG_PRESET_IMPORT_CONCURRENCY, runConfigPresetImportPool } from './configPreset-import-pool';
import {
  applyConfigPresetImportEvent,
  applyConfigPresetImportRunEvent,
  findConfigPresetImportSession,
  readConfigPresetImportSession,
  toSessionSelections,
} from './configPreset-import-session-domain';
import type { ConfigPresetImportCounts, ConfigPresetImportItemResult, ConfigPresetImportResultStatus } from './configPreset-import-session';
import { countConfigPresetImportItemsByType } from './configPreset-import-session';
import {
  CONFIG_PRESET_REASON_BUNDLE_REFUSED,
  CONFIG_PRESET_REASON_FILE_MISSING,
  type ConfigPresetBundle,
  type ConfigPresetBundleItem,
  type ConfigPresetComputedItem,
  type ConfigPresetItemOptions,
  type ConfigPresetImportPlan,
  configPresetPlanKey,
} from './configPreset-import-types';

export interface ConfigPresetImportOutput {
  results: ConfigPresetImportItemResult[];
  report_id: string | null;
  settings: ResolversTypes['Settings'] | null;
  entity_settings: BasicStoreEntityEntitySetting[] | null;
}

// naming: the label of the item as its importer computed it; an item that was not computed (a stopped import) is named by its key
// The result of an item, as the import and the session store it; a failed one without naming is named after its key
export const toConfigPresetImportResult = (
  item: ConfigPresetBundleItem,
  status: ConfigImportStatus,
  reason?: string,
  naming?: { label: string; translatable: boolean; code?: string },
): ConfigPresetImportItemResult => ({
  type: item.type,
  key: item.id,
  status: CONFIG_PRESET_RESULT_STATUSES[status],
  reason: reason ?? null,
  code: naming?.code ?? null,
  label: naming?.label ?? item.id,
  translatable: naming?.translatable ?? false,
});

// Computes then writes one item of the bundle and returns its result. An item of a family the platform cannot apply (Enterprise Edition)
// is skipped, so it never reaches apply. An error of the item, whether it is read or written, fails this item and is not thrown: the
// next items go on. Only a refused bundle is thrown, it stops the import. Shared by every import that writes items of a bundle
// (the wizard, the partial import).
export const importConfigPresetItem = async (
  context: AuthContext,
  user: AuthUser,
  item: ConfigPresetBundleItem,
  plan: ConfigPresetImportPlan,
  mode: ConfigImportMode,
): Promise<ConfigPresetImportItemResult> => {
  const family = getConfigPresetFamilies().find(({ id }) => id === item.type)!;
  let computed: ConfigPresetComputedItem | undefined;
  try {
    computed = await computeConfigPresetItem(context, user, family, item, plan, mode);
    if (computed.status === 'failed' || computed.status === 'skipped') {
      return toConfigPresetImportResult(item, computed.status, computed.reason, computed);
    }
    const applied = await family.importer!.apply(context, user, item, computed, mode, plan);
    const { status, reason } = typeof applied === 'object' ? applied : { status: applied || computed.status, reason: computed.reason };
    return toConfigPresetImportResult(item, status, reason, computed);
  } catch (err) {
    // A bundle that cannot be read to the end (an attachment above the extracted size limit) stops the import: the next items would be
    // read the same way. Thrown to the caller, which stops: the wizard fails the remaining items, a partial import too
    if ((err as { extensions?: { data?: { reason?: string } } }).extensions?.data?.reason === CONFIG_PRESET_REASON_BUNDLE_REFUSED) {
      throw err;
    }
    // The item was not written (a theme, a role): the items that depend on it fail with it
    const key = configPresetPlanKey(item.type, item.id);
    plan.created.delete(key);
    if (plan.targets?.has(key)) {
      plan.targets.set(key, null);
    }
    return toConfigPresetImportResult(item, 'failed', err instanceof Error ? err.message : String(err), computed);
  }
};

const COUNT_KEYS: Record<ConfigPresetImportResultStatus, keyof ConfigPresetImportCounts> = {
  CREATED: 'created',
  OVERWRITTEN: 'overwritten',
  SKIPPED: 'skipped',
  FAILED: 'failed',
};

export const countConfigPresetImportResults = (results: ConfigPresetImportItemResult[]): ConfigPresetImportCounts => {
  const counts: ConfigPresetImportCounts = { created: 0, overwritten: 0, skipped: 0, failed: 0 };
  results.forEach(({ status }) => {
    counts[COUNT_KEYS[status]] += 1;
  });
  return counts;
};

// The items of the selection in the bundle, then their required dependencies from dependencies.json: the selection sent
// by the frontend is not trusted, and dependencies come first
const resolveImportItems = (bundle: ConfigPresetBundle, selections: ConfigPresetSelectionInput[]): ConfigPresetBundleItem[] => {
  const selected: ConfigPresetBundleItem[] = [];
  selections.forEach(({ type, items, excluded_items: excluded, item_modes: itemModes }) => {
    const family = findConfigPresetFamily(type);
    checkConfigPresetItemModes(family, itemModes);
    pickConfigPresetTypeItems(bundle, type, items, excluded).forEach((item) => {
      if (!selected.includes(item)) {
        selected.push(item);
      }
    });
  });
  if (selected.length === 0) {
    throw FunctionalError('Select at least one configuration item to import');
  }
  return resolveBundleDependencies(bundle, selected);
};

const toOutput = (results: { item: ConfigPresetBundleItem; computed: ConfigPresetComputedItem }[]) => {
  return results.map(({ item, computed }) => toConfigPresetImportResult(item, computed.status, computed.reason, computed));
};

// Reads only: what the import would do, nothing is written, no session change, no audit event.
// The items of the types that are listed page by page are computed, and not returned: there can be tens of thousands, and the rows of a page
// carry their own expected result (see ConfigPresetImportItem.expected). Which types they are is decided from the bundle, as the preview
// does: nothing the preview kept is needed, a dry run on another node or after the cache expired computes its selection only.
const dryRun = async (
  context: AuthContext,
  user: AuthUser,
  bundle: ConfigPresetBundle,
  items: ConfigPresetBundleItem[],
  modes: Map<string, ConfigImportMode>,
  itemOptions: ConfigPresetItemOptions,
  log: ConfigPresetImportLog,
  onProgress?: (fraction: number) => void,
): Promise<ConfigPresetImportOutput> => {
  // Read once for the bundle: the items computed and the paged types agree on what the platform can use
  const availability = await getConfigPresetFamiliesAvailability(context, bundle.items);
  const computed = await computeConfigPresetItems(context, user, items, { modes, availability, log, onProgress, ...itemOptions });
  const buildStartedAt = performance.now();
  const results = toOutput(computed);
  const pagedTypes = listPagedConfigPresetImportTypes(bundle, availability);
  const output = { results: results.filter(({ type }) => !pagedTypes.has(type)), report_id: null, settings: null, entity_settings: null };
  recordConfigPresetImportStep(log, 'build_ms', buildStartedAt);
  return output;
};

// The dry run of a selection: reads the bundle through the snapshot the preview kept. No lock: a dry run writes nothing and runs even while
// an import is in progress. tools: the run of the wizard that computes it, when it is one
const computeConfigPresetImportDryRun = async (
  context: AuthContext,
  user: AuthUser,
  fileId: string,
  selections: ConfigPresetSelectionInput[],
  itemOptions: ConfigPresetItemOptions,
  tools?: ConfigPresetImportRunTools,
): Promise<ConfigPresetImportOutput> => {
  const log = startConfigPresetImportLog(context, user, 'dry_run', fileId, tools?.runId);
  const bundle = await readConfigPresetImportBundle(context, user, fileId, { fresh: false });
  const items = resolveImportItems(bundle, selections);
  recordConfigPresetImportBundle(log, bundle);
  recordConfigPresetImportStep(log, 'read_ms', log.startedAt);
  const output = await dryRun(context, user, bundle, items, configPresetImportModes(selections), itemOptions, log, tools?.onProgress);
  endConfigPresetImportLog(log);
  return output;
};

// Starts the dry run of the selection in the background, replacing the one followed for the file: each change of the selection is a new
// one. The credentials and the service accounts are given to the computation only: neither the state nor the result in Redis holds them.
export const startConfigPresetImportDryRun = async (
  context: AuthContext,
  user: AuthUser,
  fileId: string,
  selections: ConfigPresetSelectionInput[],
  itemCredentials: ConfigPresetItemCredentialsInput[],
  itemServiceAccounts: ConfigPresetItemServiceAccountInput[],
) => {
  checkConfigPresetImportAccess(context, user);
  const itemOptions = toConfigPresetItemOptions(itemCredentials, itemServiceAccounts);
  // The preview of the file lives as long as its selection changes: the pages of its paged types are read from it, and a user who works on
  // the selection for more than its TTL would otherwise find it gone. Reading it renews it.
  await readConfigPresetImportRunState(context, user, 'PREVIEW', fileId)
    .catch((err) => logApp.warn('[CONFIG PRESET] The preview of the file could not be renewed', { cause: err, user_id: user.id, file_id: fileId }));
  const state = await startConfigPresetImportRun(context, user, {
    kind: 'DRY_RUN',
    fileId,
    meta: { selected_types: selections.length },
    compute: async (runContext, tools) => {
      const output = await computeConfigPresetImportDryRun(runContext, user, fileId, selections, itemOptions, tools);
      return output.results;
    },
  });
  return toGraphqlRun(state);
};

// The expected results of the dry run, once it is done; null when it is not the one followed any more, is not done or expired
export const findConfigPresetImportDryRunResult = async (context: AuthContext, user: AuthUser, fileId: string, runId: string) => {
  checkConfigPresetImportAccess(context, user);
  return readConfigPresetImportRunResult<ConfigPresetImportItemResult[]>(context, user, 'DRY_RUN', fileId, runId);
};

// The items read ahead together by a real import (of the wizard, or partial): what a slice needs is read once, before its first item
export const CONFIG_PRESET_IMPORT_SLICE_SIZE = 500;
const CONFIG_PRESET_IMPORT_LOCK_LOST = 'Import stopped: lock lost';

const realImport = async (
  context: AuthContext,
  user: AuthUser,
  lock: { signal: AbortSignal },
  fileId: string,
  bundle: ConfigPresetBundle,
  items: ConfigPresetBundleItem[],
  selections: ConfigPresetSelectionInput[],
  itemOptions: ConfigPresetItemOptions,
  // Called once the session is applying: what fails from then on is told by the session, not thrown to the caller
  onStarted?: () => void,
): Promise<ConfigPresetImportOutput> => {
  const session = await readConfigPresetImportSession(context, user);
  // The import is on the pending zip of the session: another upload since (another tab) made this file missing
  if (!session || session.file_id !== fileId) {
    throw FunctionalError('The uploaded file no longer exists', { reason: CONFIG_PRESET_REASON_FILE_MISSING });
  }
  const startedAt = new Date().toISOString();
  // The session records what runs: the selection sent, plus the required dependencies added
  const sessionSelections = toSessionSelections(selections);
  items.forEach((item) => {
    if (!sessionSelections.some(({ type, items: ids }) => type === item.type && (ids === null || ids.includes(item.id)))) {
      const existing = sessionSelections.find(({ type, items: ids }) => type === item.type && ids !== null);
      if (existing) {
        existing.items = [...(existing.items ?? []), item.id];
      } else {
        sessionSelections.push({ type: item.type, items: [item.id], excluded_items: null });
      }
    }
  });
  // In this order: the lock (taken by the caller), the running record, then the applying transition with the same started_at
  await startConfigPresetImportRunning(context, user, startedAt, items.length);
  try {
    // A second real import while the session is applying is refused by the transition
    await applyConfigPresetImportEvent(context, user, 'START', {
      started_at: startedAt,
      total: items.length,
      type_totals: countConfigPresetImportItemsByType(items),
      selections: sessionSelections,
    });
  } catch (err) {
    await endConfigPresetImportRunning(user, startedAt, false);
    throw err;
  }
  logApp.info('[CONFIG PRESET] Import started', { user_id: user.id, file_id: fileId, total: items.length });
  onStarted?.();
  // Where the time goes: one line per family, then the read-ahead and the whole import on the last line
  const importStartedAt = performance.now();
  // The results by item position, written to the session and the running record by batch
  const writer = createConfigPresetImportResultWriter(context, user, startedAt);
  const { results } = writer;
  const timings = startConfigPresetImportTimings({ user_id: user.id, file_id: fileId }, () => writer.stats);
  let prepareMs = 0;
  const importContext = context;
  // deferRefresh: the importers write without waiting for the search index to refresh, and refresh it once at the end (finalize below)
  const plan: ConfigPresetImportPlan = { created: new Set(), targets: new Map(), emailTemplateNames: new Set(), deferRefresh: true, ...itemOptions };
  const modes = configPresetImportModes(selections);
  const familyDefaultModes = configPresetFamilyDefaultModes();
  // Why the import stopped before the end, when it did: a lost lock, or an unexpected error between two items
  let stopReason: string | null = null;
  let availability: Map<string, boolean> | undefined;
  try {
    availability = await getConfigPresetFamiliesAvailability(importContext, items);
    const familyAvailability = availability;
    // Re-read before each item: losing BYPASS, or the account, stops the import
    const processItem = async (index: number) => {
      const item = items[index];
      const runUser = await reloadConfigPresetImportUser(importContext, user);
      const importedAt = performance.now();
      const result = await importConfigPresetItem(importContext, runUser, item, plan, configPresetImportMode(modes, item.type, item.id, familyDefaultModes.get(item.type)));
      recordConfigPresetImportItemTiming(timings, item.type, importedAt, performance.now() - importedAt);
      // A failed write of the results stops the import, as an unexpected error between two items
      await writer.set(index, result);
    };
    // A lost lock aborts its signal and throws nothing: checked before each item, the items in progress finish
    const lockLost = () => lock.signal.aborted;
    for (let sliceStart = 0; sliceStart < items.length && !stopReason; sliceStart += CONFIG_PRESET_IMPORT_SLICE_SIZE) {
      const sliceEnd = Math.min(sliceStart + CONFIG_PRESET_IMPORT_SLICE_SIZE, items.length);
      if (lockLost()) {
        stopReason = CONFIG_PRESET_IMPORT_LOCK_LOST;
      } else {
        // What the items of a slice need is read before the first of them, in one query per family, not one per item. The platform is
        // read as late as the slice, so what the earlier slices wrote is in it: the items of a slice all end before the next one is read.
        const prepareAt = performance.now();
        try {
          await prepareConfigPresetItems(importContext, user, items.slice(sliceStart, sliceEnd), plan, familyAvailability);
        } catch (err) {
          // A read ahead that fails (a search timeout) does not stop the import: the families whose read failed have nothing read ahead
          // in the plan, and their items look up what they need one by one, as without it. An item whose lookup fails too fails alone.
          logApp.warn('[CONFIG PRESET] The items of the import could not be read ahead, they are looked up one by one', { cause: err, from: sliceStart });
        } finally {
          prepareMs += performance.now() - prepareAt;
        }
        // The items of a slice, family by family in the order of the bundle: a family depends on the ones before it (groups on roles,
        // dashboards on labels). Inside a family that allows it, several items are written at once; the others one at a time.
        let runStart = sliceStart;
        while (runStart < sliceEnd && !stopReason) {
          const { type } = items[runStart];
          let runEnd = runStart;
          while (runEnd < sliceEnd && items[runEnd].type === type) {
            runEnd += 1;
          }
          const indexes = Array.from({ length: runEnd - runStart }, (_, i) => runStart + i);
          const family = getConfigPresetFamilies().find(({ id }) => id === type);
          await runConfigPresetImportPool(
            indexes,
            family?.concurrent ? CONFIG_PRESET_IMPORT_CONCURRENCY : 1,
            (index) => configPresetPlanKey(items[index].type, family?.importer?.concurrencyKey?.(items[index], plan) ?? items[index].id),
            lockLost,
            processItem,
          );
          if (lockLost() && writer.count() < items.length) {
            stopReason = CONFIG_PRESET_IMPORT_LOCK_LOST;
          } else if (items[runEnd]?.type !== type) {
            // The results of a family are written before the next family starts: its line tells its own bookkeeping
            await writer.flush();
            endConfigPresetImportFamilyTimings(timings);
          }
          runStart = runEnd;
        }
      }
    }
  } catch (err) {
    if (writer.count() === 0) {
      // An error before the first item: back to the draft, with the error, which the wizard shows (the import answered once it was applying).
      // A failure here is only logged.
      const reason = (err as { extensions?: { data?: { reason?: unknown } } })?.extensions?.data?.reason;
      const abortError = { reason: typeof reason === 'string' ? reason : null, message: err instanceof Error ? err.message : String(err) };
      await applyConfigPresetImportRunEvent(importContext, user, startedAt, 'ABORT', abortError)
        .catch((abortErr) => logApp.error('[CONFIG PRESET] The import session could not go back to the draft', { cause: abortErr }));
      await endConfigPresetImportRunning(user, startedAt, false);
      throw err;
    }
    logApp.error('[CONFIG PRESET] The import was stopped by an unexpected error', { cause: err });
    stopReason = err instanceof Error ? err.message : String(err);
  }
  endConfigPresetImportFamilyTimings(timings);
  // Whether it ended or stopped: what the items wrote with a deferred refresh is made searchable once, before the report and the end
  if (availability) {
    await finalizeConfigPresetItems(importContext, user, items, plan, availability);
  }
  if (stopReason) {
    // The items with no result are failed with the reason, in the results and, best effort, in the session. A loop over the positions:
    // the results array can have holes, that length and forEach do not see.
    for (let i = 0; i < items.length; i += 1) {
      if (results[i] === undefined) {
        await writer.set(i, toConfigPresetImportResult(items[i], 'failed', stopReason))
          .catch((writeErr) => logApp.warn('[CONFIG PRESET] The results of stopped items could not be written in the session', { cause: writeErr }));
      }
    }
  }
  // What is left is written before the end of the session; a failure is only logged
  await writer.close();
  const outcome = stopReason ? 'STOPPED' : 'COMPLETED';
  // Completed once every selected item has been processed, whatever the failures, and only on a platform with a pending status
  if (!stopReason) {
    try {
      const { platform_bootstrap_status: bootstrapStatus } = (await getSettings(importContext)) as { platform_bootstrap_status?: string };
      if (bootstrapStatus === 'pending') {
        await setPlatformBootstrapStatus(importContext, user, 'completed');
      }
    } catch (err) {
      logApp.warn('[CONFIG PRESET] The platform bootstrap status could not be set to completed', { cause: err });
    }
  }
  const counts = countConfigPresetImportResults(results);
  const report = await writeConfigPresetImportReport(importContext, user, fileId, {
    user_id: user.id,
    started_at: startedAt,
    ended_at: new Date().toISOString(),
    bundle: bundle.metadata,
    items: results.map(({ translatable: _translatable, ...result }) => ({ ...result, label: result.label ?? result.key })),
    outcome: stopReason ? 'stopped' : 'completed',
  });
  // The session leaves applying before the lock is released, otherwise its owner would read it as interrupted while the engine ends.
  // A failure here never replaces the result: the session stays applying and the lock is released anyway.
  await applyConfigPresetImportRunEvent(importContext, user, startedAt, 'FINISH', { outcome, counts, report_id: report.reportId })
    .catch((finishErr) => logApp.error('[CONFIG PRESET] The end of the import could not be written in the session', { cause: finishErr }));
  // Then the record is deleted and last_finished_at written, then the caller releases the lock
  await endConfigPresetImportRunning(user, startedAt, true);
  // The settings were written whether the report was or not: the import is audited either way, with a file only when there is one
  await publishConfigPresetImportAction(user, { file_id: report.reportId, path: report.folder, file_name: report.fileName, input: { counts } });
  const durationMs = Math.round(performance.now() - importStartedAt);
  logApp.info('[CONFIG PRESET] Import finished', { user_id: user.id, file_id: fileId, outcome, counts, duration_ms: durationMs, prepare_ms: Math.round(prepareMs) });
  // The import is over and audited: failing to read what it wrote must not fail it. The front store then learns the values with the next read.
  try {
    // getSettings is untyped (JS), some fields of Settings are resolved by its field resolvers
    const settings = await getSettings(importContext) as unknown as ResolversTypes['Settings'];
    return { results, report_id: report.reportId, settings, entity_settings: await findAllEntitySettings(importContext, user) };
  } catch (err) {
    logApp.warn('[CONFIG PRESET] The settings written by the import could not be read back', { cause: err });
    return { results, report_id: report.reportId, settings: null, entity_settings: null };
  }
};

// The real import of the selection, under the platform-wide lock. It goes on if the browser disconnects: its context is detached from the request.
const runConfigPresetImport = (
  context: AuthContext,
  user: AuthUser,
  fileId: string,
  selections: ConfigPresetSelectionInput[],
  itemOptions: ConfigPresetItemOptions,
  onStarted?: () => void,
): Promise<ConfigPresetImportOutput> => {
  const engineContext: AuthContext = { ...context, requestAbortSignal: undefined };
  // The lock is taken first, before the zip is read and before any session read: a second import is refused at once
  return withConfigPresetImportLock(engineContext, async (lock) => {
    try {
      // The import reads the zip itself, never the snapshot the preview kept: it writes what the file holds
      const bundle = await readConfigPresetImportBundle(engineContext, user, fileId, { fresh: true });
      const items = resolveImportItems(bundle, selections);
      return await realImport(engineContext, user, lock, fileId, bundle, items, selections, itemOptions, onStarted);
    } finally {
      // What the import wrote changes what the preview says: the next one is computed again
      dropConfigPresetImportCacheOfUser(user.id);
      await dropConfigPresetImportRunsOfUser(user.id);
    }
  }, async (ctx) => (await findConfigPresetImportRunning(ctx, user)).running?.name);
};

// Applies the selected items of the pending zip one by one, required dependencies first, and returns the result of each:
// the expected result for a dry run. A failed item never stops the next one. A real import runs under a platform-wide lock.
// Holds the request as long as the import lasts: the wizard uses startConfigPresetImport.
export const configPresetImport = async (
  context: AuthContext,
  user: AuthUser,
  fileId: string,
  selections: ConfigPresetSelectionInput[],
  isDryRun: boolean,
  itemCredentials: ConfigPresetItemCredentialsInput[] = [],
  itemServiceAccounts: ConfigPresetItemServiceAccountInput[] = [],
): Promise<ConfigPresetImportOutput> => {
  checkConfigPresetImportAccess(context, user);
  const itemOptions = toConfigPresetItemOptions(itemCredentials, itemServiceAccounts);
  if (isDryRun) {
    return computeConfigPresetImportDryRun(context, user, fileId, selections, itemOptions);
  }
  return runConfigPresetImport(context, user, fileId, selections, itemOptions);
};

// Starts the real import and answers once the session is applying, within seconds whatever the size of the bundle: the wizard follows the
// session. What is refused before (an import that runs, a file that is gone, a selection that cannot be imported) is thrown here. What fails
// after is in the session: back to the draft with its abort_error before the first item, else finished with the items that failed, or
// interrupted when the node dies.
export const startConfigPresetImport = async (
  context: AuthContext,
  user: AuthUser,
  fileId: string,
  selections: ConfigPresetSelectionInput[],
  itemCredentials: ConfigPresetItemCredentialsInput[],
  itemServiceAccounts: ConfigPresetItemServiceAccountInput[],
) => {
  checkConfigPresetImportAccess(context, user);
  const itemOptions = toConfigPresetItemOptions(itemCredentials, itemServiceAccounts);
  let isStarted = false;
  let markStarted!: () => void;
  const started = new Promise<void>((resolve) => {
    markStarted = resolve;
  });
  const running = runConfigPresetImport(context, user, fileId, selections, itemOptions, () => {
    isStarted = true;
    markStarted();
  });
  // Once started, nobody waits for it any more: an error is logged, the session holds the outcome
  running.catch((err) => {
    if (isStarted) {
      logApp.error('[CONFIG PRESET] The import failed after it started', { cause: err, user_id: user.id, file_id: fileId });
    }
  });
  await Promise.race([started, running]);
  return findConfigPresetImportSession(context, user);
};
