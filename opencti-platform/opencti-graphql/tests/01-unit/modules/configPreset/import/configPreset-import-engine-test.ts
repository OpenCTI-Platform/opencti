import { beforeEach, describe, expect, it, vi } from 'vitest';

vi.mock('../../../../../src/domain/settings', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../../../../../src/domain/settings')>()),
  getSettings: vi.fn(async () => ({ platform_bootstrap_status: 'completed' })),
  setPlatformBootstrapStatus: vi.fn(async () => undefined),
}));
vi.mock('../../../../../src/listener/UserActionListener', () => ({ publishUserAction: vi.fn(async () => undefined) }));
vi.mock('../../../../../src/modules/entitySetting/entitySetting-domain', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../../../../../src/modules/entitySetting/entitySetting-domain')>()),
  findAllEntitySettings: vi.fn(async () => []),
}));
vi.mock('../../../../../src/modules/user/user-domain', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../../../../../src/modules/user/user-domain')>()),
  resolveUserByIdFromCache: vi.fn(),
}));
vi.mock('../../../../../src/modules/user/role-import', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../../../../../src/modules/user/role-import')>()),
  importRole: vi.fn(),
}));
vi.mock('../../../../../src/modules/rule/rule-import', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../../../../../src/modules/rule/rule-import')>()),
  importConfigPresetRule: vi.fn(),
  isRuleEngineEnabled: vi.fn(async () => true),
}));
vi.mock('../../../../../src/modules/configPreset/import/configPreset-import-domain', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../../../../../src/modules/configPreset/import/configPreset-import-domain')>()),
  readConfigPresetImportBundle: vi.fn(),
}));
// Nothing is kept: no preview ran
vi.mock('../../../../../src/modules/configPreset/import/configPreset-import-cache', () => ({
  dropConfigPresetImportCacheOfUser: vi.fn(),
  getConfigPresetImportIndex: vi.fn(() => undefined),
  setConfigPresetImportIndex: vi.fn(),
}));
vi.mock('../../../../../src/modules/configPreset/import/configPreset-import-report', () => ({
  writeConfigPresetImportReport: vi.fn(async () => ({ reportId: 'report-id', folder: 'config_preset/history', fileName: 'report.json' })),
}));
vi.mock('../../../../../src/modules/configPreset/import/configPreset-import-lock', () => ({
  withConfigPresetImportLock: vi.fn(async (_context: unknown, run: (lock: { signal: AbortSignal }) => unknown) => run({ signal: new AbortController().signal })),
}));
vi.mock('../../../../../src/modules/configPreset/import/configPreset-import-running', () => ({
  endConfigPresetImportRunning: vi.fn(async () => undefined),
  findConfigPresetImportRunning: vi.fn(async () => ({})),
  startConfigPresetImportRunning: vi.fn(async () => undefined),
  updateConfigPresetImportRunning: vi.fn(async () => undefined),
}));
vi.mock('../../../../../src/modules/configPreset/import/configPreset-import-session-domain', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../../../../../src/modules/configPreset/import/configPreset-import-session-domain')>()),
  applyConfigPresetImportEvent: vi.fn(async () => undefined),
  applyConfigPresetImportRunEvent: vi.fn(async () => undefined),
  readConfigPresetImportSession: vi.fn(),
}));

import { resolveUserByIdFromCache } from '../../../../../src/modules/user/user-domain';
import { importRole, roleStandardId } from '../../../../../src/modules/user/role-import';
import { importConfigPresetRule, RULE_ACTIVATION_SCAN_REASON, RULE_ENGINE_DISABLED_REASON } from '../../../../../src/modules/rule/rule-import';
import { RULES_DECLARATION } from '../../../../../src/domain/rules';
import { groupStandardId } from '../../../../../src/modules/user/group-import';
import { bundleRefused } from '../../../../../src/modules/configPreset/import/configPreset-import-bundle';
import { CONFIG_PRESET_IMPORT_PAGED_FROM, readConfigPresetImportBundle } from '../../../../../src/modules/configPreset/import/configPreset-import-domain';
import { dropConfigPresetImportCacheOfUser } from '../../../../../src/modules/configPreset/import/configPreset-import-cache';
import {
  applyConfigPresetImportEvent,
  applyConfigPresetImportRunEvent,
  readConfigPresetImportSession,
} from '../../../../../src/modules/configPreset/import/configPreset-import-session-domain';
import { withConfigPresetImportLock } from '../../../../../src/modules/configPreset/import/configPreset-import-lock';
import { CONFIG_PRESET_IMPORT_CONCURRENCY } from '../../../../../src/modules/configPreset/import/configPreset-import-pool';
import { configPresetImport } from '../../../../../src/modules/configPreset/import/configPreset-import-engine';
import { CONFIG_PRESET_FAMILIES } from '../../../../../src/modules/configPreset/configPreset-registry';
import type { ConfigPresetBundle, ConfigPresetBundleItem } from '../../../../../src/modules/configPreset/import/configPreset-import-types';
import { ConfigImportMode } from '../../../../../src/modules/configImport/configImport-types';
import { BYPASS } from '../../../../../src/utils/access';
import type { AuthContext, AuthUser } from '../../../../../src/types/user';

const context = { source: 'test' } as AuthContext;
const user = { id: 'user-id', capabilities: [{ name: BYPASS }] } as AuthUser;
const FILE_ID = 'import/config_preset/bundle.zip';

const roleItem = (id: string): ConfigPresetBundleItem => ({ type: 'roles', id, path: 'security_access/roles/analyst.json', configuration: { name: 'Analyst' } });
const groupItem: ConfigPresetBundleItem = {
  type: 'groups',
  id: groupStandardId('SOC'),
  path: 'security_access/groups/soc.json',
  configuration: { name: 'SOC', roles: [{ standard_id: roleStandardId('Analyst'), name: 'Analyst' }], allowed_markings: [], default_marking: [], max_shareable_markings: [] },
};

const withBundle = (items: ConfigPresetBundleItem[]) => {
  const bundle: ConfigPresetBundle = { metadata: { openCTI_version: '7.0.0', generated_at: '2026-11-05T00:00:00.000Z', bundle_name: null }, items, dependencies: {}, ignored: [] };
  vi.mocked(readConfigPresetImportBundle).mockResolvedValue(bundle);
};

// The role imported as COPY, then its group: the role fails, so the group must not get the local role of the same name
const importInCopy = (roleId: string) => configPresetImport(context, user, FILE_ID, [
  { type: 'roles', item_modes: [{ key: roleId, mode: ConfigImportMode.Copy }] },
  { type: 'groups', item_modes: [{ key: groupItem.id, mode: ConfigImportMode.Copy }] },
], false);

beforeEach(() => {
  vi.mocked(resolveUserByIdFromCache).mockResolvedValue(user as never);
  vi.mocked(readConfigPresetImportSession).mockResolvedValue({ file_id: FILE_ID } as never);
  vi.mocked(importRole).mockReset();
});

describe('Config preset real import of a role in COPY and a group that depends on it', () => {
  it('fails the group when the role fails while it is written', async () => {
    const id = roleStandardId('Analyst');
    withBundle([roleItem(id), groupItem]);
    vi.mocked(importRole).mockImplementation(async (_context, _user, _configuration, { dryRun }) => {
      if (!dryRun) {
        throw new Error('Elasticsearch is unavailable');
      }
      return { status: 'created', exists: true, targetId: roleStandardId('Analyst (1)'), grantsSensitiveRights: false };
    });
    const { results } = await importInCopy(id);
    expect(results.map(({ type, status, reason }) => [type, status, reason])).toEqual([
      ['roles', 'FAILED', 'Elasticsearch is unavailable'],
      ['groups', 'FAILED', 'Roles could not be imported: Analyst'],
    ]);
  });

  it('fails the group when the role fails while it is computed', async () => {
    const id = roleStandardId('Analyst');
    withBundle([roleItem(id), groupItem]);
    vi.mocked(importRole).mockRejectedValue(new Error('Elasticsearch is unavailable'));
    const { results } = await importInCopy(id);
    expect(results.map(({ type, status }) => [type, status])).toEqual([['roles', 'FAILED'], ['groups', 'FAILED']]);
    expect(results[1].reason).toEqual('Roles could not be imported: Analyst');
  });

  it('fails the group when the bundle id of the role is not the standard id of its name', async () => {
    const id = roleStandardId('Analyst');
    withBundle([{ ...roleItem(id), configuration: { name: 'Hunter' } }, groupItem]);
    const { results } = await importInCopy(id);
    expect(results.map(({ type, status, reason }) => [type, status, reason])).toEqual([
      ['roles', 'FAILED', 'The standard id of the role does not match its name'],
      ['groups', 'FAILED', 'Roles could not be imported: Analyst'],
    ]);
    expect(importRole).not.toHaveBeenCalled();
  });

  it('fails the group when the role is skipped for the version it was exported with', async () => {
    const id = roleStandardId('Analyst');
    withBundle([{ ...roleItem(id), openCTI_version: '999.0.0' }, groupItem]);
    const { results } = await importInCopy(id);
    expect(results.map(({ type, status, code, reason }) => [type, status, code, reason])).toEqual([
      ['roles', 'SKIPPED', 'incompatible_version', 'Exported from a more recent platform: 999.0.0'],
      ['groups', 'FAILED', 'role_missing', 'Roles could not be imported: Analyst'],
    ]);
    expect(importRole).not.toHaveBeenCalled();
  });
});

describe('Config preset real import: what the items need is read a slice at a time', () => {
  const labelItems = (count: number): ConfigPresetBundleItem[] => Array.from({ length: count }, (_, i) => ({
    type: 'labels',
    id: `label--${i}`,
    path: `taxonomy/labels/label--${i}.json`,
    configuration: { value: `label ${i}` },
  }));
  const computedItem = { label: 'label', translatable: false, exists: false, conflict: false, status: 'created' as const };

  it('prepares 500 items before the first of them, and not before the whole import', async () => {
    withBundle(labelItems(1001));
    const labels = CONFIG_PRESET_FAMILIES.find(({ id }) => id === 'labels')!.importer!;
    const events: string[] = [];
    const prepare = vi.spyOn(labels, 'prepare').mockImplementation(async (_context, _user, items) => {
      events.push(`prepare ${items.length}`);
    });
    vi.spyOn(labels, 'compute').mockImplementation(async (_context, _user, item) => {
      events.push(item.id);
      return computedItem;
    });
    vi.spyOn(labels, 'apply').mockResolvedValue('created' as never);
    const { results } = await configPresetImport(context, user, FILE_ID, [{ type: 'labels' }], false);
    expect(results).toHaveLength(1001);
    expect(prepare).toHaveBeenCalledTimes(3);
    expect(prepare.mock.calls.map(([, , items]) => items.length)).toEqual([500, 500, 1]);
    // Before the first item of each slice, after the last of the one before; the same plan for every slice
    expect(events.indexOf('prepare 500')).toBe(0);
    expect(events.slice(0, 2)).toEqual(['prepare 500', 'label--0']);
    const secondSlice = events.indexOf('label--499') + 1;
    expect(events.slice(secondSlice, secondSlice + 2)).toEqual(['prepare 500', 'label--500']);
    expect(events[events.indexOf('label--999') + 1]).toBe('prepare 1');
    expect(prepare.mock.calls[0][3]).toBe(prepare.mock.calls[2][3]);
  });

  it('starts the session with the number of items of each type, in the order they are processed', async () => {
    const id = roleStandardId('Analyst');
    withBundle([roleItem(id), groupItem, ...labelItems(3)]);
    vi.mocked(importRole).mockResolvedValue({ status: 'created', exists: false, targetId: id, grantsSensitiveRights: false } as never);
    const labels = CONFIG_PRESET_FAMILIES.find(({ id: familyId }) => familyId === 'labels')!.importer!;
    vi.spyOn(labels, 'compute').mockResolvedValue(computedItem);
    vi.spyOn(labels, 'apply').mockResolvedValue(undefined);
    vi.mocked(applyConfigPresetImportEvent).mockClear();
    await configPresetImport(context, user, FILE_ID, [{ type: 'labels' }, { type: 'roles' }, { type: 'groups' }], false);
    const start = vi.mocked(applyConfigPresetImportEvent).mock.calls.find(([, , event]) => event === 'START')!;
    const { total, type_totals: typeTotals } = start[3] as { total: number; type_totals: { type: string; total: number }[] };
    expect(total).toBe(5);
    // The order the items are processed in, not the order of the bundle
    expect(typeTotals).toEqual([{ type: 'labels', total: 3 }, { type: 'roles', total: 1 }, { type: 'groups', total: 1 }]);
  });

  it('goes on when the read ahead of a slice fails: the items of the slice look up what they need, none fails for it', async () => {
    withBundle(labelItems(501));
    const labels = CONFIG_PRESET_FAMILIES.find(({ id }) => id === 'labels')!.importer!;
    const prepare = vi.spyOn(labels, 'prepare')
      .mockResolvedValueOnce(undefined)
      .mockRejectedValueOnce(new Error('search timeout'));
    vi.spyOn(labels, 'compute').mockResolvedValue(computedItem);
    const apply = vi.spyOn(labels, 'apply').mockResolvedValue(undefined);
    vi.spyOn(labels, 'finalize').mockResolvedValue(undefined);
    const { results } = await configPresetImport(context, user, FILE_ID, [{ type: 'labels' }], false);
    expect(prepare).toHaveBeenCalledTimes(2);
    expect(apply).toHaveBeenCalledTimes(501);
    expect(results.filter(({ status }) => status !== 'CREATED')).toEqual([]);
  });

  it('writes with a deferred refresh, and finalizes once after the last item, with the plan the items were written with', async () => {
    withBundle(labelItems(3));
    const labels = CONFIG_PRESET_FAMILIES.find(({ id }) => id === 'labels')!.importer!;
    const events: string[] = [];
    vi.spyOn(labels, 'prepare').mockResolvedValue(undefined);
    vi.spyOn(labels, 'compute').mockResolvedValue(computedItem);
    const apply = vi.spyOn(labels, 'apply').mockImplementation(async (_context, _user, item) => {
      events.push(`apply ${item.id}`);
    });
    const finalize = vi.spyOn(labels, 'finalize').mockImplementation(async () => {
      events.push('finalize');
    });
    await configPresetImport(context, user, FILE_ID, [{ type: 'labels' }], false);
    expect(events).toEqual(['apply label--0', 'apply label--1', 'apply label--2', 'finalize']);
    expect(apply.mock.calls[0][5].deferRefresh).toBe(true);
    expect(finalize.mock.calls[0][2]).toBe(apply.mock.calls[0][5]);
  });

  it('finalizes when the import stops, and the failure of a finalize does not fail the import', async () => {
    withBundle(labelItems(2));
    const labels = CONFIG_PRESET_FAMILIES.find(({ id }) => id === 'labels')!.importer!;
    vi.spyOn(labels, 'prepare').mockResolvedValue(undefined);
    vi.spyOn(labels, 'compute').mockResolvedValue(computedItem);
    vi.spyOn(labels, 'apply').mockImplementation(async (_context, _user, item) => {
      if (item.id === 'label--1') {
        throw bundleRefused('The configuration bundle is too large once extracted');
      }
    });
    const finalize = vi.spyOn(labels, 'finalize').mockRejectedValue(new Error('search down'));
    const { results } = await configPresetImport(context, user, FILE_ID, [{ type: 'labels' }], false);
    expect(finalize).toHaveBeenCalledTimes(1);
    expect(results.map(({ status }) => status)).toEqual(['CREATED', 'FAILED']);
  });

  it('writes nothing and finalizes nothing on a dry run', async () => {
    withBundle(labelItems(1));
    const labels = CONFIG_PRESET_FAMILIES.find(({ id }) => id === 'labels')!.importer!;
    vi.spyOn(labels, 'prepare').mockResolvedValue(undefined);
    vi.spyOn(labels, 'compute').mockResolvedValue(computedItem);
    const apply = vi.spyOn(labels, 'apply').mockResolvedValue(undefined);
    const finalize = vi.spyOn(labels, 'finalize').mockResolvedValue(undefined);
    await configPresetImport(context, user, FILE_ID, [{ type: 'labels' }], true);
    expect(apply).not.toHaveBeenCalled();
    expect(finalize).not.toHaveBeenCalled();
  });

  it('computes the items of a type listed page by page on a dry run, and does not return them: its rows carry their own', async () => {
    const count = CONFIG_PRESET_IMPORT_PAGED_FROM + 1;
    withBundle([...labelItems(count), roleItem(roleStandardId('Analyst'))]);
    const labels = CONFIG_PRESET_FAMILIES.find(({ id }) => id === 'labels')!.importer!;
    vi.spyOn(labels, 'prepare').mockResolvedValue(undefined);
    const compute = vi.spyOn(labels, 'compute').mockResolvedValue(computedItem);
    vi.mocked(importRole).mockResolvedValue({ status: 'created', exists: false, targetId: roleStandardId('Analyst'), grantsSensitiveRights: false });
    const { results } = await configPresetImport(context, user, FILE_ID, [{ type: 'labels' }, { type: 'roles' }], true);
    expect(compute).toHaveBeenCalledTimes(count);
    expect(results.map(({ type }) => type)).toEqual(['roles']);
  });

  it('computes only the selection on a dry run, with nothing kept by a preview: the paged types are known from the bundle', async () => {
    // The cache is mocked with nothing in it: a dry run that needed the index of the preview would compute every item of the bundle
    withBundle([...labelItems(CONFIG_PRESET_IMPORT_PAGED_FROM + 1), roleItem(roleStandardId('Analyst'))]);
    const labels = CONFIG_PRESET_FAMILIES.find(({ id }) => id === 'labels')!.importer!;
    const prepare = vi.spyOn(labels, 'prepare').mockResolvedValue(undefined);
    const compute = vi.spyOn(labels, 'compute').mockResolvedValue(computedItem);
    vi.mocked(importRole).mockResolvedValue({ status: 'created', exists: false, targetId: roleStandardId('Analyst'), grantsSensitiveRights: false });
    const { results } = await configPresetImport(context, user, FILE_ID, [{ type: 'roles' }], true);
    expect(prepare).not.toHaveBeenCalled();
    expect(compute).not.toHaveBeenCalled();
    expect(results.map(({ type }) => type)).toEqual(['roles']);
  });

  it('returns the results of every type on a dry run when none is listed page by page', async () => {
    withBundle(labelItems(3));
    const labels = CONFIG_PRESET_FAMILIES.find(({ id }) => id === 'labels')!.importer!;
    vi.spyOn(labels, 'prepare').mockResolvedValue(undefined);
    vi.spyOn(labels, 'compute').mockResolvedValue(computedItem);
    const { results } = await configPresetImport(context, user, FILE_ID, [{ type: 'labels' }], true);
    expect(results).toHaveLength(3);
  });

  it('does not prepare a family the platform cannot use', async () => {
    withBundle(labelItems(2));
    const labels = CONFIG_PRESET_FAMILIES.find(({ id }) => id === 'labels')!.importer!;
    const prepare = vi.spyOn(labels, 'prepare').mockResolvedValue(undefined);
    vi.spyOn(labels, 'compute').mockResolvedValue(computedItem);
    vi.spyOn(labels, 'apply').mockResolvedValue('created' as never);
    await configPresetImport(context, user, FILE_ID, [{ type: 'labels' }], false);
    // A family of the platform is available: prepare ran once for the 2 labels
    expect(prepare).toHaveBeenCalledTimes(1);
  });
});

describe('Config preset real import of a bundle that cannot be read to the end', () => {
  const named = (name: string): ConfigPresetBundleItem => ({ type: 'roles', id: roleStandardId(name), path: `security_access/roles/${name}.json`, configuration: { name } });

  it('stops at the item that refuses the bundle, and fails the next ones with the same reason without reading them', async () => {
    withBundle([named('Analyst'), named('Hunter'), named('Responder')]);
    vi.mocked(importRole).mockImplementation(async (_context, _user, configuration) => {
      if ((configuration as { name: string }).name === 'Hunter') {
        throw bundleRefused('The configuration bundle is too large once extracted');
      }
      return { status: 'created', exists: false, grantsSensitiveRights: false };
    });
    const { results } = await configPresetImport(context, user, FILE_ID, [{ type: 'roles' }], false);
    expect(results.map(({ status, reason }) => [status, reason])).toEqual([
      ['CREATED', null],
      ['FAILED', 'The configuration bundle is too large once extracted'],
      ['FAILED', 'The configuration bundle is too large once extracted'],
    ]);
    expect(vi.mocked(importRole).mock.calls.some(([, , configuration]) => (configuration as { name: string }).name === 'Responder')).toBe(false);
  });
});

describe('Config preset real import of an item whose status changes between compute and apply', () => {
  it('reports the reason the module gives with the new status, not the one of the preview', async () => {
    const [rule] = RULES_DECLARATION;
    withBundle([{ type: 'ruleEngine', id: rule.id, path: `automation_rules/rule_engine/${rule.id}.json`, configuration: { active: true } }]);
    // The rule engine is disabled between the preview and the write
    vi.mocked(importConfigPresetRule).mockImplementation(async (_context, _user, _ruleId, _configuration, { dryRun }) => (dryRun
      ? { status: 'overwritten', exists: true, configuration: { active: true }, reason: RULE_ACTIVATION_SCAN_REASON }
      : { status: 'skipped', code: 'engine_disabled', exists: true, configuration: { active: true }, reason: RULE_ENGINE_DISABLED_REASON }));
    const { results } = await configPresetImport(context, user, FILE_ID, [{ type: 'ruleEngine' }], false);
    expect(results.map(({ type, status, reason }) => [type, status, reason])).toEqual([['ruleEngine', 'SKIPPED', RULE_ENGINE_DISABLED_REASON]]);
  });

  it('keeps the reason of the preview when the module only gives a new status', async () => {
    const id = roleStandardId('Analyst');
    withBundle([roleItem(id)]);
    // Another import created the role between the preview and the write: the module returns a status, no reason
    vi.mocked(importRole).mockImplementation(async (_context, _user, _configuration, { dryRun }) => (dryRun
      ? { status: 'created', exists: false, reason: 'Preview reason', targetId: id, grantsSensitiveRights: false }
      : { status: 'overwritten', exists: true, reason: 'Write reason', targetId: id, grantsSensitiveRights: false }));
    const { results } = await configPresetImport(context, user, FILE_ID, [{ type: 'roles' }], false);
    expect(results.map(({ type, status, reason }) => [type, status, reason])).toEqual([['roles', 'OVERWRITTEN', 'Preview reason']]);
  });
});

describe('Config preset import and the bundle kept for the wizard', () => {
  const selections = [{ type: 'roles', item_modes: [] }];

  beforeEach(() => {
    vi.mocked(importRole).mockResolvedValue({ status: 'created', exists: false, targetId: roleStandardId('Analyst'), grantsSensitiveRights: false });
  });

  it('reads the bundle through what the preview kept for a dry run, and reads the zip itself for the import', async () => {
    withBundle([roleItem(roleStandardId('Analyst'))]);
    vi.mocked(readConfigPresetImportBundle).mockClear();
    await configPresetImport(context, user, FILE_ID, selections, true);
    expect(readConfigPresetImportBundle).toHaveBeenLastCalledWith(expect.anything(), user, FILE_ID, { fresh: false });
    await configPresetImport(context, user, FILE_ID, selections, false);
    expect(readConfigPresetImportBundle).toHaveBeenLastCalledWith(expect.anything(), user, FILE_ID, { fresh: true });
  });

  it('forgets what was kept once the import ran, as the preview says something else after it', async () => {
    withBundle([roleItem(roleStandardId('Analyst'))]);
    vi.mocked(dropConfigPresetImportCacheOfUser).mockClear();
    await configPresetImport(context, user, FILE_ID, selections, true);
    expect(dropConfigPresetImportCacheOfUser).not.toHaveBeenCalled();
    await configPresetImport(context, user, FILE_ID, selections, false);
    expect(dropConfigPresetImportCacheOfUser).toHaveBeenCalledWith(user.id);
  });

  it('forgets it when the import fails too', async () => {
    withBundle([roleItem(roleStandardId('Analyst'))]);
    vi.mocked(readConfigPresetImportBundle).mockRejectedValueOnce(new Error('unreadable'));
    vi.mocked(dropConfigPresetImportCacheOfUser).mockClear();
    await expect(configPresetImport(context, user, FILE_ID, selections, false)).rejects.toThrow('unreadable');
    expect(dropConfigPresetImportCacheOfUser).toHaveBeenCalledWith(user.id);
  });
});

describe('Config preset real import: the items of a concurrent family are written several at a time', () => {
  const labels = () => CONFIG_PRESET_FAMILIES.find(({ id }) => id === 'labels')!.importer!;
  const killChainPhases = () => CONFIG_PRESET_FAMILIES.find(({ id }) => id === 'killChainPhases')!.importer!;
  const labelItem = (i: number, id = `label--${i}`): ConfigPresetBundleItem => ({
    type: 'labels', id, path: `taxonomy/labels/${id}-${i}.json`, configuration: { value: `label ${i}` },
  });
  const phaseItem = (i: number): ConfigPresetBundleItem => ({
    type: 'killChainPhases', id: `kill-chain-phase--${i}`, path: `taxonomy/kill_chain_phases/${i}.json`, configuration: { phase_name: `phase ${i}` },
  });
  const computedItem = { label: 'label', translatable: false, exists: false, conflict: false, status: 'created' as const };
  const wait = (ms: number) => new Promise((resolve) => {
    setTimeout(resolve, ms);
  });
  // An apply that records when each item starts and ends, and how many run at once
  const trackApply = (importer: ReturnType<typeof labels>, delayOf: (item: ConfigPresetBundleItem) => number) => {
    const state = { events: [] as string[], running: 0, maxRunning: 0 };
    // Not every importer reads ahead or finalizes. The labels read ahead find none: each one is its own key
    if (importer.prepare) {
      vi.spyOn(importer, 'prepare').mockImplementation(async (_context, _user, _items, plan) => {
        if (importer === labels()) {
          plan.existingLabels = plan.existingLabels ?? new Map();
        }
      });
    }
    if (importer.finalize) {
      vi.spyOn(importer, 'finalize').mockResolvedValue(undefined);
    }
    vi.spyOn(importer, 'compute').mockResolvedValue(computedItem);
    vi.spyOn(importer, 'apply').mockImplementation(async (_context, _user, item) => {
      state.running += 1;
      state.maxRunning = Math.max(state.maxRunning, state.running);
      state.events.push(`start ${item.path}`);
      await wait(delayOf(item));
      state.events.push(`end ${item.path}`);
      state.running -= 1;
      return 'created' as never;
    });
    return state;
  };
  // The keys of the results written in the session, in the order of the writes
  const writtenKeys = () => vi.mocked(applyConfigPresetImportRunEvent).mock.calls
    .filter(([, , , event]) => event === 'ITEM_PROCESSED')
    .flatMap(([, , , , payload]) => (payload as { results: { key: string }[] }).results.map(({ key }) => key));

  beforeEach(() => {
    vi.restoreAllMocks();
    vi.mocked(applyConfigPresetImportRunEvent).mockClear();
    vi.mocked(resolveUserByIdFromCache).mockResolvedValue(user as never);
    vi.mocked(readConfigPresetImportSession).mockResolvedValue({ file_id: FILE_ID } as never);
  });

  it('writes up to the concurrency at once, and keeps the results and the session in the order of the items', async () => {
    const items = Array.from({ length: 12 }, (_, i) => labelItem(i));
    withBundle(items);
    const state = trackApply(labels(), () => 0);
    // No item ends before the pool is full, and item 0 ends only once item 3 has ended: the concurrency and the
    // order asserted below then follow from the pool, never from timers a few ms apart racing on a loaded runner.
    const poolSize = Math.min(CONFIG_PRESET_IMPORT_CONCURRENCY, items.length);
    let fillPool: () => void = () => {};
    const poolFilled = new Promise<void>((resolve) => {
      fillPool = resolve;
    });
    let releaseFirst: () => void = () => {};
    const thirdEnded = new Promise<void>((resolve) => {
      releaseFirst = resolve;
    });
    vi.mocked(labels().apply).mockImplementation(async (_context, _user, item) => {
      state.running += 1;
      state.maxRunning = Math.max(state.maxRunning, state.running);
      state.events.push(`start ${item.path}`);
      if (state.running === poolSize) fillPool();
      await poolFilled;
      if (item.id === 'label--0') await thirdEnded;
      state.events.push(`end ${item.path}`);
      if (item.id === 'label--3') releaseFirst();
      state.running -= 1;
      return 'created' as never;
    });
    const { results } = await configPresetImport(context, user, FILE_ID, [{ type: 'labels' }], false);
    expect(state.maxRunning).toBe(CONFIG_PRESET_IMPORT_CONCURRENCY);
    expect(state.events.indexOf('end taxonomy/labels/label--3-3.json')).toBeLessThan(state.events.indexOf('end taxonomy/labels/label--0-0.json'));
    expect(results.map(({ key }) => key)).toEqual(items.map(({ id }) => id));
    expect(writtenKeys()).toEqual(items.map(({ id }) => id));
  });

  it('writes the items of a family that does not allow it one at a time, after the concurrent family before it ended', async () => {
    withBundle([...Array.from({ length: 4 }, (_, i) => labelItem(i)), ...Array.from({ length: 4 }, (_, i) => phaseItem(i))]);
    const labelState = trackApply(labels(), () => 5);
    const phaseState = trackApply(killChainPhases(), () => 1);
    const { results } = await configPresetImport(context, user, FILE_ID, [{ type: 'labels' }, { type: 'killChainPhases' }], false);
    expect(labelState.maxRunning).toBe(4);
    expect(phaseState.maxRunning).toBe(1);
    expect(results.map(({ status }) => status)).toEqual(Array(8).fill('CREATED'));
  });

  it('writes two items with the same id one after the other, never at once', async () => {
    // Items 0 and 2 are the same label: a bundle read from a zip never holds it twice (refused), the pool keeps them apart anyway
    withBundle([labelItem(0, 'label--same'), labelItem(1), labelItem(2, 'label--same'), labelItem(3)]);
    const state = trackApply(labels(), (item) => (item.path.endsWith('-0.json') ? 10 : 1));
    await configPresetImport(context, user, FILE_ID, [{ type: 'labels' }], false);
    expect(state.events.indexOf('start taxonomy/labels/label--same-2.json')).toBeGreaterThan(state.events.indexOf('end taxonomy/labels/label--same-0.json'));
  });

  it('starts no item once the lock is lost: the items running finish, the others fail with the reason', async () => {
    const controller = new AbortController();
    vi.mocked(withConfigPresetImportLock).mockImplementationOnce(async (_context, run) => run({ signal: controller.signal } as never));
    withBundle(Array.from({ length: 20 }, (_, i) => labelItem(i)));
    const state = trackApply(labels(), () => 2);
    vi.mocked(labels().apply).mockImplementation(async (_context, _user, item) => {
      state.events.push(`start ${item.id}`);
      if (item.id === 'label--2') {
        controller.abort();
      }
      await wait(2);
      state.events.push(`end ${item.id}`);
      return 'created' as never;
    });
    const { results } = await configPresetImport(context, user, FILE_ID, [{ type: 'labels' }], false);
    const started = state.events.filter((e) => e.startsWith('start')).map((e) => e.slice(6));
    // The first items fill the pool before any of them runs: the abort stops the ones after them
    const filled = CONFIG_PRESET_IMPORT_CONCURRENCY;
    expect(started).toEqual(Array.from({ length: filled }, (_, i) => `label--${i}`));
    expect(state.events.filter((e) => e.startsWith('end'))).toHaveLength(filled);
    expect(results.slice(0, filled).every(({ status }) => status === 'CREATED')).toBe(true);
    expect(results.slice(filled).every(({ status, reason }) => status === 'FAILED' && reason === 'Import stopped: lock lost')).toBe(true);
    expect(writtenKeys()).toEqual(results.map(({ key }) => key));
  });

  it('writes two labels that are the same label one after the other: a merged label and the one that remains', async () => {
    // The label that remains holds the standard id of the merged one: the read ahead finds it by both ids
    const remaining = { id: 'remaining-internal-id', internal_id: 'remaining-internal-id', standard_id: 'label--remaining', value: 'label 2' };
    withBundle([labelItem(0, 'label--merged'), labelItem(1), labelItem(2, 'label--remaining'), labelItem(3)]);
    const state = trackApply(labels(), (item) => (item.id === 'label--merged' ? 10 : 1));
    vi.mocked(labels().prepare!).mockImplementation(async (_context, _user, _items, plan) => {
      plan.existingLabels = new Map([['label--merged', remaining], ['label--remaining', remaining]] as never);
    });
    await configPresetImport(context, user, FILE_ID, [{ type: 'labels' }], false);
    expect(state.events.indexOf('start taxonomy/labels/label--remaining-2.json')).toBeGreaterThan(state.events.indexOf('end taxonomy/labels/label--merged-0.json'));
    // The other labels do not wait for them
    expect(state.events.indexOf('end taxonomy/labels/label--1-1.json')).toBeLessThan(state.events.indexOf('end taxonomy/labels/label--merged-0.json'));
  });

  it('writes the labels of a slice one at a time when its read ahead failed: nothing tells which ones are the same label', async () => {
    withBundle(Array.from({ length: 4 }, (_, i) => labelItem(i)));
    const state = trackApply(labels(), () => 2);
    vi.mocked(labels().prepare!).mockRejectedValue(new Error('search timeout'));
    const { results } = await configPresetImport(context, user, FILE_ID, [{ type: 'labels' }], false);
    expect(state.maxRunning).toBe(1);
    expect(results.map(({ status }) => status)).toEqual(Array(4).fill('CREATED'));
  });
});
