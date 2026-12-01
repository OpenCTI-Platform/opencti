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
import { readConfigPresetImportSession } from '../../../../../src/modules/configPreset/import/configPreset-import-session-domain';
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
