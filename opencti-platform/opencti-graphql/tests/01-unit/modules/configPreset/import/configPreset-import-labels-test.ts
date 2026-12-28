import { beforeEach, describe, expect, it, vi } from 'vitest';

vi.mock('../../../../../src/database/middleware-loader', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../../../../../src/database/middleware-loader')>()),
  internalFindByIdsMapped: vi.fn(),
}));
vi.mock('../../../../../src/database/engine', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../../../../../src/database/engine')>()),
  elRefreshIndices: vi.fn(async () => undefined),
}));
vi.mock('../../../../../src/modules/label/label-import', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../../../../../src/modules/label/label-import')>()),
  importLabel: vi.fn(),
}));

import { internalFindByIdsMapped } from '../../../../../src/database/middleware-loader';
import { elRefreshIndices } from '../../../../../src/database/engine';
import { elConvertHitsToMap } from '../../../../../src/database/engine-data-converter';
import { READ_INDEX_STIX_META_OBJECTS } from '../../../../../src/database/utils';
import { getLabelStandardId, importLabel } from '../../../../../src/modules/label/label-import';
import type { BasicStoreEntityLabel } from '../../../../../src/modules/label/label-types';
import { CONFIG_PRESET_FAMILIES } from '../../../../../src/modules/configPreset/configPreset-registry';
import type { ConfigPresetBundleItem, ConfigPresetComputedItem, ConfigPresetImportPlan } from '../../../../../src/modules/configPreset/import/configPreset-import-types';
import type { AuthContext, AuthUser } from '../../../../../src/types/user';
import { ConfigImportMode } from '../../../../../src/modules/configImport/configImport-types';

const context = { source: 'test' } as AuthContext;
const user = { id: 'user-id' } as AuthUser;
const family = CONFIG_PRESET_FAMILIES.find(({ id }) => id === 'labels')!;
const plan: ConfigPresetImportPlan = { created: new Set() };
const aptId = getLabelStandardId('APT');
const item = (configuration: Record<string, unknown>, id = aptId): ConfigPresetBundleItem => ({ type: 'labels', id, path: `taxonomy/labels/${id}.json`, configuration });
const computed = {} as ConfigPresetComputedItem;

beforeEach(() => {
  vi.resetAllMocks();
});

describe('Labels import (registry)', () => {
  it('is importable and offers no choice of mode: a label has no copy', () => {
    expect(family.importer).toBeDefined();
    expect(family.importModes).toBeUndefined();
  });

  it('computes the item with a dry run of the module, named by its value', async () => {
    vi.mocked(importLabel).mockResolvedValue({ status: 'overwritten', exists: true });
    const configuration = { value: 'APT', color: '#ff0000' };
    const result = await family.importer!.compute(context, user, item(configuration), plan, ConfigImportMode.Overwrite);
    expect(importLabel).toHaveBeenCalledWith(context, user, configuration, { mode: ConfigImportMode.Overwrite, dryRun: true }, undefined);
    expect(result).toMatchObject({ label: 'APT', translatable: false, status: 'overwritten', exists: true, conflict: true });
  });

  it('names the item by its value as the import writes it, without the surrounding spaces', async () => {
    vi.mocked(importLabel).mockResolvedValue({ status: 'created', exists: false });
    expect(await family.importer!.compute(context, user, item({ value: '  APT ' }), plan, ConfigImportMode.Overwrite)).toMatchObject({ label: 'APT' });
  });

  it('reports a label that does not exist as created, without conflict', async () => {
    vi.mocked(importLabel).mockResolvedValue({ status: 'created', exists: false });
    expect(await family.importer!.compute(context, user, item({ value: 'APT' }), plan, ConfigImportMode.Overwrite)).toMatchObject({ status: 'created', exists: false, conflict: false });
  });

  it('fails an item whose id is not the standard id of its value, without asking the module', async () => {
    const result = await family.importer!.compute(context, user, item({ value: 'APT' }, getLabelStandardId('Other')), plan, ConfigImportMode.Overwrite);
    expect(result).toMatchObject({ status: 'failed', label: 'APT', reason: 'The standard id of the label does not match its value' });
    expect(importLabel).not.toHaveBeenCalled();
  });

  it('leaves a configuration without a value to the module, which refuses it, and names the item by its id', async () => {
    vi.mocked(importLabel).mockResolvedValue({ status: 'failed', code: 'invalid', reason: 'value: Invalid input', exists: false });
    expect(await family.importer!.compute(context, user, item({}), plan, ConfigImportMode.Overwrite)).toMatchObject({ status: 'failed', label: aptId, reason: 'value: Invalid input' });
  });

  it('leaves a blank value to the module, which refuses it, instead of failing to derive its id', async () => {
    vi.mocked(importLabel).mockResolvedValue({ status: 'failed', code: 'invalid', reason: 'value: Label value is required', exists: false });
    expect(await family.importer!.compute(context, user, item({ value: '  ' }), plan, ConfigImportMode.Overwrite)).toMatchObject({ status: 'failed', reason: 'value: Label value is required' });
    expect(importLabel).toHaveBeenCalledOnce();
  });

  it('applies through the module, reports a status that differs from the computed one, and throws on a failure', async () => {
    const configuration = { value: 'APT', color: '#ff0000' };
    vi.mocked(importLabel).mockResolvedValueOnce({ status: 'created', exists: false });
    expect(await family.importer!.apply(context, user, item(configuration), { ...computed, status: 'created' }, ConfigImportMode.Overwrite, plan)).toBeUndefined();
    expect(importLabel).toHaveBeenCalledWith(context, user, configuration, { mode: ConfigImportMode.Overwrite }, undefined);
    // Created by another import since the dry run
    vi.mocked(importLabel).mockResolvedValueOnce({ status: 'skipped', code: 'unchanged', exists: true });
    expect(await family.importer!.apply(context, user, item(configuration), { ...computed, status: 'created' }, ConfigImportMode.Overwrite, plan)).toBe('skipped');
    vi.mocked(importLabel).mockResolvedValueOnce({ status: 'failed', code: 'invalid', reason: 'value: Invalid input', exists: false });
    await expect(family.importer!.apply(context, user, item(configuration), { ...computed, status: 'created' }, ConfigImportMode.Overwrite, plan)).rejects.toThrow('value: Invalid input');
  });
});

describe('Labels import (registry): the labels that exist are read at once', () => {
  const labelItems = (count: number) => Array.from({ length: count }, (_, i) => item({ value: `label ${i}` }, getLabelStandardId(`label ${i}`)));
  const stored = (value: string) => ({ id: `internal-${value}`, internal_id: `internal-${value}`, standard_id: getLabelStandardId(value), value, color: '#ff0000' }) as BasicStoreEntityLabel;
  // What the search finds for the ids asked, keyed as the platform keys a map of them (elConvertHitsToMap, the conversion of elFindByIds)
  const searchFinds = (found: (ids: string[]) => BasicStoreEntityLabel[]) => {
    vi.mocked(internalFindByIdsMapped).mockImplementation((async (_context: AuthContext, _user: AuthUser, ids: string[], opts: { mapWithAllIds?: boolean }) => {
      return elConvertHitsToMap(found(ids), { mapWithAllIds: opts.mapWithAllIds });
    }) as never);
  };

  it('reads them by standard id in slices, never one query per label, and keeps them in the plan', async () => {
    const items = labelItems(2500);
    const label3 = stored('label 3');
    searchFinds((ids) => (ids.includes(items[3].id) ? [label3] : []));
    const slicePlan: ConfigPresetImportPlan = { created: new Set() };
    await family.importer!.prepare!(context, user, items, slicePlan);
    expect(internalFindByIdsMapped).toHaveBeenCalledTimes(3);
    const sizes = vi.mocked(internalFindByIdsMapped).mock.calls.map(([, , ids]) => ids.length);
    expect(sizes).toEqual([1000, 1000, 500]);
    expect(vi.mocked(internalFindByIdsMapped).mock.calls[0][3]).toMatchObject({ type: 'Label', mapWithAllIds: true });
    expect(slicePlan.existingLabels!.get(getLabelStandardId('label 3'))).toBe(label3);
    expect(slicePlan.existingLabels!.get(getLabelStandardId('label 4'))).toBeUndefined();
  });

  it('keeps a label by its stix ids too: a label that holds the id of the bundle only there exists, as a lookup by id finds it', async () => {
    // "APT" was merged into "APT group": the standard id of "APT" is among the stix ids of "APT group"
    const merged = { ...stored('APT group'), x_opencti_stix_ids: [aptId] } as BasicStoreEntityLabel;
    searchFinds(() => [merged]);
    const slicePlan: ConfigPresetImportPlan = { created: new Set() };
    await family.importer!.prepare!(context, user, [item({ value: 'APT' })], slicePlan);
    expect(slicePlan.existingLabels!.get(aptId)).toBe(merged);
    expect(slicePlan.existingLabels!.get(getLabelStandardId('APT group'))).toBe(merged);
  });

  it('leaves no labels in the plan when a read fails, not even the ones of an earlier call, and throws', async () => {
    // A map that missed the labels of the failed read would tell they do not exist
    const slicePlan: ConfigPresetImportPlan = { created: new Set(), existingLabels: new Map([['earlier', stored('earlier')]]) };
    const label0 = stored('label 0');
    vi.mocked(internalFindByIdsMapped).mockResolvedValueOnce({ [label0.internal_id]: label0, [label0.standard_id]: label0 } as never).mockRejectedValueOnce(new Error('search timeout'));
    await expect(family.importer!.prepare!(context, user, labelItems(1500), slicePlan)).rejects.toThrow('search timeout');
    expect(slicePlan.existingLabels).toBeUndefined();
  });

  it('completes the labels of an earlier call instead of replacing them', async () => {
    const earlier = stored('earlier');
    const slicePlan: ConfigPresetImportPlan = { created: new Set(), existingLabels: new Map([['earlier', earlier]]) };
    const label0 = stored('label 0');
    searchFinds(() => [label0]);
    await family.importer!.prepare!(context, user, labelItems(1), slicePlan);
    expect(slicePlan.existingLabels!.get('earlier')).toBe(earlier);
    expect(slicePlan.existingLabels!.get(getLabelStandardId('label 0'))).toBe(label0);
  });

  it('applies an item with the labels of the plan, so that it is not looked up again', async () => {
    vi.mocked(importLabel).mockResolvedValue({ status: 'created', exists: false });
    const existingLabels = new Map<string, BasicStoreEntityLabel>();
    const configuration = { value: 'APT' };
    await family.importer!.apply(context, user, item(configuration), { label: 'APT', translatable: false, exists: false, conflict: false, status: 'created' }, ConfigImportMode.Add, { created: new Set(), existingLabels });
    expect(importLabel).toHaveBeenCalledWith(context, user, configuration, { mode: ConfigImportMode.Add }, existingLabels);
  });

  it('applies without waiting for the index to refresh when the plan says so, and refreshes the index of the labels once in finalize', async () => {
    vi.mocked(importLabel).mockResolvedValue({ status: 'created', exists: false });
    const configuration = { value: 'APT' };
    const deferred: ConfigPresetImportPlan = { created: new Set(), existingLabels: new Map(), deferRefresh: true };
    await family.importer!.apply(context, user, item(configuration), { label: 'APT', translatable: false, exists: false, conflict: false, status: 'created' }, ConfigImportMode.Add, deferred);
    expect(importLabel).toHaveBeenCalledWith(context, user, configuration, { mode: ConfigImportMode.Add, deferRefresh: true }, deferred.existingLabels);
    expect(elRefreshIndices).not.toHaveBeenCalled();
    await family.importer!.finalize!(context, user, deferred);
    expect(elRefreshIndices).toHaveBeenCalledOnce();
    expect(elRefreshIndices).toHaveBeenCalledWith([READ_INDEX_STIX_META_OBJECTS]);
  });

  it('computes an item with the labels of the plan', async () => {
    vi.mocked(importLabel).mockResolvedValue({ status: 'created', exists: false });
    const existingLabels = new Map<string, BasicStoreEntityLabel>();
    const configuration = { value: 'APT' };
    await family.importer!.compute(context, user, item(configuration), { created: new Set(), existingLabels }, ConfigImportMode.Overwrite);
    expect(importLabel).toHaveBeenCalledWith(context, user, configuration, { mode: ConfigImportMode.Overwrite, dryRun: true }, existingLabels);
  });
});
