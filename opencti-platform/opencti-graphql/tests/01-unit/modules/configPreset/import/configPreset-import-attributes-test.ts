import { beforeEach, describe, expect, it, vi } from 'vitest';

vi.mock('../../../../../src/modules/entitySetting/entitySetting-domain', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../../../../../src/modules/entitySetting/entitySetting-domain')>()),
  findAllEntitySettings: vi.fn(),
}));
vi.mock('../../../../../src/modules/entitySetting/entitySetting-import', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../../../../../src/modules/entitySetting/entitySetting-import')>()),
  importAttributesConfiguration: vi.fn(),
}));
vi.mock('../../../../../src/database/middleware-loader', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../../../../../src/database/middleware-loader')>()),
  internalFindByIdsMapped: vi.fn(),
}));

import '../../../../../src/modules/index';
import { findAllEntitySettings } from '../../../../../src/modules/entitySetting/entitySetting-domain';
import { importAttributesConfiguration } from '../../../../../src/modules/entitySetting/entitySetting-import';
import { internalFindByIdsMapped } from '../../../../../src/database/middleware-loader';
import { CONFIG_PRESET_FAMILIES, configPresetItemFilePath, exportConfigPresetItem } from '../../../../../src/modules/configPreset/configPreset-registry';
import type { ConfigPresetBundleItem, ConfigPresetComputedItem, ConfigPresetImportPlan } from '../../../../../src/modules/configPreset/import/configPreset-import-types';
import type { AuthContext, AuthUser } from '../../../../../src/types/user';
import { ConfigImportMode } from '../../../../../src/modules/configImport/configImport-types';

const context = { source: 'test' } as AuthContext;
const user = { id: 'user-id' } as AuthUser;
const family = CONFIG_PRESET_FAMILIES.find(({ id }) => id === 'attributes')!;
const plan: ConfigPresetImportPlan = { created: new Set() };
const computed = {} as ConfigPresetComputedItem;

const SCALE = {
  local_config: {
    better_side: 'max',
    min: { value: 0, color: '#f44336', label: 'Low' },
    max: { value: 100, color: '#4caf50', label: 'High' },
    ticks: [],
  },
};
const PHASE_ID = '6f1c1b0e-6a3c-4d0b-9d7e-0a2b3c4d5e6f';
const PHASE_STANDARD_ID = 'kill-chain-phase--6f1c1b0e-6a3c-5d0b-9d7e-0a2b3c4d5e6f';

const entitySettings = [
  { id: 'report-id', target_type: 'Report', attributes_configuration: JSON.stringify([{ name: 'description', mandatory: true }, { name: 'confidence', mandatory: false, scale: SCALE }]) },
  { id: 'empty-id', target_type: 'Campaign', attributes_configuration: '[]' },
  { id: 'none-id', target_type: 'Incident' },
  { id: 'unsupported-id', target_type: 'Unsupported-Type', attributes_configuration: JSON.stringify([{ name: 'description', mandatory: true }]) },
  { id: 'malware-id', target_type: 'Malware', attributes_configuration: JSON.stringify([{ name: 'killChainPhases', mandatory: false, default_values: [PHASE_ID] }]) },
];

const item = (configuration: Record<string, unknown>, id = 'Report'): ConfigPresetBundleItem => ({ type: 'attributes', id, path: `${id}.json`, configuration });

beforeEach(() => {
  vi.mocked(importAttributesConfiguration).mockReset();
  vi.mocked(internalFindByIdsMapped).mockReset();
  vi.mocked(internalFindByIdsMapped).mockResolvedValue({});
  vi.mocked(findAllEntitySettings).mockResolvedValue(entitySettings as never);
});

describe('Attributes family', () => {
  it('is a customization family, imported by overwrite only, scoped by entity type', () => {
    expect(family).toMatchObject({ label: 'Attributes', directory: 'customization/attributes', scopeKey: 'target_type', group: { id: 'customization' } });
    expect(family.importer).toBeDefined();
    expect(family.importModes).toBeUndefined();
  });

  it('lists the customized entity types that have attribute settings only, sorted', async () => {
    const page = await family.listItems(context, user, {});
    expect(page.edges.map(({ node }) => node.id)).toEqual(['Malware', 'Report']);
    expect(page.edges[1].node).toMatchObject({ label: 'Report', translatable: false });
  });

  it('depends on the kill chain phases its default values point to', async () => {
    vi.mocked(internalFindByIdsMapped).mockResolvedValue({ [PHASE_ID]: { internal_id: PHASE_ID, standard_id: PHASE_STANDARD_ID, entity_type: 'Kill-Chain-Phase' } } as never);
    const [malware] = await family.resolveItems(context, user, ['Malware'], []);
    expect(malware.dependsOn).toEqual([{ type: 'killChainPhases', id: PHASE_STANDARD_ID }]);
  });

  it('resolves a type asked by its id even when it is not customized, and leaves the others out of the default resolution', async () => {
    expect((await family.resolveItems(context, user, ['Incident', 'Unsupported-Type'], [])).map(({ id }) => id)).toEqual(['Incident']);
    expect((await family.resolveItems(context, user, null, ['Malware'])).map(({ id }) => id)).toEqual(['Report']);
  });

  it('writes one file per entity type, with the attributes and their scale', async () => {
    const [report] = await family.resolveItems(context, user, ['Report'], []);
    expect(configPresetItemFilePath(family, report)).toBe('customization/attributes/Report.json');
    expect(await exportConfigPresetItem(context, user, family, report)).toMatchObject({
      type: 'customization.attributes',
      id: 'Report',
      configuration: {
        target_type: 'Report',
        attributes_configuration: [{ name: 'description', mandatory: true }, { name: 'confidence', mandatory: false, scale: SCALE }],
      },
    });
  });

  it('computes the item with a dry run of the module, and previews the attribute names', async () => {
    const configuration = { target_type: 'Report', attributes_configuration: [{ name: 'description', mandatory: true }, { name: 'confidence', mandatory: false }] };
    vi.mocked(importAttributesConfiguration).mockResolvedValue({ status: 'overwritten', exists: true, configuration });
    const result = await family.importer!.compute(context, user, item(configuration), plan, ConfigImportMode.Overwrite);
    expect(importAttributesConfiguration).toHaveBeenCalledWith(context, user, configuration, expect.objectContaining({ mode: ConfigImportMode.Overwrite, dryRun: true }));
    expect(result).toMatchObject({ label: 'Report', translatable: false, status: 'overwritten', exists: true, fields: [{ key: 'attributes_configuration', value: 'confidence, description' }] });
  });

  it('fails an item whose id is not its entity type, without asking the module', async () => {
    const result = await family.importer!.compute(context, user, item({ target_type: 'Malware', attributes_configuration: [] }), plan, ConfigImportMode.Overwrite);
    expect(result).toMatchObject({ status: 'failed', reason: 'The id of the item is not its entity type' });
    expect(importAttributesConfiguration).not.toHaveBeenCalled();
  });

  it('applies through the module, reports a status that differs from the computed one, and throws on a failure', async () => {
    vi.mocked(importAttributesConfiguration).mockResolvedValueOnce({ status: 'overwritten', exists: true });
    expect(await family.importer!.apply(context, user, item({}), { ...computed, status: 'overwritten' }, ConfigImportMode.Overwrite, plan)).toBeUndefined();
    vi.mocked(importAttributesConfiguration).mockResolvedValueOnce({ status: 'skipped', code: 'unchanged', exists: true });
    expect(await family.importer!.apply(context, user, item({}), { ...computed, status: 'overwritten' }, ConfigImportMode.Overwrite, plan)).toBe('skipped');
    vi.mocked(importAttributesConfiguration).mockResolvedValueOnce({ status: 'failed', code: 'invalid_settings', reason: 'Attribute cannot be mandatory: X', exists: true });
    await expect(family.importer!.apply(context, user, item({}), computed, ConfigImportMode.Overwrite, plan)).rejects.toThrow('Attribute cannot be mandatory: X');
  });
});
